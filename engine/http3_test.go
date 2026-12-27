package engine

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"math/big"
	"net"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func h3TestTLS(t *testing.T) *tls.Config {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"localhost"}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, public, private)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: private}}}
}

func TestHTTP3WithCurl(t *testing.T) {
	version, err := exec.Command("curl", "-V").Output()
	if err != nil || !strings.Contains(string(version), " HTTP3 ") {
		t.Skip("curl with HTTP/3 required")
	}
	tlsConfig := h3TestTLS(t)
	handler := func(c *Context) error {
		if !c.Request.Secure {
			return c.Text(500, "TLS metadata missing")
		}
		return c.Text(200, c.Request.Method+" "+c.Request.URL.Path+" "+string(c.Request.Body))
	}
	server, err := New(Config{}, handler)
	if err != nil {
		t.Fatal(err)
	}
	socket, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func(result chan<- error) {
		result <- server.ServeHTTP3(ctx, socket, tlsConfig)
	}(done)
	defer func() {
		cancel()
		if done != nil {
			if err := <-done; err != nil {
				t.Error(err)
			}
		}
	}()
	addr := "https://" + socket.LocalAddr().String() + "/echo"
	for _, tc := range []struct {
		args []string
		want string
	}{
		{nil, "3 GET /echo "},
		{[]string{"--data-binary", "hello"}, "3 POST /echo hello"},
	} {
		args := append([]string{"--http3-only", "--insecure", "--silent", "--show-error", "--fail", "--max-time", "5", "--write-out", "%{http_version} "}, tc.args...)
		output, err := exec.Command("curl", append(args, addr)...).CombinedOutput()
		want := tc.want[2:] + "3 "
		if err != nil || string(output) != want {
			t.Fatalf("curl: %v %q want %q", err, output, want)
		}
	}

	tcp, err := net.Listen("tcp", socket.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	https, err := New(Config{HTTP3Port: socket.LocalAddr().(*net.UDPAddr).Port}, handler)
	if err != nil {
		t.Fatal(err)
	}
	tcpDone := make(chan error, 1)
	go func() { tcpDone <- https.ServeNegotiatedTLS(tcp, tlsConfig) }()
	defer func() { _ = https.Close(); <-tcpDone }()

	cache := filepath.Join(t.TempDir(), "alt-svc")
	origin := "https://" + tcp.Addr().String() + "/echo"
	for _, version := range []string{"2", "3"} {
		output, err := exec.Command("curl", "--noproxy", "*", "--alt-svc", cache, "--insecure",
			"--silent", "--show-error", "--fail", "--max-time", "5", "--write-out", "%{http_version}", origin).CombinedOutput()
		if err != nil || string(output) != "GET /echo "+version {
			t.Fatalf("Alt-Svc expected HTTP/%s: %v %q", version, err, output)
		}
	}
	cancel()
	udpErr := <-done
	done = nil
	if udpErr != nil {
		t.Fatal(udpErr)
	}
	// Keep the TCP endpoint alive and remove only the UDP endpoint.
	if err := socket.Close(); err != nil {
		t.Fatal(err)
	}
	output, err := exec.Command("curl", "--noproxy", "*", "--alt-svc", cache, "--insecure",
		"--silent", "--show-error", "--fail", "--max-time", "5", "--write-out", "%{http_version}", origin).CombinedOutput()
	if err != nil || string(output) != "GET /echo 2" {
		t.Fatalf("fallback expected HTTP/2: %v %q", err, output)
	}
}

func TestHTTP3GracefulShutdown(t *testing.T) {
	version, err := exec.Command("curl", "-V").Output()
	if err != nil || !strings.Contains(string(version), " HTTP3 ") {
		t.Skip("curl with HTTP/3 required")
	}
	entered, release := make(chan struct{}), make(chan struct{})
	server, err := New(Config{HTTP3ShutdownTimeout: time.Second}, func(c *Context) error {
		close(entered)
		select {
		case <-release:
			return c.Text(200, "finished")
		case <-c.Request.Context().Done():
			return c.Request.Context().Err()
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	ctx, stop := context.WithTimeout(context.Background(), 5*time.Second)
	defer stop()
	runCtx, shutdown := context.WithCancel(ctx)
	defer shutdown()
	done := make(chan error, 1)
	tlsConfig := h3TestTLS(t)
	go func() { done <- server.ServeHTTP3(runCtx, socket, tlsConfig) }()
	client := make(chan error, 1)
	go func() {
		out, err := exec.CommandContext(ctx, "curl", "--http3-only", "--noproxy", "*",
			"--insecure", "--silent", "--show-error", "--fail", "--write-out", " %{http_version}",
			"https://"+socket.LocalAddr().String()+"/active").CombinedOutput()
		if err != nil || string(out) != "finished 3" {
			client <- fmt.Errorf("active request: %v %q", err, out)
			return
		}
		client <- nil
	}()
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	shutdown()
	close(release)
	if err := <-client; err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
}

func TestHTTP3LargeResponse(t *testing.T) {
	version, err := exec.Command("curl", "-V").Output()
	if err != nil || !strings.Contains(string(version), " HTTP3 ") {
		t.Skip("curl with HTTP/3 required")
	}
	want := make([]byte, 5<<20)
	if _, err := rand.Read(want); err != nil {
		t.Fatal(err)
	}
	server, err := New(Config{}, func(c *Context) error {
		_, err := c.Response.Write(want)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	tlsConfig := h3TestTLS(t)
	go func() { done <- server.ServeHTTP3(ctx, socket, tlsConfig) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	// Sending one packet per stream and millisecond takes over five seconds.
	got, err := exec.Command("curl", "--http3-only", "--noproxy", "*", "--insecure", "--silent",
		"--fail", "--max-time", "5", "https://"+socket.LocalAddr().String()+"/").Output()
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("received %d of %d bytes, content equal=%v: %v", len(got), len(want), bytes.Equal(got, want), err)
	}
}

package engine

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"math/big"
	"net"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/quic-go/qpack"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/quicvarint"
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
	go func() {
		done <- server.ServeHTTP3(ctx, socket, tlsConfig)
	}()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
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

	tcp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	https, err := New(Config{HTTP3Port: socket.LocalAddr().(*net.UDPAddr).Port}, handler)
	if err != nil {
		t.Fatal(err)
	}
	tcpDone := make(chan error, 1)
	go func() { tcpDone <- https.ServeTLS(tcp, tlsConfig) }()
	defer func() { _ = https.Close(); <-tcpDone }()

	cache := filepath.Join(t.TempDir(), "alt-svc")
	origin := "https://" + tcp.Addr().String() + "/echo"
	for _, version := range []string{"1.1", "3"} {
		output, err := exec.Command("curl", "--noproxy", "*", "--alt-svc", cache, "--insecure",
			"--silent", "--show-error", "--fail", "--max-time", "5", "--write-out", "%{http_version}", origin).CombinedOutput()
		if err != nil || string(output) != "GET /echo "+version {
			t.Fatalf("Alt-Svc expected HTTP/%s: %v %q", version, err, output)
		}
	}
}

func TestHTTP3GracefulShutdown(t *testing.T) {
	ctx, stop := context.WithTimeout(context.Background(), 10*time.Second)
	defer stop()
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	entered, release := make(chan struct{}), make(chan struct{})
	server, err := New(Config{HTTP3ShutdownTimeout: 2 * time.Second}, func(c *Context) error {
		if c.Request.URL.Path != "/active" {
			t.Error("late request reached handler")
			return nil
		}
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
	socket, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	done := make(chan error, 1)
	tlsConfig := h3TestTLS(t)
	go func() { done <- server.ServeHTTP3(runCtx, socket, tlsConfig) }()
	conn, err := quic.DialAddr(ctx, socket.LocalAddr().String(), &tls.Config{
		InsecureSkipVerify: true, NextProtos: []string{"h3"},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.CloseWithError(0x100, "")
	control, err := conn.AcceptUniStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	deadline, _ := ctx.Deadline()
	_ = control.SetReadDeadline(deadline)
	reader := bufio.NewReader(control)
	if kind, err := quicvarint.Read(reader); err != nil || kind != 0 {
		t.Fatalf("control stream: %d %v", kind, err)
	}
	if kind, _, err := readH3Frame(reader, 1024); err != nil || kind != 4 {
		t.Fatalf("SETTINGS: %d %v", kind, err)
	}
	active, err := conn.OpenStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	_ = active.SetDeadline(deadline)
	var block bytes.Buffer
	enc := qpack.NewEncoder(&block)
	for _, field := range []qpack.HeaderField{
		{Name: ":method", Value: "GET"}, {Name: ":scheme", Value: "https"},
		{Name: ":authority", Value: "localhost"}, {Name: ":path", Value: "/active"},
	} {
		if err := enc.WriteField(field); err != nil {
			t.Fatal(err)
		}
	}
	if err := enc.Close(); err != nil {
		t.Fatal(err)
	}
	if err := writeH3Frame(active, 1, block.Bytes()); err != nil {
		t.Fatal(err)
	}
	if err := active.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	cancel()
	kind, payload, err := readH3Frame(reader, 8)
	cutoff, n, parseErr := quicvarint.Parse(payload)
	if err != nil || kind != 7 || parseErr != nil || n != len(payload) || cutoff != uint64(active.StreamID())+4 {
		t.Fatalf("GOAWAY: kind=%d cutoff=%d read=%v parse=%v", kind, cutoff, err, parseErr)
	}
	late, err := conn.OpenStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	_ = late.SetDeadline(deadline)
	_ = writeH3Frame(late, 1, block.Bytes())
	_ = late.Close()
	_, err = late.Read(make([]byte, 1))
	var reset *quic.StreamError
	if !errors.As(err, &reset) || reset.ErrorCode != 0x10b {
		t.Fatalf("late stream: %v", err)
	}
	close(release)
	response := bufio.NewReader(active)
	if kind, _, err := readH3Frame(response, 1024); kind != 1 || err != nil {
		t.Fatalf("response HEADERS: %d %v", kind, err)
	}
	if kind, body, err := readH3Frame(response, 1024); kind != 0 || string(body) != "finished" || err != nil {
		t.Fatalf("response DATA: %d %q %v", kind, body, err)
	}
	if _, err := response.ReadByte(); err != io.EOF {
		t.Fatalf("response FIN: %v", err)
	}
	_ = conn.CloseWithError(0x100, "")
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
}

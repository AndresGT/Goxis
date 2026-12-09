package engine

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/AndresGT/Goxis/internal/qpack"
	"github.com/AndresGT/Goxis/internal/quiclab"
)

func TestNativeHTTP3OverLabQUIC(t *testing.T) {
	tlsConfig := h3TestTLS(t)
	cert, err := x509.ParseCertificate(tlsConfig.Certificates[0].Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	open := func() *net.UDPConn {
		t.Helper()
		conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		return conn
	}
	serverSocket, clientSocket := open(), open()
	shutdown := make(chan struct{})
	release := map[string]chan struct{}{
		"first": make(chan struct{}), "second": make(chan struct{}), "third": make(chan struct{}),
	}
	handlerStarted := make(chan string, 3)
	s, err := New(Config{}, func(c *Context) error {
		r := c.Request
		if !r.Secure || r.TLS == nil || r.TLS.NegotiatedProtocol != "h3" ||
			r.RemoteAddr != clientSocket.LocalAddr().String() || r.RequestID == "" ||
			r.Method != "POST" || r.URL.Path != "/echo" {
			t.Errorf("unexpected request metadata: %+v", r)
		}
		name := string(r.Body)
		gate, ok := release[name]
		if !ok {
			t.Error("late request reached handler")
			return errors.New("late request reached handler")
		}
		handlerStarted <- name
		select {
		case <-gate:
		case <-r.Context().Done():
			return r.Context().Err()
		}
		return c.Text(201, "echo: "+string(r.Body))
	}, func(next Handler) Handler {
		return func(c *Context) error {
			c.Response.Header().Set("x-lab-middleware", "applied")
			return next(c)
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	request := func(body string) []byte {
		t.Helper()
		var wire bytes.Buffer
		headers := []byte{0, 0}
		for _, field := range []qpack.HeaderField{
			{Name: ":method", Value: "POST"}, {Name: ":scheme", Value: "https"},
			{Name: ":authority", Value: "localhost"}, {Name: ":path", Value: "/echo"},
		} {
			headers = qpack.Append(headers, field)
		}
		if err := writeH3Frame(&wire, 1, headers); err != nil {
			t.Fatal(err)
		}
		if err := writeH3Frame(&wire, 0, []byte(body)); err != nil {
			t.Fatal(err)
		}
		return wire.Bytes()
	}
	initial := []quiclab.StreamMessage{
		{ID: 0, Data: request("first")}, {ID: 4, Data: request("second")}, {ID: 8, Data: request("third")},
	}
	late := quiclab.StreamMessage{ID: 12, Data: request("late")}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- s.ServeHTTP3Lab(ctx, serverSocket, tlsConfig, shutdown) }()
	replies := make(map[uint64]quiclab.StreamMessage)
	started := make(map[string]bool)
	client := quiclab.NewClientHandshake(&tls.Config{RootCAs: roots, ServerName: "localhost"})
	control := labControl{output: labSettings(32 << 10)}
	sentRequest, lateSent, lateRejected, requestedDrain := false, false, false, false
	err = quiclab.RunUDPStreams(ctx, clientSocket, serverSocket.LocalAddr().(*net.UDPAddr).AddrPort(), client, quiclab.StreamExchange{
		Expected:          4,
		Produce:           map[uint64]func(int) ([]byte, bool, error){2: control.produce},
		ReadIncrementally: func(id uint64) bool { return id == labServerControlID },
		Consume:           control.consume,
		Poll: func() ([]quiclab.StreamMessage, bool, error) {
			if control.settings && !sentRequest {
				sentRequest = true
				return initial, false, nil
			}
			if !requestedDrain {
				select {
				case name := <-handlerStarted:
					started[name] = true
					if len(started) == 3 {
						requestedDrain = true
						close(shutdown)
					}
				default:
				}
			}
			if control.goaway != nil && !lateSent {
				if *control.goaway != 12 {
					return nil, false, errors.New("unexpected GOAWAY cutoff")
				}
				lateSent = true
				// Send deliberately after GOAWAY to exercise the rejection path.
				return []quiclab.StreamMessage{late}, false, nil
			}
			return nil, lateRejected && len(replies) == 3, nil
		},
		Reset: func(id, code uint64) {
			if id == 12 && code == 0x10b && !lateRejected {
				lateRejected = true
				close(release["third"])
			}
		},
		Receive: func(m quiclab.StreamMessage) ([]quiclab.StreamMessage, error) {
			replies[m.ID] = m
			switch m.ID {
			case 8:
				close(release["first"])
			case 0:
				close(release["second"])
			}
			return nil, nil
		},
	})
	if !control.settings || control.goaway == nil || !lateRejected {
		t.Errorf("settings=%v GOAWAY=%v late rejection=%v", control.settings, control.goaway, lateRejected)
	}
	if err != nil {
		cancel()
	}
	if serverErr := <-done; err != nil || serverErr != nil {
		t.Fatalf("client=%v server=%v", err, serverErr)
	}
	for id, name := range map[uint64]string{0: "first", 4: "second", 8: "third"} {
		checkLabReply(t, replies[id], "echo: "+name)
	}
}

func checkLabReply(t *testing.T, reply quiclab.StreamMessage, want string) {
	t.Helper()
	reader := bufio.NewReader(bytes.NewReader(reply.Data))
	kind, block, err := readH3Frame(reader, 1024)
	if kind != 1 || err != nil {
		t.Fatalf("stream=%d frame=%d err=%v", reply.ID, kind, err)
	}
	fields := make(map[string]string)
	decode := qpack.Decode(block)
	for {
		field, err := decode()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		fields[field.Name] = field.Value
	}
	if fields[":status"] != "201" || fields["x-lab-middleware"] != "applied" || fields["x-request-id"] == "" {
		t.Fatalf("response headers: %v", fields)
	}
	kind, body, err := readH3Frame(reader, 1024)
	if kind != 0 || err != nil || string(body) != want {
		t.Fatalf("frame=%d body=%q err=%v", kind, body, err)
	}
	if _, err = reader.ReadByte(); err != io.EOF {
		t.Fatalf("expected FIN after DATA: %v", err)
	}
}

func TestHTTP3LabRejectsMissingTLS(t *testing.T) {
	s, err := New(Config{}, func(*Context) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	if err := s.ServeHTTP3Lab(context.Background(), nil, nil, nil); err == nil {
		t.Fatal("missing TLS configuration accepted")
	}
}

func TestLabControlValidation(t *testing.T) {
	settings := labSettings(4096)
	var control labControl
	if n, err := control.consume(3, settings[:2], false); err != nil || n != 1 || control.settings {
		t.Fatalf("partial settings consumed %d: %v", n, err)
	}
	if n, err := control.consume(3, settings[1:], false); err != nil || n != len(settings)-1 || !control.settings {
		t.Fatalf("complete settings consumed %d: %v", n, err)
	}
	if _, err := control.consume(7, settings, false); err == nil {
		t.Fatal("accepted a second control stream")
	}
	if _, err := control.consume(3, settings[1:], false); err == nil {
		t.Fatal("accepted repeated SETTINGS")
	}
	if _, err := control.consume(3, nil, true); err == nil {
		t.Fatal("accepted FIN on critical stream")
	}
	for _, cutoff := range []byte{8, 4, 12} {
		_, err := control.consume(3, []byte{7, 1, cutoff}, false)
		if (err != nil) != (cutoff == 12) {
			t.Fatalf("GOAWAY %d: %v", cutoff, err)
		}
	}
}

func TestCurlHTTP3OverLabQUIC(t *testing.T) {
	version, err := exec.Command("curl", "-V").Output()
	if err != nil || !strings.Contains(string(version), " HTTP3 ") {
		t.Skip("curl with HTTP/3 required")
	}
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	drain := make(chan struct{})
	server, err := New(Config{}, func(c *Context) error {
		if c.Request.URL.Path != "/health" {
			return c.Text(404, "missing")
		}
		close(drain)
		// Keep this request active while GOAWAY is sent.
		select {
		case <-time.After(100 * time.Millisecond):
		case <-c.Request.Context().Done():
			return c.Request.Context().Err()
		}
		return c.Text(200, "lab-ok")
	})
	if err != nil {
		t.Fatal(err)
	}
	config := h3TestTLS(t)
	done := make(chan error, 1)
	go func() {
		err := server.ServeHTTP3Lab(ctx, socket, config, drain)
		done <- err
		if err != nil {
			cancel()
		}
	}()
	cert := filepath.Join(t.TempDir(), "cert.pem")
	if err := os.WriteFile(cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: config.Certificates[0].Certificate[0]}), 0600); err != nil {
		t.Fatal(err)
	}
	url := "https://localhost:" + strconv.Itoa(socket.LocalAddr().(*net.UDPAddr).Port) + "/health"
	out, err := exec.CommandContext(ctx, "curl", "--http3-only", "--noproxy", "*", "--cacert", cert, "--silent", "--show-error", "--fail", "--write-out", " %{http_version} %{http_code}", url).CombinedOutput()
	if err != nil {
		cancel()
	}
	serverErr := <-done
	if err != nil || serverErr != nil || string(out) != "lab-ok 3 200" {
		t.Fatalf("curl=%v output=%q server=%v", err, out, serverErr)
	}
}

func TestCurlHTTP3LabSharedUDPPort(t *testing.T) {
	version, err := exec.Command("curl", "-V").Output()
	if err != nil || !strings.Contains(string(version), " HTTP3 ") {
		t.Skip("curl with HTTP/3 required")
	}
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	before := quiclab.Snapshot()
	shutdown := make(chan struct{})
	started := make(chan string, 3)
	releaseA, releaseB := make(chan struct{}), make(chan struct{})
	server, err := New(Config{MaxConnections: 2}, func(c *Context) error {
		path := c.Request.URL.Path
		started <- path
		var release <-chan struct{}
		switch path {
		case "/a":
			release = releaseA
		case "/b":
			release = releaseB
		case "/again":
			return c.Text(200, path)
		default:
			return c.Text(404, "missing")
		}
		select {
		case <-release:
			return c.Text(200, path)
		case <-c.Request.Context().Done():
			return c.Request.Context().Err()
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	config := h3TestTLS(t)
	cert := filepath.Join(t.TempDir(), "cert.pem")
	if err := os.WriteFile(cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: config.Certificates[0].Certificate[0]}), 0600); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- server.ServeHTTP3Lab(ctx, socket, config, shutdown) }()
	base := "https://localhost:" + strconv.Itoa(socket.LocalAddr().(*net.UDPAddr).Port)
	type result struct {
		out string
		err error
	}
	client := func(paths ...string) <-chan result {
		results := make(chan result, 1)
		args := []string{"--http3-only", "--noproxy", "*", "--cacert", cert, "--silent", "--show-error", "--fail", "--write-out", " %{http_version} %{http_code} %{num_connects}\n"}
		for _, path := range paths {
			args = append(args, base+path)
		}
		go func() {
			out, err := exec.CommandContext(ctx, "curl", args...).CombinedOutput()
			results <- result{string(out), err}
		}()
		return results
	}
	a, b := client("/a"), client("/b", "/again")
	seen := map[string]bool{}
	for range 2 {
		select {
		case path := <-started:
			seen[path] = true
		case <-ctx.Done():
			t.Fatal("curl clients did not overlap")
		}
	}
	if !seen["/a"] || !seen["/b"] {
		t.Fatal(seen)
	}
	close(releaseA)
	if r := <-a; r.err != nil || r.out != "/a 3 200 1\n" {
		t.Fatalf("client A: %+v", r)
	}
	close(releaseB)
	if r := <-b; r.err != nil || r.out != "/b 3 200 1\n/again 3 200 0\n" {
		t.Fatalf("client B: %+v", r)
	}
	close(shutdown)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	after := quiclab.Snapshot()
	if after.CIDRotated-before.CIDRotated < 2 {
		t.Fatalf("expected independent CID rotation: before=%+v after=%+v", before, after)
	}
}

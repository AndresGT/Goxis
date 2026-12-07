package engine

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/http2/hpack"
)

func TestHTTP2LabTLSSettings(t *testing.T) {
	for _, tc := range []struct {
		name  string
		frame h2Frame
		code  uint32
	}{
		{name: "exchange", frame: h2Frame{kind: 4, payload: []byte{0, 4, 0, 1, 0, 0, 0xfe, 0xff, 0, 0, 0, 1}}},
		{name: "nonzero stream", frame: h2Frame{kind: 4, streamID: 1}, code: 1},
		{name: "bad length", frame: h2Frame{kind: 4, payload: []byte{0}}, code: 6},
		{name: "window overflow", frame: h2Frame{kind: 4, payload: []byte{0, 4, 0x80, 0, 0, 0}}, code: 3},
		{name: "first ACK", frame: h2Frame{kind: 4, flags: 1}, code: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			server, err := New(Config{}, func(*Context) error { t.Error("unexpected dispatch"); return nil })
			if err != nil {
				t.Fatal(err)
			}
			listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			config := h3TestTLS(t)
			cert, err := x509.ParseCertificate(config.Certificates[0].Certificate[0])
			if err != nil {
				t.Fatal(err)
			}
			roots := x509.NewCertPool()
			roots.AddCert(cert)
			done := make(chan error, 1)
			go func() { done <- server.ServeHTTP2Lab(ctx, listener, config) }()
			conn, err := tls.DialWithDialer(&net.Dialer{Timeout: time.Second}, "tcp", listener.Addr().String(), &tls.Config{RootCAs: roots, ServerName: "localhost", NextProtos: []string{"h2"}})
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
			if conn.ConnectionState().NegotiatedProtocol != "h2" {
				t.Fatal("ALPN")
			}
			if _, err = conn.Write([]byte(h2ClientPreface)); err != nil {
				t.Fatal(err)
			}
			send := func(frame h2Frame) {
				t.Helper()
				if err := writeH2Frame(conn, frame); err != nil {
					t.Fatal(err)
				}
			}
			read := func() h2Frame {
				t.Helper()
				frame, err := readH2Frame(conn, h2DefaultFrameSize)
				if err != nil {
					t.Fatal(err)
				}
				return frame
			}
			send(tc.frame)
			if f := read(); f.kind != 4 || f.streamID != 0 || len(f.payload) != 6 || binary.BigEndian.Uint16(f.payload) != 3 || binary.BigEndian.Uint32(f.payload[2:]) != 16 {
				t.Fatalf("server SETTINGS: %+v", f)
			}
			if tc.code != 0 {
				if f := read(); f.kind != 7 || len(f.payload) != 8 || binary.BigEndian.Uint32(f.payload[4:]) != tc.code {
					t.Fatalf("GOAWAY: %+v", f)
				}
				if err := <-done; !errors.Is(err, h2ConnectionError(tc.code)) {
					t.Fatal(err)
				}
				return
			}
			if f := read(); f.kind != 4 || f.flags != 1 || len(f.payload) != 0 {
				t.Fatalf("SETTINGS ACK: %+v", f)
			}
			send(h2Frame{kind: 4, flags: 1})
			send(h2Frame{kind: 4})
			if f := read(); f.kind != 4 || f.flags != 1 {
				t.Fatalf("repeated SETTINGS ACK: %+v", f)
			}
			send(h2Frame{kind: 6, payload: []byte("pingpong")})
			if f := read(); f.kind != 6 || f.flags != 1 || string(f.payload) != "pingpong" {
				t.Fatalf("PING ACK: %+v", f)
			}
			cancel()
			if f := read(); f.kind != 7 || len(f.payload) != 8 || binary.BigEndian.Uint64(f.payload) != 0 {
				t.Fatalf("shutdown GOAWAY: %+v", f)
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestHTTP2LabCurlRequest(t *testing.T) {
	version, err := exec.Command("curl", "-V").Output()
	if err != nil || !strings.Contains(string(version), " HTTP2 ") {
		t.Skip("curl with HTTP/2 required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	config := h3TestTLS(t)
	server, err := New(Config{}, func(c *Context) error {
		r := c.Request
		if r.Method != "POST" || r.URL.Path != "/echo" || r.TLS == nil || r.TLS.NegotiatedProtocol != "h2" || len(r.Body) != 80<<10 {
			return c.Text(400, "unexpected request")
		}
		c.Response.Header().Set("x-lab", "native")
		if err := c.Response.WriteHeader(201); err != nil {
			return err
		}
		_, err := c.Response.Write(r.Body)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- server.ServeHTTP2Lab(ctx, listener, config) }()
	dir := t.TempDir()
	cert := filepath.Join(dir, "cert.pem")
	body := filepath.Join(dir, "payload")
	want := bytes.Repeat([]byte("01234567"), 10<<10)
	if err := os.WriteFile(cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: config.Certificates[0].Certificate[0]}), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(body, want, 0600); err != nil {
		t.Fatal(err)
	}
	output := filepath.Join(dir, "response")
	headers := filepath.Join(dir, "headers")
	url := "https://localhost:" + strconv.Itoa(listener.Addr().(*net.TCPAddr).Port) + "/echo"
	out, err := exec.CommandContext(ctx, "curl", "--http2", "--noproxy", "*", "--cacert", cert, "--silent", "--show-error", "--fail", "--data-binary", "@"+body, "--output", output, "--dump-header", headers, "--write-out", "%{http_version} %{http_code}", url).CombinedOutput()
	if err != nil {
		cancel()
	}
	if serverErr := <-done; err != nil || serverErr != nil || string(out) != "2 201" {
		t.Fatalf("curl=%v output=%q server=%v", err, out, serverErr)
	}
	got, err := os.ReadFile(output)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("response bytes=%d err=%v", len(got), err)
	}
	raw, err := os.ReadFile(headers)
	if err != nil || !bytes.Contains(raw, []byte("x-lab: native")) || !bytes.Contains(raw, []byte("x-request-id:")) {
		t.Fatalf("headers=%q err=%v", raw, err)
	}
}

func TestHTTP2LabMultiplexesFlowControl(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	started := make(chan string, 2)
	release := make(chan struct{})
	shutdown := make(chan struct{})
	readerObserved := make(chan struct{})
	server, err := New(Config{MaxConcurrentRequests: 2}, func(c *Context) error {
		path := c.Request.URL.Path
		started <- path
		select {
		case <-release:
		case <-c.Request.Context().Done():
			return c.Request.Context().Err()
		}
		body := "ab"
		if path == "/slow" {
			body = "123456"
		}
		if path == "/slow" {
			if err := c.Response.Flush(); err != nil {
				return err
			}
			if _, err := c.Response.Write([]byte(body)); err != nil {
				return err
			}
			select {
			case <-readerObserved:
			case <-c.Request.Context().Done():
				return c.Request.Context().Err()
			}
			return nil
		}
		return c.Text(200, body)
	})
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	config := h3TestTLS(t)
	cert, err := x509.ParseCertificate(config.Certificates[0].Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	done := make(chan error, 1)
	go func() { done <- server.ServeHTTP2LabGraceful(ctx, listener, config, shutdown) }()
	conn, err := tls.Dial("tcp", listener.Addr().String(), &tls.Config{ServerName: "localhost", RootCAs: roots, NextProtos: []string{"h2"}})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	send := func(f h2Frame) {
		t.Helper()
		if err := writeH2Frame(conn, f); err != nil {
			t.Fatal(err)
		}
	}
	read := func() h2Frame {
		t.Helper()
		f, err := readH2Frame(conn, h2DefaultFrameSize)
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	if _, err := conn.Write([]byte(h2ClientPreface)); err != nil {
		t.Fatal(err)
	}
	send(h2Frame{kind: h2Settings, payload: []byte{0, 4, 0, 0, 0, 2}})
	if f := read(); f.kind != h2Settings || binary.BigEndian.Uint32(f.payload[2:]) != 2 {
		t.Fatalf("settings: %+v", f)
	}
	if f := read(); f.kind != h2Settings || f.flags != h2Ack {
		t.Fatalf("settings ACK: %+v", f)
	}
	send(h2Frame{kind: h2Settings, flags: h2Ack})
	var buf bytes.Buffer
	enc := hpack.NewEncoder(&buf)
	headers := func(id uint32, path string) {
		buf.Reset()
		for _, f := range []hpack.HeaderField{{Name: ":method", Value: "GET"}, {Name: ":scheme", Value: "https"}, {Name: ":authority", Value: "localhost"}, {Name: ":path", Value: path}} {
			if err := enc.WriteField(f); err != nil {
				t.Fatal(err)
			}
		}
		send(h2Frame{kind: h2Headers, streamID: id, flags: h2EndHeaders | h2EndStream, payload: buf.Bytes()})
	}
	headers(1, "/slow")
	headers(3, "/fast")
	seen := map[string]bool{}
	for range 2 {
		select {
		case path := <-started:
			seen[path] = true
		case <-ctx.Done():
			t.Fatal("handlers did not run concurrently")
		}
	}
	if !seen["/slow"] || !seen["/fast"] {
		t.Fatal(seen)
	}
	close(shutdown)
	if f := read(); f.kind != h2GoAway || len(f.payload) != 8 || binary.BigEndian.Uint32(f.payload) != 3 || binary.BigEndian.Uint32(f.payload[4:]) != 0 {
		t.Fatalf("drain GOAWAY: %+v", f)
	}
	headers(5, "/late")
	if f := read(); f.kind != 3 || f.streamID != 5 || binary.BigEndian.Uint32(f.payload) != 7 {
		t.Fatalf("late stream: %+v", f)
	}
	close(release)
	var fastDone bool
	var slow bytes.Buffer
	for !fastDone || slow.Len() < 2 {
		f := read()
		if f.kind == h2Headers {
			continue
		}
		if f.kind != h2Data {
			t.Fatalf("unexpected frame: %+v", f)
		}
		switch f.streamID {
		case 1:
			if f.flags&h2EndStream != 0 || slow.Len()+len(f.payload) > 2 {
				t.Fatal("slow stream exceeded its window")
			}
			slow.Write(f.payload)
		case 3:
			if f.flags&h2EndStream != 0 {
				fastDone = true
			} else if string(f.payload) != "ab" {
				t.Fatalf("fast DATA: %+v", f)
			}
		default:
			t.Fatal(f.streamID)
		}
	}
	send(h2Frame{kind: 8, streamID: 1, payload: []byte{0, 0, 0, 4}})
	f := read()
	if f.kind != h2Data || f.streamID != 1 || f.flags&h2EndStream != 0 || string(f.payload) != "3456" {
		t.Fatalf("streaming DATA should arrive before handler returns: %+v", f)
	}
	slow.Write(f.payload)
	if slow.String() != "123456" {
		t.Fatal(slow.String())
	}
	close(readerObserved)
	f = read()
	if f.kind != h2Data || f.streamID != 1 || f.flags&h2EndStream == 0 || len(f.payload) != 0 {
		t.Fatalf("slow END_STREAM: %+v", f)
	}

	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestHTTP2LabSlowRequestReader(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	started := make(chan struct{})
	readBody := make(chan struct{})
	server, err := New(Config{MaxConcurrentRequests: 2, HTTP2StreamRequestBody: true}, func(c *Context) error {
		if c.Request.URL.Path == "/fast" {
			return c.Text(200, "fast")
		}
		close(started)
		select {
		case <-readBody:
		case <-c.Request.Context().Done():
			return c.Request.Context().Err()
		}
		if len(c.Request.Body) != 0 {
			return errors.New("streaming body populated buffered field")
		}
		body, err := io.ReadAll(c.Request.BodyReader())
		if err != nil {
			return err
		}
		if err := c.Response.Flush(); err != nil {
			return err
		}
		if _, err := c.Response.Write(body); err != nil {
			return err
		}
		return c.Response.SetTrailer("x-result", c.Request.Trailer.Get("x-input"))
	})
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	config := h3TestTLS(t)
	cert, err := x509.ParseCertificate(config.Certificates[0].Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	done := make(chan error, 1)
	go func() { done <- server.ServeHTTP2Lab(ctx, listener, config) }()
	conn, err := tls.Dial("tcp", listener.Addr().String(), &tls.Config{ServerName: "localhost", RootCAs: roots, NextProtos: []string{"h2"}})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	send := func(f h2Frame) {
		t.Helper()
		if err := writeH2Frame(conn, f); err != nil {
			t.Fatal(err)
		}
	}
	read := func() h2Frame {
		t.Helper()
		f, err := readH2Frame(conn, h2DefaultFrameSize)
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	if _, err := conn.Write([]byte(h2ClientPreface)); err != nil {
		t.Fatal(err)
	}
	send(h2Frame{kind: h2Settings, payload: nil})
	if f := read(); f.kind != h2Settings || binary.BigEndian.Uint32(f.payload[2:]) != 2 {
		t.Fatalf("settings: %+v", f)
	}
	if f := read(); f.kind != h2Settings || f.flags != h2Ack {
		t.Fatalf("settings ACK: %+v", f)
	}
	if !slices.Contains(ActiveEndpoints(), ActiveEndpoint{Protocol: "HTTP/2", Transport: "TCP/TLS", Address: listener.Addr().String(), Laboratory: true}) {
		t.Fatal("active lab endpoint missing")
	}
	send(h2Frame{kind: h2Settings, flags: h2Ack})

	var buf bytes.Buffer
	enc := hpack.NewEncoder(&buf)
	headers := func(id uint32, path string, flags byte) {
		buf.Reset()
		for _, f := range []hpack.HeaderField{{Name: ":method", Value: "POST"}, {Name: ":scheme", Value: "https"}, {Name: ":authority", Value: "localhost"}, {Name: ":path", Value: path}} {
			if err := enc.WriteField(f); err != nil {
				t.Fatal(err)
			}
		}
		send(h2Frame{kind: h2Headers, streamID: id, flags: flags | h2EndHeaders, payload: buf.Bytes()})
	}
	headers(1, "/slow", 0)
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal("handler did not begin before END_STREAM")
	}
	send(h2Frame{kind: h2Data, streamID: 1, payload: []byte("hello")})
	headers(3, "/fast", h2EndStream)
	var fast bytes.Buffer
	for {
		f := read()
		if f.kind == 8 {
			t.Fatalf("credit granted before consumption: %+v", f)
		}
		if f.kind == h2Data && f.streamID == 3 {
			fast.Write(f.payload)
			if f.flags&h2EndStream != 0 {
				break
			}
		}
	}
	if fast.String() != "fast" {
		t.Fatal(fast.String())
	}
	close(readBody)
	for _, id := range []uint32{0, 1} {
		f := read()
		if f.kind != 8 || f.streamID != id || binary.BigEndian.Uint32(f.payload) != 5 {
			t.Fatalf("credit after consumption: %+v", f)
		}
	}
	send(h2Frame{kind: h2Data, streamID: 1, payload: []byte(" world")})
	buf.Reset()
	if err := enc.WriteField(hpack.HeaderField{Name: "x-input", Value: "slow-result"}); err != nil {
		t.Fatal(err)
	}
	block := buf.Bytes()
	send(h2Frame{kind: h2Headers, streamID: 1, flags: h2EndStream, payload: block[:1]})
	send(h2Frame{kind: h2Continuation, streamID: 1, flags: h2EndHeaders, payload: block[1:]})
	var slow bytes.Buffer
	for {
		f := read()
		if f.streamID != 1 {
			continue
		}
		if f.kind == h2Data {
			if f.flags&h2EndStream != 0 {
				t.Fatal("DATA ended before trailers")
			}
			slow.Write(f.payload)
		}
		if f.kind == h2Headers && f.flags&h2EndStream != 0 {
			fields, err := hpack.NewDecoder(4096, nil).DecodeFull(f.payload)
			if err != nil || len(fields) != 1 || fields[0].Name != "x-result" || fields[0].Value != "slow-result" {
				t.Fatalf("trailers=%v err=%v", fields, err)
			}
			break
		}
	}
	if slow.String() != "hello world" {
		t.Fatal(slow.String())
	}
	send(h2Frame{kind: h2GoAway, payload: make([]byte, 8)})
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	for _, endpoint := range ActiveEndpoints() {
		if endpoint.Address == listener.Addr().String() && endpoint.Protocol == "HTTP/2" {
			t.Fatal("closed endpoint still listed")
		}
	}
}

func TestNegotiatedTLSProtocols(t *testing.T) {
	s, err := New(Config{}, func(c *Context) error { return c.Text(200, "ok") })
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	defer s.Close()
	addr := ln.Addr().String()
	config := h3TestTLS(t)
	done := make(chan error, 1)
	go func() { done <- s.ServeNegotiatedTLS(ln, config) }()
	for _, tc := range []struct {
		offer []string
		want  string
		max   uint16
	}{
		{[]string{"http/1.1", "h2"}, "h2", 0},
		{[]string{"http/1.1"}, "http/1.1", 0},
		{[]string{"h2", "http/1.1"}, "http/1.1", tls.VersionTLS12},
	} {
		c, err := tls.DialWithDialer(&net.Dialer{Timeout: time.Second}, "tcp", addr, &tls.Config{
			InsecureSkipVerify: true, NextProtos: tc.offer, MaxVersion: tc.max,
		})
		if err != nil {
			t.Fatal(err)
		}
		got := c.ConnectionState().NegotiatedProtocol
		_ = c.Close()
		if got != tc.want {
			t.Fatalf("ALPN=%q want %q", got, tc.want)
		}
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; !errors.Is(err, ErrServerClosed) {
		t.Fatal(err)
	}
}

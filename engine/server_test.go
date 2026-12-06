package engine

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type wireResponse struct {
	status int
	header Header
	body   string
}

func readWire(t *testing.T, r *bufio.Reader, head bool) wireResponse {
	t.Helper()
	line, e := r.ReadString('\n')
	if e != nil {
		t.Fatal(e)
	}
	parts := strings.Split(strings.TrimSpace(line), " ")
	if len(parts) < 2 {
		t.Fatal(line)
	}
	status, e := strconv.Atoi(parts[1])
	if e != nil {
		t.Fatal(e)
	}
	result := wireResponse{status: status, header: make(Header)}
	for {
		line, e = r.ReadString('\n')
		if e != nil {
			t.Fatal(e)
		}
		if line == "\r\n" {
			break
		}
		name, value, ok := strings.Cut(strings.TrimSuffix(line, "\r\n"), ":")
		if !ok {
			t.Fatal(line)
		}
		result.header.Add(name, strings.TrimSpace(value))
	}
	if head || status < 200 || status == 204 || status == 205 || status == 304 {
		return result
	}
	if result.header.Get("transfer-encoding") == "chunked" {
		var body strings.Builder
		for {
			line, e = r.ReadString('\n')
			if e != nil {
				t.Fatal(e)
			}
			n, e := strconv.ParseInt(strings.TrimSpace(line), 16, 64)
			if e != nil {
				t.Fatal(e)
			}
			if n == 0 {
				line, e = r.ReadString('\n')
				if e != nil || line != "\r\n" {
					t.Fatal("invalid final chunk", line, e)
				}
				break
			}
			data := make([]byte, int(n)+2)
			if _, e = io.ReadFull(r, data); e != nil {
				t.Fatal(e)
			}
			if string(data[n:]) != "\r\n" {
				t.Fatal("invalid chunk end")
			}
			body.Write(data[:n])
		}
		result.body = body.String()
		return result
	}
	n, e := strconv.Atoi(result.header.Get("content-length"))
	if e != nil {
		t.Fatal("missing framing", result.header)
	}
	data := make([]byte, n)
	if _, e = io.ReadFull(r, data); e != nil {
		t.Fatal(e)
	}
	result.body = string(data)
	return result
}
func startServer(t *testing.T, c Config, h Handler) (*Server, string) {
	t.Helper()
	if c.OnError == nil {
		c.OnError = func(ErrorEvent) {}
	}
	server, e := New(c, h)
	if e != nil {
		t.Fatal(e)
	}
	listener, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	done := make(chan error, 1)
	go func() { done <- server.Serve(listener) }()
	t.Cleanup(func() {
		server.Close()
		select {
		case err := <-done:
			if err != nil && !errors.Is(err, ErrServerClosed) {
				t.Error(err)
			}
		case <-time.After(3 * time.Second):
			t.Error("Serve did not stop")
		}
	})
	return server, listener.Addr().String()
}
func dialServer(t *testing.T, addr string) net.Conn {
	t.Helper()
	c, e := net.DialTimeout("tcp", addr, time.Second)
	if e != nil {
		t.Fatal(e)
	}
	c.SetDeadline(time.Now().Add(3 * time.Second))
	t.Cleanup(func() { c.Close() })
	return c
}
func send(t *testing.T, c net.Conn, s string) {
	t.Helper()
	if _, e := io.WriteString(c, s); e != nil {
		t.Fatal(e)
	}
}
func TestNativePersistentPipelineAndBody(t *testing.T) {
	_, addr := startServer(t, Config{}, func(c *Context) error {
		return c.Text(200, c.Request.Method+":"+c.Request.URL.Path+":"+string(c.Request.Body))
	})
	conn := dialServer(t, addr)
	send(t, conn, "POST /echo HTTP/1.1\r\nHost: test\r\nContent-Length: 4\r\nX-Request-ID: untrusted\r\n\r\ndataGET /next HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n")
	r := bufio.NewReader(conn)
	first, second := readWire(t, r, false), readWire(t, r, false)
	if first.body != "POST:/echo:data" || second.body != "GET:/next:" {
		t.Fatalf("%+v %+v", first, second)
	}
	if len(first.header.Get("x-request-id")) != 32 || first.header.Get("x-request-id") == second.header.Get("x-request-id") {
		t.Fatal("request ID missing or reused")
	}
	if second.header.Get("connection") != "close" {
		t.Fatal("missing close")
	}
	if _, e := r.ReadByte(); e == nil {
		t.Fatal("connection not closed")
	}
}
func TestChunkedAndContinue(t *testing.T) {
	_, addr := startServer(t, Config{}, func(c *Context) error {
		return c.Text(201, string(c.Request.Body)+":"+c.Request.Trailer.Get("X-Checksum"))
	})
	conn := dialServer(t, addr)
	send(t, conn, "POST / HTTP/1.1\r\nHost: test\r\nTransfer-Encoding: chunked\r\nExpect: 100-continue\r\nTrailer: X-Checksum\r\nConnection: close\r\n\r\n")
	r := bufio.NewReader(conn)
	if got := readWire(t, r, false); got.status != 100 {
		t.Fatal(got)
	}
	send(t, conn, "2\r\nab\r\n2\r\ncd\r\n0\r\nX-Checksum: ok\r\n\r\n")
	got := readWire(t, r, false)
	if got.status != 201 || got.body != "abcd:ok" {
		t.Fatal(got)
	}
}
func TestSmugglingRejectedBeforeHandlerAndClosed(t *testing.T) {
	var calls atomic.Int32
	_, addr := startServer(t, Config{}, func(c *Context) error { calls.Add(1); return c.Text(200, "unexpected") })
	conn := dialServer(t, addr)
	send(t, conn, "POST / HTTP/1.1\r\nHost: test\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nGET /smuggled HTTP/1.1\r\nHost: test\r\n\r\n")
	r := bufio.NewReader(conn)
	got := readWire(t, r, false)
	if got.status != 400 || got.header.Get("connection") != "close" || calls.Load() != 0 {
		t.Fatalf("%+v calls=%d", got, calls.Load())
	}
	if _, e := r.ReadByte(); e == nil {
		t.Fatal("ambiguous connection reused")
	}
}
func TestHeadAndBodylessStatuses(t *testing.T) {
	_, addr := startServer(t, Config{}, func(c *Context) error {
		if c.Request.URL.Path == "/empty" {
			return c.Response.WriteHeader(204)
		}
		return c.Text(200, "hello")
	})
	conn := dialServer(t, addr)
	send(t, conn, "HEAD / HTTP/1.1\r\nHost: test\r\n\r\nGET /empty HTTP/1.1\r\nHost: test\r\n\r\nGET / HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n")
	r := bufio.NewReader(conn)
	head := readWire(t, r, true)
	empty := readWire(t, r, false)
	get := readWire(t, r, false)
	if head.header.Get("content-length") != "5" || head.body != "" || empty.status != 204 || empty.header.Get("content-length") != "" || get.body != "hello" {
		t.Fatalf("%+v %+v %+v", head, empty, get)
	}
}
func TestStreamingFlush(t *testing.T) {
	_, addr := startServer(t, Config{}, func(c *Context) error {
		c.Response.Header().Set("content-type", "text/event-stream")
		if _, e := c.Response.Write([]byte("data: one\n\n")); e != nil {
			return e
		}
		if e := c.Response.Flush(); e != nil {
			return e
		}
		_, e := c.Response.Write([]byte("data: two\n\n"))
		return e
	})
	conn := dialServer(t, addr)
	send(t, conn, "GET / HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n")
	got := readWire(t, bufio.NewReader(conn), false)
	if got.header.Get("transfer-encoding") != "chunked" || got.body != "data: one\n\ndata: two\n\n" {
		t.Fatal(got)
	}
}
func TestHandlerErrorsPanicAndInvalidResponse(t *testing.T) {
	for _, kind := range []string{"error", "panic", "injection", "framing", "limit"} {
		t.Run(kind, func(t *testing.T) {
			events := make(chan ErrorEvent, 2)
			_, addr := startServer(t, Config{OnError: func(e ErrorEvent) { events <- e }, MaxResponseBytes: 100}, func(c *Context) error {
				switch kind {
				case "panic":
					panic("private panic marker")
				case "error":
					c.Response.Write([]byte("partial"))
					return errors.New("private error marker")
				case "injection":
					c.Response.Header().Set("x-test", "value\r\nInjected: secret")
				case "framing":
					c.Response.Header().Set("content-length", "1")
				case "limit":
					c.Response.Write(make([]byte, 101))
				}
				return nil
			})
			conn := dialServer(t, addr)
			send(t, conn, "GET / HTTP/1.1\r\nHost: test\r\n\r\n")
			got := readWire(t, bufio.NewReader(conn), false)
			if got.status != 500 || strings.Contains(got.body, "private") || strings.Contains(got.body, "partial") || !json.Valid([]byte(got.body)) {
				t.Fatal(got)
			}
			select {
			case event := <-events:
				if kind == "panic" && (len(event.Stack) == 0 || len(event.RequestID) != 32 || !strings.Contains(event.Err.Error(), "private panic marker")) {
					t.Fatal("missing diagnostics", event)
				}
			case <-time.After(time.Second):
				t.Fatal("missing server error event")
			}
		})
	}
}
func TestErrorAfterFlushAbortsWithoutSecondDocument(t *testing.T) {
	_, addr := startServer(t, Config{}, func(c *Context) error {
		c.Response.Write([]byte("partial"))
		if e := c.Response.Flush(); e != nil {
			return e
		}
		return errors.New("private")
	})
	conn := dialServer(t, addr)
	send(t, conn, "GET / HTTP/1.1\r\nHost: test\r\n\r\n")
	data, e := io.ReadAll(conn)
	if e != nil {
		t.Fatal(e)
	}
	if strings.Count(string(data), "HTTP/1.1") != 1 || strings.Contains(string(data), "private") || strings.HasSuffix(string(data), "0\r\n\r\n") {
		t.Fatalf("response was concatenated or finished after error: %q", data)
	}
}
func TestNativeTimeouts(t *testing.T) {
	_, addr := startServer(t, Config{ReadHeaderTimeout: 80 * time.Millisecond, ReadBodyTimeout: 80 * time.Millisecond}, func(c *Context) error { return c.Text(200, "bad") })
	for _, wire := range []string{"G", "POST / HTTP/1.1\r\nHost: test\r\nContent-Length: 3\r\n\r\nx"} {
		conn := dialServer(t, addr)
		send(t, conn, wire)
		got := readWire(t, bufio.NewReader(conn), false)
		if got.status != 408 {
			t.Fatal(got)
		}
		conn.Close()
	}
}
func TestHandlerDeadlineAndForceCloseCancellation(t *testing.T) {
	_, addr := startServer(t, Config{HandlerTimeout: 30 * time.Millisecond}, func(c *Context) error { <-c.Request.Context().Done(); return c.Request.Context().Err() })
	conn := dialServer(t, addr)
	send(t, conn, "GET / HTTP/1.1\r\nHost: test\r\n\r\n")
	if got := readWire(t, bufio.NewReader(conn), false); got.status != 504 {
		t.Fatal(got)
	}
	entered := make(chan struct{})
	left := make(chan struct{})
	s, addr := startServer(t, Config{}, func(c *Context) error { close(entered); <-c.Request.Context().Done(); close(left); return nil })
	conn = dialServer(t, addr)
	send(t, conn, "GET / HTTP/1.1\r\nHost: test\r\n\r\n")
	<-entered
	s.Close()
	select {
	case <-left:
	case <-time.After(time.Second):
		t.Fatal("Close did not cancel handler")
	}
}
func TestAdmissionAndRequestLimits(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	s, addr := startServer(t, Config{MaxConcurrentRequests: 1}, func(c *Context) error { close(entered); <-release; return c.Text(200, "done") })
	first := dialServer(t, addr)
	send(t, first, "GET / HTTP/1.1\r\nHost: test\r\n\r\n")
	<-entered
	second := dialServer(t, addr)
	send(t, second, "GET / HTTP/1.1\r\nHost: test\r\n\r\n")
	if got := readWire(t, bufio.NewReader(second), false); got.status != 503 {
		t.Fatal(got)
	}
	close(release)
	if got := readWire(t, bufio.NewReader(first), false); got.status != 200 {
		t.Fatal(got)
	}
	s.Close()
	_, addr = startServer(t, Config{MaxRequestsPerConnection: 1}, func(c *Context) error { return c.Text(200, "one") })
	c := dialServer(t, addr)
	send(t, c, "GET / HTTP/1.1\r\nHost: test\r\n\r\nGET / HTTP/1.1\r\nHost: test\r\n\r\n")
	r := bufio.NewReader(c)
	if got := readWire(t, r, false); got.header.Get("connection") != "close" {
		t.Fatal(got)
	}
	if _, e := r.ReadByte(); e == nil {
		t.Fatal("request limit ignored")
	}
}
func TestConnectionLimit(t *testing.T) {
	s, addr := startServer(t, Config{MaxConnections: 1}, func(c *Context) error { return c.Text(200, "ok") })
	first := dialServer(t, addr)
	defer first.Close()
	deadline := time.Now().Add(time.Second)
	for {
		s.mu.Lock()
		n := len(s.connections)
		s.mu.Unlock()
		if n == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("connection not registered")
		}
		time.Sleep(time.Millisecond)
	}
	second := dialServer(t, addr)
	if _, e := second.Read(make([]byte, 1)); e == nil {
		t.Fatal("connection limit ignored")
	}
}
func TestGracefulShutdownWaitsForResponse(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	s, addr := startServer(t, Config{}, func(c *Context) error { close(entered); <-release; return c.Text(200, "finished") })
	c := dialServer(t, addr)
	send(t, c, "GET / HTTP/1.1\r\nHost: test\r\n\r\n")
	<-entered
	result := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		result <- s.Shutdown(ctx)
	}()
	select {
	case e := <-result:
		t.Fatal("Shutdown did not wait", e)
	case <-time.After(20 * time.Millisecond):
	}
	close(release)
	got := readWire(t, bufio.NewReader(c), false)
	if got.body != "finished" {
		t.Fatal(got)
	}
	if e := <-result; e != nil {
		t.Fatal(e)
	}
}
func TestNativeConcurrencyAndMiddleware(t *testing.T) {
	var calls atomic.Int32
	_, addr := startServer(t, Config{}, func(c *Context) error { return c.JSON(200, map[string]string{"q": c.Query("q")}) })
	var wg sync.WaitGroup
	for i := 0; i < 24; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			conn := dialServer(t, addr)
			send(t, conn, "GET /?q=yes HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n")
			got := readWire(t, bufio.NewReader(conn), false)
			if got.status != 200 || !json.Valid([]byte(got.body)) {
				t.Error(got)
			}
			calls.Add(1)
		}()
	}
	wg.Wait()
	if calls.Load() != 24 {
		t.Fatal(calls.Load())
	}
	order := ""
	m := func(label string) Middleware {
		return func(next Handler) Handler { return func(c *Context) error { order += label; return next(c) } }
	}
	s, e := New(Config{}, func(*Context) error { order += "h"; return nil }, m("a"), m("b"))
	if e != nil {
		t.Fatal(e)
	}
	s.handler(nil)
	if order != "abh" {
		t.Fatal(order)
	}
}
func TestNativeTLS(t *testing.T) {
	public, private, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), DNSNames: []string{"localhost"}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, e := x509.CreateCertificate(rand.Reader, template, template, public, private)
	if e != nil {
		t.Fatal(e)
	}
	s, e := New(Config{HTTP3Port: 8443}, func(c *Context) error {
		if !c.Request.Secure {
			t.Error("TLS metadata missing")
		}
		return c.Text(200, "tls")
	})
	if e != nil {
		t.Fatal(e)
	}
	ln, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	done := make(chan error, 1)
	go func() {
		done <- s.ServeTLS(ln, &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: private}}, NextProtos: []string{"h2"}})
	}()
	defer func() { s.Close(); <-done }()
	conn, e := tls.Dial("tcp", ln.Addr().String(), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2", "http/1.1"}})
	if e != nil {
		t.Fatal(e)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(time.Second))
	if conn.ConnectionState().NegotiatedProtocol != "http/1.1" {
		t.Fatal("wrong ALPN")
	}
	send(t, conn, "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
	if got := readWire(t, bufio.NewReader(conn), false); got.body != "tls" || got.header.Get("alt-svc") != `h3=":8443"; ma=300` {
		t.Fatal(got)
	}
}
func TestConfigurationValidation(t *testing.T) {
	h := func(*Context) error { return nil }
	for _, c := range []Config{{HTTP3Port: -1}, {HTTP3Port: 65536}, {HTTP3ShutdownTimeout: -1}, {MaxBodyBytes: -1}, {ReadHeaderTimeout: -1}, {MaxHeaderBytes: 1, MaxRequestLineBytes: 2}} {
		if _, e := New(c, h); e == nil {
			t.Fatal("invalid config accepted")
		}
	}
	if _, e := New(Config{}, nil); e == nil {
		t.Fatal("nil handler accepted")
	}
	s, e := New(Config{}, h)
	if e != nil {
		t.Fatal(e)
	}
	s.Close()
	ln, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer ln.Close()
	if !errors.Is(s.Serve(ln), ErrServerClosed) {
		t.Fatal("closed server served")
	}
}

func ExampleNew() {
	server, err := New(Config{}, func(c *Context) error { return c.JSON(StatusOK, map[string]string{"status": "ok"}) })
	fmt.Println(server != nil, err)
	// Output: true <nil>
}

func TestDynamicTLSConfigPreservesNativeProtocol(t *testing.T) {
	original := &tls.Config{NextProtos: []string{"h2"}, GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) { return &tls.Config{NextProtos: []string{"h2"}}, nil }}
	prepared := nativeTLSConfig(original)
	selected, err := prepared.GetConfigForClient(&tls.ClientHelloInfo{})
	if err != nil || len(selected.NextProtos) != 1 || selected.NextProtos[0] != "http/1.1" || selected.MinVersion < tls.VersionTLS12 {
		t.Fatal("dynamic config bypassed protocol constraint", err)
	}
	if original.NextProtos[0] != "h2" {
		t.Fatal("mutated caller TLS config")
	}
}

func TestShutdownDeadlineAndIdleConnection(t *testing.T) {
	s, addr := startServer(t, Config{}, func(c *Context) error { return c.Text(200, "ok") })
	conn := dialServer(t, addr)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := s.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Read(make([]byte, 1)); err == nil {
		t.Fatal("idle connection retained")
	}
	entered, release := make(chan struct{}), make(chan struct{})
	s, addr = startServer(t, Config{}, func(c *Context) error { close(entered); <-release; return c.Text(200, "ok") })
	conn = dialServer(t, addr)
	send(t, conn, "GET / HTTP/1.1\r\nHost: test\r\n\r\n")
	<-entered
	ctx, cancel = context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := s.Shutdown(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("shutdown must report deadline", err)
	}
	close(release)
	readWire(t, bufio.NewReader(conn), false)
}

func TestRejectedHeadDoesNotSendBody(t *testing.T) {
	_, addr := startServer(t, Config{MaxBodyBytes: 1}, func(*Context) error { t.Error("rejected HEAD reached handler"); return nil })
	for _, wire := range []string{"HEAD / HTTP/1.1\r\nHost: test\r\nContent-Length: 2\r\n\r\n", "HEAD / HTTP/1.1\r\nHost: test\r\nHost: other\r\n\r\n"} {
		c := dialServer(t, addr)
		send(t, c, wire)
		r := bufio.NewReader(c)
		got := readWire(t, r, true)
		if got.status != 400 && got.status != 413 {
			t.Fatal(got)
		}
		if _, err := r.ReadByte(); err == nil {
			t.Fatal("error response to HEAD included a body")
		}
	}
}

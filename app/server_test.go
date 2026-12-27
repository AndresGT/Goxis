package goxis

import (
	"context"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func TestNativeServerConfiguration(t *testing.T) {
	if _, err := New().NewNativeServer(); err != nil {
		t.Fatal(err)
	}
	if _, err := New(WithHTTPServerConfig(HTTPServerConfig{MaxHeaderBytes: 128})).NewNativeServer(); err != nil {
		t.Fatal(err)
	}
	if _, err := New(WithHTTPServerConfig(HTTPServerConfig{MaxHeaderBytes: -1})).NewNativeServer(); err == nil {
		t.Fatal("accepted negative limit")
	}
}

func TestRunContextDrainsActiveRequests(t *testing.T) {
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := probe.Addr().String()
	_ = probe.Close()
	app := New()
	entered := make(chan struct{})
	if err := app.Group("/").RegisterRoutes([]Route{{Method: GET, Path: "/", Handler: func(ctx *Context) error {
		close(entered)
		<-ctx.Request.ShutdownStarted()
		time.Sleep(50 * time.Millisecond)
		return ctx.Text(200, "finished")
	}}}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- app.RunContext(ctx, addr) }()
	var conn net.Conn
	for start := time.Now(); ; time.Sleep(5 * time.Millisecond) {
		if conn, err = net.Dial("tcp", addr); err == nil {
			break
		}
		if time.Since(start) > 2*time.Second {
			t.Fatal(err)
		}
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(conn, "GET / HTTP/1.1\r\nHost: test\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	<-entered
	cancel()
	response, err := io.ReadAll(conn)
	if err != nil || !strings.HasPrefix(string(response), "HTTP/1.1 200") || !strings.HasSuffix(string(response), "finished") {
		t.Fatalf("active request: %q, %v", response, err)
	}
	if err := <-done; err != nil {
		t.Fatalf("clean shutdown: %v", err)
	}
	if late, err := net.Dial("tcp", addr); err == nil {
		_ = late.Close()
		t.Fatal("still accepting connections")
	}
	// A listener error is still reported.
	busy, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	if err := app.RunContext(context.Background(), addr); err == nil {
		t.Fatal("ignored address in use")
	}
}

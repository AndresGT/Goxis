package engine

import (
	"bufio"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func BenchmarkReadRequest(b *testing.B) {
	for name, raw := range map[string]string{
		"get":     "GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n",
		"body":    "POST /echo HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4\r\n\r\ndata",
		"chunked": "POST /echo HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n4\r\ndata\r\n0\r\n\r\n",
	} {
		b.Run(name, func(b *testing.B) {
			c := DefaultConfig()
			input := strings.NewReader(raw)
			reader := bufio.NewReader(input)
			b.ReportAllocs()
			b.SetBytes(int64(len(raw)))
			for i := 0; i < b.N; i++ {
				input.Reset(raw)
				reader.Reset(input)
				req, e := readHead(reader, c)
				if e != nil {
					b.Fatal(e)
				}
				if e = readBody(reader, req, c); e != nil {
					b.Fatal(e)
				}
			}
		})
	}
}

// discardConn permits measuring serialization with no socket I/O or clients.
type discardConn struct{}

func (discardConn) Read([]byte) (int, error)         { return 0, io.EOF }
func (discardConn) Write(p []byte) (int, error)      { return len(p), nil }
func (discardConn) Close() error                     { return nil }
func (discardConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (discardConn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (discardConn) SetDeadline(time.Time) error      { return nil }
func (discardConn) SetReadDeadline(time.Time) error  { return nil }
func (discardConn) SetWriteDeadline(time.Time) error { return nil }
func BenchmarkResponse(b *testing.B) {
	c := DefaultConfig()
	conn := discardConn{}
	wire := bufio.NewWriter(conn)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		w := newResponse(conn, wire, c, false, false, "00112233445566778899aabbccddeeff")
		ctx := &Context{Response: w}
		if e := ctx.JSON(200, map[string]string{"status": "ok"}); e != nil {
			b.Fatal(e)
		}
		if e := w.finish(); e != nil {
			b.Fatal(e)
		}
	}
}

func BenchmarkNativeRoundTrip(b *testing.B) {
	server, err := New(Config{MaxRequestsPerConnection: int(^uint(0) >> 1), OnError: func(ErrorEvent) {}}, func(c *Context) error { return c.Text(200, "ok") })
	if err != nil {
		b.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- server.Serve(ln) }()
	b.Cleanup(func() { server.Close(); <-done })
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		b.Fatal(err)
	}
	defer conn.Close()
	reader := bufio.NewReader(conn)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err = io.WriteString(conn, "GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n"); err != nil {
			b.Fatal(err)
		}
		if _, err = reader.ReadString('\n'); err != nil {
			b.Fatal(err)
		}
		for {
			line, e := reader.ReadString('\n')
			if e != nil {
				b.Fatal(e)
			}
			if line == "\r\n" {
				break
			}
		}
		if _, err = io.CopyN(io.Discard, reader, 2); err != nil {
			b.Fatal(err)
		}
	}
}

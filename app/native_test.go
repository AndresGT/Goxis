package goxis_test

import (
	"bufio"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	goxis "github.com/AndresGT/Goxis/app"
	"github.com/AndresGT/Goxis/engine"
	"github.com/AndresGT/Goxis/middleware"
)

func TestNativeAppPipeline(t *testing.T) {
	app := goxis.New()
	middleware.CORS(middleware.CORSConfig{AllowedOrigins: []string{"https://example.test"}})(app)
	group := app.Group("/api", goxis.WithMiddleware(func(next goxis.Handler) goxis.Handler {
		return func(ctx *goxis.Context) error {
			ctx.Writer.Header().Set("X-Group", "yes")
			return next(ctx)
		}
	}))
	if err := group.RegisterRoutes([]goxis.Route{
		{Method: "POST", Path: "/echo/:id", Handler: func(ctx *goxis.Context) error {
			body := ctx.Request.Body
			return ctx.Text(200, ctx.Param("id")+":"+string(body)+":"+ctx.RequestID())
		}},
		{Method: "GET", Path: "/private", Protected: true, Handler: func(ctx *goxis.Context) error { return ctx.Text(200, "private") }},
	}); err != nil {
		t.Fatal(err)
	}
	server, err := app.NewNativeServer()
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- server.Serve(ln) }()
	defer func() {
		ln.Close()
		server.Close()
		if err := <-done; !errors.Is(err, engine.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
			t.Error(err)
		}
	}()
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(3 * time.Second))
	reader := bufio.NewReader(conn)
	request := func(raw string) (*http.Response, string) {
		t.Helper()
		if _, err := io.WriteString(conn, raw); err != nil {
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(reader, nil)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		return resp, string(body)
	}
	preflight, _ := request("OPTIONS /api/echo/7 HTTP/1.1\r\nHost: test\r\nOrigin: https://example.test\r\nAccess-Control-Request-Method: POST\r\n\r\n")
	if preflight.StatusCode != 204 || preflight.Header.Get("Access-Control-Allow-Origin") != "https://example.test" {
		t.Fatal(preflight)
	}
	echo, body := request("POST /api/echo/7 HTTP/1.1\r\nHost: test\r\nContent-Length: 3\r\n\r\nola")
	id := echo.Header.Get("X-Request-ID")
	if echo.StatusCode != 200 || echo.Header.Get("X-Group") != "yes" || len(id) != 32 || strings.TrimSpace(body) != "7:ola:"+id {
		t.Fatalf("%v %q", echo, body)
	}
	private, _ := request("GET /api/private HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n")
	if private.StatusCode != 401 {
		t.Fatal(private)
	}
}

// enginedemo runs on Goxis' native HTTP/1.1 engine; it does not use net/http.
package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/AndresGT/Goxis/engine"
)

func main() {
	server, err := engine.New(engine.Config{}, func(c *engine.Context) error {
		// The engine dispatches a native handler. Integration with app's existing
		// router is a separate migration; no second router is introduced here.
		switch c.Request.URL.Path {
		case "/health":
			if c.Request.Method != "GET" && c.Request.Method != "HEAD" {
				c.Response.Header().Set("allow", "GET, HEAD")
				return c.Text(engine.StatusMethodNotAllowed, "method not allowed")
			}
			return c.JSON(engine.StatusOK, map[string]string{"status": "ok", "engine": "goxis-http1"})
		case "/echo":
			if c.Request.Method != "POST" {
				c.Response.Header().Set("allow", "POST")
				return c.Text(engine.StatusMethodNotAllowed, "method not allowed")
			}
			return c.JSON(engine.StatusOK, map[string]string{"body": string(c.Request.Body), "request_id": c.Request.RequestID})
		default:
			return c.JSON(engine.StatusNotFound, map[string]string{"error": "not_found"})
		}
	})
	if err != nil {
		log.Fatal(err)
	}
	addr := os.Getenv("GOXIS_ENGINE_ADDR")
	if addr == "" {
		addr = "127.0.0.1:8081"
	}
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("Motor nativo Goxis HTTP/1.1: http://%s/health\n", listener.Addr())
	stopped := make(chan error, 1)
	go func() { stopped <- server.Serve(listener) }()
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(signals)
	select {
	case <-signals:
	case err = <-stopped:
		if err != nil && !errors.Is(err, engine.ErrServerClosed) {
			log.Printf("servidor: %v", err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err = server.Shutdown(ctx); err != nil {
		log.Printf("cierre ordenado: %v", err)
		server.Close()
	}
}

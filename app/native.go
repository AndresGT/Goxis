package goxis

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"

	"github.com/AndresGT/Goxis/engine"
)

// WithHTTP3Advertisement announces the public UDP port on native HTTPS over TCP.
// Use zero to disable advertising. Start the HTTP/3 listener separately.
func WithHTTP3Advertisement(port int) Option {
	return func(app *App) { app.http3Port = port }
}

// NewNativeServer uses engine for HTTP transport. Existing handlers and middleware
// receive compatibility types at the application boundary.
func (app *App) NewNativeServer() (*engine.Server, error) {
	app.mu.RLock()
	cfg, startupErr, http3Port := app.serverConfig, app.startupErr, app.http3Port
	app.mu.RUnlock()
	if startupErr != nil {
		return nil, fmt.Errorf("goxis: application configuration failed: %w", startupErr)
	}
	native := engine.Config{
		ReadHeaderTimeout: cfg.ReadHeaderTimeout, ReadBodyTimeout: cfg.ReadTimeout,
		WriteTimeout: cfg.WriteTimeout, IdleTimeout: cfg.IdleTimeout,
		MaxHeaderBytes: cfg.MaxHeaderBytes, HTTP3Port: http3Port,
	}
	if native.MaxHeaderBytes > 0 && native.MaxHeaderBytes < engine.DefaultConfig().MaxRequestLineBytes {
		native.MaxRequestLineBytes = native.MaxHeaderBytes
	}
	return engine.New(native, func(ctx *engine.Context) error {
		return app.Dispatch(ctx.Response, ctx.Request)
	})
}

// RunHTTP3 listens on UDP and dispatches routes through the native pipeline.
// Cancel ctx to drain QUIC connections. A separate native server can serve TCP.
func (app *App) RunHTTP3(ctx context.Context, addr string, config *tls.Config) error {
	server, err := app.NewNativeServer()
	if err != nil {
		return err
	}
	socket, err := net.ListenPacket("udp", addr)
	if err != nil {
		return err
	}
	defer socket.Close()
	return server.ServeHTTP3(ctx, socket, config)
}

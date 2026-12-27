package goxis

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"strconv"
	"time"

	"github.com/AndresGT/Goxis/engine"
)

// WithHTTP3Advertisement announces the public UDP port on native HTTPS over TCP.
// Use zero to disable advertising. Start the HTTP/3 listener separately.
func WithHTTP3Advertisement(port int) Option {
	return func(app *App) { app.http3Port = port }
}

// WithExperimentalNativeQUIC is retained for source compatibility.
// Deprecated: QUIC is native by default.
func WithExperimentalNativeQUIC() Option {
	return func(*App) {}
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
		HTTP3ShutdownTimeout: 2 * time.Second,
		ReadHeaderTimeout:    cfg.ReadHeaderTimeout, ReadBodyTimeout: cfg.ReadTimeout,
		WriteTimeout: cfg.WriteTimeout, IdleTimeout: cfg.IdleTimeout,
		MaxHeaderBytes: cfg.MaxHeaderBytes, HTTP3Port: http3Port,
		HandlerTimeout: cfg.HandlerTimeout, MaxBodyBytes: cfg.MaxBodyBytes, MaxResponseBytes: cfg.MaxResponseBytes,
		MaxConcurrentRequests: cfg.MaxConcurrentRequests, MaxConnections: cfg.MaxConnections,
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

// RunTLS serves HTTPS on addr and negotiates HTTP/2 or HTTP/1.1. When
// WithHTTP3Advertisement is configured it also starts HTTP/3 on that UDP port.
func (app *App) RunTLS(ctx context.Context, addr string, config *tls.Config) error {
	if config == nil {
		return fmt.Errorf("goxis: TLS config required")
	}
	server, err := app.NewNativeServer()
	if err != nil {
		return err
	}
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	defer listener.Close()
	app.mu.RLock()
	port := app.http3Port
	app.mu.RUnlock()
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	tcpDone := make(chan error, 1)
	var udpDone chan error
	if port != 0 {
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			return err
		}
		socket, err := net.ListenPacket("udp", net.JoinHostPort(host, strconv.Itoa(port)))
		if err != nil {
			return err
		}
		defer socket.Close()
		udpDone = make(chan error, 1)
		go func() { udpDone <- server.ServeHTTP3(ctx, socket, config) }()
	}
	go func() { tcpDone <- server.ServeNegotiatedTLS(listener, config) }()
	select {
	case <-ctx.Done():
	case err = <-tcpDone:
		tcpDone = nil
	case err = <-udpDone:
		udpDone = nil
	}
	stop()
	grace, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if shutdownErr := server.Shutdown(grace); shutdownErr != nil {
		_ = server.Close()
		err = errors.Join(err, shutdownErr)
	}
	if tcpDone != nil {
		if e := <-tcpDone; !errors.Is(e, engine.ErrServerClosed) {
			err = errors.Join(err, e)
		}
	}
	if udpDone != nil {
		select {
		case e := <-udpDone:
			err = errors.Join(err, e)
		case <-grace.Done():
			err = errors.Join(err, grace.Err())
		}
	}
	return err
}

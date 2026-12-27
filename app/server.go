package goxis

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/AndresGT/Goxis/engine"
	goxislog "github.com/AndresGT/Goxis/log"
)

// HTTPServerConfig controls HTTP connection and header limits. Use
// DefaultHTTPServerConfig and override only the values your deployment needs.
type HTTPServerConfig struct {
	ReadHeaderTimeout time.Duration
	ReadTimeout       time.Duration
	WriteTimeout      time.Duration
	IdleTimeout       time.Duration
	MaxHeaderBytes    int
	// HandlerTimeout cancels the request context. It also bounds streaming
	// responses such as SSE, so raise it for long-lived connections.
	HandlerTimeout time.Duration
	// MaxBodyBytes and MaxResponseBytes apply to each request. Responses count
	// every byte written, including streamed ones.
	MaxBodyBytes     int
	MaxResponseBytes int
	// MaxConcurrentRequests bounds running handlers and MaxConnections bounds
	// open connections. Each native server applies its own limits.
	MaxConcurrentRequests int
	MaxConnections        int
}

// DefaultHTTPServerConfig returns bounded defaults for a JSON API server.
func DefaultHTTPServerConfig() HTTPServerConfig {
	native := engine.DefaultConfig()
	return HTTPServerConfig{
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    1 << 20,

		HandlerTimeout:        native.HandlerTimeout,
		MaxBodyBytes:          native.MaxBodyBytes,
		MaxResponseBytes:      native.MaxResponseBytes,
		MaxConcurrentRequests: native.MaxConcurrentRequests,
		MaxConnections:        native.MaxConnections,
	}
}

// effective replaces zero values with the defaults applied by the engine.
func (config HTTPServerConfig) effective() HTTPServerConfig {
	native := engine.DefaultConfig()
	config.ReadHeaderTimeout = cmp.Or(config.ReadHeaderTimeout, native.ReadHeaderTimeout)
	config.ReadTimeout = cmp.Or(config.ReadTimeout, native.ReadBodyTimeout)
	config.WriteTimeout = cmp.Or(config.WriteTimeout, native.WriteTimeout)
	config.IdleTimeout = cmp.Or(config.IdleTimeout, native.IdleTimeout)
	config.MaxHeaderBytes = cmp.Or(config.MaxHeaderBytes, native.MaxHeaderBytes)
	config.HandlerTimeout = cmp.Or(config.HandlerTimeout, native.HandlerTimeout)
	config.MaxBodyBytes = cmp.Or(config.MaxBodyBytes, native.MaxBodyBytes)
	config.MaxResponseBytes = cmp.Or(config.MaxResponseBytes, native.MaxResponseBytes)
	config.MaxConcurrentRequests = cmp.Or(config.MaxConcurrentRequests, native.MaxConcurrentRequests)
	config.MaxConnections = cmp.Or(config.MaxConnections, native.MaxConnections)
	return config
}

func (config HTTPServerConfig) validate() error {
	if config.ReadHeaderTimeout < 0 || config.ReadTimeout < 0 || config.WriteTimeout < 0 || config.IdleTimeout < 0 || config.MaxHeaderBytes < 0 ||
		config.HandlerTimeout < 0 || config.MaxBodyBytes < 0 || config.MaxResponseBytes < 0 || config.MaxConcurrentRequests < 0 || config.MaxConnections < 0 {
		return errors.New("goxis: HTTP server limits cannot be negative")
	}
	return nil
}

// WithHTTPServerConfig configures native listener limits. Zero uses engine defaults.
func WithHTTPServerConfig(config HTTPServerConfig) Option {
	return func(app *App) {
		if err := config.validate(); err != nil {
			if app.startupErr == nil {
				app.startupErr = err
			} else {
				app.startupErr = errors.Join(app.startupErr, err)
			}
			return
		}
		app.serverConfig = config
	}
}

// shutdownGrace bounds how long Run variants wait for active requests.
const shutdownGrace = 10 * time.Second

// Run starts the application's HTTP server at addr. Use RunContext to stop it
// without interrupting active requests.
func (app *App) Run(addr string) error {
	return app.RunContext(context.Background(), addr)
}

// RunContext serves HTTP/1.1 at addr until ctx is canceled. It then stops
// accepting connections and gives active requests ten seconds to finish. It
// returns nil after a clean shutdown. Call Close afterwards to release the
// application's own resources.
func (app *App) RunContext(ctx context.Context, addr string) error {
	server, err := app.NewNativeServer()
	if err != nil {
		return err
	}
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	defer server.Close()
	goxislog.Info(fmt.Sprintf("Goxis HTTP/1.1 escuchando en %s | rutas registradas: %d", listener.Addr(), app.RouteCount()))
	served := make(chan error, 1)
	go func() { served <- server.Serve(listener) }()
	select {
	case err = <-served:
	case <-ctx.Done():
		grace, cancel := context.WithTimeout(context.Background(), shutdownGrace)
		defer cancel()
		if err = server.Shutdown(grace); err != nil {
			return fmt.Errorf("goxis: shutdown: %w", err)
		}
		err = <-served
	}
	if errors.Is(err, engine.ErrServerClosed) {
		return nil
	}
	return err
}

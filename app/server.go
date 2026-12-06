package goxis

import (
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
}

// DefaultHTTPServerConfig returns bounded defaults for a JSON API server.
func DefaultHTTPServerConfig() HTTPServerConfig {
	return HTTPServerConfig{
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    1 << 20,
	}
}

func (config HTTPServerConfig) validate() error {
	if config.ReadHeaderTimeout < 0 || config.ReadTimeout < 0 || config.WriteTimeout < 0 || config.IdleTimeout < 0 || config.MaxHeaderBytes < 0 {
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

// Run starts the application's HTTP server at addr.
func (app *App) Run(addr string) error {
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
	if err = server.Serve(listener); errors.Is(err, engine.ErrServerClosed) {
		return nil
	}
	return err
}

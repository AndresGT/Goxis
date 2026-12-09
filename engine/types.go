// Package engine implements Goxis' experimental native HTTP/1.1 transport.
// It does not use net/http. The existing app package is not migrated implicitly.
package engine

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"strings"
	"time"
)

var (
	ErrServerClosed     = errors.New("engine: server closed")
	ErrResponseStarted  = errors.New("engine: response already started")
	ErrResponseTooLarge = errors.New("engine: response exceeds limit")
	ErrInvalidResponse  = errors.New("engine: invalid response")
	ErrBodyNotAllowed   = errors.New("engine: response status does not allow a body")
)

const (
	StatusOK                  = 200
	StatusCreated             = 201
	StatusNoContent           = 204
	StatusBadRequest          = 400
	StatusUnauthorized        = 401
	StatusForbidden           = 403
	StatusNotFound            = 404
	StatusMethodNotAllowed    = 405
	StatusRequestTimeout      = 408
	StatusTooManyRequests     = 429
	StatusContentTooLarge     = 413
	StatusURITooLong          = 414
	StatusExpectationFailed   = 417
	StatusHeaderTooLarge      = 431
	StatusInternalServerError = 500
	StatusNotImplemented      = 501
	StatusServiceUnavailable  = 503
	StatusGatewayTimeout      = 504
	StatusVersionNotSupported = 505
)

// Header stores lower-case field names and preserves multiple values. Use its
// methods instead of assigning mixed-case map keys. Parsing validates raw fields
// before normalization. Response validation rejects noncanonical direct keys.
type Header map[string][]string

func (h Header) Get(name string) string {
	v := h[strings.ToLower(name)]
	if len(v) > 0 {
		return v[0]
	}
	return ""
}
func (h Header) Values(name string) []string { return h[strings.ToLower(name)] }
func (h Header) Set(name, value string)      { h[strings.ToLower(name)] = []string{value} }
func (h Header) Add(name, value string)      { key := strings.ToLower(name); h[key] = append(h[key], value) }
func (h Header) Del(name string)             { delete(h, strings.ToLower(name)) }

// Request owns its bounded body bytes. RawTarget and URL.RawPath preserve target
// information; the transport never cleans slashes or applies route normalization.
type Request struct {
	shutdown       <-chan struct{}
	bodyReader     io.Reader
	Method         string
	RawTarget      string
	URL            *url.URL
	Host           string
	Header         Header
	Trailer        Header
	Body           []byte
	RemoteAddr     string
	Secure         bool
	TLS            *tls.ConnectionState
	RequestID      string
	ctx            context.Context
	close          bool
	chunked        bool
	length         int64
	expectContinue bool
	trailerNames   map[string]bool
}

// BodyReader reads the request body. In HTTP/2 streaming mode Body is empty
// and the reader is valid for the duration of the handler.
func (r *Request) BodyReader() io.Reader {
	if r.bodyReader != nil {
		return r.bodyReader
	}
	return bytes.NewReader(r.Body)
}

// ShutdownStarted closes when the transport begins draining. Long-lived
// handlers can return promptly while ordinary requests keep their context.
func (r *Request) ShutdownStarted() <-chan struct{} { return r.shutdown }

func (r *Request) Context() context.Context { return r.ctx }

type Handler func(*Context) error
type Middleware func(Handler) Handler

// Context is native: no standard HTTP request, writer or handler is involved.
// Request and Response are owned by the handler goroutine, not safe for concurrent
// writes. Request.Context can be used by services for cooperative cancellation.
type Context struct {
	Request  *Request
	Response *Response
}

func (c *Context) JSON(status int, value any) error {
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	c.Response.Header().Set("content-type", "application/json; charset=utf-8")
	if err = c.Response.WriteHeader(status); err != nil {
		return err
	}
	_, err = c.Response.Write(append(data, '\n'))
	return err
}
func (c *Context) Text(status int, value string) error {
	c.Response.Header().Set("content-type", "text/plain; charset=utf-8")
	if err := c.Response.WriteHeader(status); err != nil {
		return err
	}
	_, err := c.Response.Write([]byte(value))
	return err
}
func (c *Context) Query(name string) string { return c.Request.URL.Query().Get(name) }

// ErrorEvent contains server diagnostics only, never request headers or bodies.
// Panic values are application-controlled and may themselves contain secrets.
type ErrorEvent struct {
	RequestID string
	Err       error
	Stack     []byte
}

// Config uses zero as 'use default', never as 'unlimited'. Limits are per server.
// HandlerTimeout cancels the request context; it cannot preempt application code.
type Config struct {
	// Deprecated: QUIC is native by default. This field has no effect.
	ExperimentalNativeQUIC bool
	// HTTP2StreamRequestBody enables incremental reads in ServeHTTP2Lab.
	HTTP2StreamRequestBody bool
	// HTTP3Port is the public UDP port advertised on HTTPS over TCP. Zero disables Alt-Svc.
	HTTP3Port int
	// HTTP3ShutdownTimeout bounds QUIC draining after ServeHTTP3 is canceled.
	HTTP3ShutdownTimeout     time.Duration
	ReadHeaderTimeout        time.Duration
	ReadBodyTimeout          time.Duration
	WriteTimeout             time.Duration
	IdleTimeout              time.Duration
	HandlerTimeout           time.Duration
	TLSHandshakeTimeout      time.Duration
	MaxHeaderBytes           int
	MaxHeaderFields          int
	MaxRequestLineBytes      int
	MaxBodyBytes             int
	MaxResponseBytes         int
	MaxResponseHeaderBytes   int
	MaxChunkOverheadBytes    int
	MaxChunks                int
	MaxConnections           int
	MaxConcurrentRequests    int
	MaxRequestsPerConnection int
	OnError                  func(ErrorEvent)
}

func DefaultConfig() Config {
	return Config{
		ReadHeaderTimeout: 5 * time.Second, ReadBodyTimeout: 30 * time.Second, WriteTimeout: 10 * time.Second,
		HTTP3ShutdownTimeout: 30 * time.Second,
		IdleTimeout:          60 * time.Second, HandlerTimeout: 30 * time.Second, TLSHandshakeTimeout: 5 * time.Second,
		MaxHeaderBytes: 32 << 10, MaxHeaderFields: 100, MaxRequestLineBytes: 8 << 10, MaxBodyBytes: 1 << 20,
		MaxResponseBytes: 8 << 20, MaxResponseHeaderBytes: 32 << 10, MaxChunkOverheadBytes: 32 << 10, MaxChunks: 4096,
		MaxConnections: 256, MaxConcurrentRequests: 64, MaxRequestsPerConnection: 100,
	}
}
func normalizeConfig(c Config) (Config, error) {
	d := DefaultConfig()
	if c.HTTP3Port < 0 || c.HTTP3Port > 65535 {
		return c, errors.New("engine: invalid HTTP/3 advertisement port")
	}
	durations := []struct {
		dst      *time.Duration
		fallback time.Duration
	}{{&c.HTTP3ShutdownTimeout, d.HTTP3ShutdownTimeout}, {&c.ReadHeaderTimeout, d.ReadHeaderTimeout}, {&c.ReadBodyTimeout, d.ReadBodyTimeout}, {&c.WriteTimeout, d.WriteTimeout}, {&c.IdleTimeout, d.IdleTimeout}, {&c.HandlerTimeout, d.HandlerTimeout}, {&c.TLSHandshakeTimeout, d.TLSHandshakeTimeout}}
	for _, p := range durations {
		if *p.dst < 0 {
			return c, errors.New("engine: negative timeout")
		}
		if *p.dst == 0 {
			*p.dst = p.fallback
		}
	}
	ints := []struct {
		dst      *int
		fallback int
	}{{&c.MaxHeaderBytes, d.MaxHeaderBytes}, {&c.MaxHeaderFields, d.MaxHeaderFields}, {&c.MaxRequestLineBytes, d.MaxRequestLineBytes}, {&c.MaxBodyBytes, d.MaxBodyBytes}, {&c.MaxResponseBytes, d.MaxResponseBytes}, {&c.MaxResponseHeaderBytes, d.MaxResponseHeaderBytes}, {&c.MaxChunkOverheadBytes, d.MaxChunkOverheadBytes}, {&c.MaxChunks, d.MaxChunks}, {&c.MaxConnections, d.MaxConnections}, {&c.MaxConcurrentRequests, d.MaxConcurrentRequests}, {&c.MaxRequestsPerConnection, d.MaxRequestsPerConnection}}
	for _, p := range ints {
		if *p.dst < 0 {
			return c, errors.New("engine: negative limit")
		}
		if *p.dst == 0 {
			*p.dst = p.fallback
		}
	}
	if c.MaxRequestLineBytes > c.MaxHeaderBytes {
		return c, errors.New("engine: request line limit exceeds header limit")
	}
	return c, nil
}

// WithContext returns a shallow copy of the request with a new context.
func (r *Request) WithContext(ctx context.Context) *Request {
	copy := *r
	copy.ctx = ctx
	return &copy
}

// Cookie returns the first matching cookie value.
func (r *Request) Cookie(name string) string {
	for _, line := range r.Header.Values("cookie") {
		for _, pair := range strings.Split(line, ";") {
			key, value, ok := strings.Cut(strings.TrimSpace(pair), "=")
			if ok && key == name && validValue(value) {
				return value
			}
		}
	}
	return ""
}

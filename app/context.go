package goxis

import (
	"encoding/json"
	"github.com/AndresGT/Goxis/engine"
	"sync"
)

// Context carries request, route parameters, and response helpers for handlers.
type Context struct {
	Writer        ResponseWriter
	Request       *engine.Request
	params        map[string]string
	values        map[string]any
	mu            sync.RWMutex
	authenticated bool
	identity      string
}

func newContext(writer ResponseWriter, request *engine.Request, params map[string]string) *Context {
	return &Context{Writer: writer, Request: request, params: params, values: make(map[string]any)}
}

// Param returns a named path parameter.
func (ctx *Context) Param(name string) string { return ctx.params[name] }

// Query returns the first query value for name.
func (ctx *Context) Query(name string) string { return ctx.Request.URL.Query().Get(name) }

// RequestID returns the ID Goxis generated for this request and returned in
// the X-Request-ID response header.
func (ctx *Context) RequestID() string {
	if ctx == nil {
		return ""
	}
	return ctx.Request.RequestID
}

// Set stores a value for middleware and handlers during the request.
func (ctx *Context) Set(key string, value any) {
	ctx.mu.Lock()
	defer ctx.mu.Unlock()
	ctx.values[key] = value
}

// Get retrieves a value stored by Set.
func (ctx *Context) Get(key string) (any, bool) {
	ctx.mu.RLock()
	defer ctx.mu.RUnlock()
	value, ok := ctx.values[key]
	return value, ok
}

// JSON writes a JSON response with the given status code.
func (ctx *Context) JSON(status int, value any) error {
	ctx.Writer.Header().Set("Content-Type", "application/json; charset=utf-8")
	if err := ctx.Writer.WriteHeader(status); err != nil {
		return err
	}
	return json.NewEncoder(ctx.Writer).Encode(value)
}

// Text writes a plain text response with the given status code.
func (ctx *Context) Text(status int, value string) error {
	ctx.Writer.Header().Set("Content-Type", "text/plain; charset=utf-8")
	if err := ctx.Writer.WriteHeader(status); err != nil {
		return err
	}
	_, err := ctx.Writer.Write([]byte(value))
	return err
}

// WriteHeader sends the response status. Only the first call takes effect.
func (ctx *Context) WriteHeader(status int) {
	_ = ctx.Writer.WriteHeader(status)
}

// Written reports whether the response has started.
func (ctx *Context) Written() bool { return ctx.Writer.Started() }

// MarkAuthenticated records that authentication middleware validated this
// request before the protected handler runs.
func (ctx *Context) MarkAuthenticated() {
	ctx.mu.Lock()
	defer ctx.mu.Unlock()
	ctx.authenticated = true
}

// SetAuthenticatedIdentity records the stable user identifier obtained from
// verified credentials. Middleware should call this only after validation.
func (ctx *Context) SetAuthenticatedIdentity(userID string) {
	if ctx == nil || userID == "" {
		return
	}
	ctx.mu.Lock()
	ctx.identity = userID
	ctx.authenticated = true
	ctx.mu.Unlock()
}

// Identity returns the verified user identifier attached to this request.
func (ctx *Context) Identity() string {
	if ctx == nil {
		return ""
	}
	ctx.mu.RLock()
	defer ctx.mu.RUnlock()
	return ctx.identity
}

// Authenticated reports whether middleware authenticated this request.
func (ctx *Context) Authenticated() bool {
	ctx.mu.RLock()
	defer ctx.mu.RUnlock()
	return ctx.authenticated
}

// ResponseWriter is the native response contract used by application handlers.
type ResponseWriter interface {
	Header() engine.Header
	WriteHeader(int) error
	Write([]byte) (int, error)
	Flush() error
	Started() bool
	Status() int
}

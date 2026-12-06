// Package apptest adapts HTTP test fixtures to the native application contract.
package apptest

import (
	"crypto/rand"
	"encoding/hex"
	"io"
	"net/http"

	"github.com/AndresGT/Goxis/engine"
)

type Writer struct {
	http.ResponseWriter
	header engine.Header
	status int
}

func (w *Writer) Header() engine.Header { return w.header }
func (w *Writer) Started() bool         { return w.status != 0 }
func (w *Writer) Status() int {
	if w.status == 0 {
		return 200
	}
	return w.status
}
func (w *Writer) WriteHeader(status int) error {
	if w.Started() {
		return engine.ErrResponseStarted
	}
	w.status = status
	for key, values := range w.header {
		w.ResponseWriter.Header()[http.CanonicalHeaderKey(key)] = values
	}
	w.ResponseWriter.WriteHeader(status)
	return nil
}
func (w *Writer) Write(p []byte) (int, error) {
	if !w.Started() {
		_ = w.WriteHeader(200)
	}
	return w.ResponseWriter.Write(p)
}
func (w *Writer) Flush() error {
	if !w.Started() {
		_ = w.WriteHeader(200)
	}
	return http.NewResponseController(w.ResponseWriter).Flush()
}

// Handler adapts existing fixture generators and recorders.
func Handler[W any](dispatch func(W, *engine.Request) error, convert func(*Writer) W) http.HandlerFunc {
	return func(out http.ResponseWriter, in *http.Request) {
		header := make(engine.Header)
		for key, values := range in.Header {
			for _, value := range values {
				header.Add(key, value)
			}
		}
		var body []byte
		if in.Body != nil {
			body, _ = io.ReadAll(in.Body)
		}
		request := (&engine.Request{Method: in.Method, URL: in.URL, Header: header, Body: body, Host: in.Host, RemoteAddr: in.RemoteAddr, Secure: in.TLS != nil, RequestID: requestID()}).WithContext(in.Context())
		writer := &Writer{ResponseWriter: out, header: make(engine.Header)}
		if err := dispatch(convert(writer), request); err != nil && !writer.Started() {
			_ = writer.WriteHeader(500)
		}
		if !writer.Started() {
			_ = writer.WriteHeader(200)
		}
	}
}
func requestID() string {
	var data [16]byte
	_, _ = rand.Read(data[:])
	return hex.EncodeToString(data[:])
}

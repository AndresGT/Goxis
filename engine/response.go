package engine

import (
	"bufio"
	"bytes"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/AndresGT/Goxis/internal/qpack"
)

// Response buffers until finalization or Flush. The transport owns framing;
// handlers cannot supply Content-Length, Transfer-Encoding or Trailer fields.
// Flush streams the response using HTTP/1.1 chunked encoding or HTTP/3 frames.
type Response struct {
	h3        h3SendStream
	h3Encode  func([]qpack.HeaderField) ([]byte, error)
	h2        *h2ResponseWriter
	header    Header
	trailer   Header
	status    int
	started   bool
	committed bool
	streaming bool
	finished  bool
	close     bool
	head      bool
	total     int
	buffer    bytes.Buffer
	wire      *bufio.Writer
	conn      net.Conn
	config    Config
	requestID string
	err       error
}

func newResponse(conn net.Conn, wire *bufio.Writer, c Config, head, close bool, id string) *Response {
	return &Response{header: make(Header), conn: conn, wire: wire, config: c, head: head, close: close, requestID: id}
}
func (w *Response) Header() Header { return w.header }

// SetTrailer sets one HTTP/2 response trailer, including after Flush.
func (w *Response) SetTrailer(name, value string) error {
	if w.finished {
		return ErrResponseStarted
	}
	name = strings.ToLower(name)
	if w.h2 == nil || !validH2Trailer(name, value) {
		return ErrInvalidResponse
	}
	if w.trailer == nil {
		w.trailer = make(Header)
	}
	w.trailer.Set(name, value)
	return nil
}

func (w *Response) Started() bool   { return w.started }
func (w *Response) Committed() bool { return w.committed }
func (w *Response) Status() int {
	if w.status == 0 {
		return 200
	}
	return w.status
}
func (w *Response) CloseConnection() { w.close = true }
func (w *Response) WriteHeader(status int) error {
	if w.started || w.finished {
		return ErrResponseStarted
	}
	if status < 200 || status > 599 {
		return ErrInvalidResponse
	}
	w.status = status
	w.started = true
	return nil
}
func (w *Response) noBody() bool { return w.Status() == 204 || w.Status() == 205 || w.Status() == 304 }
func (w *Response) Write(data []byte) (int, error) {
	if w.err != nil {
		return 0, w.err
	}
	if w.finished {
		return 0, ErrResponseStarted
	}
	if w.noBody() && len(data) > 0 {
		return 0, ErrBodyNotAllowed
	}
	if len(data) > w.config.MaxResponseBytes-w.total {
		w.err = ErrResponseTooLarge
		return 0, w.err
	}
	if !w.started {
		w.status = 200
		w.started = true
	}
	w.total += len(data)
	if w.head {
		return len(data), nil
	}
	if !w.streaming {
		return w.buffer.Write(data)
	}
	if w.h2 != nil {
		n, err := w.h2.write(data)
		w.err = err
		return n, err
	}
	if len(data) == 0 {
		return 0, nil
	}
	if err := w.deadline(); err != nil {
		w.err = err
		return 0, err
	}
	if w.h3 != nil {
		w.err = writeH3Frame(w.body(), 0, data)
		if w.err != nil {
			return 0, w.err
		}
		return len(data), nil
	}
	if _, err := fmt.Fprintf(w.wire, "%x\r\n", len(data)); err != nil {
		w.err = err
		return 0, err
	}
	n, err := w.body().Write(data)
	if err == nil {
		_, err = w.wire.WriteString("\r\n")
	}
	w.err = err
	return n, err
}
func (w *Response) deadline() error {
	if w.h3 != nil {
		return w.h3.SetWriteDeadline(time.Now().Add(w.config.WriteTimeout))
	}
	return w.conn.SetWriteDeadline(time.Now().Add(w.config.WriteTimeout))
}
func (w *Response) commit(streaming bool) error {
	if w.committed {
		return nil
	}
	if w.status == 0 {
		w.status = 200
	}
	w.started = true
	// Framing is generated here, never trusted from application headers.
	budget := w.config.MaxResponseHeaderBytes
	keys := make([]string, 0, len(w.header))
	for name, values := range w.header {
		if name != strings.ToLower(name) || !validToken(name) {
			return ErrInvalidResponse
		}
		switch name {
		case "content-length", "transfer-encoding", "trailer", "connection", "upgrade":
			return ErrInvalidResponse
		}
		for _, value := range values {
			if !validValue(value) {
				return ErrInvalidResponse
			}
			budget -= len(name) + len(value) + 4
			if budget < 0 {
				return ErrInvalidResponse
			}
		}
		keys = append(keys, name)
	}
	sort.Strings(keys)
	var head strings.Builder
	fmt.Fprintf(&head, "HTTP/1.1 %d %s\r\n", w.status, statusText(w.status))
	for _, name := range keys {
		for _, value := range w.header[name] {
			fmt.Fprintf(&head, "%s: %s\r\n", name, value)
		}
	}
	if w.header.Get("date") == "" {
		fmt.Fprintf(&head, "date: %s\r\n", time.Now().UTC().Format("Mon, 02 Jan 2006 15:04:05 GMT"))
	}
	if w.header.Get("x-request-id") == "" && w.requestID != "" {
		fmt.Fprintf(&head, "x-request-id: %s\r\n", w.requestID)
	}
	switch {
	case w.noBody():
		if w.status == 205 {
			head.WriteString("content-length: 0\r\n")
		}
	case w.head:
		if !streaming {
			fmt.Fprintf(&head, "content-length: %d\r\n", w.total)
		}
	case streaming:
		head.WriteString("transfer-encoding: chunked\r\n")
	default:
		fmt.Fprintf(&head, "content-length: %d\r\n", w.buffer.Len())
	}
	if w.close {
		head.WriteString("connection: close\r\n")
	}
	head.WriteString("\r\n")
	if head.Len() > w.config.MaxResponseHeaderBytes {
		return ErrInvalidResponse
	}
	if err := w.deadline(); err != nil {
		return err
	}
	w.committed = true
	_, err := w.wire.WriteString(head.String())
	return err
}
func (w *Response) Flush() error {
	if w.h2 != nil {
		return w.h2.flush(w, false)
	}
	if w.h3 != nil {
		return w.flushH3()
	}
	if w.finished {
		return ErrResponseStarted
	}
	if w.err != nil {
		return w.err
	}
	if !w.committed {
		if err := w.commit(true); err != nil {
			w.err = err
			return err
		}
		w.streaming = true
		if w.buffer.Len() > 0 {
			if _, err := fmt.Fprintf(w.wire, "%x\r\n", w.buffer.Len()); err != nil {
				w.err = err
				return err
			}
			if _, err := w.body().Write(w.buffer.Bytes()); err != nil {
				w.err = err
				return err
			}
			if _, err := w.wire.WriteString("\r\n"); err != nil {
				w.err = err
				return err
			}
			w.buffer.Reset()
		}
	}
	if err := w.deadline(); err != nil {
		w.err = err
		return err
	}
	w.err = w.wire.Flush()
	return w.err
}
func (w *Response) finish() error {
	if w.h3 != nil {
		return w.flushH3()
	}
	if w.err != nil {
		return w.err
	}
	if w.finished {
		return nil
	}
	if w.streaming {
		if !w.head && !w.noBody() {
			if _, err := w.wire.WriteString("0\r\n\r\n"); err != nil {
				return err
			}
		}
	} else {
		if err := w.commit(false); err != nil {
			return err
		}
		if !w.head && !w.noBody() {
			if _, err := w.body().Write(w.buffer.Bytes()); err != nil {
				return err
			}
		}
	}
	if err := w.deadline(); err != nil {
		return err
	}
	err := w.wire.Flush()
	w.finished = err == nil
	return err
}
func statusText(status int) string {
	switch status {
	case 200:
		return "OK"
	case 201:
		return "Created"
	case 202:
		return "Accepted"
	case 204:
		return "No Content"
	case 205:
		return "Reset Content"
	case 206:
		return "Partial Content"
	case 301:
		return "Moved Permanently"
	case 302:
		return "Found"
	case 303:
		return "See Other"
	case 304:
		return "Not Modified"
	case 307:
		return "Temporary Redirect"
	case 308:
		return "Permanent Redirect"
	case 400:
		return "Bad Request"
	case 401:
		return "Unauthorized"
	case 403:
		return "Forbidden"
	case 404:
		return "Not Found"
	case 405:
		return "Method Not Allowed"
	case 408:
		return "Request Timeout"
	case 409:
		return "Conflict"
	case 410:
		return "Gone"
	case 411:
		return "Length Required"
	case 413:
		return "Content Too Large"
	case 414:
		return "URI Too Long"
	case 415:
		return "Unsupported Media Type"
	case 417:
		return "Expectation Failed"
	case 422:
		return "Unprocessable Content"
	case 429:
		return "Too Many Requests"
	case 431:
		return "Request Header Fields Too Large"
	case 500:
		return "Internal Server Error"
	case 501:
		return "Not Implemented"
	case 502:
		return "Bad Gateway"
	case 503:
		return "Service Unavailable"
	case 504:
		return "Gateway Timeout"
	case 505:
		return "HTTP Version Not Supported"
	default:
		return strconv.Itoa(status)
	}
}

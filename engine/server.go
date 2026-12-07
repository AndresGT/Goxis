package engine

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net"
	"runtime/debug"
	"slices"
	"sync"
	"time"
)

type connection struct {
	conn   net.Conn
	cancel context.CancelFunc
	busy   bool
}

// Server owns HTTP/1.1 parsing and connection lifecycle. Each server can Serve
// exactly once. Shutdown is graceful; Close cancels and closes active transports.
// No scheduler or process-wide GOMAXPROCS settings are modified.
type Server struct {
	config      Config
	handler     Handler
	mu          sync.Mutex
	listener    net.Listener
	connections map[*connection]struct{}
	serving     bool
	closing     bool
	done        chan struct{}
	slots       chan struct{}
	wg          sync.WaitGroup
}

func New(config Config, handler Handler, middleware ...Middleware) (*Server, error) {
	c, err := normalizeConfig(config)
	if err != nil {
		return nil, err
	}
	if handler == nil {
		return nil, errors.New("engine: handler required")
	}
	for i := len(middleware) - 1; i >= 0; i-- {
		if middleware[i] != nil {
			handler = middleware[i](handler)
		}
	}
	if handler == nil {
		return nil, errors.New("engine: middleware returned nil handler")
	}
	return &Server{config: c, handler: handler, connections: make(map[*connection]struct{}), done: make(chan struct{}), slots: make(chan struct{}, c.MaxConcurrentRequests)}, nil
}
func (s *Server) ListenAndServe(addr string) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	defer ln.Close()
	return s.Serve(ln)
}

// ServeTLS negotiates HTTP/1.1 over TCP. Config.HTTP3Port can advertise a
// separate HTTP/3 endpoint using Alt-Svc.
func (s *Server) ServeTLS(listener net.Listener, config *tls.Config) error {
	if config == nil {
		return errors.New("engine: TLS config required")
	}
	c := nativeTLSConfig(config)
	if listener == nil {
		return errors.New("engine: listener required")
	}
	return s.serve(tls.NewListener(listener, c), "TCP/TLS", false)
}

// Config callbacks cannot accidentally negotiate a protocol this engine cannot serve.
func nativeTLSConfig(config *tls.Config) *tls.Config {
	return tcpTLSConfig(config, false)
}

// ServeNegotiatedTLS offers HTTP/2 first, with HTTP/1.1 as the TCP fallback.
func (s *Server) ServeNegotiatedTLS(listener net.Listener, config *tls.Config) error {
	if listener == nil || config == nil {
		return errors.New("engine: TCP listener and TLS config required")
	}
	return s.serve(tls.NewListener(listener, tcpTLSConfig(config, true)), "TCP/TLS", true)
}

func tcpTLSConfig(config *tls.Config, h2 bool) *tls.Config {
	protocols := []string{"http/1.1"}
	if h2 {
		protocols = []string{"h2", "http/1.1"}
	}
	c := config.Clone()
	c.NextProtos = protocols
	if c.MinVersion < tls.VersionTLS12 {
		c.MinVersion = tls.VersionTLS12
	}
	if original := config.GetConfigForClient; original != nil || h2 {
		c.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			var selected *tls.Config
			if original != nil {
				var err error
				selected, err = original(hello)
				if err != nil {
					return nil, err
				}
			}
			protos := protocols
			if h2 && !slices.Contains(hello.SupportedVersions, tls.VersionTLS13) {
				protos = []string{"http/1.1"}
			}
			if selected == nil {
				selected = c
			}
			copy := selected.Clone()
			if h2 && copy.MaxVersion != 0 && copy.MaxVersion < tls.VersionTLS13 {
				protos = []string{"http/1.1"}
			}
			copy.NextProtos = protos
			if copy.MinVersion < tls.VersionTLS12 {
				copy.MinVersion = tls.VersionTLS12
			}
			return copy, nil
		}
	}
	return c
}

func (s *Server) Serve(listener net.Listener) error {
	return s.serve(listener, "TCP", false)
}

func (s *Server) serve(listener net.Listener, transport string, h2 bool) error {
	if listener == nil {
		return errors.New("engine: listener required")
	}
	s.mu.Lock()
	if s.closing {
		s.mu.Unlock()
		return ErrServerClosed
	}
	if s.serving {
		s.mu.Unlock()
		return errors.New("engine: Serve already called")
	}
	s.serving = true
	s.listener = listener
	s.mu.Unlock()
	defer registerEndpoint(ActiveEndpoint{Protocol: "HTTP/1.1", Transport: transport, Address: listener.Addr().String()})()
	if h2 {
		defer registerEndpoint(ActiveEndpoint{Protocol: "HTTP/2", Transport: transport, Address: listener.Addr().String()})()
	}
	for {
		conn, err := listener.Accept()
		if err != nil {
			s.mu.Lock()
			closed := s.closing
			s.mu.Unlock()
			if closed {
				return ErrServerClosed
			}
			return err
		}
		ctx, cancel := context.WithCancel(context.Background())
		state := &connection{conn: conn, cancel: cancel}
		s.mu.Lock()
		if s.closing || len(s.connections) >= s.config.MaxConnections {
			s.mu.Unlock()
			cancel()
			conn.Close()
			continue
		}
		s.connections[state] = struct{}{}
		s.wg.Add(1)
		s.mu.Unlock()
		go s.serveConnection(ctx, state, h2)
	}
}
func (s *Server) serveConnection(ctx context.Context, state *connection, h2 bool) {
	conn := state.conn
	defer func() {
		state.cancel()
		conn.Close()
		s.mu.Lock()
		delete(s.connections, state)
		s.mu.Unlock()
		s.wg.Done()
		if v := recover(); v != nil {
			s.report(ErrorEvent{Err: fmt.Errorf("connection panic: %v", v), Stack: debug.Stack()})
		}
	}()
	if secure, ok := conn.(*tls.Conn); ok {
		handshake, cancel := context.WithTimeout(ctx, s.config.TLSHandshakeTimeout)
		err := secure.HandshakeContext(handshake)
		cancel()
		if err != nil {
			return
		}
		if h2 && secure.ConnectionState().NegotiatedProtocol == "h2" {
			s.mu.Lock()
			state.busy = true
			s.mu.Unlock()
			if err := s.runH2(ctx, secure, s.done); err != nil && ctx.Err() == nil {
				s.report(ErrorEvent{Err: err})
			}
			return
		}
	}
	reader, writer := bufio.NewReaderSize(conn, 4096), bufio.NewWriterSize(conn, 4096)
	for n := 0; n < s.config.MaxRequestsPerConnection; n++ {
		timeout := s.config.IdleTimeout
		if n == 0 {
			timeout = s.config.ReadHeaderTimeout
		}
		if err := conn.SetReadDeadline(time.Now().Add(timeout)); err != nil {
			return
		}
		if _, err := reader.Peek(1); err != nil {
			return
		}
		if err := conn.SetReadDeadline(time.Now().Add(s.config.ReadHeaderTimeout)); err != nil {
			return
		}
		req, err := readHead(reader, s.config)
		if err != nil {
			var failure *protocolError
			head := errors.As(err, &failure) && failure.head
			s.protocolFailure(conn, writer, protocolStatus(err), head)
			return
		}
		if err = conn.SetReadDeadline(time.Now().Add(s.config.ReadBodyTimeout)); err != nil {
			return
		}
		if req.expectContinue {
			if err = conn.SetWriteDeadline(time.Now().Add(s.config.WriteTimeout)); err != nil {
				return
			}
			if _, err = writer.WriteString("HTTP/1.1 100 Continue\r\n\r\n"); err != nil {
				return
			}
			if err = writer.Flush(); err != nil {
				return
			}
		}
		if err = readBody(reader, req, s.config); err != nil {
			s.protocolFailure(conn, writer, protocolStatus(err), req.Method == "HEAD")
			return
		}
		if err = conn.SetReadDeadline(time.Time{}); err != nil {
			return
		}
		s.mu.Lock()
		if s.closing {
			s.mu.Unlock()
			return
		}
		state.busy = true
		s.mu.Unlock()
		select {
		case s.slots <- struct{}{}:
		default:
			s.protocolFailure(conn, writer, 503, req.Method == "HEAD")
			return
		}
		idBytes := make([]byte, 16)
		if _, err = rand.Read(idBytes); err != nil {
			<-s.slots
			s.protocolFailure(conn, writer, 500, req.Method == "HEAD")
			return
		}
		req.RequestID = hex.EncodeToString(idBytes)
		req.RemoteAddr = conn.RemoteAddr().String()
		if secureConn, ok := conn.(*tls.Conn); ok {
			state := secureConn.ConnectionState()
			req.Secure, req.TLS = true, &state
		}
		requestCtx, cancel := context.WithTimeout(ctx, s.config.HandlerTimeout)
		req.ctx = requestCtx
		req.shutdown = s.done
		response := newResponse(conn, writer, s.config, req.Method == "HEAD", req.close || n+1 == s.config.MaxRequestsPerConnection, req.RequestID)
		if req.Secure && s.config.HTTP3Port != 0 {
			response.header.Set("alt-svc", fmt.Sprintf(`h3=":%d"; ma=300`, s.config.HTTP3Port))
		}
		event := s.dispatch(&Context{Request: req, Response: response})
		if event.Err == nil && requestCtx.Err() != nil {
			event = ErrorEvent{RequestID: req.RequestID, Err: requestCtx.Err()}
		}
		cancel()
		<-s.slots
		s.mu.Lock()
		closing := s.closing
		s.mu.Unlock()
		if event.Err != nil {
			s.report(event)
			if response.committed {
				return
			}
			altSvc := response.header.Values("alt-svc")
			response = newResponse(conn, writer, s.config, req.Method == "HEAD", true, req.RequestID)
			for _, value := range altSvc {
				response.header.Add("alt-svc", value)
			}
			code := 500
			if errors.Is(event.Err, context.DeadlineExceeded) {
				code = 504
			}
			response.header.Set("content-type", "application/json; charset=utf-8")
			_ = response.WriteHeader(code)
			_, _ = response.Write([]byte(requestError(code)))
		}
		if closing {
			response.close = true
		}
		if err = response.finish(); err != nil {
			s.report(ErrorEvent{RequestID: req.RequestID, Err: err})
			if !response.committed {
				s.protocolFailure(conn, writer, 500, req.Method == "HEAD")
			}
			return
		}
		s.mu.Lock()
		state.busy = false
		closing = s.closing
		s.mu.Unlock()
		if response.close || closing {
			return
		}
	}
}
func (s *Server) dispatch(ctx *Context) (event ErrorEvent) {
	event.RequestID = ctx.Request.RequestID
	defer func() {
		if v := recover(); v != nil {
			event.Err = fmt.Errorf("handler panic: %v", v)
			event.Stack = debug.Stack()
		}
	}()
	event.Err = s.handler(ctx)
	if event.Err == nil {
		event.Err = ctx.Response.err
	}
	return event
}
func (s *Server) protocolFailure(conn net.Conn, writer *bufio.Writer, status int, head bool) {
	response := newResponse(conn, writer, s.config, head, true, "")
	response.header.Set("content-type", "application/json; charset=utf-8")
	_ = response.WriteHeader(status)
	_, _ = response.Write([]byte(requestError(status)))
	_ = response.finish()
}
func (s *Server) report(event ErrorEvent) {
	// A diagnostic callback must not crash a connection or recursively log here.
	defer func() { _ = recover() }()
	if s.config.OnError != nil {
		s.config.OnError(event)
		return
	}
	log.Printf("[GOXIS ENGINE] request_id=%s error=%v\n%s", event.RequestID, event.Err, event.Stack)
}
func (s *Server) stop(force bool) {
	s.mu.Lock()
	if !s.closing {
		s.closing = true
		close(s.done)
	}
	listener := s.listener
	var closeNow []*connection
	for c := range s.connections {
		if force || !c.busy {
			closeNow = append(closeNow, c)
		}
	}
	s.mu.Unlock()
	if listener != nil {
		_ = listener.Close()
	}
	for _, c := range closeNow {
		c.cancel()
		_ = c.conn.Close()
	}
}
func (s *Server) Shutdown(ctx context.Context) error {
	s.stop(false)
	finished := make(chan struct{})
	go func() { s.wg.Wait(); close(finished) }()
	select {
	case <-finished:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
func (s *Server) Close() error { s.stop(true); return nil }

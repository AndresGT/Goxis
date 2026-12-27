package engine

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/AndresGT/Goxis/internal/qpack"
	"github.com/AndresGT/Goxis/internal/quicvarint"
)

// ServeHTTP3 serves native HTTP/3 on a UDP socket. Cancel ctx to send GOAWAY
// and drain established connections for up to Config.HTTP3ShutdownTimeout.
// The caller owns the socket. Use a separate Server for concurrent HTTP/1.1.
func (s *Server) ServeHTTP3(ctx context.Context, socket net.PacketConn, config *tls.Config) error {
	if config == nil || socket == nil {
		return errors.New("engine: HTTP/3 requires UDP and TLS configuration")
	}
	if socket.LocalAddr().Network() != "udp" {
		return errors.New("engine: HTTP/3 requires UDP")
	}
	tlsConfig := config.Clone()
	tlsConfig.NextProtos = []string{"h3"}
	tlsConfig.MinVersion = tls.VersionTLS13
	if choose := config.GetConfigForClient; choose != nil {
		tlsConfig.GetConfigForClient = func(info *tls.ClientHelloInfo) (*tls.Config, error) {
			selected, err := choose(info)
			if selected == nil || err != nil {
				return selected, err
			}
			selected = selected.Clone()
			selected.NextProtos = []string{"h3"}
			selected.MinVersion = tls.VersionTLS13
			return selected, nil
		}
	}
	listener, closeTransport, err := listenNativeQUIC(socket, tlsConfig, s.config)
	if err != nil {
		return err
	}
	defer closeTransport()
	defer registerEndpoint(ActiveEndpoint{Protocol: "HTTP/3", Transport: "UDP/QUIC", Address: socket.LocalAddr().String()})()
	slots := make(chan struct{}, s.config.MaxConnections)
	var connections sync.WaitGroup
	runCtx, cancel := context.WithCancel(ctx)
	defer func() {
		cancel()
		_ = listener.Close()
		connections.Wait()
	}()
	for {
		conn, err := listener.Accept(runCtx)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		select {
		case slots <- struct{}{}:
			connections.Go(func() { defer func() { <-slots }(); s.serveH3Conn(runCtx, conn) })
		default:
			_ = conn.CloseWithError(0x107, "connection limit")
		}
	}
}

func (s *Server) serveH3Conn(ctx context.Context, conn h3Connection) {
	defer conn.CloseWithError(0x100, "connection closed")
	control, err := conn.OpenUniStreamSync(ctx)
	if err != nil {
		return
	}
	capacity := min(s.config.MaxHeaderBytes, 4096)
	blocked := min(s.config.MaxConcurrentRequests, 4)
	compression := &h3QPACK{table: qpack.NewTable(uint64(capacity), blocked), conn: conn, timeout: s.config.WriteTimeout}
	// Advertise receiving capacity. Responses continue to use static QPACK.
	_ = control.SetWriteDeadline(time.Now().Add(s.config.WriteTimeout))
	if _, err = control.Write([]byte{0}); err != nil {
		return
	}
	settings, err := quicvarint.Append([]byte{6}, uint64(s.config.MaxHeaderBytes))
	if err != nil {
		return
	}
	settings, _ = quicvarint.Append(append(settings, 1), uint64(capacity))
	settings, _ = quicvarint.Append(append(settings, 7), uint64(blocked))
	if err = writeH3Frame(control, 4, settings); err != nil {
		return
	}

	go s.receiveH3Control(conn.Context(), conn, compression)
	var cutoff uint64
	for {
		stream, err := conn.AcceptStream(ctx)
		if err != nil {
			if ctx.Err() != nil && conn.Context().Err() == nil {
				s.drainH3Conn(conn, control, cutoff)
			}
			return
		}
		if ctx.Err() != nil {
			rejectH3Stream(stream)
			s.drainH3Conn(conn, control, cutoff)
			return
		}
		select {
		case s.slots <- struct{}{}:
			// Streams can become readable out of order.
			cutoff = max(cutoff, stream.StreamID()+4)
			go func() { defer func() { <-s.slots }(); s.serveH3Stream(ctx, conn, stream, compression) }()
		default:
			cutoff = max(cutoff, stream.StreamID()+4)
			s.overloadedH3Stream(stream)
		}
	}
}

// overloadedH3Stream answers 503 like HTTP/1.1. Some clients abandon the whole
// connection after H3_REQUEST_REJECTED and open another one, which makes an
// overload worse. The response has no body because the method was not read, and
// it fits in the stream buffer, so this does not block the accept loop.
func (s *Server) overloadedH3Stream(stream h3Stream) {
	section := []byte{0, 0}
	for _, field := range []qpack.HeaderField{{Name: ":status", Value: "503"}, {Name: "content-length", Value: "0"}, {Name: "retry-after", Value: "1"}} {
		section = qpack.Append(section, field)
	}
	_ = stream.SetWriteDeadline(time.Now().Add(s.config.WriteTimeout))
	if writeH3Frame(stream, 1, section) != nil {
		rejectH3Stream(stream)
		return
	}
	_ = stream.Close()
	stream.CancelRead(0x100) // H3_NO_ERROR
}

func rejectH3Stream(stream h3Stream) {
	stream.CancelRead(0x10b) // H3_REQUEST_REJECTED
	stream.CancelWrite(0x10b)
}

func (s *Server) drainH3Conn(conn h3Connection, control h3SendStream, cutoff uint64) {
	ctx, cancel := context.WithTimeout(conn.Context(), s.config.HTTP3ShutdownTimeout)
	defer cancel()
	deadline, _ := ctx.Deadline()
	_ = control.SetWriteDeadline(deadline)
	// The largest client request stream ID also serves as the GOAWAY sentinel.
	cutoff = min(cutoff, quicvarint.Max-3)
	payload, err := quicvarint.Append(nil, cutoff)
	if err != nil || writeH3Frame(control, 7, payload) != nil {
		return
	}
	// Keep QUIC alive for acknowledgments and retransmissions. Stream.Close
	// queues a FIN, so closing the connection when handlers return can lose data.
	for {
		stream, err := conn.AcceptStream(ctx)
		if err != nil {
			return
		}
		rejectH3Stream(stream)
		if ctx.Err() != nil {
			return
		}
	}
}

func (s *Server) receiveH3Control(ctx context.Context, conn h3Connection, compression *h3QPACK) {
	var seen [4]bool
	for {
		stream, err := conn.AcceptUniStream(ctx)
		if err != nil {
			return
		}
		_ = stream.SetReadDeadline(time.Now().Add(s.config.ReadHeaderTimeout))
		reader := bufio.NewReader(stream)
		kind, err := quicvarint.Read(reader)
		if err != nil {
			stream.CancelRead(0x102)
			continue
		}
		if kind == 1 || kind < 4 && seen[kind] {
			_ = conn.CloseWithError(0x103, "unexpected stream")
			return
		}
		if kind >= 4 {
			stream.CancelRead(0x100)
			continue
		}
		seen[kind] = true
		go func() {
			if kind == 0 {
				frame, data, err := readH3Frame(reader, s.config.MaxHeaderBytes)
				if err != nil || frame != 4 {
					_ = conn.CloseWithError(0x10a, "missing SETTINGS")
					return
				}
				settings := bytes.NewReader(data)
				ids := map[uint64]bool{}
				var capacity, blocked uint64
				for settings.Len() > 0 {
					id, e := quicvarint.Read(settings)
					value, v := quicvarint.Read(settings)
					if e != nil || v != nil || ids[id] || id >= 2 && id <= 5 {
						_ = conn.CloseWithError(0x109, "invalid SETTINGS")
						return
					}
					ids[id] = true
					switch id {
					case 1:
						capacity = value
					case 7:
						blocked = value
					}
				}
				compression.configureEncoder(capacity, blocked)
			}
			_ = stream.SetReadDeadline(time.Time{})
			if kind == 2 {
				compression.receiveEncoder(reader)
				return
			}
			if kind == 3 {
				compression.receiveDecoder(reader)
				return
			}
			_, _ = io.Copy(io.Discard, reader)
			if conn.Context().Err() == nil {
				_ = conn.CloseWithError(0x104, "critical stream closed")
			}
		}()
	}
}

func (s *Server) serveH3Stream(drain context.Context, conn h3Connection, stream h3Stream, compression *h3QPACK) {
	defer stream.CancelRead(0x100)
	deadline := time.Now().Add(s.config.ReadHeaderTimeout)
	_ = stream.SetReadDeadline(deadline)
	reader := bufio.NewReader(stream)
	kind, data, err := readH3Frame(reader, s.config.MaxHeaderBytes)
	if err != nil || kind != 1 {
		stream.CancelWrite(0x10e)
		return
	}
	ctx, cancel := context.WithDeadline(stream.Context(), deadline)
	fields, required, err := compression.table.Decode(ctx, data, s.config.MaxHeaderBytes)
	cancel()
	if err != nil {
		if errors.Is(err, qpack.ErrDecompression) {
			_ = conn.CloseWithError(0x200, "QPACK decompression failed")
			return
		}
		if required != 0 {
			_ = compression.feedback(qpack.CancelStream(stream.StreamID()), 0)
		}
		stream.CancelWrite(0x10e)
		return
	}
	if required != 0 {
		if err := compression.feedback(qpack.SectionAck(stream.StreamID()), required); err != nil {
			_ = conn.CloseWithError(0x102, "QPACK feedback failed")
			return
		}
	}
	req, err := readBinaryRequest(s.config, func() (string, string, error) {
		if len(fields) == 0 {
			return "", "", io.EOF
		}
		field := fields[0]
		fields = fields[1:]
		return field.Name, field.Value, nil
	})
	if err != nil {
		stream.CancelWrite(0x10e)
		return
	}
	_ = stream.SetReadDeadline(time.Now().Add(s.config.ReadBodyTimeout))
	if err = readH3Body(reader, req, s.config); err != nil {
		stream.CancelWrite(0x10e)
		return
	}
	req.shutdown = drain.Done()
	if code, err := s.respondH3(stream.Context(), conn.RemoteAddr().String(), conn.TLSState(), req, stream, func(fields []qpack.HeaderField) ([]byte, error) { return compression.encode(stream.StreamID(), fields) }); err != nil {
		stream.CancelWrite(code)
		return
	}
	_ = stream.Close()
}

func (s *Server) respondH3(parent context.Context, remote string, state tls.ConnectionState, req *Request, stream h3SendStream, encode func([]qpack.HeaderField) ([]byte, error)) (uint64, error) {
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return 0x102, err
	}
	req.RequestID = hex.EncodeToString(id[:])
	req.RemoteAddr = remote
	req.TLS, req.Secure = &state, true
	ctx, cancel := context.WithTimeout(parent, s.config.HandlerTimeout)
	defer cancel()
	req.ctx = ctx
	response := &Response{h3: stream, h3Encode: encode, header: make(Header), config: s.config, head: req.Method == "HEAD", requestID: req.RequestID}
	result := s.dispatch(&Context{Request: req, Response: response})
	if result.Err == nil && ctx.Err() != nil {
		result.Err = ctx.Err()
	}
	if result.Err != nil {
		s.report(result)
		if response.Committed() {
			return 0x102, result.Err
		}
		response = &Response{h3: stream, h3Encode: encode, header: make(Header), config: s.config, head: req.Method == "HEAD", requestID: req.RequestID}
		response.header.Set("content-type", "application/json; charset=utf-8")
		_ = response.WriteHeader(500)
		_, _ = response.Write([]byte(requestError(500)))
	}
	if err := response.finish(); err != nil {
		return 0x102, err
	}
	return 0, nil
}

func readH3Request(reader *bufio.Reader, cfg Config) (*Request, error) {
	kind, data, err := readH3Frame(reader, cfg.MaxHeaderBytes)
	if err != nil || kind != 1 {
		return nil, ErrInvalidResponse
	}
	decode := qpack.Decode(data)
	return readBinaryRequest(cfg, func() (string, string, error) {
		field, err := decode()
		return field.Name, field.Value, err
	})
}

func readBinaryRequest(cfg Config, decode func() (string, string, error)) (*Request, error) {
	var err error
	req := &Request{Header: make(Header), Trailer: make(Header), length: -1}
	pseudo := map[string]string{}
	regular := false
	size := 0
	for n := 0; ; n++ {
		name, value, err := decode()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		size += len(name) + len(value) + 32
		if n >= cfg.MaxHeaderFields || size > cfg.MaxHeaderBytes || !validValue(value) || name != strings.ToLower(name) {
			return nil, ErrInvalidResponse
		}
		if strings.HasPrefix(name, ":") {
			switch name {
			case ":method", ":scheme", ":path", ":authority":
			default:
				return nil, ErrInvalidResponse
			}
			if _, exists := pseudo[name]; regular || exists || value == "" {
				return nil, ErrInvalidResponse
			}
			pseudo[name] = value
		} else {
			regular = true
			if !validToken(name) || h3ConnectionField(name) || name == "te" && value != "trailers" {
				return nil, ErrInvalidResponse
			}
			req.Header.Add(name, value)
		}
	}
	req.Method, req.RawTarget, req.Host = pseudo[":method"], pseudo[":path"], pseudo[":authority"]
	target := req.RawTarget
	if !validToken(req.Method) || req.Method == "CONNECT" || pseudo[":scheme"] != "https" || !validAuthority(req.Host) || len(target) > cfg.MaxRequestLineBytes || strings.Contains(target, "#") {
		return nil, ErrInvalidResponse
	}
	hosts := req.Header.Values("host")
	if len(hosts) > 1 || len(hosts) == 1 && !strings.EqualFold(hosts[0], req.Host) {
		return nil, ErrInvalidResponse
	}
	if target == "*" && req.Method == "OPTIONS" {
		req.URL = &url.URL{Path: "*"}
	} else {
		if !strings.HasPrefix(target, "/") {
			return nil, ErrInvalidResponse
		}
		req.URL, err = url.ParseRequestURI(target)
		if err != nil {
			return nil, err
		}
	}
	if lengths := req.Header.Values("content-length"); len(lengths) > 0 {
		if len(lengths) != 1 || strings.Trim(lengths[0], "0123456789") != "" {
			return nil, ErrInvalidResponse
		}
		length, err := strconv.ParseUint(lengths[0], 10, 63)
		if err != nil || length > uint64(cfg.MaxBodyBytes) {
			return nil, ErrResponseTooLarge
		}
		req.length = int64(length)
	}
	return req, nil
}

func readH3Body(reader *bufio.Reader, req *Request, cfg Config) error {
	for n := 0; n < cfg.MaxChunks; n++ {
		if _, err := reader.Peek(1); err != nil {
			if err == io.EOF && (req.length < 0 || int64(len(req.Body)) == req.length) {
				return nil
			}
			return ErrInvalidResponse
		}
		kind, data, err := readH3Frame(reader, cfg.MaxBodyBytes-len(req.Body))
		if err != nil {
			return err
		}
		switch kind {
		case 0:
			req.Body = append(req.Body, data...)
			if req.length >= 0 && int64(len(req.Body)) > req.length {
				return ErrInvalidResponse
			}
		case 1, 3, 4, 5, 7, 13:
			return ErrInvalidResponse
		}
	}
	return ErrResponseTooLarge
}

func h3ConnectionField(name string) bool {
	switch name {
	case "connection", "keep-alive", "proxy-connection", "transfer-encoding", "upgrade":
		return true
	}
	return false
}
func readH3Frame(reader *bufio.Reader, limit int) (uint64, []byte, error) {
	kind, err := quicvarint.Read(reader)
	if err != nil {
		return 0, nil, err
	}
	size, err := quicvarint.Read(reader)
	if err != nil {
		return 0, nil, err
	}
	if size > uint64(limit) {
		return 0, nil, ErrResponseTooLarge
	}
	data := make([]byte, int(size))
	_, err = io.ReadFull(reader, data)
	return kind, data, err
}
func writeH3Frame(w io.Writer, kind uint64, data []byte) error {
	header, err := quicvarint.Append(nil, kind)
	if err != nil {
		return err
	}
	header, err = quicvarint.Append(header, uint64(len(data)))
	if err != nil {
		return err
	}
	if _, err := w.Write(header); err != nil {
		return err
	}
	if len(data) == 0 {
		return nil
	}
	_, err = w.Write(data)
	return err
}

func (w *Response) flushH3() (err error) {
	if w.err != nil {
		return w.err
	}
	defer func() { w.err = err }()
	if err = w.deadline(); err != nil {
		return err
	}
	if !w.committed {
		fields := []qpack.HeaderField{{Name: ":status", Value: strconv.Itoa(w.Status())}}
		budget := w.config.MaxResponseHeaderBytes - 64
		for name, values := range w.header {
			if h3ConnectionField(name) {
				continue
			}
			if !validToken(name) || name != strings.ToLower(name) || name == "content-length" || name == "trailer" {
				return ErrInvalidResponse
			}
			for _, value := range values {
				budget -= len(name) + len(value) + 32
				if budget < 0 || !validValue(value) {
					return ErrInvalidResponse
				}
				fields = append(fields, qpack.HeaderField{Name: name, Value: value})
			}
		}
		if w.requestID != "" && w.header.Get("x-request-id") == "" {
			fields = append(fields, qpack.HeaderField{Name: "x-request-id", Value: w.requestID})
		}
		var block []byte
		if w.h3Encode != nil {
			block, err = w.h3Encode(fields)
			if err != nil {
				return err
			}
		} else {
			block = []byte{0, 0}
			for _, field := range fields {
				block = qpack.Append(block, field)
			}
		}
		if len(block) > w.config.MaxResponseHeaderBytes {
			return ErrInvalidResponse
		}
		w.status = w.Status()
		w.started, w.committed = true, true
		if err = writeH3Frame(w.h3, 1, block); err != nil {
			return err
		}
	}
	w.streaming = true
	if w.buffer.Len() > 0 {
		err = writeH3Frame(w.body(), 0, w.buffer.Bytes())
		w.buffer.Reset()
	}
	return err
}

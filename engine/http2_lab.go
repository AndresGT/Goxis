package engine

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"slices"
	"strconv"
	"time"

	"golang.org/x/net/http2/hpack"
)

const (
	h2Settings         = 4
	h2Ping             = 6
	h2GoAway           = 7
	h2Ack              = 1
	h2ProtocolError    = 1
	h2FlowControlError = 3
	h2FrameSizeError   = 6
	h2SettingsTimeout  = 4
)

type h2PeerSettings struct {
	headerTable, maxConcurrent, initialWindow, maxFrame, maxHeaderList uint32
	push                                                               bool
}

func (s *h2PeerSettings) apply(payload []byte) uint32 {
	if len(payload)%6 != 0 {
		return h2FrameSizeError
	}
	next := *s
	for len(payload) > 0 {
		id := binary.BigEndian.Uint16(payload)
		value := binary.BigEndian.Uint32(payload[2:])
		payload = payload[6:]
		switch id {
		case 1:
			next.headerTable = value
		case 2:
			if value > 1 {
				return h2ProtocolError
			}
			next.push = value == 1
		case 3:
			next.maxConcurrent = value
		case 4:
			if value > 0x7fffffff {
				return h2FlowControlError
			}
			next.initialWindow = value
		case 5:
			if value < h2DefaultFrameSize || value > h2MaxFrameSize {
				return h2ProtocolError
			}
			next.maxFrame = value
		case 6:
			next.maxHeaderList = value
		}
	}
	*s = next
	return 0
}

// ServeHTTP2Lab takes ownership of a loopback TCP listener for one TLS
// connection. It negotiates h2 and exercises concurrent buffered HTTP/2 requests.
func (s *Server) ServeHTTP2Lab(ctx context.Context, listener *net.TCPListener, config *tls.Config) error {
	return s.serveHTTP2Lab(ctx, listener, config, nil)
}

// ServeHTTP2LabGraceful drains admitted streams when shutdown is closed.
func (s *Server) ServeHTTP2LabGraceful(ctx context.Context, listener *net.TCPListener, config *tls.Config, shutdown <-chan struct{}) error {
	return s.serveHTTP2Lab(ctx, listener, config, shutdown)
}

func (s *Server) serveHTTP2Lab(ctx context.Context, listener *net.TCPListener, config *tls.Config, shutdown <-chan struct{}) error {
	if listener == nil {
		return errors.New("engine: HTTP/2 lab requires a TCP listener")
	}
	defer listener.Close()
	if config == nil || !listener.Addr().(*net.TCPAddr).IP.IsLoopback() {
		return errors.New("engine: HTTP/2 lab requires loopback and TLS")
	}
	defer registerEndpoint(ActiveEndpoint{Protocol: "HTTP/2", Transport: "TCP/TLS", Address: listener.Addr().String(), Laboratory: true})()
	stopAccept := context.AfterFunc(ctx, func() { _ = listener.Close() })
	defer stopAccept()
	raw, err := listener.AcceptTCP()
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return err
	}
	defer raw.Close()
	_ = listener.Close()
	prepare := func(cfg *tls.Config) *tls.Config {
		out := cfg.Clone()
		out.NextProtos = []string{"h2"}
		out.MinVersion = tls.VersionTLS13
		return out
	}
	cfg := prepare(config)
	if selectConfig := cfg.GetConfigForClient; selectConfig != nil {
		cfg.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			selected, err := selectConfig(hello)
			if err != nil || selected == nil {
				return selected, err
			}
			return prepare(selected), nil
		}
	}
	conn := tls.Server(raw, cfg)
	defer conn.Close()
	handshake, cancel := context.WithTimeout(ctx, s.config.TLSHandshakeTimeout)
	err = conn.HandshakeContext(handshake)
	cancel()
	if err != nil {
		return err
	}
	if conn.ConnectionState().NegotiatedProtocol != "h2" {
		return errors.New("engine: HTTP/2 ALPN required")
	}
	stopped := make(chan struct{})
	stop := context.AfterFunc(ctx, func() { _ = conn.SetReadDeadline(time.Now()); close(stopped) })
	defer func() {
		if !stop() {
			<-stopped
		}
	}()
	return s.runH2(ctx, conn, shutdown)
}

func (s *Server) runH2(ctx context.Context, conn *tls.Conn, shutdown <-chan struct{}) error {
	send := func(frame h2Frame) error {
		if err := conn.SetWriteDeadline(time.Now().Add(s.config.WriteTimeout)); err != nil {
			return err
		}
		return writeH2Frame(conn, frame)
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	streams := make(map[uint32]*h2RequestStream)
	var last, continuation, lastWritten uint32
	limit := min(s.config.MaxConcurrentRequests, 16)
	var processed uint32
	var draining bool
	drainSignal := shutdown
	var cutoff uint32
	fail := func(code uint32) error {
		payload := binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32(nil, processed), code)
		err := send(h2Frame{kind: h2GoAway, payload: payload})
		if code == 0 {
			return err
		}
		return errors.Join(h2ConnectionError(code), err)
	}
	readLimit := time.Now().Add(s.config.ReadHeaderTimeout)
	if err := conn.SetReadDeadline(readLimit); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	preface := make([]byte, len(h2ClientPreface))
	if _, err := io.ReadFull(conn, preface); err != nil {
		return err
	}
	if string(preface) != h2ClientPreface {
		return h2ConnectionError(h2ProtocolError)
	}
	// Advertise the bounded number of concurrent application streams.
	if err := send(h2Frame{kind: h2Settings, payload: binary.BigEndian.AppendUint32([]byte{0, 3}, uint32(limit))}); err != nil {
		return err
	}
	peer := h2PeerSettings{headerTable: 4096, initialWindow: 65535, maxFrame: h2DefaultFrameSize, push: true, maxConcurrent: ^uint32(0), maxHeaderList: ^uint32(0)}
	first, pending := true, true
	connectionWindow := int64(65535)
	receiveConnection := int64(65535)
	decoder := hpack.NewDecoder(4096, nil)
	decoder.SetMaxStringLength(s.config.MaxHeaderBytes)
	type input struct {
		frame h2Frame
		err   error
	}
	outputs := make(chan h2Output)
	type bodyCredit struct {
		id uint32
		n  int
	}
	credits := make(chan bodyCredit)
	credit := func(id uint32, n int64) error {
		if n == 0 {
			return nil
		}
		return send(h2Frame{kind: 8, streamID: id, payload: binary.BigEndian.AppendUint32(nil, uint32(n))})
	}
	workers := make(chan struct{}, limit)
	incoming := make(chan input)
	readNext := make(chan struct{})
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-readNext:
			}
			frame, err := readH2Frame(conn, h2DefaultFrameSize)
			select {
			case incoming <- input{frame, err}:
			case <-ctx.Done():
				return
			}
			if err != nil {
				return
			}
		}
	}()
	remove := func(st *h2RequestStream) error {
		outstanding := 65535 - st.receiveWindow
		receiveConnection += outstanding
		if st.cancel != nil {
			st.cancel()
		}
		delete(streams, st.id)
		return credit(0, outstanding)
	}
	reset := func(st *h2RequestStream, code uint32) error {
		if err := remove(st); err != nil {
			return err
		}
		return send(h2Frame{kind: 3, streamID: st.id, payload: binary.BigEndian.AppendUint32(nil, code)})
	}
	respond := func(st *h2RequestStream) error {
		req := st.request
		req.shutdown = drainSignal
		if st.remoteEnded && req.length >= 0 && req.length != int64(st.bodyBytes) {
			return reset(st, h2ProtocolError)
		}
		select {
		case workers <- struct{}{}:
		default:
			return reset(st, 7)
		}
		// Each connection has its own workers, but handlers share the server limit.
		select {
		case s.slots <- struct{}{}:
		default:
			<-workers
			return reset(st, 7)
		}
		processed = max(processed, st.id)
		handlerCtx, stop := context.WithCancel(ctx)
		st.cancel = stop
		if s.config.HTTP2StreamRequestBody {
			st.body = &h2Body{ready: make(chan struct{}, 1), ended: st.remoteEnded, target: req.Trailer, consume: func(readCtx context.Context, n int) error {
				select {
				case credits <- bodyCredit{st.id, n}:
					return nil
				case <-readCtx.Done():
					return readCtx.Err()
				}
			}}
			req.bodyReader = st.body
		}
		settings := peer
		go func() {
			defer func() { <-s.slots; <-workers }()
			emit := func(writeCtx context.Context, out h2Output) error {
				out.stream = st
				select {
				case outputs <- out:
					return nil
				case <-writeCtx.Done():
					return writeCtx.Err()
				}
			}
			if err := s.h2Respond(handlerCtx, conn, req, &h2ResponseWriter{peer: settings, emit: emit}); err != nil {
				_ = emit(handlerCtx, h2Output{reset: true})
			}
		}()
		return nil
	}
	flush := func() error {
		ids := make([]uint32, 0, len(streams))
		for id, st := range streams {
			if len(st.response) > 0 && st.sendWindow > 0 {
				ids = append(ids, id)
			}
		}
		slices.Sort(ids)
		start, _ := slices.BinarySearch(ids, lastWritten+1)
		for len(ids) > 0 && connectionWindow > 0 {
			if start >= len(ids) {
				start = 0
			}
			id := ids[start]
			st := streams[id]
			n := min(int(connectionWindow), int(st.sendWindow), h2DefaultFrameSize, len(st.response))
			if err := send(h2Frame{kind: h2Data, streamID: id, payload: st.response[:n]}); err != nil {
				return err
			}
			st.response = st.response[n:]
			connectionWindow -= int64(n)
			st.sendWindow -= int64(n)
			lastWritten = id
			switch {
			case len(st.response) == 0:
				close(st.written)
				st.written = nil
				ids = slices.Delete(ids, start, start+1)
			case st.sendWindow == 0:
				ids = slices.Delete(ids, start, start+1)
			default:
				start++
			}
		}
		return nil
	}
	beginDrain := func() error {
		draining = true
		shutdown = nil
		cutoff = last
		payload := binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32(nil, cutoff), 0)
		return send(h2Frame{kind: h2GoAway, payload: payload})
	}
	reading := false
	idle := time.Now().Add(s.config.IdleTimeout)
	for {
		select {
		case <-shutdown:
			if err := beginDrain(); err != nil {
				return err
			}
		default:
		}
		if draining && len(streams) == 0 {
			return nil
		}
		// A connection with active streams is not idle. Their handler timeout and
		// read deadlines bound it instead, and idle time restarts after the last.
		deadline := idle
		if len(streams) > 0 {
			idle = time.Now().Add(s.config.IdleTimeout)
			deadline = time.Time{}
		}
		limitRead := func(t time.Time) {
			if deadline.IsZero() || t.Before(deadline) {
				deadline = t
			}
		}
		for _, st := range streams {
			if !st.remoteEnded {
				limitRead(st.readDeadline)
			}
		}
		if pending {
			limitRead(readLimit)
		}
		if err := conn.SetReadDeadline(deadline); err != nil {
			return err
		}
		if !reading {
			select {
			case readNext <- struct{}{}:
				reading = true
			case <-ctx.Done():
				return fail(0)
			}
		}
		if ctx.Err() != nil {
			return fail(0)
		}
		var frame h2Frame
		select {
		case <-ctx.Done():
			return fail(0)
		case consumed := <-credits:
			if st := streams[consumed.id]; st != nil {
				n := int64(consumed.n)
				st.receiveWindow += n
				receiveConnection += n
				if err := credit(0, n); err != nil {
					return err
				}
				if !st.remoteEnded {
					if err := credit(st.id, n); err != nil {
						return err
					}
				}
			}
			continue
		case <-shutdown:
			if err := beginDrain(); err != nil {
				return err
			}
			continue
		case out := <-outputs:
			st := out.stream
			if streams[st.id] != st {
				continue
			}
			switch {
			case out.reset:
				if err := reset(st, 2); err != nil {
					return err
				}
			case out.headers != nil:
				if err := sendH2Headers(send, st.id, out.headers, out.end); err != nil {
					return err
				}
				if out.end {
					if st.remoteEnded {
						if err := remove(st); err != nil {
							return err
						}
					} else if err := reset(st, 0); err != nil {
						return err
					}
				}
			case out.end:
				if err := send(h2Frame{kind: h2Data, flags: h2EndStream, streamID: st.id}); err != nil {
					return err
				}
				if st.remoteEnded {
					if err := remove(st); err != nil {
						return err
					}
				} else if err := reset(st, 0); err != nil {
					return err
				}
			default:
				st.response, st.written = out.data, out.written
				if err := flush(); err != nil {
					return err
				}
			}
			continue
		case received := <-incoming:
			reading = false
			if err := received.err; err != nil {
				if ctx.Err() != nil {
					return fail(0)
				}
				if errors.Is(err, errH2FrameSize) {
					return fail(h2FrameSizeError)
				}
				var timeout net.Error
				if pending && errors.As(err, &timeout) && timeout.Timeout() && !time.Now().Before(readLimit) {
					return fail(h2SettingsTimeout)
				}
				if errors.Is(err, io.EOF) && !first {
					return nil
				}
				return err
			}
			frame = received.frame
			idle = time.Now().Add(s.config.IdleTimeout)
		}
		select {
		case <-shutdown:
			if err := beginDrain(); err != nil {
				return err
			}
		default:
		}
		stream := streams[frame.streamID]
		if first && (frame.kind != h2Settings || frame.flags&h2Ack != 0) {
			return fail(h2ProtocolError)
		}
		first = false
		if continuation != 0 && (frame.kind != h2Continuation || frame.streamID != continuation) {
			return fail(h2ProtocolError)
		}
		switch frame.kind {
		case h2Settings:
			if frame.streamID != 0 {
				return fail(h2ProtocolError)
			}
			if frame.flags&h2Ack != 0 {
				if len(frame.payload) != 0 {
					return fail(h2FrameSizeError)
				}
				pending = false
				continue
			}
			oldWindow := peer.initialWindow
			if code := peer.apply(frame.payload); code != 0 {
				return fail(code)
			}
			for _, st := range streams {
				st.sendWindow += int64(peer.initialWindow) - int64(oldWindow)
				if st.sendWindow > 0x7fffffff {
					if err := reset(st, h2FlowControlError); err != nil {
						return err
					}
				}
			}
			if err := send(h2Frame{kind: h2Settings, flags: h2Ack}); err != nil {
				return err
			}
		case h2Ping:
			if frame.streamID != 0 {
				return fail(h2ProtocolError)
			}
			if len(frame.payload) != 8 {
				return fail(h2FrameSizeError)
			}
			if frame.flags&h2Ack == 0 {
				frame.flags = h2Ack
				if err := send(frame); err != nil {
					return err
				}
			}
		case h2GoAway:
			if frame.streamID != 0 {
				return fail(h2ProtocolError)
			}
			if len(frame.payload) < 8 {
				return fail(h2FrameSizeError)
			}
			return nil
		case h2Headers, h2Continuation:
			if frame.kind == h2Headers && stream == nil {
				if frame.streamID <= last || frame.streamID&1 == 0 {
					return fail(h2ProtocolError)
				}
				last = frame.streamID
				// A refused header block still has to update the shared HPACK table.
				stream = &h2RequestStream{id: last, receiveWindow: 65535, sendWindow: int64(peer.initialWindow),
					readDeadline: time.Now().Add(s.config.ReadHeaderTimeout), refused: draining && last > cutoff || len(streams) >= limit}
				streams[last] = stream
			} else if frame.kind == h2Continuation && continuation == 0 {
				return fail(h2ProtocolError)
			}
			trailing := stream.request != nil
			if code := stream.headers(frame, s.config, decoder); code != 0 {
				if code == h2CompressionError {
					return fail(code)
				}
				continuation = 0
				if err := reset(stream, code); err != nil {
					return err
				}
				continue
			}
			if stream.continuing {
				continuation = stream.id
				continue
			}
			continuation = 0
			if stream.refused {
				if err := reset(stream, 7); err != nil {
					return err
				}
				continue
			}
			if trailing {
				if length := stream.request.length; length >= 0 && length != int64(stream.bodyBytes) {
					if err := reset(stream, h2ProtocolError); err != nil {
						return err
					}
					continue
				}
				if stream.body != nil {
					stream.body.append(nil, true, stream.trailers)
					continue
				}
				stream.request.Trailer = stream.trailers
			}
			stream.readDeadline = time.Now().Add(s.config.ReadBodyTimeout)
			if stream.remoteEnded || s.config.HTTP2StreamRequestBody {
				if err := respond(stream); err != nil {
					return err
				}
			}
		case h2Data:
			if frame.streamID == 0 || frame.streamID > last || frame.streamID&1 == 0 {
				return fail(h2ProtocolError)
			}
			size := int64(len(frame.payload))
			if size > receiveConnection {
				return fail(h2FlowControlError)
			}
			if stream == nil || stream.remoteEnded {
				if err := credit(0, size); err != nil {
					return err
				}
				continue
			}
			data, ok := h2Payload(frame)
			if !ok {
				return fail(h2ProtocolError)
			}
			if size > stream.receiveWindow {
				if err := credit(0, size); err != nil {
					return err
				}
				if err := reset(stream, h2FlowControlError); err != nil {
					return err
				}
				continue
			}
			stream.receiveWindow -= size
			receiveConnection -= size
			if len(data) > s.config.MaxBodyBytes-stream.bodyBytes {
				if err := reset(stream, 11); err != nil {
					return err
				}
				continue
			}
			stream.bodyBytes += len(data)
			end := frame.flags&h2EndStream != 0
			if length := stream.request.length; length >= 0 && (int64(stream.bodyBytes) > length || end && int64(stream.bodyBytes) != length) {
				if err := reset(stream, h2ProtocolError); err != nil {
					return err
				}
				continue
			}
			stream.remoteEnded = end
			released := size
			if stream.body != nil {
				stream.body.append(data, end, nil)
				released -= int64(len(data))
			} else {
				stream.request.Body = append(stream.request.Body, data...)
			}
			stream.receiveWindow += released
			receiveConnection += released
			if err := credit(0, released); err != nil {
				return err
			}
			if !end {
				if err := credit(stream.id, released); err != nil {
					return err
				}
			}
			if end && stream.body == nil {
				if err := respond(stream); err != nil {
					return err
				}
			}
		case 8:
			if len(frame.payload) != 4 {
				return fail(h2FrameSizeError)
			}
			window := &connectionWindow
			if frame.streamID != 0 {
				if frame.streamID > last || frame.streamID&1 == 0 {
					return fail(h2ProtocolError)
				}
				if stream == nil {
					continue
				}
				window = &stream.sendWindow
			}
			increment := int64(binary.BigEndian.Uint32(frame.payload) & 0x7fffffff)
			var code uint32
			if increment == 0 {
				code = h2ProtocolError
			} else if increment > 0x7fffffff-*window {
				code = h2FlowControlError
			}
			if code != 0 {
				if stream == nil {
					return fail(code)
				}
				if err := reset(stream, code); err != nil {
					return err
				}
				continue
			}
			*window += increment
		case 3:
			if frame.streamID == 0 || frame.streamID > last || frame.streamID&1 == 0 {
				return fail(h2ProtocolError)
			}
			if len(frame.payload) != 4 {
				return fail(h2FrameSizeError)
			}
			if stream != nil {
				if err := remove(stream); err != nil {
					return err
				}
			}
		case 2:
			if frame.streamID == 0 {
				return fail(h2ProtocolError)
			}
			if len(frame.payload) != 5 {
				return fail(h2FrameSizeError)
			}
		case 5:
			return fail(h2ProtocolError)
		}
		if err := flush(); err != nil {
			return err
		}
	}
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

type h2ConnectionError uint32

func (e h2ConnectionError) Error() string {
	return "engine: HTTP/2 connection error " + strconv.FormatUint(uint64(e), 10)
}

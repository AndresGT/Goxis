package engine

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/http2/hpack"
)

const (
	h2Data             = 0
	h2Headers          = 1
	h2Continuation     = 9
	h2EndStream        = 1
	h2EndHeaders       = 4
	h2Padded           = 8
	h2Priority         = 32
	h2CompressionError = 9
)

type h2RequestStream struct {
	refused                      bool
	trailers                     Header
	body                         *h2Body
	bodyBytes                    int
	cancel                       context.CancelFunc
	readDeadline                 time.Time
	id                           uint32
	block                        []byte
	continuing, endHeadersStream bool
	request                      *Request
	receiveWindow, sendWindow    int64
	remoteEnded                  bool
	response                     []byte
	written                      chan struct{}
}

func h2Payload(frame h2Frame) ([]byte, bool) {
	data := frame.payload
	if frame.flags&h2Padded != 0 {
		if len(data) == 0 || int(data[0]) >= len(data) {
			return nil, false
		}
		data = data[1 : len(data)-int(data[0])]
	}
	if frame.kind == h2Headers && frame.flags&h2Priority != 0 {
		if len(data) < 5 {
			return nil, false
		}
		data = data[5:]
	}
	return data, true
}

func (st *h2RequestStream) headers(frame h2Frame, cfg Config, decoder *hpack.Decoder) uint32 {
	data := frame.payload
	if frame.kind == h2Headers {
		var ok bool
		data, ok = h2Payload(frame)
		if !ok {
			return h2ProtocolError
		}
		st.endHeadersStream = frame.flags&h2EndStream != 0
	}
	if len(data) > cfg.MaxHeaderBytes-len(st.block) {
		return h2CompressionError
	}
	st.block = append(st.block, data...)
	st.continuing = frame.flags&h2EndHeaders == 0
	if st.continuing {
		return 0
	}
	fields, err := decoder.DecodeFull(st.block)
	st.block = nil
	if err != nil {
		return h2CompressionError
	}
	if st.request != nil {
		if !st.endHeadersStream || st.remoteEnded {
			return h2ProtocolError
		}
		st.trailers = make(Header)
		budget := cfg.MaxHeaderBytes
		for i, f := range fields {
			budget -= len(f.Name) + len(f.Value) + 32
			if i >= cfg.MaxHeaderFields || budget < 0 || !validH2Trailer(f.Name, f.Value) {
				return h2ProtocolError
			}
			st.trailers.Add(f.Name, f.Value)
		}
		st.remoteEnded = true
		return 0
	}
	index := 0
	st.request, err = readBinaryRequest(cfg, func() (string, string, error) {
		if index == len(fields) {
			return "", "", io.EOF
		}
		field := fields[index]
		index++
		return field.Name, field.Value, nil
	})
	if err != nil {
		return h2ProtocolError
	}
	st.remoteEnded = st.endHeadersStream
	return 0
}

type h2Output struct {
	stream        *h2RequestStream
	headers, data []byte
	end, reset    bool
	written       chan struct{}
}

type h2ResponseWriter struct {
	ctx  context.Context
	peer h2PeerSettings
	emit func(context.Context, h2Output) error
}

func (w *h2ResponseWriter) write(data []byte) (int, error) {
	total := 0
	for len(data) > 0 {
		n := min(len(data), h2DefaultFrameSize)
		written := make(chan struct{})
		if err := w.emit(w.ctx, h2Output{data: bytes.Clone(data[:n]), written: written}); err != nil {
			return total, err
		}
		select {
		case <-written:
			total += n
			data = data[n:]
		case <-w.ctx.Done():
			return total, w.ctx.Err()
		}
	}
	return total, nil
}

func (w *h2ResponseWriter) flush(response *Response, end bool) (err error) {
	if response.err != nil {
		return response.err
	}
	if response.finished {
		return ErrResponseStarted
	}
	defer func() { response.err = err }()
	if !response.committed {
		headers, err := encodeH2Headers(response, w.peer)
		if err != nil {
			return err
		}
		headerEnd := end && response.buffer.Len() == 0 && len(response.trailer) == 0
		if err = w.emit(w.ctx, h2Output{headers: headers, end: headerEnd}); err != nil {
			return err
		}
		response.started, response.committed, response.streaming = true, true, true
		if headerEnd {
			response.finished = true
			return nil
		}
	}
	if _, err = w.write(response.buffer.Bytes()); err != nil {
		return err
	}
	response.buffer.Reset()
	if end {
		var trailers []byte
		if len(response.trailer) > 0 {
			trailers, err = encodeH2Trailers(response, w.peer)
			if err != nil {
				return err
			}
		}
		if err = w.emit(w.ctx, h2Output{headers: trailers, end: true}); err != nil {
			return err
		}
		response.finished = true
	}
	return nil
}

func (s *Server) h2Respond(ctx context.Context, conn *tls.Conn, req *Request, writer *h2ResponseWriter) error {
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return err
	}
	req.RequestID = hex.EncodeToString(id[:])
	req.RemoteAddr = conn.RemoteAddr().String()
	state := conn.ConnectionState()
	req.TLS, req.Secure = &state, true
	handlerCtx, cancel := context.WithTimeout(ctx, s.config.HandlerTimeout)
	defer cancel()
	req.ctx = handlerCtx
	if b, ok := req.bodyReader.(*h2Body); ok {
		b.ctx = handlerCtx
	}
	writer.ctx = handlerCtx
	w := &Response{header: make(Header), config: s.config, head: req.Method == "HEAD", h2: writer, requestID: req.RequestID}
	if s.config.HTTP3Port != 0 {
		w.header.Set("alt-svc", fmt.Sprintf(`h3=":%d"; ma=300`, s.config.HTTP3Port))
	}
	event := s.dispatch(&Context{Request: req, Response: w})
	if event.Err == nil {
		event.Err = handlerCtx.Err()
	}
	if event.Err != nil {
		s.report(event)
		if w.Committed() {
			return event.Err
		}
		writer.ctx = ctx
		w = &Response{header: make(Header), config: s.config, head: req.Method == "HEAD", h2: writer, requestID: req.RequestID}
		w.header.Set("content-type", "application/json; charset=utf-8")
		_ = w.WriteHeader(500)
		_, _ = w.Write([]byte(requestError(500)))
	}
	return writer.flush(w, true)
}

func encodeH2Headers(w *Response, peer h2PeerSettings) ([]byte, error) {
	var block bytes.Buffer
	encoder := hpack.NewEncoder(&block)
	encoder.SetMaxDynamicTableSize(0)
	if w.header.Get("x-request-id") == "" {
		w.header.Set("x-request-id", w.requestID)
	}
	budget := min(w.config.MaxResponseHeaderBytes, int(min(peer.maxHeaderList, uint32(0x7fffffff))))
	write := func(name, value string) error {
		budget -= len(name) + len(value) + 32
		if budget < 0 || !validValue(value) {
			return ErrInvalidResponse
		}
		return encoder.WriteField(hpack.HeaderField{Name: name, Value: value, Sensitive: name == "set-cookie" || name == "authorization"})
	}
	if err := write(":status", strconv.Itoa(w.Status())); err != nil {
		return nil, err
	}
	for name, values := range w.header {
		if h3ConnectionField(name) || name == "content-length" || name == "trailer" {
			continue
		}
		if !validToken(name) || name != strings.ToLower(name) {
			return nil, ErrInvalidResponse
		}
		for _, value := range values {
			if err := write(name, value); err != nil {
				return nil, err
			}
		}
	}
	return block.Bytes(), nil
}

func sendH2Headers(send func(h2Frame) error, id uint32, block []byte, end bool) error {
	kind, flags := byte(h2Headers), byte(0)
	if end {
		flags = h2EndStream
	}
	for {
		n := min(len(block), h2DefaultFrameSize)
		if n == len(block) {
			flags |= h2EndHeaders
		}
		if err := send(h2Frame{kind: kind, flags: flags, streamID: id, payload: block[:n]}); err != nil {
			return err
		}
		if n == len(block) {
			return nil
		}
		block = block[n:]
		kind, flags = h2Continuation, 0
	}
}

func validH2Trailer(name, value string) bool {
	return validToken(name) && name == strings.ToLower(name) && !forbiddenTrailer(name) && !h3ConnectionField(name) && validValue(value)
}

func encodeH2Trailers(w *Response, peer h2PeerSettings) ([]byte, error) {
	var block bytes.Buffer
	encoder := hpack.NewEncoder(&block)
	encoder.SetMaxDynamicTableSize(0)
	budget := min(w.config.MaxResponseHeaderBytes, int(min(peer.maxHeaderList, uint32(0x7fffffff))))
	for name, values := range w.trailer {
		for _, value := range values {
			budget -= len(name) + len(value) + 32
			if budget < 0 || !validH2Trailer(name, value) {
				return nil, ErrInvalidResponse
			}
			if err := encoder.WriteField(hpack.HeaderField{Name: name, Value: value, Sensitive: true}); err != nil {
				return nil, err
			}
		}
	}
	return block.Bytes(), nil
}

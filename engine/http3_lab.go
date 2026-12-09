package engine

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"time"

	"github.com/AndresGT/Goxis/internal/quiclab"
	"github.com/AndresGT/Goxis/internal/quicvarint"
)

const labServerControlID = 3

// ServeHTTP3Lab serves experimental HTTP/3 sessions over a loopback
// UDP socket. The caller owns the socket. Close shutdown to send GOAWAY and
// drain admitted requests. The context and laboratory time limit bound the session.
func (s *Server) ServeHTTP3Lab(ctx context.Context, socket *net.UDPConn, config *tls.Config, shutdown <-chan struct{}) error {
	if config == nil {
		return errors.New("engine: laboratory HTTP/3 requires TLS configuration")
	}
	if socket == nil || !socket.LocalAddr().(*net.UDPAddr).IP.IsLoopback() {
		return errors.New("engine: HTTP/3 lab requires a loopback UDP socket")
	}
	defer registerEndpoint(ActiveEndpoint{Protocol: "HTTP/3", Transport: "UDP/QUIC propio", Address: socket.LocalAddr().String(), Laboratory: true})()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	return quiclab.ServeUDPStreams(ctx, socket, config, shutdown, min(s.config.MaxConnections, 16), func(sessionCtx context.Context, h *quiclab.Handshake) quiclab.StreamExchange {
		return s.labExchange(sessionCtx, h, shutdown)
	}, func(err error) { s.report(ErrorEvent{Err: err}) })
}

func (s *Server) labExchange(ctx context.Context, h *quiclab.Handshake, shutdown <-chan struct{}) quiclab.StreamExchange {
	control := labControl{output: labSettings(s.config.MaxHeaderBytes)}
	limit := min(s.config.MaxConcurrentRequests, 16)
	results := make(chan labRequestResult, limit)
	active := 0
	var controlReset bool
	var accepted uint64
	var draining bool
	beginDrain := func() {
		if draining {
			return
		}
		select {
		case <-shutdown:
			draining = true
			payload, _ := quicvarint.Append(nil, min(accepted, quicvarint.Max-3))
			var frame bytes.Buffer
			_ = writeH3Frame(&frame, 7, payload)
			control.output = append(control.output, frame.Bytes()...)
		default:
		}
	}
	poll := func() ([]quiclab.StreamMessage, bool, error) {
		if controlReset {
			return nil, false, errors.New("engine: HTTP/3 critical stream reset")
		}
		beginDrain()
		var replies []quiclab.StreamMessage
		for active > 0 {
			select {
			case result := <-results:
				active--
				message := result.message
				if result.err != nil {
					message.ResetCode = &result.code
				}
				replies = append(replies, message)
			default:
				return replies, false, nil
			}
		}
		return replies, draining, nil
	}
	return quiclab.StreamExchange{
		Produce:           map[uint64]func(int) ([]byte, bool, error){labServerControlID: control.produce},
		ReadIncrementally: func(id uint64) bool { return id&2 != 0 },
		Consume:           control.consume,
		Poll:              poll,
		Reset: func(id, code uint64) {
			if id&2 != 0 {
				controlReset = true
			}
		},
		Receive: func(message quiclab.StreamMessage) ([]quiclab.StreamMessage, error) {
			if message.ID&3 != 0 || !control.settings {
				return nil, errors.New("engine: expected SETTINGS and a client HTTP/3 request stream")
			}
			beginDrain()
			if draining || active >= limit {
				code := uint64(0x10b)
				return []quiclab.StreamMessage{{ID: message.ID, ResetCode: &code}}, nil
			}
			accepted = max(accepted, message.ID+4)
			active++
			remote, state := h.Peer().String(), h.TLSState()
			go func() { results <- s.labRequest(ctx, remote, state, message) }()
			return nil, nil
		},
	}
}

type labRequestResult struct {
	message quiclab.StreamMessage
	err     error
	code    uint64
}

func (s *Server) labRequest(ctx context.Context, remote string, state tls.ConnectionState, message quiclab.StreamMessage) labRequestResult {
	reader := bufio.NewReader(bytes.NewReader(message.Data))
	req, err := readH3Request(reader, s.config)
	if err == nil {
		err = readH3Body(reader, req, s.config)
	}
	if err != nil {
		return labRequestResult{message: quiclab.StreamMessage{ID: message.ID}, err: err, code: 0x10e}
	}
	output := &labH3Response{}
	if code, err := s.respondH3(ctx, remote, state, req, output, nil); err != nil {
		return labRequestResult{message: quiclab.StreamMessage{ID: message.ID}, err: err, code: code}
	}
	return labRequestResult{message: quiclab.StreamMessage{ID: message.ID, Data: output.Bytes()}}
}

type labControl struct {
	output           []byte
	id               uint64
	opened, settings bool
	auxiliary        map[uint64]uint64
	goaway           *uint64
}

func labSettings(limit int) []byte {
	settings, _ := quicvarint.Append([]byte{6}, uint64(limit))
	var frame bytes.Buffer
	frame.WriteByte(0) // Control stream type.
	_ = writeH3Frame(&frame, 4, settings)
	return frame.Bytes()
}

func (c *labControl) produce(maxBytes int) ([]byte, bool, error) {
	n := min(maxBytes, len(c.output))
	data := c.output[:n]
	c.output = c.output[n:]
	return data, false, nil // Control streams remain open through connection shutdown.
}

func (c *labControl) consume(id uint64, data []byte, fin bool) (int, error) {
	if fin {
		return 0, errors.New("engine: HTTP/3 critical stream closed")
	}
	source := bytes.NewReader(data)
	reader := bufio.NewReader(source)
	used := 0
	if kind := c.auxiliary[id]; kind != 0 {
		if len(data) != 0 {
			return 0, errors.New("engine: dynamic QPACK outside laboratory profile")
		}
		return 0, nil
	}
	if !c.opened || id != c.id {
		kind, err := quicvarint.Read(reader)
		if err != nil {
			return 0, nil
		}
		if kind == 2 || kind == 3 {
			for _, existing := range c.auxiliary {
				if existing == kind {
					return 0, errors.New("engine: duplicate QPACK stream")
				}
			}
			if c.auxiliary == nil {
				c.auxiliary = make(map[uint64]uint64)
			}
			c.auxiliary[id] = kind
			size := 1 << int(data[0]>>6)
			if len(data) != size {
				return 0, errors.New("engine: dynamic QPACK outside laboratory profile")
			}
			return size, nil
		}
		if kind != 0 || c.opened {
			return 0, errors.New("engine: unsupported or duplicate HTTP/3 unidirectional stream")
		}
		c.opened, c.id = true, id
		used = 1 << int(data[0]>>6)
	}
	for used < len(data) {
		kind, payload, err := readH3Frame(reader, 1024)
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			return used, nil
		}
		if err != nil {
			return 0, err
		}
		if !c.settings && kind != 4 || c.settings && kind == 4 {
			return 0, errors.New("engine: invalid SETTINGS sequence")
		}
		switch kind {
		case 4:
			values := bytes.NewReader(payload)
			seen := map[uint64]bool{}
			for values.Len() > 0 {
				key, e := quicvarint.Read(values)
				_, v := quicvarint.Read(values)
				if e != nil || v != nil || seen[key] || key >= 2 && key <= 5 {
					return 0, errors.New("engine: invalid SETTINGS parameters")
				}
				seen[key] = true
			}
			c.settings = true
		case 7:
			values := bytes.NewReader(payload)
			cutoff, err := quicvarint.Read(values)
			if err != nil || values.Len() != 0 || id&1 == 1 && cutoff&3 != 0 || c.goaway != nil && cutoff > *c.goaway {
				return 0, errors.New("engine: invalid GOAWAY")
			}
			c.goaway = &cutoff
		case 0, 1, 5:
			return 0, errors.New("engine: unexpected HTTP/3 control frame")
		}
		used = len(data) - reader.Buffered() - source.Len()
	}
	return used, nil
}

type labH3Response struct{ bytes.Buffer }

func (r *labH3Response) SetWriteDeadline(time.Time) error { return nil }

func (r *labH3Response) Write(data []byte) (int, error) {
	if len(data) > 64<<10-r.Len() {
		return 0, ErrResponseTooLarge
	}
	return r.Buffer.Write(data)
}

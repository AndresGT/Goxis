package quiclab

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/netip"
	"sync"
	"time"
)

// ServeConnections exposes the experimental QUIC listener through live streams.
// Admission stops on shutdown while established connections can still drain.
func ServeConnections(ctx context.Context, socket *net.UDPConn, config *tls.Config,
	shutdown <-chan struct{}, limit int, idle time.Duration, accept chan<- *Connection) error {
	if idle <= 0 || accept == nil {
		return errors.New("quiclab: live listener requires an idle timeout and accept channel")
	}
	return serveUDPStreams(ctx, socket, config, shutdown, limit, func(ctx context.Context, _ *Handshake) StreamExchange {
		ctx, cancel := context.WithCancel(ctx)
		c := &Connection{ctx: ctx, cancel: cancel, accept: accept, streams: make(map[uint64]*Stream),
			bidi: make(chan *Stream, streamCount), uni: make(chan *Stream, streamCount), changed: make(chan struct{}), wake: make(chan struct{}, 1)}
		return StreamExchange{live: c, Consume: c.consume, Reset: c.peerReset}
	}, nil, idle)
}

type Connection struct {
	ctx    context.Context
	cancel context.CancelFunc
	accept chan<- *Connection
	peer   netip.AddrPort
	state  tls.ConnectionState

	mu                 sync.Mutex
	streams            map[uint64]*Stream
	bidi, uni          chan *Stream
	nextUni, uniCredit uint64
	changed            chan struct{}
	wake               chan struct{}
	blocked, closing   bool
	code               uint64
	reason             string
}

func (c *Connection) ready(peer netip.AddrPort, state tls.ConnectionState) {
	c.peer, c.state = peer, state
	select {
	case c.accept <- c:
	case <-c.ctx.Done():
	default:
		c.requestClose(0x107, "connection limit")
	}
}

func (c *Connection) Context() context.Context      { return c.ctx }
func (c *Connection) RemoteAddr() net.Addr          { return net.UDPAddrFromAddrPort(c.peer) }
func (c *Connection) TLSState() tls.ConnectionState { return c.state }

func (c *Connection) CloseWithError(code uint64, reason string) error {
	c.requestClose(code, reason)
	<-c.ctx.Done()
	return nil
}

func (c *Connection) requestClose(code uint64, reason string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.closing {
		c.code, c.reason, c.closing = code, reason[:min(len(reason), 256)], true
		wakeSession(c.wake)
	}
}

func (c *Connection) closeRequest() (uint64, string, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.code, c.reason, c.closing
}

func (c *Connection) setBackpressure(blocked bool) { c.blocked = blocked }

func (c *Connection) AcceptStream(ctx context.Context, uni bool) (*Stream, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	queue := c.bidi
	if uni {
		queue = c.uni
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-c.ctx.Done():
		return nil, c.ctx.Err()
	case s := <-queue:
		return s, nil
	}
}

func (c *Connection) OpenUniStream(ctx context.Context) (*Stream, error) {
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		c.mu.Lock()
		if c.ctx.Err() != nil {
			c.mu.Unlock()
			return nil, c.ctx.Err()
		}
		if c.nextUni < c.uniCredit {
			id := c.nextUni*4 + 3
			c.nextUni++
			s := c.newStream(id)
			c.mu.Unlock()
			return s, nil
		}
		changed := c.changed
		c.mu.Unlock()
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-c.ctx.Done():
			return nil, c.ctx.Err()
		case <-changed:
		}
	}
}

func (c *Connection) newStream(id uint64) *Stream {
	ctx, cancel := context.WithCancel(c.ctx)
	s := &Stream{id: id, ctx: ctx, cancel: cancel, wake: c.wake, changed: make(chan struct{})}
	c.streams[id] = s
	return s
}

func (c *Connection) incoming(id uint64) *Stream {
	c.mu.Lock()
	defer c.mu.Unlock()
	if s := c.streams[id]; s != nil {
		return s
	}
	s := c.newStream(id)
	queue := c.bidi
	if id&2 != 0 {
		queue = c.uni
	}
	select {
	case queue <- s:
	default:
		// A peer can reset streams before the application accepts them.
		c.code, c.reason, c.closing = 0x107, "stream accept queue full", true
	}
	return s
}

func (c *Connection) consume(id uint64, data []byte, fin bool) (int, error) {
	s := c.incoming(id)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.readErr != nil {
		return 0, nil
	}
	// The same prefix is offered repeatedly until Read consumes it.
	n := min(len(data), s.readConsumed)
	s.readConsumed -= n
	if len(data) > n {
		s.readData = data[n:]
	}
	if len(data) > n || fin && !s.fin {
		s.fin = fin
		s.notify()
	}
	return n, nil
}

func (c *Connection) peerReset(id, code uint64) {
	s := c.incoming(id)
	s.cancelRead(code, false)
}

func (c *Connection) peerStop(id, code uint64) {
	if id&1 == 0 { // Opened by the client, possibly by this very frame.
		c.incoming(id).cancelWrite(code, false)
		return
	}
	c.mu.Lock()
	s := c.streams[id]
	c.mu.Unlock()
	if s != nil {
		s.cancelWrite(code, false)
	}
}

func (c *Connection) poll(session *streamSession) [][]byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	credit := session.peer.uniCount
	if credit != c.uniCredit {
		c.uniCredit = credit
		close(c.changed)
		c.changed = make(chan struct{})
	}
	var frames [][]byte
	for id, s := range c.streams {
		s.mu.Lock()
		if s.stop != nil {
			if d := session.incoming[id]; d != nil && !d.delivered {
				d.stopped = true
				frames = append(frames, intsFrame(5, id, *s.stop))
			}
			s.stop = nil
		}
		if s.reset != nil {
			session.writesDelete(id)
			if !session.resetSent[id] && (session.opened[id] || session.incoming[id] != nil) {
				session.resetSent[id] = true
				frames = append(frames, intsFrame(4, id, *s.reset, session.sendFinal[id]))
			}
			s.reset = nil
		}
		if !session.sent[id] && !session.resetSent[id] && s.writeErr == nil && id&3 != 2 {
			session.sent[id] = true
			session.writes = append(session.writes, &streamWrite{message: StreamMessage{ID: id}, produce: func(room int) ([]byte, bool, error) {
				if c.blocked {
					return nil, false, nil
				}
				return s.produce(room)
			}})
		}
		s.mu.Unlock()
	}
	return frames
}

func (c *Connection) forget(id uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if s := c.streams[id]; s != nil {
		// The connection context keeps every child until it is canceled.
		s.cancel()
		delete(c.streams, id)
	}
}

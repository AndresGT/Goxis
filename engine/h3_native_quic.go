package engine

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"sync"

	"github.com/AndresGT/Goxis/internal/quiclab"
)

type nativeQUICListener struct {
	accepted chan *quiclab.Connection
	shutdown chan struct{}
	done     chan struct{}
	once     sync.Once
	err      error
}

func listenNativeQUIC(socket net.PacketConn, tlsConfig *tls.Config, cfg Config) (h3Listener, func(), error) {
	udp, ok := socket.(*net.UDPConn)
	if !ok {
		return nil, nil, errors.New("engine: native QUIC requires a UDP socket")
	}
	ctx, cancel := context.WithCancel(context.Background())
	l := &nativeQUICListener{accepted: make(chan *quiclab.Connection, cfg.MaxConnections),
		shutdown: make(chan struct{}), done: make(chan struct{})}
	go func() {
		defer close(l.done)
		l.err = quiclab.ServeConnections(ctx, udp, tlsConfig, l.shutdown, cfg.MaxConnections, cfg.IdleTimeout, l.accepted)
	}()
	return l, func() { cancel(); <-l.done }, nil
}

func (l *nativeQUICListener) Close() error {
	l.once.Do(func() { close(l.shutdown) })
	return nil
}

func (l *nativeQUICListener) Accept(ctx context.Context) (h3Connection, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-l.shutdown:
		return nil, net.ErrClosed
	case <-l.done:
		if l.err != nil {
			return nil, l.err
		}
		return nil, net.ErrClosed
	case conn := <-l.accepted:
		return nativeQUICConnection{conn}, nil
	}
}

type nativeQUICConnection struct{ *quiclab.Connection }

func (c nativeQUICConnection) OpenUniStreamSync(ctx context.Context) (h3SendStream, error) {
	return c.OpenUniStream(ctx)
}

func (c nativeQUICConnection) AcceptStream(ctx context.Context) (h3Stream, error) {
	return c.Connection.AcceptStream(ctx, false)
}

func (c nativeQUICConnection) AcceptUniStream(ctx context.Context) (h3ReceiveStream, error) {
	return c.Connection.AcceptStream(ctx, true)
}

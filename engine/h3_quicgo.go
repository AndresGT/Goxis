package engine

import (
	"context"
	"crypto/tls"
	"net"

	"github.com/quic-go/quic-go"
)

// The transport outlives the listener while established connections drain.
// Closing the transport leaves an externally supplied UDP socket to the caller.
func listenQUICGo(socket net.PacketConn, tlsConfig *tls.Config, cfg Config) (h3Listener, func(), error) {
	transport := &quic.Transport{Conn: socket}
	closeTransport := func() { _ = transport.Close() }
	listener, err := transport.Listen(tlsConfig, &quic.Config{
		HandshakeIdleTimeout: cfg.TLSHandshakeTimeout, MaxIdleTimeout: cfg.IdleTimeout,
		MaxIncomingStreams: int64(cfg.MaxConcurrentRequests), MaxIncomingUniStreams: 8,
	})
	if err != nil {
		closeTransport()
		return nil, nil, err
	}
	return quicGoListener{listener}, closeTransport, nil
}

type quicGoListener struct{ *quic.Listener }

func (l quicGoListener) Accept(ctx context.Context) (h3Connection, error) {
	conn, err := l.Listener.Accept(ctx)
	if err != nil {
		return nil, err
	}
	return quicGoConnection{conn}, nil
}

type quicGoConnection struct{ *quic.Conn }

func (c quicGoConnection) TLSState() tls.ConnectionState {
	return c.ConnectionState().TLS
}

func (c quicGoConnection) CloseWithError(code uint64, reason string) error {
	return c.Conn.CloseWithError(quic.ApplicationErrorCode(code), reason)
}

func (c quicGoConnection) OpenUniStreamSync(ctx context.Context) (h3SendStream, error) {
	return c.Conn.OpenUniStreamSync(ctx)
}

func (c quicGoConnection) AcceptUniStream(ctx context.Context) (h3ReceiveStream, error) {
	stream, err := c.Conn.AcceptUniStream(ctx)
	if err != nil {
		return nil, err
	}
	return quicGoReceiveStream{stream}, nil
}

func (c quicGoConnection) AcceptStream(ctx context.Context) (h3Stream, error) {
	stream, err := c.Conn.AcceptStream(ctx)
	if err != nil {
		return nil, err
	}
	return quicGoStream{stream}, nil
}

type quicGoStream struct{ *quic.Stream }

func (s quicGoStream) StreamID() uint64 { return uint64(s.Stream.StreamID()) }

func (s quicGoStream) CancelRead(code uint64) {
	s.Stream.CancelRead(quic.StreamErrorCode(code))
}

func (s quicGoStream) CancelWrite(code uint64) {
	s.Stream.CancelWrite(quic.StreamErrorCode(code))
}

type quicGoReceiveStream struct{ *quic.ReceiveStream }

func (s quicGoReceiveStream) CancelRead(code uint64) {
	s.ReceiveStream.CancelRead(quic.StreamErrorCode(code))
}

package engine

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"time"
)

type h3Listener interface {
	Accept(context.Context) (h3Connection, error)
	Close() error
}

type h3Connection interface {
	Context() context.Context
	RemoteAddr() net.Addr
	TLSState() tls.ConnectionState
	CloseWithError(code uint64, reason string) error
	OpenUniStreamSync(context.Context) (h3SendStream, error)
	AcceptStream(context.Context) (h3Stream, error)
	AcceptUniStream(context.Context) (h3ReceiveStream, error)
}

type h3SendStream interface {
	io.Writer
	SetWriteDeadline(time.Time) error
}

type h3ReceiveStream interface {
	io.Reader
	SetReadDeadline(time.Time) error
	CancelRead(uint64)
}

type h3Stream interface {
	h3SendStream
	h3ReceiveStream
	io.Closer
	StreamID() uint64
	Context() context.Context
	CancelWrite(uint64)
}

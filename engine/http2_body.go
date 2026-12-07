package engine

import (
	"bytes"
	"context"
	"io"
	"sync"
)

type h2Body struct {
	mu       sync.Mutex
	buf      bytes.Buffer
	ready    chan struct{}
	ended    bool
	trailers Header
	target   Header
	ctx      context.Context
	consume  func(context.Context, int) error
}

func (b *h2Body) append(data []byte, end bool, trailers Header) {
	b.mu.Lock()
	_, _ = b.buf.Write(data)
	b.ended = end
	b.trailers = trailers
	b.mu.Unlock()
	select {
	case b.ready <- struct{}{}:
	default:
	}
}

func (b *h2Body) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for {
		if err := b.ctx.Err(); err != nil {
			return 0, err
		}
		b.mu.Lock()
		n, _ := b.buf.Read(p)
		ended := b.ended
		if n == 0 && ended {
			for name, values := range b.trailers {
				b.target[name] = values
			}
			b.trailers = nil
		}
		b.mu.Unlock()
		if n > 0 {
			return n, b.consume(b.ctx, n)
		}
		if ended {
			return 0, io.EOF
		}
		select {
		case <-b.ready:
		case <-b.ctx.Done():
			return 0, b.ctx.Err()
		}
	}
}

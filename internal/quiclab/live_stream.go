package quiclab

import (
	"context"
	"fmt"
	"io"
	"os"
	"sync"
	"time"
)

type Stream struct {
	id     uint64
	ctx    context.Context
	cancel context.CancelFunc
	wake   chan<- struct{}

	mu                          sync.Mutex
	changed                     chan struct{}
	readDeadline, writeDeadline time.Time
	readData, writeData         []byte
	writeBuffer                 []byte // The whole allocation behind writeData.
	readConsumed                int
	fin, closed                 bool
	readErr, writeErr           error
	stop, reset                 *uint64
}

func (s *Stream) StreamID() uint64         { return s.id }
func (s *Stream) Context() context.Context { return s.ctx }

func (s *Stream) notify() {
	close(s.changed)
	s.changed = make(chan struct{})
}

// wakeSession makes the connection loop attend this stream. The channel holds
// one signal, which covers every change made before the loop runs.
func wakeSession(wake chan<- struct{}) {
	select {
	case wake <- struct{}{}:
	default:
	}
}

func (s *Stream) SetReadDeadline(t time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.readDeadline = t
	s.notify()
	return nil
}

func (s *Stream) SetWriteDeadline(t time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.writeDeadline = t
	s.notify()
	return nil
}

func waitStream(ctx context.Context, changed <-chan struct{}, deadline time.Time) error {
	var timer <-chan time.Time
	if !deadline.IsZero() {
		t := time.NewTimer(time.Until(deadline))
		defer t.Stop()
		timer = t.C
	}
	select {
	case <-changed:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-timer:
		return os.ErrDeadlineExceeded
	}
}

func (s *Stream) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for {
		s.mu.Lock()
		if s.readErr != nil {
			err := s.readErr
			s.mu.Unlock()
			return 0, err
		}
		if !s.readDeadline.IsZero() && !time.Now().Before(s.readDeadline) {
			s.mu.Unlock()
			return 0, os.ErrDeadlineExceeded
		}
		if n := copy(p, s.readData); n > 0 {
			s.readData = s.readData[n:]
			s.readConsumed += n
			s.mu.Unlock()
			wakeSession(s.wake)
			return n, nil
		}
		if s.fin {
			s.mu.Unlock()
			return 0, io.EOF
		}
		changed, deadline := s.changed, s.readDeadline
		s.mu.Unlock()
		if err := waitStream(s.ctx, changed, deadline); err != nil {
			return 0, err
		}
	}
}

func (s *Stream) Write(p []byte) (int, error) {
	written := 0
	for len(p) > 0 {
		s.mu.Lock()
		err := s.writeErr
		if err == nil && s.closed {
			err = io.ErrClosedPipe
		}
		if err == nil {
			err = s.ctx.Err()
		}
		if err == nil && !s.writeDeadline.IsZero() && !time.Now().Before(s.writeDeadline) {
			err = os.ErrDeadlineExceeded
		}
		if err != nil {
			s.mu.Unlock()
			return written, err
		}
		n := min(len(p), liveWriteBuffer-len(s.writeData))
		if len(s.writeData)+n > cap(s.writeData) && len(s.writeData)+n <= cap(s.writeBuffer) {
			// Reuse the space of the data already sent.
			s.writeData = s.writeBuffer[:copy(s.writeBuffer[:cap(s.writeBuffer)], s.writeData)]
		}
		if len(s.writeData)+n > cap(s.writeData) {
			s.writeData = append(s.writeData, p[:n]...)
			s.writeBuffer = s.writeData
		} else {
			s.writeData = append(s.writeData, p[:n]...)
		}
		written += n
		p = p[n:]
		changed, deadline := s.changed, s.writeDeadline
		s.mu.Unlock()
		wakeSession(s.wake)
		if len(p) > 0 {
			if err := waitStream(s.ctx, changed, deadline); err != nil {
				return written, err
			}
		}
	}
	return written, nil
}

func (s *Stream) produce(room int) ([]byte, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := min(len(s.writeData), room)
	data := append([]byte(nil), s.writeData[:n]...)
	s.writeData = s.writeData[n:]
	if n > 0 {
		s.notify()
	}
	return data, s.closed && len(s.writeData) == 0, nil
}

func (s *Stream) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	s.notify()
	wakeSession(s.wake)
	return s.writeErr
}

func (s *Stream) CancelRead(code uint64) { s.cancelRead(code, true) }

func (s *Stream) cancelRead(code uint64, local bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.readErr != nil || local && s.fin && len(s.readData) == 0 {
		return
	}
	s.readErr = fmt.Errorf("quiclab: read canceled (%#x)", code)
	s.readData = nil
	if local {
		s.stop = &code
		wakeSession(s.wake)
	}
	s.notify()
}

func (s *Stream) CancelWrite(code uint64) { s.cancelWrite(code, true) }

func (s *Stream) cancelWrite(code uint64, local bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.writeErr != nil {
		return
	}
	s.writeErr = fmt.Errorf("quiclab: write canceled (%#x)", code)
	s.writeData = nil
	if local {
		s.reset = &code
		wakeSession(s.wake)
	}
	s.cancel()
	s.notify()
}

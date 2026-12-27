package quiclab

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"testing"
	"time"
)

func TestLiveStreamIncrementalCreditAndFIN(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c := &Connection{ctx: ctx, streams: map[uint64]*Stream{}, bidi: make(chan *Stream, 1)}
	if n, err := c.consume(0, []byte("hello"), false); n != 0 || err != nil {
		t.Fatalf("credit before read: %d, %v", n, err)
	}
	s, err := c.AcceptStream(ctx, false)
	if err != nil {
		t.Fatal(err)
	}
	var buf [5]byte
	if n, err := s.Read(buf[:2]); n != 2 || err != nil {
		t.Fatalf("first read: %d, %v", n, err)
	}
	if n, err := c.consume(0, []byte("hello"), true); n != 2 || err != nil {
		t.Fatalf("partial credit: %d, %v", n, err)
	}
	if n, err := io.ReadFull(s, buf[2:]); n != 3 || err != nil || string(buf[:]) != "hello" {
		t.Fatalf("remaining read: %q, %d, %v", buf, n, err)
	}
	if n, err := c.consume(0, []byte("llo"), true); n != 3 || err != nil {
		t.Fatalf("final credit: %d, %v", n, err)
	}
	if _, err := s.Read(buf[:]); err != io.EOF {
		t.Fatalf("end of stream: %v", err)
	}
}

func TestLiveStreamDeadlineAndCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c := &Connection{ctx: ctx, streams: map[uint64]*Stream{}}
	s := c.newStream(0)
	_ = s.SetReadDeadline(time.Now().Add(time.Millisecond))
	if _, err := s.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("read deadline: %v", err)
	}
	_ = s.SetWriteDeadline(time.Now().Add(30 * time.Millisecond))
	if n, err := s.Write(make([]byte, streamWindow+1)); n != streamWindow || !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("partial write: %d, %v", n, err)
	}
	_ = s.SetWriteDeadline(time.Time{})
	done := make(chan error, 1)
	go func() { _, err := s.Write([]byte("x")); done <- err }()
	s.CancelWrite(0x10b)
	select {
	case err := <-done:
		if err == nil || s.Context().Err() == nil {
			t.Fatalf("write cancellation: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("write did not unblock")
	}
}

func TestLiveStreamReassemblySlidesBeyondLabLimit(t *testing.T) {
	d := streamDirection{limit: streamWindow}
	c := &Connection{}
	s := newStreamSession(StreamExchange{live: c}, true)
	chunk := make([]byte, 4096)
	for offset := uint64(0); offset < 1<<20; offset += uint64(len(chunk)) {
		end := offset + uint64(len(chunk))
		if err := s.account(&d, end, false); err != nil {
			t.Fatal(err)
		}
		if _, err := d.buffer.add(offset-d.base, chunk); err != nil {
			t.Fatal(err)
		}
		d.consumed = end
		if d.consumed-d.base >= streamWindow/2 {
			d.discardPrefix()
		}
		s.consumeCredit(0, &d, uint64(len(chunk)))
		if cap(d.buffer.data) > streamWindow {
			t.Fatalf("retained %d bytes", cap(d.buffer.data))
		}
	}
	if s.localCredit <= labConnectionBytes || d.limit <= maxCryptoBytes {
		t.Fatal("live flow credit stayed at the lab limit")
	}
}

func TestLiveStreamCreditRecyclesCompletedStreams(t *testing.T) {
	c := &Connection{streams: make(map[uint64]*Stream)}
	s := newStreamSession(StreamExchange{live: c}, true)
	for i := uint64(0); i < 128; i++ {
		id := 4 * i
		d, err := s.direction(id)
		if err != nil {
			t.Fatal(err)
		}
		d.delivered = true
		s.outgoingDone[id] = true
		if len(s.retire(id)) != 1 || !s.streamClosed(id) {
			t.Fatalf("stream %d did not return credit", id)
		}
	}
	if len(s.incoming) != 0 || len(s.closedStreams[0]) != 1 || s.localCounts[0] != 128+streamCount {
		t.Fatalf("stream state did not compact: %v, %v", s.incoming, s.closedStreams)
	}
}

// Clients such as curl advertise zero bidirectional streams. That limit covers
// streams opened by the server, not responses on client-initiated streams.
func TestLiveStreamRespondsWithoutPeerStreamCredit(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c := &Connection{ctx: ctx, streams: make(map[uint64]*Stream), changed: make(chan struct{})}
	s := newStreamSession(StreamExchange{live: c}, true)
	s.peer = flowLimits{connection: streamWindow, bidiLocal: streamWindow, uni: streamWindow}
	if _, err := s.direction(0); err != nil {
		t.Fatal(err)
	}
	for _, id := range []uint64{0, 3} { // client request and server-initiated stream
		stream := c.newStream(id)
		if _, err := stream.Write([]byte("ok")); err != nil {
			t.Fatal(err)
		}
		_ = stream.Close()
	}
	want := append(intsFrame(0x0f, 0, 0, 2), "ok"...)
	frames, err := s.pollApplication()
	if err != nil || len(frames) != 1 || !bytes.Equal(frames[0], want) {
		t.Fatalf("without stream credit: %x, %v; want only %x", frames, err, want)
	}
	s.peer.uniCount = 1
	want = append(intsFrame(0x0f, 3, 0, 2), "ok"...)
	frames, err = s.pollApplication()
	if err != nil || len(frames) != 1 || !bytes.Equal(frames[0], want) {
		t.Fatalf("after stream credit: %x, %v; want %x", frames, err, want)
	}
}

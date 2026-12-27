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
	if n, err := s.Write(make([]byte, liveWriteBuffer+1)); n != liveWriteBuffer || !errors.Is(err, os.ErrDeadlineExceeded) {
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
	c := &Connection{ctx: context.Background(), streams: make(map[uint64]*Stream)}
	s := newStreamSession(StreamExchange{live: c}, true)
	for i := uint64(0); i < 128; i++ {
		id := 4 * i
		d, err := s.direction(id)
		if err != nil {
			t.Fatal(err)
		}
		d.delivered = true
		s.outgoingDone[id] = true
		stream := c.newStream(id)
		if len(s.retire(id)) != 1 || !s.streamClosed(id) || stream.Context().Err() == nil {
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

// A peer that already sent its FIN ignores STOP_SENDING, so the stream has to
// finish here. Otherwise a few rejected requests exhaust the stream credit.
func TestLiveStreamCancelReturnsCredit(t *testing.T) {
	for _, late := range []bool{false, true} {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		c := &Connection{ctx: ctx, streams: make(map[uint64]*Stream), bidi: make(chan *Stream, 1), changed: make(chan struct{})}
		s := newStreamSession(StreamExchange{live: c, Consume: c.consume, Reset: c.peerReset}, true)
		deliver := func(frame []byte) {
			t.Helper()
			r := bytes.NewReader(frame[1:])
			if _, _, err := s.receive(frame, uint64(frame[0]), r); err != nil {
				t.Fatal(err)
			}
			if _, err := s.pollApplication(); err != nil {
				t.Fatal(err)
			}
		}
		for i := uint64(0); i < 32; i++ {
			id := 4 * i
			first, last := append(intsFrame(0x0e, id, 0, 5), "hello"...), append(intsFrame(0x0f, id, 5, 5), "world"...)
			deliver(first)
			if !late {
				deliver(last)
			}
			stream, err := c.AcceptStream(ctx, false)
			if err != nil {
				t.Fatal(err)
			}
			stream.CancelRead(0x10b)
			stream.CancelWrite(0x10b)
			if _, err := s.pollApplication(); err != nil {
				t.Fatal(err)
			}
			if late {
				deliver(last)
			}
			d := s.incoming[id]
			if d == nil || !d.delivered {
				t.Fatalf("late=%v: stream %d never finished", late, id)
			}
			s.outgoingDone[id] = true // The peer acknowledged the reset.
			s.retire(id)
		}
		if len(s.incoming) != 0 || len(c.streams) != 0 || s.localCounts[0] != 32+streamCount || s.localCredit != liveConnectionWindow+320 {
			t.Fatalf("late=%v: %d streams, count %d, credit %d", late, len(s.incoming), s.localCounts[0], s.localCredit)
		}
	}
}

func TestLiveIdleTimeoutUsesTheSmallerLimit(t *testing.T) {
	for _, tc := range []struct {
		peer uint64
		want time.Duration
	}{{0, time.Minute}, {30_000, 30 * time.Second}, {90_000, time.Minute}, {1 << 61, time.Minute}} {
		c := udpHandshake{idle: time.Minute, streams: &streamSession{}}
		c.streams.peer.set(1, tc.peer)
		if got := c.idleTimeout(); got != tc.want {
			t.Errorf("peer %d ms: %v, want %v", tc.peer, got, tc.want)
		}
	}
}

func TestLiveStreamActivityWakesSession(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	wake := make(chan struct{}, 1)
	c := &Connection{ctx: ctx, wake: wake, streams: map[uint64]*Stream{}}
	s := c.newStream(0)
	s.readData = []byte("x")
	socket := &labSessionSocket{ctx: ctx, wake: wake}
	for name, activity := range map[string]func(){
		"read":  func() { _, _ = s.Read(make([]byte, 1)) },
		"write": func() { _, _ = c.newStream(12).Write([]byte("x")) },
		"close": func() { _ = s.Close() },
		"stop":  func() { c.newStream(4).CancelRead(1) },
		"reset": func() { c.newStream(8).CancelWrite(1) },
		"end":   func() { c.requestClose(1, "") },
	} {
		_ = socket.SetReadDeadline(time.Now().Add(5 * time.Second))
		activity()
		if _, _, _, _, err := socket.ReadMsgUDPAddrPort(nil, nil); !errors.Is(err, errWoken) {
			t.Errorf("%s: %v", name, err)
		}
	}
	_ = socket.SetReadDeadline(time.Now().Add(time.Millisecond))
	if _, _, _, _, err := socket.ReadMsgUDPAddrPort(nil, nil); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("idle: %v", err)
	}
}

// RFC 9000 only forbids STOP_SENDING before a stream this endpoint would open.
func TestLiveStopSendingBeforeStreamData(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c := &Connection{ctx: ctx, streams: make(map[uint64]*Stream), bidi: make(chan *Stream, 1), changed: make(chan struct{})}
	s := newStreamSession(StreamExchange{live: c, Consume: c.consume, Reset: c.peerReset}, true)
	control := func(frame []byte) ([][]byte, error) {
		return s.control(uint64(frame[0]), bytes.NewReader(frame[1:]))
	}
	frames, err := control(intsFrame(5, 0, 0x10c))
	if err != nil || len(frames) != 1 || !bytes.Equal(frames[0], intsFrame(4, 0, 0x10c, 0)) {
		t.Fatalf("early STOP_SENDING: %x, %v", frames, err)
	}
	stream, err := c.AcceptStream(ctx, false)
	if err != nil || stream.Context().Err() == nil {
		t.Fatalf("stream is not canceled: %v", err)
	}
	if _, err := control(intsFrame(4, 0, 0x10c, 0)); err != nil {
		t.Fatal(err)
	}
	s.outgoingDone[0] = true // The peer acknowledged the reset.
	if s.retire(0); len(s.incoming) != 0 || s.localCounts[0] != streamCount+1 {
		t.Fatalf("stream did not return its credit: %v", s.localCounts)
	}
	for _, id := range []uint64{1, 2, 4 * (streamCount + 1)} { // Ours, one-way and over the limit.
		if _, err := control(intsFrame(5, id, 0)); err == nil {
			t.Errorf("accepted STOP_SENDING for stream %d", id)
		}
	}
}

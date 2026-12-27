package quiclab

import (
	"bytes"
	"errors"
	"math/rand/v2"
	"net"
	"net/netip"
	"reflect"
	"testing"
	"time"
)

func TestACKRangeTracking(t *testing.T) {
	var ranges []ackRange
	for _, n := range []uint64{5, 7, 6, 0, 1, 6, 20, 9, 8} {
		ranges = addRange(ranges, n)
	}
	if want := []ackRange{{0, 1}, {5, 9}, {20, 20}}; !reflect.DeepEqual(ranges, want) {
		t.Fatalf("ranges = %v, want %v", ranges, want)
	}
	for _, marks := range []ecnCounts{{}, {ect0: 8, ce: 1}} {
		var counts ecnCounts
		frame := append(rangesACK(ranges, marks), 0xff)
		got, rest, err := parseACK(frame, 21, &counts)
		if want := []ackRange{{20, 20}, {5, 9}, {0, 1}}; err != nil || !reflect.DeepEqual(got, want) || counts != marks || !bytes.Equal(rest, []byte{0xff}) {
			t.Fatalf("decoded %v, %v, rest %x, %v", got, counts, rest, err)
		}
	}
	// Any arrival order gives the same ranges, and only the newest are kept.
	ranges = nil
	for _, i := range rand.Perm(60) {
		ranges = addRange(ranges, uint64(1000+i))
	}
	if !reflect.DeepEqual(ranges, []ackRange{{1000, 1059}}) {
		t.Fatalf("shuffled ranges = %v", ranges)
	}
	for n := range uint64(100) {
		ranges = addRange(ranges, 2000+2*n)
	}
	if len(ranges) != maxACKRanges || ranges[len(ranges)-1].last != 2198 {
		t.Fatalf("unbounded ranges: %d, last %v", len(ranges), ranges[len(ranges)-1])
	}
}

// failingGSO rejects writes that need segmentation, as some interfaces do.
type failingGSO struct{ *net.UDPConn }

func (s failingGSO) WriteMsgUDPAddrPort(b, oob []byte, to netip.AddrPort) (int, int, error) {
	if len(b) > 1200 {
		return 0, 0, errors.New("segmentation is not supported")
	}
	return s.UDPConn.WriteMsgUDPAddrPort(b, oob, to)
}

func TestPacketBatchPreservesDatagrams(t *testing.T) {
	listen := func() *net.UDPConn {
		s, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = s.Close() })
		return s
	}
	out, in := listen(), listen()
	_ = in.SetReadBuffer(liveSocketBuffer)
	sockets := map[string]udpSessionSocket{"fallback": failingGSO{out}}
	if supportsGSO(out) {
		sockets["segmented"] = out
	}
	for name, socket := range sockets {
		c := udpHandshake{socket: socket, ecn: enableECN(out), peer: in.LocalAddr().(*net.UDPAddr).AddrPort(), batch: packetBatch{enabled: true}}
		sizes := []int{300, 1200, 1200, 700, 1200}
		for range 2*maxBatchPackets + 3 {
			sizes = append(sizes, 1192)
		}
		for i, size := range sizes {
			if err := c.queuePacket(bytes.Repeat([]byte{byte(i)}, size)); err != nil {
				t.Fatal(err)
			}
		}
		if err := c.flushBatch(); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 65535)
		for i, size := range sizes {
			_ = in.SetReadDeadline(time.Now().Add(2 * time.Second))
			n, err := in.Read(buf)
			if err != nil || n != size || buf[0] != byte(i) || buf[n-1] != byte(i) {
				t.Fatalf("%s: datagram %d has %d bytes, want %d: %v", name, i, n, size, err)
			}
		}
		if (name == "segmented") != c.batch.enabled {
			t.Errorf("%s: batching enabled = %v", name, c.batch.enabled)
		}
	}
}

func TestStreamWriteBufferReuse(t *testing.T) {
	s := &Stream{ctx: t.Context(), changed: make(chan struct{})}
	var sent, received []byte
	for i := range 2000 {
		chunk := bytes.Repeat([]byte{byte(i)}, 1+rand.IntN(3000))
		sent = append(sent, chunk...)
		if _, err := s.Write(chunk); err != nil {
			t.Fatal(err)
		}
		for len(s.writeData) > 20_000 || i%7 == 0 && len(s.writeData) > 0 {
			data, _, _ := s.produce(liveChunk)
			received = append(received, data...)
		}
	}
	received = append(received, s.writeData...)
	if !bytes.Equal(sent, received) {
		t.Fatal("stream data changed")
	}
	if cap(s.writeBuffer) > 2*liveWriteBuffer {
		t.Fatalf("buffer grew to %d bytes", cap(s.writeBuffer))
	}
}

package quiclab

import (
	"reflect"
	"testing"
	"time"
)

func TestACKRanges(t *testing.T) {
	got, rest, err := parseACK([]byte{2, 11, 0, 1, 2, 1, 1, 6}, 12, &ecnCounts{})
	want := []ackRange{{9, 11}, {5, 6}}
	if err != nil || !reflect.DeepEqual(got, want) || len(rest) != 1 || rest[0] != 6 {
		t.Fatalf("ranges=%v rest=%x err=%v", got, rest, err)
	}
	for _, invalid := range [][]byte{
		{2, 12, 0, 0, 0},      // future packet
		{2, 1, 0, 0, 2},       // first range underflow
		{2, 1, 0, 1, 0, 0, 0}, // gap underflow
		{2, 8, 0, 1, 0, 0},    // truncated range
		{3, 8, 0, 0, 0, 0, 0}, // truncated ECN
	} {
		if _, _, err := parseACK(invalid, 12, &ecnCounts{}); err == nil {
			t.Fatalf("accepted invalid ACK %x", invalid)
		}
	}
}

func TestACKOriginalRetiresRetransmission(t *testing.T) {
	flight := &cryptoFlight{frame: []byte{6}, latest: 4}
	r := packetRecovery{
		sent:    map[uint64]sentCryptoPacket{0: {flight: flight, at: time.Unix(0, 0)}, 4: {flight: flight, at: time.Unix(0, 1)}},
		pending: []*cryptoFlight{flight},
	}
	r.acknowledge([]ackRange{{0, 0}}, time.Unix(0, 100), &rttEstimate{}, &congestion{})
	if len(r.pending) != 0 || flight.frame != nil || !flight.acked {
		t.Fatal("ACK of original packet did not retire the CRYPTO fragment")
	}
}

func TestAdaptivePTO(t *testing.T) {
	var r rttEstimate
	if got := r.pto(0); got != 999*time.Millisecond {
		t.Fatalf("initial PTO: %s", got)
	}
	r.observe(100 * time.Millisecond)
	if got := r.pto(0); got != 300*time.Millisecond {
		t.Fatalf("first sample PTO: %s", got)
	}
	r.observe(60 * time.Millisecond)
	if r.latest != 60*time.Millisecond || r.minimum != 60*time.Millisecond ||
		r.smoothed != 95*time.Millisecond || r.variation != 47500*time.Microsecond {
		t.Fatalf("second sample: %+v", r)
	}
	if got := r.pto(2); got != 1140*time.Millisecond {
		t.Fatalf("PTO with exponential backoff: %s", got)
	}
}

func TestRTTOnlySamplesNewLargestAckElicitingPacket(t *testing.T) {
	base := time.Unix(0, 0)
	flight := &cryptoFlight{}
	r := packetRecovery{sent: map[uint64]sentCryptoPacket{
		1: {flight: flight, at: base},
		3: {flight: flight, at: base.Add(20 * time.Millisecond)},
	}}
	var estimate rttEstimate
	if !r.acknowledge([]ackRange{{1, 2}}, base.Add(30*time.Millisecond), &estimate, &congestion{}) || estimate.latest != 0 {
		t.Fatal("ACK-only largest packet changed RTT")
	}
	if !r.acknowledge([]ackRange{{3, 3}}, base.Add(50*time.Millisecond), &estimate, &congestion{}) || estimate.latest != 30*time.Millisecond {
		t.Fatalf("retransmission RTT: %s", estimate.latest)
	}
	if r.acknowledge([]ackRange{{3, 3}}, base.Add(time.Second), &estimate, &congestion{}) || estimate.latest != 30*time.Millisecond {
		t.Fatal("duplicate ACK changed RTT")
	}
}

func TestRecoveryWideACKRanges(t *testing.T) {
	const largest = uint64(1 << 60)
	now := time.Unix(1, 0)
	recovery := packetRecovery{sent: map[uint64]sentCryptoPacket{
		1:       {flight: &cryptoFlight{}, at: now, marked: true},
		9:       {flight: &cryptoFlight{}, at: now},
		largest: {flight: &cryptoFlight{}, at: now, marked: true},
	}, markedSent: 2}
	ranges := []ackRange{{10, largest}, {0, 8}}
	conn := udpHandshake{ecn: true}
	conn.processECN(&recovery, ranges, ecnCounts{ect0: 2}, 1, now)
	if !conn.ecn || recovery.markedAcked != 2 {
		t.Fatalf("ECN enabled=%v, marked ACKs=%d", conn.ecn, recovery.markedAcked)
	}
	if !recovery.acknowledge(ranges, now.Add(time.Millisecond), &conn.rtt, &conn.congestion) {
		t.Fatal("expected newly acknowledged packets")
	}
	if !recovery.sent[1].acked || !recovery.sent[largest].acked || recovery.sent[9].acked {
		t.Fatal("ACK coverage did not respect the gap between ranges")
	}
}

func TestLivePacketHistoryReusesSlot(t *testing.T) {
	r := packetRecovery{seenRing: make([]receivedPacket, packetHistory)}
	r.recordPacket(1, true)
	if elicits, duplicate := r.seenPacket(1 + packetHistory); elicits || duplicate {
		t.Fatal("new packet inherited state from the previous ring entry")
	}
	r.recordPacket(1+packetHistory, false)
	if elicits, duplicate := r.seenPacket(1 + packetHistory); elicits || !duplicate {
		t.Fatal("recent ACK-only packet not recognized as a duplicate")
	}
}

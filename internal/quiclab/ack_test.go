package quiclab

import (
	"reflect"
	"testing"
)

func TestACKRanges(t *testing.T) {
	got, rest, err := parseACK([]byte{2, 11, 0, 1, 2, 1, 1, 6}, 12)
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
		if _, _, err := parseACK(invalid, 12); err == nil {
			t.Fatalf("accepted invalid ACK %x", invalid)
		}
	}
}

func TestACKOriginalRetiresRetransmission(t *testing.T) {
	flight := &cryptoFlight{frame: []byte{6}, latest: 4}
	r := packetRecovery{
		sent:    map[uint64]*cryptoFlight{0: flight, 4: flight},
		pending: []*cryptoFlight{flight},
	}
	r.acknowledge([]ackRange{{0, 0}})
	if len(r.pending) != 0 || flight.frame != nil || !flight.acked {
		t.Fatal("ACK of original packet did not retire the CRYPTO fragment")
	}
}

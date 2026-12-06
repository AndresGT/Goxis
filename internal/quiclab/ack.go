package quiclab

import (
	"bytes"
	"time"

	"github.com/AndresGT/Goxis/internal/quicvarint"
)

const (
	labProbeTimeout    = 80 * time.Millisecond
	labPacketThreshold = 3
	maxLabPackets      = 2048
)

type ackRange struct{ first, last uint64 }

func singleACK(pn uint64) []byte {
	frame, _ := quicvarint.Append([]byte{2}, pn)
	return append(frame, 0, 0, 0) // delay, additional range count, first range
}

// parseACK accepts ACK frames with or without ECN counters. Every range must
// refer to already sent packet numbers in the same packet number space.
func parseACK(payload []byte, nextSent uint64) ([]ackRange, []byte, error) {
	r := bytes.NewReader(payload)
	kind, err := quicvarint.Read(r)
	if err != nil || (kind != 2 && kind != 3) {
		return nil, nil, errPacket
	}
	largest, err := quicvarint.Read(r)
	if err != nil || largest >= nextSent {
		return nil, nil, errPacket
	}
	if _, err = quicvarint.Read(r); err != nil {
		return nil, nil, errPacket
	}
	count, err := quicvarint.Read(r)
	if err != nil || count >= maxLabPackets || count > uint64(r.Len()/2) {
		return nil, nil, errPacket
	}
	first, err := quicvarint.Read(r)
	if err != nil || first > largest {
		return nil, nil, errPacket
	}
	ranges := make([]ackRange, 0, int(count)+1)
	low := largest - first
	ranges = append(ranges, ackRange{low, largest})
	for range count {
		gap, err := quicvarint.Read(r)
		if err != nil || low < 2 || gap > low-2 {
			return nil, nil, errPacket
		}
		largest = low - gap - 2
		length, err := quicvarint.Read(r)
		if err != nil || length > largest {
			return nil, nil, errPacket
		}
		low = largest - length
		ranges = append(ranges, ackRange{low, largest})
	}
	if kind == 3 {
		for range 3 {
			if _, err := quicvarint.Read(r); err != nil {
				return nil, nil, errPacket
			}
		}
	}
	return ranges, payload[len(payload)-r.Len():], nil
}

type cryptoFlight struct {
	frame   []byte
	latest  uint64
	probeAt time.Time
	acked   bool
}

type packetRecovery struct {
	sent       map[uint64]*cryptoFlight
	pending    []*cryptoFlight
	seen       map[uint64]bool
	largestAck uint64
}

func (r *packetRecovery) acknowledge(ranges []ackRange) {
	r.largestAck = max(r.largestAck, ranges[0].last)
	for _, span := range ranges {
		for pn := span.first; pn <= span.last; pn++ {
			if flight := r.sent[pn]; flight != nil {
				flight.acked = true
				flight.frame = nil
			}
		}
	}
	r.pending = compactFlights(r.pending)
}

func compactFlights(pending []*cryptoFlight) []*cryptoFlight {
	keep := pending[:0]
	for _, flight := range pending {
		if !flight.acked {
			keep = append(keep, flight)
		}
	}
	clear(pending[len(keep):])
	return keep
}

func (c *udpHandshake) recover(now time.Time) error {
	for slot := range c.recovery {
		r := &c.recovery[slot]
		for _, flight := range r.pending {
			if !flight.probeAt.IsZero() && now.Before(flight.probeAt) &&
				r.largestAck < flight.latest+labPacketThreshold {
				continue
			}
			pn, err := c.writePacket(slot, flight.frame, true)
			if err == errAmplification {
				flight.probeAt = now.Add(labProbeTimeout)
				break // Wait for more bytes or address validation.
			}
			if err != nil {
				return err
			}
			if r.sent == nil {
				r.sent = make(map[uint64]*cryptoFlight)
			}
			r.sent[pn] = flight
			flight.latest = pn
			flight.probeAt = now.Add(labProbeTimeout)
		}
	}
	return nil
}

func (c *udpHandshake) nextProbe(deadline time.Time) time.Time {
	for _, r := range c.recovery {
		for _, flight := range r.pending {
			if flight.probeAt.Before(deadline) {
				deadline = flight.probeAt
			}
		}
	}
	return deadline
}

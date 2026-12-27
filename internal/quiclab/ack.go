package quiclab

import (
	"bytes"
	"sort"
	"time"

	"github.com/AndresGT/Goxis/internal/quicvarint"
)

const (
	initialRTT         = 333 * time.Millisecond
	clockGranularity   = time.Millisecond
	labPacketThreshold = 3
	maxLabPackets      = 2048
	packetHistory      = 4096
	// Conservative confidentiality limit for the supported AEADs without key updates.
	maxLivePackets = 1 << 23
)

type ackRange struct{ first, last uint64 }

type ecnCounts struct{ ect0, ect1, ce uint64 }

func (e *ecnCounts) received(mark byte) {
	switch mark {
	case 1:
		e.ect1++
	case 2:
		e.ect0++
	case 3:
		e.ce++
	}
}

func singleACK(pn uint64, marks ecnCounts) []byte {
	kind := byte(2)
	if marks != (ecnCounts{}) {
		kind = 3
	}
	frame, _ := quicvarint.Append([]byte{kind}, pn)
	frame = append(frame, 0, 0, 0)
	if kind == 3 {
		for _, count := range []uint64{marks.ect0, marks.ect1, marks.ce} {
			frame, _ = quicvarint.Append(frame, count)
		}
	}
	return frame
}

// parseACK accepts ACK frames with or without ECN counters. Every range must
// refer to already sent packet numbers in the same packet number space.
func parseACK(payload []byte, nextSent uint64, counts *ecnCounts) ([]ackRange, []byte, error) {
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
		for _, count := range []*uint64{&counts.ect0, &counts.ect1, &counts.ce} {
			*count, err = quicvarint.Read(r)
			if err != nil {
				return nil, nil, errPacket
			}
		}
	}
	return ranges, payload[len(payload)-r.Len():], nil
}

type rttEstimate struct {
	latest, minimum, smoothed, variation time.Duration
	firstSample                          time.Time
}

func (r *rttEstimate) observe(sample time.Duration) {
	if sample <= 0 {
		return
	}
	r.latest = sample
	if r.minimum == 0 {
		r.minimum, r.smoothed, r.variation = sample, sample, sample/2
		return
	}
	r.minimum = min(r.minimum, sample)
	// Initial and Handshake ACK delay is ignored.
	delta := max(r.smoothed-sample, sample-r.smoothed)
	r.variation = (3*r.variation + delta) / 4
	r.smoothed = (7*r.smoothed + sample) / 8
}

func (r rttEstimate) pto(backoff uint8) time.Duration {
	if r.minimum == 0 {
		r.smoothed, r.variation = initialRTT, initialRTT/2
	}
	base := r.smoothed + max(4*r.variation, clockGranularity)
	// The entire lab handshake has a five-second deadline.
	return base << min(backoff, 6)
}

type cryptoFlight struct {
	frame       []byte
	latest      uint64
	transmitted bool
	acked       bool
}

type sentCryptoPacket struct {
	flight *cryptoFlight
	at     time.Time
	size   int
	lost   bool
	acked  bool
	marked bool
}

type packetRecovery struct {
	sent      map[uint64]sentCryptoPacket
	pending   []*cryptoFlight
	seen      map[uint64]bool
	seenRing  []receivedPacket
	lastPrune uint64
	// Packets below lossFloor are no longer outstanding. Packets below ackFloor
	// need no further ACK. Both keep long transfers from rescanning history.
	lossFloor, ackFloor     uint64
	largestAck              uint64
	lastSent                time.Time
	blocked                 bool
	marks, peerMarks        ecnCounts
	markedSent, markedAcked uint64
	ecnACKSeen              bool
	ecnACKPN                uint64
}

type receivedPacket struct {
	number  uint64 // Packet number plus one, leaving zero for an empty slot.
	elicits bool
}

func (r *packetRecovery) seenPacket(pn uint64) (elicits, duplicate bool) {
	if r.seenRing != nil {
		entry := r.seenRing[pn%packetHistory]
		duplicate := entry.number == pn+1
		return duplicate && entry.elicits, duplicate
	}
	elicits, duplicate = r.seen[pn]
	return
}

func (r *packetRecovery) recordPacket(pn uint64, elicits bool) {
	if r.seenRing != nil {
		r.seenRing[pn%packetHistory] = receivedPacket{pn + 1, elicits}
		return
	}
	if r.seen == nil {
		r.seen = make(map[uint64]bool)
	}
	r.seen[pn] = elicits
}

func (r *packetRecovery) pruneSent(next uint64) {
	if next <= packetHistory || next-r.lastPrune < 256 {
		return
	}
	r.lastPrune = next
	for pn, packet := range r.sent {
		if pn < next-packetHistory && (packet.acked || packet.lost) {
			delete(r.sent, pn)
		}
	}
}

func (r *packetRecovery) acknowledge(ranges []ackRange, now time.Time, estimate *rttEstimate, cc *congestion) bool {
	largest := ranges[0].last
	r.largestAck = max(r.largestAck, largest)
	newlyAcked := false
	for _, pn := range r.trackedACKs(ranges) {
		packet := r.sent[pn]
		packet.acked = true
		r.sent[pn] = packet
		newlyAcked = true
		if !packet.lost && packet.size > 0 {
			cc.acknowledged(packet.size, packet.at)
		}
		if pn == largest && !packet.lost {
			if estimate.firstSample.IsZero() {
				estimate.firstSample = now
			}
			estimate.observe(now.Sub(packet.at))
		}
		packet.flight.acked = true
		packet.flight.frame = nil
	}
	r.pending = compactFlights(r.pending)
	return newlyAcked
}

// trackedACKs bounds the work for wide ACK ranges by the retained packet
// history, while keeping single-packet ACKs on the direct lookup path.
func (r *packetRecovery) trackedACKs(ranges []ackRange) []uint64 {
	var acknowledged []uint64
	for _, span := range ranges {
		if span.last < r.ackFloor {
			continue
		}
		span.first = max(span.first, r.ackFloor)
		if span.last-span.first < uint64(len(r.sent)) {
			for pn := span.first; pn <= span.last; pn++ {
				if packet, ok := r.sent[pn]; ok && !packet.acked {
					acknowledged = append(acknowledged, pn)
				}
			}
			continue
		}
		start := len(acknowledged)
		for pn, packet := range r.sent {
			if pn >= span.first && pn <= span.last && !packet.acked {
				acknowledged = append(acknowledged, pn)
			}
		}
		sort.Slice(acknowledged[start:], func(i, j int) bool {
			return acknowledged[start+i] < acknowledged[start+j]
		})
	}
	return acknowledged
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

func (r rttEstimate) lossDelay() time.Duration {
	rtt := max(r.latest, r.smoothed)
	if rtt == 0 {
		rtt = initialRTT
	}
	return max(rtt+rtt/8, clockGranularity)
}

func (r *packetRecovery) advanceFloors() {
	for r.lossFloor < r.largestAck {
		if packet, ok := r.sent[r.lossFloor]; ok && !packet.lost && !packet.acked {
			break
		}
		r.lossFloor++
	}
	for r.ackFloor < r.lossFloor {
		if packet, ok := r.sent[r.ackFloor]; ok && !packet.acked {
			break
		}
		r.ackFloor++
	}
}

func (r *packetRecovery) detectLoss(now time.Time, delay time.Duration, cc *congestion) bool {
	detected := false
	r.advanceFloors()
	for pn := r.lossFloor; pn < r.largestAck; pn++ {
		packet, ok := r.sent[pn]
		if !ok || packet.lost || packet.acked {
			continue
		}
		if r.largestAck-pn < labPacketThreshold && now.Before(packet.at.Add(delay)) {
			continue
		}
		detected = true
		cc.lost(packet.size, packet.at, now)
		packet.lost = true
		updateMetrics(func(m *Metrics) { m.Lost++ })
		r.sent[pn] = packet
		if packet.flight.latest == pn {
			packet.flight.transmitted = false
		}
	}
	return detected
}

func (c *udpHandshake) lossDeadline() time.Time {
	var earliest time.Time
	delay := c.rtt.lossDelay()
	for i := range c.recovery {
		r := &c.recovery[i]
		for pn := r.lossFloor; pn < r.largestAck; pn++ {
			packet, ok := r.sent[pn]
			if !ok || packet.lost || packet.acked {
				continue
			}
			due := packet.at.Add(delay)
			if earliest.IsZero() || due.Before(earliest) {
				earliest = due
			}
		}
	}
	return earliest
}

func (c *udpHandshake) recover(now time.Time) error {
	c.clock = now
	if err := c.sendFlights(now); err != nil {
		return err
	}
	return c.flushBatch()
}

func (c *udpHandshake) sendFlights(now time.Time) error {
	probeSlot, probeDeadline := c.probeDeadline()
	c.pacingBlocked = false
	probeDue := probeSlot >= 0 && !now.Before(probeDeadline) && c.lossDeadline().IsZero()
	lossDetected := false
	for slot := range c.recovery {
		if c.recovery[slot].detectLoss(now, c.rtt.lossDelay(), &c.congestion) {
			lossDetected = true
		}
	}
	if lossDetected {
		c.detectPersistentCongestion()
	}
	for slot := range c.recovery {
		r := &c.recovery[slot]
		if r.blocked {
			continue
		}
	flights:
		for _, flight := range r.pending {
			probe := probeDue && slot == probeSlot
			if flight.transmitted && !probe {
				continue
			}
			pn, size, err := c.sendPacket(slot, flight.frame, true, probe)
			switch err {
			case errAmplification:
				r.blocked = true
				continue
			case errCongested, errPaced:
				break flights
			case nil:
			default:
				return err
			}
			if r.sent == nil {
				r.sent = make(map[uint64]sentCryptoPacket)
			}
			if c.idle > 0 {
				r.pruneSent(pn)
			}
			r.sent[pn] = sentCryptoPacket{flight: flight, at: now, size: size, marked: c.ecn}
			c.congestion.sent(size)
			if c.ecn {
				r.markedSent++
			}
			rtt := c.rtt.smoothed
			if rtt == 0 {
				rtt = initialRTT
			}
			if c.paceAt.Before(now) {
				c.paceAt = now
			}
			c.paceAt = c.paceAt.Add(time.Duration(size) * rtt * 4 / (5 * time.Duration(c.congestion.window)))
			r.lastSent = now
			flight.latest, flight.transmitted = pn, true
			if probe {
				c.ptoCount++
				probeDue = false
			}
		}
	}
	return nil
}

func (c *udpHandshake) probeDeadline() (int, time.Time) {
	slot := -1
	var earliest time.Time
	for i, r := range c.recovery {
		if len(r.pending) == 0 || r.lastSent.IsZero() || r.blocked {
			continue
		}
		due := r.lastSent.Add(c.rtt.pto(c.ptoCount))
		if slot < 0 || due.Before(earliest) {
			slot, earliest = i, due
		}
	}
	return slot, earliest
}

// Acknowledged or outstanding packets break a run across both spaces.
func (c *udpHandshake) detectPersistentCongestion() {
	if c.rtt.firstSample.IsZero() {
		return
	}
	var packets []sentCryptoPacket
	for _, r := range c.recovery {
		for _, p := range r.sent {
			if !p.at.Before(c.rtt.firstSample) {
				packets = append(packets, p)
			}
		}
	}
	sort.Slice(packets, func(i, j int) bool {
		if packets[i].at.Equal(packets[j].at) {
			return (!packets[i].lost || packets[i].acked) && packets[j].lost && !packets[j].acked
		}
		return packets[i].at.Before(packets[j].at)
	})
	var first time.Time
	for _, p := range packets {
		if !p.lost || p.acked {
			first = time.Time{}
			continue
		}
		if first.IsZero() {
			first = p.at
		}
		if first.After(c.persistentThrough) && p.at.Sub(first) >= 3*c.rtt.pto(0) {
			c.congestion.window = minimumWindow
			c.congestion.threshold = minimumWindow
			c.congestion.credit = 0
			c.persistentThrough = p.at
			updateMetrics(func(m *Metrics) { m.Persistent++ })
		}
	}
}

func (c *udpHandshake) processECN(r *packetRecovery, ranges []ackRange, counts ecnCounts, ackPN uint64, now time.Time) {
	if !c.ecn {
		return
	}
	var latest time.Time
	for _, pn := range r.trackedACKs(ranges) {
		packet := r.sent[pn]
		if packet.marked {
			r.markedAcked++
			if packet.at.After(latest) {
				latest = packet.at
			}
		}
	}
	if r.ecnACKSeen && ackPN <= r.ecnACKPN {
		return
	}
	r.ecnACKSeen, r.ecnACKPN = true, ackPN
	old := r.peerMarks
	if counts.ect1 != 0 || counts.ect0+counts.ce < r.markedAcked ||
		counts.ce > r.markedSent || counts.ect0 > r.markedSent-counts.ce || counts.ect0 < old.ect0 || counts.ce < old.ce {
		c.ecn = false
		updateMetrics(func(m *Metrics) { m.ECNDisabled++ })
		return
	}
	r.peerMarks = counts
	if counts.ce > old.ce {
		if latest.IsZero() {
			latest = r.lastSent
		}
		c.congestion.event(latest, now)
		updateMetrics(func(m *Metrics) { m.CE += counts.ce - old.ce })
	}
}

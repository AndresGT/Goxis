package quiclab

import (
	"slices"

	"github.com/AndresGT/Goxis/internal/quicvarint"
)

const (
	// The kernel accepts 64 segments and one IP datagram of data per write.
	maxBatchPackets = 32
	maxBatchBytes   = 60 << 10
	maxACKRanges    = 32
	// maxDrain bounds the datagrams handled before attending the application.
	maxDrain = 16
)

// packetBatch joins packets of one size into a single system call. Only the
// last packet may be shorter.
type packetBatch struct {
	enabled     bool
	data        []byte
	size, count int
}

func (c *udpHandshake) queuePacket(packet []byte) error {
	b := &c.batch
	if b.count > 0 && (len(packet) > b.size || b.count == maxBatchPackets || len(b.data)+len(packet) > maxBatchBytes) {
		if err := c.flushBatch(); err != nil {
			return err
		}
	}
	if b.count == 0 {
		b.size = len(packet)
	}
	b.data = append(b.data, packet...)
	b.count++
	if len(packet) < b.size {
		return c.flushBatch()
	}
	return nil
}

func (c *udpHandshake) flushBatch() error {
	b := &c.batch
	if b.count == 0 {
		return nil
	}
	data, size, count := b.data, b.size, b.count
	b.data, b.count = b.data[:0], 0
	var control []byte
	if c.ecn {
		control = ecnControl(c.peer.Addr(), 2)
	}
	if count == 1 {
		_, _, err := c.socket.WriteMsgUDPAddrPort(data, control, c.peer)
		return err
	}
	if _, _, err := c.socket.WriteMsgUDPAddrPort(data, appendSegmentSize(slices.Clone(control), size), c.peer); err == nil {
		return nil
	}
	// Some interfaces cannot segment. Send this batch and later packets alone.
	b.enabled = false
	for len(data) > 0 {
		n := min(size, len(data))
		if _, _, err := c.socket.WriteMsgUDPAddrPort(data[:n], control, c.peer); err != nil {
			return err
		}
		data = data[n:]
	}
	return nil
}

// addRange records n in ascending, disjoint ranges and keeps the newest ones.
func addRange(ranges []ackRange, n uint64) []ackRange {
	i := len(ranges)
	for i > 0 && ranges[i-1].first > n {
		i--
	}
	switch {
	case i > 0 && n <= ranges[i-1].last:
		return ranges
	case i > 0 && n == ranges[i-1].last+1:
		ranges[i-1].last = n
		if i < len(ranges) && ranges[i].first == n+1 {
			ranges[i-1].last = ranges[i].last
			ranges = slices.Delete(ranges, i, i+1)
		}
	case i < len(ranges) && ranges[i].first == n+1:
		ranges[i].first = n
	default:
		ranges = slices.Insert(ranges, i, ackRange{n, n})
	}
	if len(ranges) > maxACKRanges {
		ranges = slices.Delete(ranges, 0, len(ranges)-maxACKRanges)
	}
	return ranges
}

// rangesACK encodes every range, newest first.
func rangesACK(ranges []ackRange, marks ecnCounts) []byte {
	kind := byte(2)
	if marks != (ecnCounts{}) {
		kind = 3
	}
	newest := ranges[len(ranges)-1]
	frame := intsFrame(kind, newest.last, 0, uint64(len(ranges)-1), newest.last-newest.first)
	low := newest.first
	for i := len(ranges) - 2; i >= 0; i-- {
		r := ranges[i]
		frame, _ = quicvarint.Append(frame, low-r.last-2)
		frame, _ = quicvarint.Append(frame, r.last-r.first)
		low = r.first
	}
	if kind == 3 {
		for _, count := range []uint64{marks.ect0, marks.ect1, marks.ce} {
			frame, _ = quicvarint.Append(frame, count)
		}
	}
	return frame
}

// sendACK acknowledges every packet handled since the last call.
func (c *udpHandshake) sendACK() error {
	if !c.ackDue {
		return nil
	}
	c.ackDue = false
	_, _, err := c.sendPacket(2, rangesACK(c.ackRanges, c.recovery[2].marks), false, false)
	return err
}

// hasQueued reports whether a read would return without waiting.
func (c *udpHandshake) hasQueued() bool {
	socket, ok := c.socket.(*labSessionSocket)
	return ok && len(socket.inbox) > 0
}

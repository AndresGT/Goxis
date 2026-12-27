package quiclab

import (
	"bytes"
	"errors"

	"github.com/AndresGT/Goxis/internal/quicvarint"
)

const (
	streamWindow       = 16 << 10
	connectionWindow   = 32 << 10
	streamCount        = 4
	labStreamCount     = 16
	labConnectionBytes = 256 << 10
	labChunk           = 900
	// A packet with this much stream data never exceeds 1200 bytes, the size
	// every QUIC path carries. Each stream sends a few per round.
	liveChunk         = 1130
	liveChunksPerPoll = 16
	liveWriteBuffer   = 64 << 10
	// Live windows bound receive throughput to one window per round trip and
	// the unread bytes kept for each stream and connection.
	liveStreamWindow     = 256 << 10
	liveConnectionWindow = 512 << 10
)

var errFlowControl = errors.New("quiclab: stream flow control limit exceeded")
var errStreamState = errors.New("quiclab: invalid stream state")

// StreamMessage is one complete sending direction. ID follows QUIC v1 stream
// numbering. Data is delivered only when FIN and all preceding bytes arrive.
type StreamMessage struct {
	ID        uint64
	Data      []byte
	ResetCode *uint64
}

// StreamExchange describes a bounded, packet-driven laboratory exchange.
type StreamExchange struct {
	Open     []StreamMessage
	Receive  func(StreamMessage) ([]StreamMessage, error)
	Expected int
	// ReadIncrementally selects which streams use Consume instead of Receive.
	ReadIncrementally func(id uint64) bool
	// Poll provides completed application writes and an optional drain gate.
	Poll func() (messages []StreamMessage, done bool, err error)
	// Produce supplies a chunk only when stream and connection credit are available.
	Produce map[uint64]func(maxBytes int) (data []byte, fin bool, err error)
	// Consume returns the number of bytes accepted. Returning zero pauses reads.
	// Callbacks must return promptly. The UDP loop retries paused callbacks.
	Consume func(id uint64, data []byte, fin bool) (int, error)
	// Stop maps incoming stream IDs to application error codes.
	Stop  map[uint64]uint64
	Reset func(id, code uint64)
	live  *Connection
}

type streamDirection struct {
	buffer         cryptoBuffer
	base           uint64
	highest        uint64
	consumed       uint64
	final          *uint64
	delivered      bool
	limit          uint64
	stopped, reset bool
}

type streamSession struct {
	plan                     StreamExchange
	server                   bool
	started                  bool
	applicationDone          bool
	opened                   map[uint64]bool
	sent                     map[uint64]bool
	incoming                 map[uint64]*streamDirection
	peer                     flowLimits
	sentBytes, receivedBytes uint64
	delivered                int
	dynamic                  bool
	localCredit              uint64
	localCounts              [2]uint64
	writes                   []*streamWrite
	sendLimits               map[uint64]uint64
	sendFinal                map[uint64]uint64
	resetSent                map[uint64]bool
	retired                  map[uint64]bool
	outgoingDone             map[uint64]bool
	closedStreams            [2][]ackRange
}

type flowLimits struct {
	connection, bidiLocal, bidiRemote, uni, bidiCount, uniCount uint64
	idle                                                        uint64 // milliseconds
}

func (f *flowLimits) set(id, n uint64) {
	switch id {
	case 1:
		f.idle = n
	case 4:
		f.connection = n
	case 5:
		f.bidiLocal = n
	case 6:
		f.bidiRemote = n
	case 7:
		f.uni = n
	case 8:
		f.bidiCount = n
	case 9:
		f.uniCount = n
	}
}

func (s *streamSession) receiveWindow() uint64 {
	if s.plan.live != nil {
		return liveStreamWindow
	}
	return streamWindow
}

func (s *streamSession) local(id uint64) bool { return (id&1 == 1) == s.server }

type streamWrite struct {
	idle    bool
	produce func(int) ([]byte, bool, error)
	message StreamMessage
	offset  uint64
}

func intsFrame(kind byte, values ...uint64) []byte {
	frame := []byte{kind}
	for _, value := range values {
		frame, _ = quicvarint.Append(frame, value)
	}
	return frame
}

func (s *streamSession) prepare(messages []StreamMessage) ([][]byte, error) {
	var frames [][]byte
	for _, m := range messages {
		local, uni := s.local(m.ID), m.ID&2 != 0
		if s.sent[m.ID] || !local && (uni || s.incoming[m.ID] == nil) {
			return nil, errStreamState
		}
		if m.ResetCode != nil {
			if local || *m.ResetCode > quicvarint.Max {
				return nil, errStreamState
			}
			s.sent[m.ID], s.resetSent[m.ID] = true, true
			frames = append(frames, intsFrame(4, m.ID, *m.ResetCode, 0))
			continue
		}
		limit, count := s.sendCredit(m.ID)
		maxStreams, maxBytes := uint64(streamCount), uint64(streamWindow)
		if s.dynamic {
			maxStreams, maxBytes = labStreamCount, maxCryptoBytes
		}
		size := uint64(len(m.Data))
		if m.ID/4 >= maxStreams || size > maxBytes || !s.dynamic && (local && m.ID/4 >= count ||
			size > limit || s.sentBytes+size > s.peer.connection) {
			return nil, errFlowControl
		}
		s.sent[m.ID] = true
		s.writes = append(s.writes, &streamWrite{message: StreamMessage{ID: m.ID, Data: bytes.Clone(m.Data)}})
	}
	return append(frames, s.flushWrites()...), nil
}

func (s *streamSession) registerProducers() error {
	for id, produce := range s.plan.Produce {
		if produce == nil || s.sent[id] || !s.local(id) || id/4 >= labStreamCount {
			return errStreamState
		}
		s.sent[id] = true
		s.writes = append(s.writes, &streamWrite{message: StreamMessage{ID: id}, produce: produce})
	}
	return nil
}

// pollApplication grants credit only for bytes accepted by Consume.
func (s *streamSession) incremental(id uint64) bool {
	return s.plan.Consume != nil && (s.plan.ReadIncrementally == nil || s.plan.ReadIncrementally(id))
}

func (s *streamSession) pollsApplication() bool {
	return s.plan.Consume != nil || len(s.plan.Produce) > 0 || s.plan.Poll != nil
}

func (s *streamSession) pollApplication() ([][]byte, error) {
	var frames [][]byte
	if s.plan.live != nil {
		frames = s.plan.live.poll(s)
	}
	if s.plan.Poll != nil {
		messages, done, err := s.plan.Poll()
		if err != nil {
			return nil, err
		}
		s.applicationDone = done
		frames, err = s.prepare(messages)
		if err != nil {
			return nil, err
		}
	}
	if s.plan.Consume != nil {
		chunk := uint64(4096)
		if s.plan.live != nil {
			chunk = 32 << 10
		}
		for id, d := range s.incoming {
			if !s.incremental(id) || d.delivered {
				continue
			}
			if d.stopped {
				frames = append(frames, s.discard(id, d)...)
				continue
			}
			end := min(d.base+uint64(d.buffer.next), d.consumed+chunk)
			fin := d.final != nil && end == *d.final
			if end == d.consumed && !fin {
				continue
			}
			data := d.buffer.data[d.consumed-d.base : end-d.base]
			n, err := s.plan.Consume(id, bytes.Clone(data), fin)
			if err != nil {
				return nil, err
			}
			if n < 0 || n > len(data) {
				return nil, errStreamState
			}
			d.consumed += uint64(n)
			if s.plan.live != nil && d.consumed-d.base >= liveStreamWindow/2 {
				d.discardPrefix()
			}
			frames = append(frames, s.consumeCredit(id, d, uint64(n))...)
			if fin && d.consumed == end {
				d.delivered = true
				s.delivered++
				d.buffer = cryptoBuffer{}
				frames = append(frames, s.retire(id)...)
			}
		}
	}
	keep := s.writes[:0]
	for _, w := range s.writes {
		if w.produce == nil {
			keep = append(keep, w)
			continue
		}
		id := w.message.ID
		limit, count := s.sendCredit(id)
		// The peer's stream count only limits streams opened by this endpoint.
		if s.local(id) && id/4 >= count {
			keep = append(keep, w)
			continue
		}
		connLimit, chunk, rounds := s.peer.connection, uint64(liveChunk), liveChunksPerPoll
		if s.plan.live == nil {
			limit, connLimit = min(limit, maxCryptoBytes), min(connLimit, labConnectionBytes)
			chunk, rounds = labChunk, 1
		}
		finished := false
		for range rounds {
			room := min(limit-w.offset, connLimit-s.sentBytes, chunk)
			// At the hard byte cap a producer can still finish with an empty FIN.
			if room == 0 && s.plan.live == nil && w.offset < maxCryptoBytes && s.sentBytes < labConnectionBytes {
				break
			}
			data, fin, err := w.produce(int(room))
			if err != nil {
				return nil, err
			}
			if uint64(len(data)) > room || s.plan.live == nil && room == 0 && !fin {
				return nil, errFlowControl
			}
			w.idle = len(data) == 0 && !fin
			if w.idle {
				break
			}
			kind := byte(0x0e)
			if fin {
				kind |= 1
			}
			frames = append(frames, append(intsFrame(kind, id, w.offset, uint64(len(data))), data...))
			w.offset += uint64(len(data))
			s.sentBytes += uint64(len(data))
			s.sendFinal[id] = w.offset
			s.opened[id] = true
			if fin {
				finished = true
				break
			}
		}
		if !finished {
			keep = append(keep, w)
		}
	}
	clear(s.writes[len(keep):])
	s.writes = keep
	return frames, nil
}

// discard finishes a stopped stream once its final size is known. A peer that
// had already sent everything does not answer STOP_SENDING with a reset.
func (s *streamSession) discard(id uint64, d *streamDirection) [][]byte {
	if s.plan.live == nil || d.final == nil {
		return nil
	}
	d.delivered = true
	s.delivered++
	d.buffer = cryptoBuffer{}
	unread := *d.final - d.consumed
	d.consumed = *d.final
	return append(s.releaseCredit(unread), s.retire(id)...)
}

func (s *streamSession) writesDrained() bool {
	for _, w := range s.writes {
		if s.plan.Poll == nil || w.produce == nil || !w.idle {
			return false
		}
	}
	return true
}

func (s *streamSession) consumeCredit(id uint64, d *streamDirection, n uint64) [][]byte {
	if n == 0 {
		return nil
	}
	frames := s.releaseCredit(n)
	if d.final == nil {
		limit := min(d.consumed+s.receiveWindow(), quicvarint.Max)
		if s.plan.live == nil {
			limit = min(limit, maxCryptoBytes)
		}
		if limit > d.limit {
			d.limit = limit
			frames = append(frames, intsFrame(0x11, id, limit))
		}
	}
	return frames
}

func (s *streamSession) sendCredit(id uint64) (limit, count uint64) {
	limit, count = s.peer.bidiLocal, s.peer.bidiCount
	if s.local(id) {
		limit = s.peer.bidiRemote
	}
	if id&2 != 0 {
		limit, count = s.peer.uni, s.peer.uniCount
	}
	return max(limit, s.sendLimits[id]), count
}

func (s *streamSession) flushWrites() [][]byte {
	var frames [][]byte
	keep := s.writes[:0]
	for _, w := range s.writes {
		id := w.message.ID
		if w.produce != nil {
			keep = append(keep, w)
			continue
		}
		if s.resetSent[id] {
			continue
		}
		limit, count := s.sendCredit(id)
		if s.local(id) && id/4 >= count {
			keep = append(keep, w)
			continue
		}
		for {
			size := uint64(len(w.message.Data))
			room := min(limit-w.offset, min(s.peer.connection, labConnectionBytes)-s.sentBytes)
			if w.offset < size && room == 0 {
				keep = append(keep, w)
				break
			}
			end := min(size, w.offset+min(room, 900))
			kind := byte(0x0e)
			if end == size {
				kind |= 1
			}
			frame := intsFrame(kind, id, w.offset, end-w.offset)
			frames = append(frames, append(frame, w.message.Data[w.offset:end]...))
			s.sentBytes += end - w.offset
			w.offset = end
			if s.sendFinal != nil {
				s.sendFinal[id] = end
			}
			if s.local(id) {
				s.opened[id] = true
			}
			if end == size {
				break
			}
		}
	}
	clear(s.writes[len(keep):])
	s.writes = keep
	return frames
}

func (s *streamSession) direction(id uint64) (*streamDirection, error) {
	local := s.local(id)
	if local && (id&2 != 0 || !s.opened[id]) {
		return nil, errStreamState
	}
	count := uint64(streamCount)
	if s.dynamic {
		count = s.localCounts[(id>>1)&1]
	}
	if id/4 >= count && !local {
		return nil, errFlowControl
	}
	d := s.incoming[id]
	if d == nil {
		d = &streamDirection{limit: s.receiveWindow()}
		if s.plan.live != nil {
			// Unread data plus the consumed prefix kept between compactions.
			d.buffer.limit = 2 * liveStreamWindow
		}
		s.incoming[id] = d
	}
	return d, nil
}

func (s *streamSession) account(d *streamDirection, end uint64, final bool) error {
	if end > d.limit {
		return errFlowControl
	}
	if d.final != nil && (end > *d.final || final && end != *d.final) || final && end < d.highest {
		return errStreamState
	}
	if end > d.highest {
		credit := uint64(connectionWindow)
		if s.dynamic {
			credit = s.localCredit
		}
		if end-d.highest > credit-s.receivedBytes {
			return errFlowControl
		}
		s.receivedBytes += end - d.highest
		d.highest = end
	}
	if final {
		d.final = &end
	}
	return nil
}

func (s *streamSession) retire(id uint64) [][]byte {
	d := s.incoming[id]
	if !s.dynamic || s.local(id) || s.retired[id] || d == nil || !d.delivered {
		return nil
	}
	if id&2 == 0 && !s.outgoingDone[id] {
		return nil
	}
	index := (id >> 1) & 1
	s.retired[id] = true
	if s.plan.live != nil {
		s.forgetStream(id)
	}
	if s.localCounts[index] >= 1<<60 || s.plan.live == nil && s.localCounts[index] >= labStreamCount {
		return nil
	}
	s.localCounts[index]++
	return [][]byte{intsFrame(0x12+byte(index), s.localCounts[index])}
}

func (s *streamSession) receive(payload []byte, kind uint64, r *bytes.Reader) ([]byte, [][]byte, error) {
	id, err := quicvarint.Read(r)
	if err != nil {
		return nil, nil, errPacket
	}
	var offset uint64
	if kind&4 != 0 {
		offset, err = quicvarint.Read(r)
		if err != nil {
			return nil, nil, errPacket
		}
	}
	n := uint64(r.Len())
	if kind&2 != 0 {
		n, err = quicvarint.Read(r)
		if err != nil || n > uint64(r.Len()) {
			return nil, nil, errPacket
		}
	}
	pos := len(payload) - r.Len()
	rest := payload[pos+int(n):]
	if s.streamClosed(id) {
		return rest, nil, nil
	}
	d, err := s.direction(id)
	if err != nil {
		return nil, nil, err
	}
	if offset > d.limit || n > d.limit-offset {
		return nil, nil, errFlowControl
	}
	end := offset + n
	if err = s.account(d, end, kind&1 != 0); err != nil {
		return nil, nil, err
	}
	if d.reset || d.stopped || s.dynamic && d.delivered {
		return rest, nil, nil
	}
	if s.dynamic {
		if code, ok := s.plan.Stop[id]; ok {
			if d.stopped {
				return rest, nil, nil
			}
			d.stopped = true
			return rest, [][]byte{intsFrame(5, id, code)}, nil
		}
	}
	oldNext := d.buffer.next
	skip := min(n, max(d.base, offset)-offset)
	if _, err = d.buffer.add(max(offset, d.base)-d.base, payload[pos+int(skip):pos+int(n)]); err != nil {
		return nil, nil, errStreamState
	}
	if s.incremental(id) {
		return rest, nil, nil
	}
	var frames [][]byte
	if s.dynamic && d.buffer.next > oldNext {
		d.consumed = uint64(d.buffer.next)
		if d.final == nil {
			limit := min(uint64(d.buffer.next)+streamWindow, maxCryptoBytes)
			if limit > d.limit && limit-d.limit >= streamWindow/2 {
				d.limit = limit
				frames = append(frames, intsFrame(0x11, id, limit))
			}
		}
		frames = append(frames, s.releaseCredit(uint64(d.buffer.next-oldNext))...)
	}
	if d.final == nil || d.delivered || uint64(d.buffer.next) != *d.final {
		return rest, frames, nil
	}
	d.delivered = true
	s.delivered++
	if s.dynamic {
		defer func() { d.buffer = cryptoBuffer{} }()
	}
	if s.plan.Receive != nil {
		reply, err := s.plan.Receive(StreamMessage{ID: id, Data: bytes.Clone(d.buffer.data[:*d.final])})
		if err != nil {
			return nil, nil, err
		}
		out, err := s.prepare(reply)
		if err != nil {
			return nil, nil, err
		}
		frames = append(frames, out...)
	}
	frames = append(frames, s.retire(id)...)
	return rest, frames, nil
}

func (s *streamSession) releaseCredit(n uint64) [][]byte {
	limit := min(s.localCredit+n, quicvarint.Max)
	if s.plan.live == nil {
		limit = min(limit, labConnectionBytes)
	}
	if limit == s.localCredit {
		return nil
	}
	s.localCredit = limit
	return [][]byte{intsFrame(0x10, limit)}
}

// Keep at most one receive window plus a consumed prefix between compactions.
func (d *streamDirection) discardPrefix() {
	n := int(d.consumed - d.base)
	d.buffer.next -= n
	d.buffer.data = d.buffer.data[:copy(d.buffer.data, d.buffer.data[n:])]
	d.buffer.present = d.buffer.present[:copy(d.buffer.present, d.buffer.present[n:])]
	d.base = d.consumed
}

// Closed stream numbers are coalesced into ranges. Gaps are bounded by the
// peer's active stream credit, even if a low-numbered stream stays open.
func (s *streamSession) streamClosed(id uint64) bool {
	if s.plan.live == nil || s.local(id) {
		return false
	}
	for _, span := range s.closedStreams[(id>>1)&1] {
		if id/4 >= span.first && id/4 <= span.last {
			return true
		}
	}
	return false
}

func (s *streamSession) forgetStream(id uint64) {
	index, number := (id>>1)&1, id/4
	ranges := s.closedStreams[index]
	first := 0
	for first < len(ranges) && ranges[first].last+1 < number {
		first++
	}
	merged := ackRange{number, number}
	last := first
	for last < len(ranges) && ranges[last].first <= merged.last+1 {
		merged.first = min(merged.first, ranges[last].first)
		merged.last = max(merged.last, ranges[last].last)
		last++
	}
	if first == last {
		ranges = append(ranges, ackRange{})
		copy(ranges[first+1:], ranges[first:])
	} else {
		copy(ranges[first+1:], ranges[last:])
		ranges = ranges[:len(ranges)-(last-first-1)]
	}
	ranges[first] = merged
	s.closedStreams[index] = ranges
	delete(s.incoming, id)
	delete(s.sent, id)
	delete(s.sendLimits, id)
	delete(s.sendFinal, id)
	delete(s.resetSent, id)
	delete(s.retired, id)
	delete(s.outgoingDone, id)
	delete(s.opened, id)
	s.plan.live.forget(id)
}

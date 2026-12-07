package quiclab

import (
	"bytes"

	"github.com/AndresGT/Goxis/internal/quicvarint"
)

func (s *streamSession) control(kind uint64, r *bytes.Reader) ([][]byte, error) {
	value, err := quicvarint.Read(r)
	if err != nil {
		return nil, errPacket
	}
	switch kind {
	case 0x10:
		s.peer.connection = max(s.peer.connection, value)
	case 0x12, 0x13:
		if value > 1<<60 {
			return nil, errFlowControl
		}
		if kind == 0x12 {
			s.peer.bidiCount = max(s.peer.bidiCount, value)
		} else {
			s.peer.uniCount = max(s.peer.uniCount, value)
		}
	case 0x11, 5:
		n, err := quicvarint.Read(r)
		if err != nil {
			return nil, errPacket
		}
		if s.local(value) && !s.opened[value] || !s.local(value) && (value&2 != 0 || s.incoming[value] == nil && (kind != 0x11 || value/4 >= s.localCounts[0])) {
			return nil, errStreamState
		}
		if kind == 0x11 {
			s.sendLimits[value] = max(s.sendLimits[value], n)
			break
		}
		if s.resetSent[value] {
			return nil, nil
		}
		s.resetSent[value] = true
		s.writesDelete(value)
		frames := [][]byte{intsFrame(4, value, n, s.sendFinal[value])}
		return append(frames, s.retire(value)...), nil
	case 4:
		code, err := quicvarint.Read(r)
		if err != nil {
			return nil, errPacket
		}
		final, err := quicvarint.Read(r)
		if err != nil {
			return nil, errPacket
		}
		d, err := s.direction(value)
		if err != nil {
			return nil, err
		}
		if err = s.account(d, final, true); err != nil {
			return nil, err
		}
		if d.delivered {
			return nil, nil
		}
		d.delivered, d.reset = true, true
		s.delivered++
		unreleased := final - d.consumed
		d.buffer = cryptoBuffer{}
		if s.plan.Reset != nil {
			s.plan.Reset(value, code)
		}
		return append(s.releaseCredit(unreleased), s.retire(value)...), nil
	default:
		return nil, errPacket
	}
	return s.flushWrites(), nil
}

func (s *streamSession) writesDelete(id uint64) {
	keep := s.writes[:0]
	for _, w := range s.writes {
		if w.message.ID != id {
			keep = append(keep, w)
		}
	}
	clear(s.writes[len(keep):])
	s.writes = keep
}

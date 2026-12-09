package qpack

import (
	"bufio"
	"io"
)

type Encoder struct {
	capacity, maxEntries, blocked uint64
	inserted, known, size         uint64
	entries                       []HeaderField
	outstanding                   map[uint64][]uint64
}

func NewEncoder(peerCapacity, blocked uint64) *Encoder {
	return &Encoder{
		capacity: min(peerCapacity, 4096), maxEntries: peerCapacity / 32,
		blocked: min(blocked, 4), outstanding: make(map[uint64][]uint64),
	}
}

func (e *Encoder) CapacityInstruction() []byte {
	return appendInteger(nil, 0x20, 5, e.capacity)
}

// Encode returns encoder instructions followed separately by a field section.
// The caller serializes instruction writes in the same order as Encode calls.
func (e *Encoder) Encode(id uint64, fields []HeaderField) (instructions, section []byte, required uint64) {
	blocked := uint64(0)
	for _, sections := range e.outstanding {
		for _, count := range sections {
			if count > e.known {
				blocked++
				break
			}
		}
	}
	canBlock := blocked < e.blocked
	// Limit pinned metadata even if the peer withholds decoder feedback.
	allowReferences := len(e.outstanding) < 128
	body := make([]byte, 0)
	for _, field := range fields {
		if !dynamicCandidate(field) || e.capacity == 0 {
			body = Append(body, field)
			continue
		}
		var index uint64
		for i, f := range e.entries {
			if f == field {
				index = e.inserted - uint64(len(e.entries)-i) + 1
				break
			}
		}
		if index == 0 {
			size := fieldSize(field)
			if size <= e.capacity && e.inserted < 1<<62-1 {
				// Only evict when every section using the table has been released
				// and the peer has processed all previous inserts. Current-section
				// references also keep their entries pinned.
				for e.size+size > e.capacity && len(e.outstanding) == 0 && required == 0 && e.known == e.inserted {
					e.size -= fieldSize(e.entries[0])
					e.entries[0] = HeaderField{}
					e.entries = e.entries[1:]
				}
				if e.size+size <= e.capacity {
					instructions = appendString(instructions, 0x40, 5, field.Name)
					instructions = appendString(instructions, 0, 7, field.Value)
					e.entries = append(e.entries, field)
					e.size += size
					e.inserted++
					index = e.inserted
				}
			}
		}
		if !allowReferences || index == 0 || index > e.known && !canBlock {
			body = Append(body, field)
			continue
		}
		// Base is zero when dynamic entries are referenced, so the one-based
		// insert count becomes a zero-based post-Base index.
		body = appendInteger(body, 0x10, 4, index-1)
		required = max(required, index)
	}
	if required == 0 {
		return instructions, append([]byte{0, 0}, body...), 0
	}
	e.outstanding[id] = append(e.outstanding[id], required)
	section = appendInteger(nil, 0, 8, required%(2*e.maxEntries)+1)
	section = appendInteger(section, 0x80, 7, required-1)
	return instructions, append(section, body...), required
}

func dynamicCandidate(f HeaderField) bool {
	// Only index response metadata whose value is safe to share across
	// streams. Per-request identifiers, credentials, and cookies stay literal.
	switch f.Name {
	case "cache-control", "content-type", "content-encoding", "vary", "server",
		"strict-transport-security", "content-security-policy", "x-content-type-options", "x-frame-options":
	default:
		return false
	}
	if len(f.Value) == 0 || len(f.Value) > 512 {
		return false
	}
	for _, i := range indexes[f.Name] {
		if static[i].Value == f.Value {
			return false
		}
	}
	return true
}

func ReadDecoderInstruction(r *bufio.Reader) (byte, uint64, error) {
	b, err := r.ReadByte()
	if err != nil {
		return 0, 0, err
	}
	bits := uint(6)
	if b&0x80 != 0 {
		bits = 7
	}
	n, err := readInteger(r, b, bits)
	if err == io.EOF {
		err = io.ErrUnexpectedEOF
	}
	return b & 0xc0, n, err
}

func (e *Encoder) Feedback(kind byte, n uint64) error {
	switch {
	case kind&0x80 != 0:
		sections := e.outstanding[n]
		if len(sections) == 0 {
			return errFieldSection
		}
		e.known = max(e.known, sections[0])
		if len(sections) == 1 {
			delete(e.outstanding, n)
		} else {
			e.outstanding[n] = sections[1:]
		}
	case kind == 0x40:
		delete(e.outstanding, n)
	default:
		if n == 0 || n > e.inserted-e.known {
			return errFieldSection
		}
		e.known += n
	}
	return nil
}

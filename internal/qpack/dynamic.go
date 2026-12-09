package qpack

import (
	"bufio"
	"context"
	"errors"
	"io"
	"sync"
)

var ErrDecompression = errors.New("qpack: decompression failed")

type Table struct {
	mu                            sync.Mutex
	max, capacity, size, inserted uint64
	maxBlocked, blocked           int
	entries                       []HeaderField
	changed                       chan struct{}
}

func NewTable(capacity uint64, blocked int) *Table {
	return &Table{max: capacity, maxBlocked: blocked, changed: make(chan struct{})}
}

func fieldSize(f HeaderField) uint64 { return uint64(len(f.Name)+len(f.Value)) + 32 }

func (t *Table) evict(target uint64) {
	for t.size > target {
		t.size -= fieldSize(t.entries[0])
		t.entries[0] = HeaderField{}
		t.entries = t.entries[1:]
	}
}

func (t *Table) lookup(index uint64) (HeaderField, error) {
	first := t.inserted - uint64(len(t.entries))
	if index < first || index >= t.inserted {
		return HeaderField{}, errFieldSection
	}
	return t.entries[index-first], nil
}

func (t *Table) InsertCount() uint64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.inserted
}

func (t *Table) ReadInstruction(r *bufio.Reader) error {
	b, err := r.ReadByte()
	if err != nil {
		return err
	}
	t.mu.Lock()
	capacity := t.capacity
	t.mu.Unlock()
	var field HeaderField
	switch {
	case b&0x80 != 0:
		i, err := readInteger(r, b, 6)
		if err != nil {
			return err
		}
		field, err = t.encoderReference(i, b&0x40 != 0)
		if err != nil {
			return err
		}
	case b&0x40 != 0:
		field.Name, err = readString(r, b, 5, capacity)
		if err != nil {
			return err
		}
	case b&0x20 != 0:
		size, err := readInteger(r, b, 5)
		if err != nil || size > t.max {
			return errFieldSection
		}
		t.mu.Lock()
		defer t.mu.Unlock()
		t.capacity = size
		t.evict(size)
		return nil
	default:
		i, err := readInteger(r, b, 5)
		if err != nil {
			return err
		}
		field, err = t.encoderReference(i, false)
		if err != nil {
			return err
		}
		return t.insert(field)
	}
	first, err := r.ReadByte()
	if err != nil {
		return io.ErrUnexpectedEOF
	}
	field.Value, err = readString(r, first, 7, capacity)
	if err != nil {
		return err
	}
	return t.insert(field)
}

func (t *Table) encoderReference(i uint64, isStatic bool) (HeaderField, error) {
	if isStatic {
		if i >= uint64(len(static)) {
			return HeaderField{}, errFieldSection
		}
		return static[i], nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if i >= t.inserted {
		return HeaderField{}, errFieldSection
	}
	return t.lookup(t.inserted - i - 1)
}

func (t *Table) insert(f HeaderField) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	size := fieldSize(f)
	if size > t.capacity || t.inserted == 1<<62-1 {
		return errFieldSection
	}
	t.evict(t.capacity - size)
	t.entries = append(t.entries, f)
	t.size += size
	t.inserted++
	close(t.changed)
	t.changed = make(chan struct{})
	return nil
}

func readInteger(r io.ByteReader, b byte, bits uint) (uint64, error) {
	mask := uint64(1<<bits - 1)
	n := uint64(b) & mask
	if n < mask {
		return n, nil
	}
	for shift := uint(0); shift < 63; shift += 7 {
		b, err := r.ReadByte()
		if err != nil {
			return 0, io.ErrUnexpectedEOF
		}
		v := uint64(b & 127)
		if v > ((1<<62-1)-n)>>shift {
			break
		}
		n += v << shift
		if b&128 == 0 {
			return n, nil
		}
	}
	return 0, errFieldSection
}

func readString(r *bufio.Reader, b byte, bits uint, limit uint64) (string, error) {
	n, err := readInteger(r, b, bits)
	if err != nil || n > limit {
		return "", errFieldSection
	}
	data := make([]byte, int(n))
	if _, err := io.ReadFull(r, data); err != nil {
		return "", io.ErrUnexpectedEOF
	}
	return decodeString(data, b&(1<<bits) != 0)
}

// Decode waits for the insert count required by this section. It snapshots
// decoded fields under the table lock so concurrent eviction cannot change them.
func (t *Table) Decode(ctx context.Context, data []byte, maxBytes int) ([]HeaderField, uint64, error) {
	d := decoder{data: data}
	encoded, err := d.integer(8)
	if err != nil || len(d.data) == 0 {
		return nil, 0, ErrDecompression
	}
	negative := d.data[0]&128 != 0
	delta, err := d.integer(7)
	if err != nil || delta > 1<<62-1 {
		return nil, 0, ErrDecompression
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	required, ok := t.required(encoded)
	if !ok || negative && delta >= required {
		return nil, 0, ErrDecompression
	}
	base := required + delta
	if negative {
		base = required - delta - 1
	}
	if required > t.inserted {
		if t.blocked >= t.maxBlocked {
			return nil, 0, ErrDecompression
		}
		t.blocked++
		defer func() { t.blocked-- }()
		for required > t.inserted {
			changed := t.changed
			t.mu.Unlock()
			select {
			case <-ctx.Done():
			case <-changed:
			}
			t.mu.Lock()
			if err := ctx.Err(); err != nil {
				return nil, required, err
			}
		}
	}
	var fields []HeaderField
	var largest uint64
	d.resolve = func(i uint64, post bool) (HeaderField, error) {
		var index uint64
		if post {
			index = base + i
			if index < base {
				return HeaderField{}, errFieldSection
			}
		} else {
			if i >= base {
				return HeaderField{}, errFieldSection
			}
			index = base - i - 1
		}
		if index >= required {
			return HeaderField{}, errFieldSection
		}
		largest = max(largest, index+1)
		return t.lookup(index)
	}
	for len(d.data) > 0 {
		f, err := d.field()
		if err != nil {
			return nil, required, ErrDecompression
		}
		maxBytes -= int(fieldSize(f))
		if maxBytes < 0 {
			return nil, required, ErrDecompression
		}
		fields = append(fields, f)
	}
	if largest != required {
		return nil, required, ErrDecompression
	}
	return fields, required, nil
}

func (t *Table) required(encoded uint64) (uint64, bool) {
	if encoded == 0 {
		return 0, true
	}
	maxEntries := t.max / 32
	full := 2 * maxEntries
	if encoded > full {
		return 0, false
	}
	maxValue := t.inserted + maxEntries
	required := maxValue/full*full + encoded - 1
	if required > maxValue {
		if required <= full {
			return 0, false
		}
		required -= full
	}
	return required, required != 0
}

func SectionAck(id uint64) []byte   { return appendInteger(nil, 0x80, 7, id) }
func CancelStream(id uint64) []byte { return appendInteger(nil, 0x40, 6, id) }

func InsertCountIncrement(n uint64) []byte { return appendInteger(nil, 0, 6, n) }

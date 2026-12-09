// Package qpack implements RFC 9204 field sections with zero dynamic capacity.
package qpack

import (
	"errors"
	"io"

	"golang.org/x/net/http2/hpack"
)

type HeaderField struct{ Name, Value string }

var errFieldSection = errors.New("qpack: invalid or unsupported field section")

var indexes = func() map[string][]int {
	index := make(map[string][]int)
	for i, field := range static {
		index[field.Name] = append(index[field.Name], i)
	}
	return index
}()

// Append adds a single field line to dst, after the two-byte section prefix.
func Append(dst []byte, field HeaderField) []byte {
	indices := indexes[field.Name]
	for _, i := range indices {
		if static[i].Value == field.Value {
			return appendInteger(dst, 0xc0, 6, uint64(i))
		}
	}
	if len(indices) != 0 {
		dst = appendInteger(dst, 0x50, 4, uint64(indices[0]))
	} else {
		dst = appendString(dst, 0x20, 3, field.Name)
	}
	return appendString(dst, 0, 7, field.Value)
}

func appendString(dst []byte, flags byte, bits uint, s string) []byte {
	if size := hpack.HuffmanEncodeLength(s); size < uint64(len(s)) {
		dst = appendInteger(dst, flags|1<<bits, bits, size)
		return hpack.AppendHuffmanString(dst, s)
	}
	return append(appendInteger(dst, flags, bits, uint64(len(s))), s...)
}

func appendInteger(dst []byte, flags byte, bits uint, n uint64) []byte {
	maximum := uint64(1<<bits - 1)
	if n < maximum {
		return append(dst, flags|byte(n))
	}
	dst = append(dst, flags|byte(maximum))
	for n -= maximum; n >= 128; n >>= 7 {
		dst = append(dst, byte(n&127)|128)
	}
	return append(dst, byte(n))
}

type decoder struct {
	data    []byte
	resolve func(uint64, bool) (HeaderField, error)
}

// Decode returns an iterator over the fields in one encoded section.
func Decode(data []byte) func() (HeaderField, error) {
	d := decoder{data: data}
	count, err := d.integer(8)
	if err != nil || count != 0 {
		return func() (HeaderField, error) { return HeaderField{}, errFieldSection }
	}
	// A static-only block may use any nonnegative Base.
	if len(d.data) == 0 || d.data[0]&0x80 != 0 {
		return func() (HeaderField, error) { return HeaderField{}, errFieldSection }
	}
	if _, err := d.integer(7); err != nil {
		return func() (HeaderField, error) { return HeaderField{}, errFieldSection }
	}
	return d.field
}

func (d *decoder) integer(bits uint) (uint64, error) {
	if len(d.data) == 0 {
		return 0, errFieldSection
	}
	mask := uint64(1<<bits - 1)
	value := uint64(d.data[0]) & mask
	d.data = d.data[1:]
	if value != mask {
		return value, nil
	}
	for shift := uint(0); shift < 64 && len(d.data) != 0; shift += 7 {
		b := d.data[0]
		d.data = d.data[1:]
		chunk := uint64(b & 127)
		if chunk > (^uint64(0)-value)>>shift {
			break
		}
		value += chunk << shift
		if b&128 == 0 {
			return value, nil
		}
	}
	return 0, errFieldSection
}

func (d *decoder) string(bits uint) (string, error) {
	huffman := len(d.data) != 0 && d.data[0]&(1<<bits) != 0
	size, err := d.integer(bits)
	if err != nil || size > uint64(len(d.data)) {
		return "", errFieldSection
	}
	raw := d.data[:size]
	d.data = d.data[size:]
	return decodeString(raw, huffman)
}

func decodeString(raw []byte, huffman bool) (string, error) {
	if huffman {
		return hpack.HuffmanDecodeToString(raw)
	}
	return string(raw), nil
}

func (d *decoder) field() (HeaderField, error) {
	if len(d.data) == 0 {
		return HeaderField{}, io.EOF
	}
	var field HeaderField
	var err error
	flags := d.data[0]
	switch {
	case flags&0xc0 == 0xc0:
		i, err := d.integer(6)
		if err != nil || i >= uint64(len(static)) {
			return field, errFieldSection
		}
		return static[i], nil
	case flags&0xd0 == 0x50:
		i, err := d.integer(4)
		if err != nil || i >= uint64(len(static)) {
			return field, errFieldSection
		}
		field.Name = static[i].Name
	case flags&0xe0 == 0x20:
		field.Name, err = d.string(3)
		if err != nil {
			return field, err
		}
	case d.resolve != nil && flags&0x80 != 0:
		i, err := d.integer(6)
		if err != nil {
			return field, err
		}
		return d.resolve(i, false)
	case d.resolve != nil && flags&0xf0 == 0x10:
		i, err := d.integer(4)
		if err != nil {
			return field, err
		}
		return d.resolve(i, true)
	case d.resolve != nil && (flags&0xd0 == 0x40 || flags&0xf0 == 0):
		post := flags&0x40 == 0
		bits := uint(4)
		if post {
			bits = 3
		}
		i, err := d.integer(bits)
		if err != nil {
			return field, err
		}
		name, err := d.resolve(i, post)
		if err != nil {
			return field, err
		}
		field.Name = name.Name
	default:
		return field, errFieldSection
	}
	field.Value, err = d.string(7)
	return field, err
}

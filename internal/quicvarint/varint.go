package quicvarint

import (
	"encoding/binary"
	"errors"
	"io"
)

const Max = (1 << 62) - 1

var ErrOverflow = errors.New("QUIC variable-length integer exceeds 62 bits")

// Append writes the shortest encoding from RFC 9000, section 16.
func Append(dst []byte, value uint64) ([]byte, error) {
	switch {
	case value < 1<<6:
		return append(dst, byte(value)), nil
	case value < 1<<14:
		return binary.BigEndian.AppendUint16(dst, uint16(value)|1<<14), nil
	case value < 1<<30:
		return binary.BigEndian.AppendUint32(dst, uint32(value)|2<<30), nil
	case value <= Max:
		return binary.BigEndian.AppendUint64(dst, value|3<<62), nil
	default:
		return dst, ErrOverflow
	}
}

// Read accepts any permitted encoding, including wider encodings.
func Read(r io.ByteReader) (uint64, error) {
	first, err := r.ReadByte()
	if err != nil {
		return 0, err
	}
	size := 1 << (first >> 6)
	value := uint64(first & 0x3f)
	for i := 1; i < size; i++ {
		next, err := r.ReadByte()
		if err == io.EOF {
			return 0, io.ErrUnexpectedEOF
		}
		if err != nil {
			return 0, err
		}
		value = value<<8 | uint64(next)
	}
	return value, nil
}

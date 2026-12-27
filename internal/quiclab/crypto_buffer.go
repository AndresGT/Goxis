package quiclab

import "errors"

const maxCryptoBytes = 64 << 10

var errCryptoBuffer = errors.New("quiclab: invalid or conflicting CRYPTO fragment")

// cryptoBuffer holds a bounded TLS transcript at a single encryption level.
// Retaining the delivered prefix lets us check overlapping retransmissions.
type cryptoBuffer struct {
	data    []byte
	present []bool
	next    int
	limit   int // zero selects maxCryptoBytes
}

func (b *cryptoBuffer) add(offset uint64, data []byte) ([]byte, error) {
	limit := uint64(maxCryptoBytes)
	if b.limit > 0 {
		limit = uint64(b.limit)
	}
	if offset > limit || uint64(len(data)) > limit-offset {
		return nil, errCryptoBuffer
	}
	if len(data) == 0 {
		return nil, nil
	}
	start := int(offset)
	end := start + len(data)
	for i, value := range data {
		pos := start + i
		if pos < len(b.present) && b.present[pos] && b.data[pos] != value {
			return nil, errCryptoBuffer
		}
	}
	if end > len(b.data) {
		b.data = append(b.data, make([]byte, end-len(b.data))...)
		b.present = append(b.present, make([]bool, end-len(b.present))...)
	}
	copy(b.data[start:end], data)
	for i := start; i < end; i++ {
		b.present[i] = true
	}
	first := b.next
	for b.next < len(b.present) && b.present[b.next] {
		b.next++
	}
	return b.data[first:b.next], nil
}

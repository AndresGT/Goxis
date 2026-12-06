package quiclab

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"github.com/AndresGT/Goxis/internal/quicvarint"
)

// Packet contains invariant metadata necessary for removing header protection.
type Packet struct {
	Wire              []byte
	DCID, SCID, Token []byte
	PNOffset          int
	Long              bool
	Type              uint8 // Valid for long headers: 0 Initial, 2 Handshake.
}

// ParsePacket parses the first protected QUIC v1 packet of a datagram.
// A short header consumes the remaining datagram.
func ParsePacket(datagram []byte, shortDCIDLen int) (Packet, error) {
	if len(datagram) == 0 || datagram[0]&0x40 == 0 {
		return Packet{}, errPacket
	}
	p := Packet{Long: datagram[0]&0x80 != 0}
	if !p.Long {
		if shortDCIDLen < 0 || shortDCIDLen > 20 || len(datagram) < 1+shortDCIDLen+20 {
			return Packet{}, errPacket
		}
		p.PNOffset = 1 + shortDCIDLen
		p.DCID = datagram[1:p.PNOffset]
		p.Wire = datagram
		return p, nil
	}
	if len(datagram) < 7 || binary.BigEndian.Uint32(datagram[1:5]) != 1 {
		return Packet{}, errPacket
	}
	p.Type = (datagram[0] >> 4) & 3
	if p.Type != 0 && p.Type != 2 {
		return Packet{}, fmt.Errorf("quiclab: unsupported long packet type %d", p.Type)
	}
	offset := 5
	cids := []*[]byte{&p.DCID, &p.SCID}
	for _, cid := range cids {
		if offset >= len(datagram) {
			return Packet{}, errPacket
		}
		size := int(datagram[offset])
		offset++
		if size > 20 || size > len(datagram)-offset {
			return Packet{}, errPacket
		}
		*cid = datagram[offset : offset+size]
		offset += size
	}
	r := bytes.NewReader(datagram[offset:])
	if p.Type == 0 {
		size, err := quicvarint.Read(r)
		if err != nil || size > uint64(r.Len()) {
			return Packet{}, errPacket
		}
		offset = len(datagram) - r.Len()
		p.Token = datagram[offset : offset+int(size)]
		r = bytes.NewReader(datagram[offset+int(size):])
	}
	length, err := quicvarint.Read(r)
	if err != nil || length < 20 || length > uint64(r.Len()) {
		return Packet{}, errPacket
	}
	p.PNOffset = len(datagram) - r.Len()
	p.Wire = datagram[:p.PNOffset+int(length)]
	return p, nil
}

// SealLong builds an Initial or Handshake packet with a four-byte packet number.
// Datagram padding policy, including the minimum Initial datagram size, is
// owned by the caller.
func SealLong(keys *Keys, kind uint8, dcid, scid, token, payload []byte, pn uint64) ([]byte, error) {
	if len(dcid) > 20 || len(scid) > 20 || (kind != 0 && (kind != 2 || len(token) != 0)) {
		return nil, errPacket
	}
	header := []byte{0xc3 | kind<<4, 0, 0, 0, 1, byte(len(dcid))}
	header = append(header, dcid...)
	header = append(header, byte(len(scid)))
	header = append(header, scid...)
	if kind == 0 {
		header, _ = quicvarint.Append(header, uint64(len(token)))
		header = append(header, token...)
	}
	header, err := quicvarint.Append(header, uint64(len(payload))+20)
	if err != nil {
		return nil, err
	}
	header = append(header, 0, 0, 0, 0)
	return keys.Seal(header, payload, pn)
}

// AppendCryptoFrame encodes a TLS CRYPTO fragment with a caller-managed offset.
func AppendCryptoFrame(dst []byte, offset uint64, data []byte) ([]byte, error) {
	if offset > quicvarint.Max || uint64(len(data)) > quicvarint.Max-offset {
		return dst, errPacket
	}
	dst, _ = quicvarint.Append(append(dst, 6), offset)
	dst, _ = quicvarint.Append(dst, uint64(len(data)))
	return append(dst, data...), nil
}

// ParseCryptoFrame reads one CRYPTO frame and returns its unconsumed suffix.
func ParseCryptoFrame(payload []byte) (offset uint64, data, rest []byte, err error) {
	r := bytes.NewReader(payload)
	kind, err := quicvarint.Read(r)
	if err != nil || kind != 6 {
		return 0, nil, nil, errPacket
	}
	offset, err = quicvarint.Read(r)
	if err != nil {
		return 0, nil, nil, errPacket
	}
	size, err := quicvarint.Read(r)
	if err != nil || size > uint64(r.Len()) || size > quicvarint.Max-offset {
		return 0, nil, nil, errPacket
	}
	start := len(payload) - r.Len()
	end := start + int(size)
	return offset, payload[start:end], payload[end:], nil
}

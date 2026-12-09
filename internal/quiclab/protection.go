// Package quiclab implements experimental QUIC v1 primitives for offline tests.
package quiclab

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"hash"

	"golang.org/x/crypto/chacha20"
	"golang.org/x/crypto/chacha20poly1305"
)

const MaxPacketNumber = uint64(1<<62 - 1)

var errPacket = errors.New("quiclab: invalid packet")

// Keys holds the AEAD and header protection keys for one direction and level.
type Keys struct {
	aead   cipher.AEAD
	iv     []byte
	mask   func([]byte) [5]byte
	suite  uint16
	secret []byte
}

func expand(h func() hash.Hash, secret []byte, label string, size int) ([]byte, error) {
	label = "tls13 " + label
	info := binary.BigEndian.AppendUint16(nil, uint16(size))
	info = append(info, byte(len(label)))
	info = append(info, label...)
	return hkdf.Expand(h, secret, string(append(info, 0)), size)
}

func InitialKeys(dcid []byte, server bool) (*Keys, error) {
	if len(dcid) > 20 {
		return nil, errPacket
	}
	salt := []byte{0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a}
	initial, err := hkdf.Extract(sha256.New, dcid, salt)
	if err != nil {
		return nil, err
	}
	label := "client in"
	if server {
		label = "server in"
	}
	secret, err := expand(sha256.New, initial, label, 32)
	if err != nil {
		return nil, err
	}
	return TrafficKeys(tls.TLS_AES_128_GCM_SHA256, secret)
}

func TrafficKeys(suite uint16, secret []byte) (*Keys, error) {
	var h func() hash.Hash = sha256.New
	size := 32
	switch suite {
	case tls.TLS_AES_128_GCM_SHA256:
		size = 16
	case tls.TLS_AES_256_GCM_SHA384:
		h = sha512.New384
	case tls.TLS_CHACHA20_POLY1305_SHA256:
	default:
		return nil, errors.New("quiclab: unsupported TLS cipher suite")
	}
	if len(secret) != h().Size() {
		return nil, errors.New("quiclab: invalid traffic secret size")
	}
	key, err := expand(h, secret, "quic key", size)
	if err != nil {
		return nil, err
	}
	iv, err := expand(h, secret, "quic iv", 12)
	if err != nil {
		return nil, err
	}
	hp, err := expand(h, secret, "quic hp", size)
	if err != nil {
		return nil, err
	}
	k := &Keys{iv: iv, suite: suite, secret: append([]byte(nil), secret...)}
	if suite == tls.TLS_CHACHA20_POLY1305_SHA256 {
		k.aead, err = chacha20poly1305.New(key)
		k.mask = func(sample []byte) (mask [5]byte) {
			stream, _ := chacha20.NewUnauthenticatedCipher(hp, sample[4:16])
			stream.SetCounter(binary.LittleEndian.Uint32(sample[:4]))
			var block [64]byte
			stream.XORKeyStream(block[:], block[:])
			copy(mask[:], block[:])
			return
		}
		return k, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	k.aead, err = cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	hpBlock, err := aes.NewCipher(hp)
	if err != nil {
		return nil, err
	}
	k.mask = func(sample []byte) (mask [5]byte) {
		var out [16]byte
		hpBlock.Encrypt(out[:], sample[:16])
		copy(mask[:], out[:])
		return
	}
	return k, nil
}

func (k *Keys) nonce(pn uint64) [12]byte {
	var nonce [12]byte
	copy(nonce[:], k.iv)
	binary.BigEndian.PutUint64(nonce[4:], binary.BigEndian.Uint64(nonce[4:])^pn)
	return nonce
}

func headerMask(first byte) byte {
	if first&0x80 != 0 {
		return 0x0f
	}
	return 0x1f
}

// Seal protects one packet. header includes the unprotected packet number.
// The caller owns packet-number allocation, AEAD usage limits, and key lifetime.
func (k *Keys) Seal(header, payload []byte, pn uint64) ([]byte, error) {
	if len(header) == 0 || pn > MaxPacketNumber {
		return nil, errPacket
	}
	pnLen := int(header[0]&3) + 1
	offset := len(header) - pnLen
	if offset < 1 || len(payload)+k.aead.Overhead() < 20-pnLen {
		return nil, errPacket
	}
	wire := append([]byte(nil), header...)
	for i := range pnLen {
		wire[offset+pnLen-1-i] = byte(pn >> (8 * i))
	}
	nonce := k.nonce(pn)
	wire = k.aead.Seal(wire, nonce[:], payload, wire)
	mask := k.mask(wire[offset+4 : offset+20])
	wire[0] ^= mask[0] & headerMask(wire[0])
	for i := range pnLen {
		wire[offset+i] ^= mask[i+1]
	}
	return wire, nil
}

// Open authenticates a single packet. expected is the next expected number in
// this packet number space, or zero before receiving any packet.
func (k *Keys) Open(wire []byte, offset int, expected uint64) ([]byte, uint64, []byte, error) {
	header, pn, err := k.unprotect(wire, offset, expected)
	if err != nil {
		return nil, 0, nil, err
	}
	payload, err := k.openPayload(wire, header, pn)
	return header, pn, payload, err
}

func (k *Keys) unprotect(wire []byte, offset int, expected uint64) ([]byte, uint64, error) {
	if offset < 1 || offset > len(wire)-20 || expected > MaxPacketNumber+1 {
		return nil, 0, errPacket
	}
	mask := k.mask(wire[offset+4 : offset+20])
	first := wire[0] ^ (mask[0] & headerMask(wire[0]))
	pnLen := int(first&3) + 1
	header := append([]byte(nil), wire[:offset+pnLen]...)
	header[0] = first
	var truncated uint64
	for i := range pnLen {
		header[offset+i] ^= mask[i+1]
		truncated = truncated<<8 | uint64(header[offset+i])
	}
	pn := reconstructPacketNumber(truncated, pnLen, expected)
	if pn > MaxPacketNumber {
		return nil, 0, errPacket
	}
	return header, pn, nil
}

func (k *Keys) openPayload(wire, header []byte, pn uint64) ([]byte, error) {
	nonce := k.nonce(pn)
	payload, err := k.aead.Open(nil, nonce[:], wire[len(header):], header)
	if err != nil {
		return nil, err
	}
	first := header[0]
	reserved := byte(0x18)
	if first&0x80 != 0 {
		reserved = 0x0c
	}
	if first&reserved != 0 {
		return nil, errPacket
	}
	return payload, nil
}

func reconstructPacketNumber(truncated uint64, length int, expected uint64) uint64 {
	window := uint64(1) << (8 * length)
	half := window / 2
	candidate := (expected & ^(window - 1)) | truncated
	switch {
	case candidate+half <= expected && candidate <= MaxPacketNumber-window:
		return candidate + window
	case candidate > expected+half && candidate >= window:
		return candidate - window
	default:
		return candidate
	}
}

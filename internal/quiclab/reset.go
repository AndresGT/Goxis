package quiclab

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"net/netip"
)

const minResetSize = 21

var errStatelessReset = errors.New("quiclab: peer stateless reset")

func resetToken(key *[32]byte, cid []byte) [16]byte {
	mac := hmac.New(sha256.New, key[:])
	_, _ = mac.Write(cid)
	var token [16]byte
	copy(token[:], mac.Sum(nil))
	return token
}

func makeStatelessReset(key *[32]byte, cid []byte, incoming int) ([]byte, error) {
	if incoming <= minResetSize {
		return nil, nil
	}
	wire := make([]byte, min(incoming-1, 43))
	if _, err := rand.Read(wire[:len(wire)-16]); err != nil {
		return nil, err
	}
	wire[0] = wire[0]&0x3f | 0x40
	token := resetToken(key, cid)
	copy(wire[len(wire)-16:], token[:])
	return wire, nil
}

func (s *labSessionSocket) syncResetTokens(peer netip.AddrPort, cids map[uint64]peerCID) {
	r := s.registry
	r.Lock()
	defer r.Unlock()
	for _, route := range s.resetRoutes {
		if r.resets[route] == s {
			delete(r.resets, route)
		}
	}
	s.resetRoutes = s.resetRoutes[:0]
	for seq, cid := range cids {
		if seq == 0 || cid.retired {
			continue
		}
		route := resetRoute{peer, cid.token}
		if r.resets[route] == nil {
			r.resets[route] = s
			s.resetRoutes = append(s.resetRoutes, route)
		}
	}
}

func (c *udpHandshake) matchesReset(wire []byte) bool {
	if len(wire) < minResetSize {
		return false
	}
	match := false
	tail := wire[len(wire)-16:]
	for seq, cid := range c.peerCIDs {
		if seq != 0 && !cid.retired && hmac.Equal(cid.token[:], tail) {
			match = true
		}
	}
	return match
}

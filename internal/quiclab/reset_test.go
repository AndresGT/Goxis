package quiclab

import (
	"bytes"
	"testing"
)

func TestStatelessResetSizeAndToken(t *testing.T) {
	key := [32]byte{1}
	cid := []byte("serverID")
	token := resetToken(&key, cid)
	for _, n := range []int{20, 21, 22, 40, 1200} {
		wire, err := makeStatelessReset(&key, cid, n)
		if err != nil {
			t.Fatal(err)
		}
		if n <= minResetSize {
			if len(wire) != 0 {
				t.Fatal("responded to undersized datagram")
			}
			continue
		}
		if len(wire) >= n || wire[0]&0xc0 != 0x40 || !bytes.Equal(wire[len(wire)-16:], token[:]) {
			t.Fatalf("invalid reset for %d-byte datagram", n)
		}
	}
	wire, err := makeStatelessReset(&key, cid, 50)
	if err != nil {
		t.Fatal(err)
	}
	c := udpHandshake{peerCIDs: map[uint64]peerCID{1: {token: token}}}
	if !c.matchesReset(wire) {
		t.Fatal("active peer token did not match")
	}
	c.peerCIDs[1] = peerCID{token: token, retired: true}
	if c.matchesReset(wire) {
		t.Fatal("retired peer token matched")
	}
}

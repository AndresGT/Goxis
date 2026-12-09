package quiclab

import (
	"bytes"
	"crypto/rand"
	"errors"
	"io"

	"github.com/AndresGT/Goxis/internal/quicvarint"
)

const (
	newConnectionID    = 0x18
	retireConnectionID = 0x19
	labCIDLimit        = 2
	// Bound sequence history independently of active ID count.
	maxLabCIDSequence = 64
)

var errConnectionID = errors.New("quiclab: invalid connection ID frame")

type issuedCID struct {
	id      []byte
	retired bool
}

type peerCID struct {
	id      []byte
	token   [16]byte
	retired bool
}

func (c *udpHandshake) issueCID() error {
	seq := uint64(len(c.localCIDs))
	if seq >= maxLabCIDSequence {
		return nil
	}
	id := make([]byte, len(c.localID))
	var token [16]byte
	if _, err := rand.Read(id); err != nil {
		return err
	}
	if _, err := rand.Read(token[:]); err != nil {
		return err
	}
	for _, existing := range c.localCIDs {
		if bytes.Equal(existing.id, id) {
			return errConnectionID
		}
	}
	if socket, ok := c.socket.(*labSessionSocket); ok {
		if !socket.routeCID(id, true) {
			return errConnectionID
		}
		if c.idle > 0 {
			token = resetToken(&socket.registry.resetKey, id)
		}
	}
	c.localCIDs = append(c.localCIDs, issuedCID{id: id})
	frame := append(intsFrame(newConnectionID, seq, 0), byte(len(id)))
	frame = append(frame, id...)
	c.queueStreamFrames([][]byte{append(frame, token[:]...)})
	return nil
}

func (c *udpHandshake) acceptsCID(id []byte, initial, long bool) bool {
	if initial && c.server && bytes.Equal(id, c.originalID) {
		return true
	}
	if long || len(c.localCIDs) == 0 {
		return bytes.Equal(id, c.localID)
	}
	for _, cid := range c.localCIDs {
		if !cid.retired && bytes.Equal(id, cid.id) {
			return true
		}
	}
	return false
}

func (c *udpHandshake) retireCID(r *bytes.Reader, destination []byte) error {
	seq, err := quicvarint.Read(r)
	if err != nil || seq >= uint64(len(c.localCIDs)) {
		return errConnectionID
	}
	cid := &c.localCIDs[seq]
	if bytes.Equal(cid.id, destination) {
		return errConnectionID
	}
	if cid.retired {
		return nil
	}
	cid.retired = true
	updateMetrics(func(m *Metrics) { m.CIDRetired++ })
	if socket, ok := c.socket.(*labSessionSocket); ok {
		socket.routeCID(cid.id, false)
	}
	return c.issueCID()
}

func (c *udpHandshake) receiveCID(r *bytes.Reader) error {
	seq, e := quicvarint.Read(r)
	prior, v := quicvarint.Read(r)
	size, w := r.ReadByte()
	if e != nil || v != nil || w != nil || seq >= maxLabCIDSequence || prior > seq || size == 0 || size > 20 || r.Len() < int(size)+16 {
		return errConnectionID
	}
	candidate := peerCID{id: make([]byte, size)}
	_, _ = io.ReadFull(r, candidate.id)
	_, _ = io.ReadFull(r, candidate.token[:])
	if c.peerCIDs == nil {
		c.peerCIDs = map[uint64]peerCID{0: {id: c.remoteID}}
	}
	if previous, ok := c.peerCIDs[seq]; ok {
		if !bytes.Equal(previous.id, candidate.id) || seq != 0 && previous.token != candidate.token {
			return errConnectionID
		}
		candidate.retired = previous.retired
	}
	for n, existing := range c.peerCIDs {
		if n != seq && (bytes.Equal(existing.id, candidate.id) || n != 0 && existing.token == candidate.token) {
			return errConnectionID
		}
	}
	c.peerCIDs[seq] = candidate
	c.retirePrior = max(c.retirePrior, prior)
	next := c.peerSequence
	if next < c.retirePrior || next == 0 && seq > 0 && !candidate.retired {
		next = maxLabCIDSequence
		for n, cid := range c.peerCIDs {
			if n >= c.retirePrior && n != c.peerSequence && !cid.retired {
				next = min(next, n)
			}
		}
		if next == maxLabCIDSequence {
			return errConnectionID
		}
	}
	active := 0
	for n, cid := range c.peerCIDs {
		if cid.retired {
			continue
		}
		if n < c.retirePrior || n != next && n == c.peerSequence {
			cid.retired = true
			c.peerCIDs[n] = cid
			c.queueStreamFrames([][]byte{intsFrame(retireConnectionID, n)})
		} else {
			active++
		}
	}
	if active > labCIDLimit {
		return errConnectionID
	}
	if c.peerSequence != next {
		updateMetrics(func(m *Metrics) { m.CIDRotated++ })
	}
	c.peerSequence = next
	if socket, ok := c.socket.(*labSessionSocket); ok && c.idle > 0 {
		socket.syncResetTokens(c.peer, c.peerCIDs)
	}
	return nil
}

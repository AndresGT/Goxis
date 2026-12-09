package quiclab

import (
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"io"
	"net/netip"
	"time"

	"github.com/AndresGT/Goxis/internal/quicvarint"
)

const pathChallenge = 0x1a
const pathResponse = 0x1b

type pathCandidate struct {
	largest            uint64
	address            netip.AddrPort
	token              [8]byte
	expires, nextProbe time.Time
	received, sent     int
}

func (c *udpHandshake) validatePath(wire []byte, from netip.AddrPort, now time.Time) error {
	// The laboratory supports NAT rebinding on the same IP only.
	if from.Addr() != c.peer.Addr() {
		return nil
	}
	p, err := ParsePacket(wire, len(c.localID))
	if err != nil || p.Long || !c.acceptsCID(p.DCID, false, false) {
		return nil
	}
	keys := c.tls.ReadKeys[tls.QUICEncryptionLevelApplication]
	if keys == nil {
		return nil
	}
	var pn uint64
	var payload []byte
	if c.application.read != nil {
		pn, payload, err = c.application.open(p.Wire, p.PNOffset, c.expected[2], c.sendPN[2], now, 3*c.rtt.pto(0), false)
	} else {
		_, pn, payload, err = keys.Open(p.Wire, p.PNOffset, c.expected[2])
	}
	if err == errKeyLimit {
		return err
	}
	if err != nil || pn >= c.packetLimit() || pn <= c.largestPathPacket {
		return nil
	}

	path := &c.candidate
	if !now.Before(path.expires) {
		*path = pathCandidate{address: from, expires: now.Add(3 * c.rtt.pto(0))}
		if _, err := rand.Read(path.token[:]); err != nil {
			return err
		}
	}
	if path.address != from || pn <= path.largest {
		return nil
	}
	path.largest = pn
	path.received += len(wire)
	r := bytes.NewReader(payload)
	// Probe packets emitted by the lab contain a path frame and padding.
	for r.Len() > 0 {
		kind, err := quicvarint.Read(r)
		if err != nil {
			break
		}
		if kind == 0 {
			continue
		}
		if kind != pathResponse {
			break
		}
		var token [8]byte
		if _, err := io.ReadFull(r, token[:]); err != nil {
			break
		}
		if token == path.token {
			c.peer = from
			if socket, ok := c.socket.(*labSessionSocket); ok && c.idle > 0 {
				socket.syncResetTokens(from, c.peerCIDs)
			}
			c.tls.peer = from
			c.largestPathPacket = pn
			*path = pathCandidate{}
			updateMetrics(func(m *Metrics) { m.PathChanges++ })
			return nil
		}
	}
	if now.Before(path.nextProbe) {
		return nil
	}
	budget := 3*path.received - path.sent
	// Wait for sufficient credit to send a full-size validation datagram.
	if budget < 1200 {
		return nil
	}
	if err := c.sendPathProbe(from, pathChallenge, path.token, 1200); err != nil {
		return err
	}
	path.sent += 1200
	path.nextProbe = now.Add(c.rtt.pto(0))
	return nil
}

func (c *udpHandshake) sendPathProbe(to netip.AddrPort, kind byte, token [8]byte, size int) error {
	keys := c.tls.WriteKeys[tls.QUICEncryptionLevelApplication]
	pn := c.sendPN[2]
	if keys == nil || pn >= c.packetLimit() {
		return errPacket
	}
	destination := c.remoteID
	if c.peerSequence != 0 {
		destination = c.peerCIDs[c.peerSequence].id
	}
	first := byte(0x43)
	if c.application.write != nil {
		var phase byte
		var err error
		keys, phase, err = c.application.sending(pn, time.Now())
		if err != nil {
			return err
		}
		first |= phase
	}
	header := append([]byte{first}, destination...)
	header = append(header, 0, 0, 0, 0)
	frame := make([]byte, size-len(header)-keys.aead.Overhead())
	frame[0] = kind
	copy(frame[1:], token[:])
	packet, err := keys.Seal(header, frame, pn)
	if err != nil {
		return err
	}
	if _, _, err = c.socket.WriteMsgUDPAddrPort(packet, nil, to); err != nil {
		return err
	}
	c.sendPN[2]++
	return nil
}

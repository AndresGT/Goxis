package quiclab

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"net"
	"net/netip"
	"time"

	"github.com/AndresGT/Goxis/internal/quicvarint"
)

var errAmplification = errors.New("quiclab: address amplification limit reached")

type udpHandshake struct {
	socket                         *net.UDPConn
	peer                           netip.AddrPort
	tls                            *Handshake
	server                         bool
	localID, remoteID, originalID  []byte
	initialRead, initialWrite      *Keys
	rx                             [2]cryptoBuffer
	recovery                       [2]packetRecovery
	expected, sendPN, offset       [2]uint64
	received, sent                 int
	validated, parametersValidated bool
}

func (c *udpHandshake) start(ctx context.Context) ([]CryptoData, error) {
	var err error
	c.initialRead, err = InitialKeys(c.originalID, !c.server)
	if err != nil {
		return nil, err
	}
	c.initialWrite, err = InitialKeys(c.originalID, c.server)
	if err != nil {
		return nil, err
	}
	var original []byte
	if c.server {
		original = c.originalID
	}
	return c.tls.Start(ctx, transportParameters(c.localID, original))
}

func loopback(addr netip.AddrPort) bool { return addr.IsValid() && addr.Addr().Unmap().IsLoopback() }

// RunUDPHandshake runs exactly one bounded handshake on an unconnected
// loopback socket. An invalid peer selects server mode, otherwise client mode.
// The caller owns the socket and supplies the corresponding TLS endpoint.
func RunUDPHandshake(ctx context.Context, socket *net.UDPConn, peer netip.AddrPort, h *Handshake) error {
	if socket == nil || h == nil || !loopback(socket.LocalAddr().(*net.UDPAddr).AddrPort()) ||
		peer.IsValid() && !loopback(peer) {
		return errPacket
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	deadline := time.Now().Add(5 * time.Second)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	if err := socket.SetDeadline(deadline); err != nil {
		return err
	}
	stopped := make(chan struct{})
	stop := context.AfterFunc(ctx, func() { _ = socket.SetDeadline(time.Now()); close(stopped) })
	defer func() {
		if !stop() {
			<-stopped
		}
		_ = socket.SetDeadline(time.Time{})
	}()
	defer h.Close()
	c := udpHandshake{socket: socket, peer: peer, tls: h, server: !peer.IsValid(), localID: make([]byte, 8)}
	if _, err := rand.Read(c.localID); err != nil {
		return err
	}
	if !c.server {
		c.originalID = make([]byte, 8)
		if _, err := rand.Read(c.originalID); err != nil {
			return err
		}
		c.remoteID = c.originalID
		out, err := c.start(ctx)
		if err != nil {
			return err
		}
		if err = c.send(out); err != nil {
			return err
		}
	}
	buf := make([]byte, 65535)
	var lingerUntil time.Time
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		now := time.Now()
		if h.Done && c.parametersValidated && len(c.recovery[1].pending) == 0 {
			if !c.server {
				return nil
			}
			if !c.validated {
				return errPacket
			}
			if lingerUntil.IsZero() {
				lingerUntil = now.Add(4 * labProbeTimeout)
			}
			if !now.Before(lingerUntil) {
				return nil
			}
		}
		if !now.Before(deadline) {
			return context.DeadlineExceeded
		}
		readUntil := deadline
		if !lingerUntil.IsZero() && lingerUntil.Before(readUntil) {
			readUntil = lingerUntil
		}
		if err := socket.SetReadDeadline(c.nextProbe(readUntil)); err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		n, from, err := socket.ReadFromUDPAddrPort(buf)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			var timeout net.Error
			if errors.As(err, &timeout) && timeout.Timeout() {
				if time.Now().Before(deadline) {
					if err = c.recover(time.Now()); err != nil {
						return err
					}
				}
				continue
			}
			return err
		}
		if !loopback(from) || c.peer.IsValid() && from != c.peer {
			continue
		}
		if !c.peer.IsValid() {
			packet, err := ParsePacket(buf[:n], 0)
			if err != nil || !packet.Long || packet.Type != 0 || len(packet.DCID) < 8 || n < 1200 || len(packet.Token) != 0 {
				continue
			}
			keys, err := InitialKeys(packet.DCID, false)
			if err != nil {
				return err
			}
			if _, _, _, err = keys.Open(packet.Wire, packet.PNOffset, 0); err != nil {
				continue
			}
			c.peer = from
			c.originalID = bytes.Clone(packet.DCID)
			c.remoteID = bytes.Clone(packet.SCID)
			if _, err = c.start(ctx); err != nil {
				return err
			}
		}
		c.received += n
		if err = c.receive(buf[:n]); err != nil {
			return err
		}
	}
}

func (c *udpHandshake) receive(datagram []byte) error {
	minInitial := len(datagram) >= 1200
	for len(datagram) > 0 {
		packet, err := ParsePacket(datagram, 0)
		if err != nil || !packet.Long {
			return nil
		}
		datagram = datagram[len(packet.Wire):]
		initial := packet.Type == 0
		if initial && c.server && (!minInitial || len(packet.Token) != 0) {
			continue
		}
		if !bytes.Equal(packet.DCID, c.localID) && !(initial && c.server && bytes.Equal(packet.DCID, c.originalID)) {
			continue
		}
		slot, level, keys := 0, tls.QUICEncryptionLevelInitial, c.initialRead
		if !initial {
			slot, level = 1, tls.QUICEncryptionLevelHandshake
			keys = c.tls.ReadKeys[level]
		}
		if keys == nil {
			continue
		}
		_, pn, payload, err := keys.Open(packet.Wire, packet.PNOffset, c.expected[slot])
		if err != nil {
			continue
		}
		if !c.server && initial && c.expected[0] == 0 {
			c.remoteID = bytes.Clone(packet.SCID)
		}
		if !bytes.Equal(packet.SCID, c.remoteID) {
			continue
		}
		c.expected[slot] = max(c.expected[slot], pn+1)
		if !initial {
			c.validated = true
		}
		if pn >= maxLabPackets {
			return errPacket
		}
		r := &c.recovery[slot]
		if r.seen == nil {
			r.seen = make(map[uint64]bool)
		}
		elicits, duplicate := r.seen[pn]
		var out []CryptoData
		for len(payload) > 0 && !duplicate {
			reader := bytes.NewReader(payload)
			kind, err := quicvarint.Read(reader)
			if err != nil {
				return errPacket
			}
			switch kind {
			case 0, 1:
				elicits = elicits || kind == 1
				payload = payload[len(payload)-reader.Len():]
				continue
			case 2, 3:
				ranges, rest, err := parseACK(payload, c.sendPN[slot])
				if err != nil {
					return err
				}
				r.acknowledge(ranges)
				payload = rest
				continue
			}
			elicits = true
			offset, data, rest, err := ParseCryptoFrame(payload)
			if err != nil {
				return err
			}
			payload = rest
			ordered, err := c.rx[slot].add(offset, data)
			if err != nil {
				return err
			}
			if len(ordered) == 0 {
				continue
			}
			reply, err := c.tls.Handle(CryptoData{Level: level, Data: ordered})
			if err != nil {
				return err
			}
			out = append(out, reply...)
		}
		if !c.parametersValidated && (len(c.tls.PeerParameters) > 0 || c.tls.Done) {
			var original []byte
			if !c.server {
				original = c.originalID
			}
			if err := validateTransportParameters(c.tls.PeerParameters, c.remoteID, original); err != nil {
				return err
			}
			c.parametersValidated = true
		}
		r.seen[pn] = elicits
		if elicits {
			if _, err := c.writePacket(slot, singleACK(pn), false); err != nil && err != errAmplification {
				return err
			}
		}
		if err := c.send(out); err != nil {
			return err
		}
	}
	return nil
}

func (c *udpHandshake) send(out []CryptoData) error {
	for _, msg := range out {
		var slot int
		switch msg.Level {
		case tls.QUICEncryptionLevelInitial:
		case tls.QUICEncryptionLevelHandshake:
			slot = 1
		default:
			return errPacket
		}
		if c.offset[slot]+uint64(len(msg.Data)) > maxCryptoBytes {
			return errCryptoBuffer
		}
		const fragment = 900
		for pos := 0; pos < len(msg.Data); pos += fragment {
			data := msg.Data[pos:min(len(msg.Data), pos+fragment)]
			frame, err := AppendCryptoFrame(nil, c.offset[slot], data)
			if err != nil {
				return err
			}
			c.offset[slot] += uint64(len(data))
			c.recovery[slot].pending = append(c.recovery[slot].pending, &cryptoFlight{frame: frame})
		}
	}
	return c.recover(time.Now())
}

func (c *udpHandshake) writePacket(slot int, frame []byte, eliciting bool) (uint64, error) {
	kind, keys := uint8(0), c.initialWrite
	if slot == 1 {
		kind, keys = 2, c.tls.WriteKeys[tls.QUICEncryptionLevelHandshake]
	}
	pn := c.sendPN[slot]
	if keys == nil || pn >= maxLabPackets {
		return 0, errPacket
	}
	if kind == 0 && (!c.server || eliciting) {
		frame = append(append([]byte(nil), frame...), make([]byte, 1200-len(frame))...)
	}
	packet, err := SealLong(keys, kind, c.remoteID, c.localID, nil, frame, pn)
	if err != nil {
		return 0, err
	}
	if c.server && !c.validated && len(packet) > 3*c.received-c.sent {
		return 0, errAmplification
	}
	n, err := c.socket.WriteToUDPAddrPort(packet, c.peer)
	if err != nil {
		return 0, err
	}
	c.sent += n
	c.sendPN[slot]++
	return pn, nil
}

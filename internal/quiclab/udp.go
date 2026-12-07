package quiclab

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"time"

	"github.com/AndresGT/Goxis/internal/quicvarint"
)

var errAmplification = errors.New("quiclab: address amplification limit reached")
var errCongested = errors.New("quiclab: congestion window exhausted")

var errPaced = errors.New("quiclab: pacing wait")

type udpHandshake struct {
	handshakeDoneSent              bool
	streams                        *streamSession
	ecn                            bool
	paceAt, persistentThrough      time.Time
	pacingBlocked                  bool
	socket                         *net.UDPConn
	peer                           netip.AddrPort
	tls                            *Handshake
	server                         bool
	localID, remoteID, originalID  []byte
	initialRead, initialWrite      *Keys
	rx                             [2]cryptoBuffer
	recovery                       [3]packetRecovery
	rtt                            rttEstimate
	congestion                     congestion
	ptoCount                       uint8
	expected, sendPN, offset       [3]uint64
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
	return runUDP(ctx, socket, peer, h, nil)
}

// RunUDPStreams performs the same lab handshake and then exchanges 1-RTT stream data.
func RunUDPStreams(ctx context.Context, socket *net.UDPConn, peer netip.AddrPort, h *Handshake, plan StreamExchange) error {
	if plan.Expected < 0 || plan.Expected > 2*labStreamCount {
		return errStreamState
	}
	for id, code := range plan.Stop {
		if id/4 >= labStreamCount || code > quicvarint.Max {
			return errStreamState
		}
	}
	session := &streamSession{plan: plan, server: !peer.IsValid(), dynamic: true, localCredit: connectionWindow,
		localCounts: [2]uint64{streamCount, streamCount}, opened: make(map[uint64]bool), sent: make(map[uint64]bool),
		incoming: make(map[uint64]*streamDirection), sendLimits: make(map[uint64]uint64), sendFinal: make(map[uint64]uint64),
		resetSent: make(map[uint64]bool), retired: make(map[uint64]bool), outgoingDone: make(map[uint64]bool)}
	return runUDP(ctx, socket, peer, h, session)
}

func runUDP(ctx context.Context, socket *net.UDPConn, peer netip.AddrPort, h *Handshake, streams *streamSession) (runErr error) {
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
	c := udpHandshake{streams: streams, socket: socket, peer: peer, tls: h, server: !peer.IsValid(), localID: make([]byte, 8)}
	h.peer = peer
	c.ecn = enableECN(socket)
	updateMetrics(func(m *Metrics) { m.Active++ })
	defer func() {
		updateMetrics(func(m *Metrics) {
			m.Active--
			if runErr == nil {
				m.Completed++
			} else {
				m.Failed++
			}
			m.WindowBytes = c.congestion.window
			m.InFlightBytes = c.congestion.inFlight
			m.RTTMS = float64(c.rtt.smoothed) / float64(time.Millisecond)
		})
	}()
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
	var lingerUntil, nextAppPoll time.Time
	var oob [128]byte
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		now := time.Now()
		if streams != nil && streams.started && streams.pollsApplication() && !nextAppPoll.After(now) {
			frames, err := streams.pollApplication()
			if err != nil {
				return err
			}
			c.queueStreamFrames(frames)
			if err = c.recover(now); err != nil {
				return err
			}
			nextAppPoll = now.Add(time.Millisecond)
		}
		if h.Done && c.parametersValidated && len(c.recovery[1].pending) == 0 && (streams == nil || streams.started && (streams.plan.Poll == nil || streams.applicationDone) && streams.delivered >= streams.plan.Expected && streams.writesDrained() && len(c.recovery[2].pending) == 0) {
			if c.server && !c.validated {
				return errPacket
			}
			if lingerUntil.IsZero() {
				linger := 3 * c.rtt.pto(0)
				if streams != nil && streams.pollsApplication() {
					linger = max(linger, 500*time.Millisecond)
				}
				lingerUntil = now.Add(linger)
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
		if loss := c.lossDeadline(); !loss.IsZero() {
			if loss.Before(readUntil) {
				readUntil = loss
			}
		} else if slot, probe := c.probeDeadline(); slot >= 0 && probe.Before(readUntil) {
			readUntil = probe
		}
		if c.pacingBlocked && c.paceAt.Before(readUntil) {
			readUntil = c.paceAt
		}
		if streams != nil && streams.started && streams.pollsApplication() &&
			!nextAppPoll.IsZero() && nextAppPoll.Before(readUntil) {
			readUntil = nextAppPoll
		}
		if err := socket.SetReadDeadline(readUntil); err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		n, oobN, _, from, err := socket.ReadMsgUDPAddrPort(buf, oob[:])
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
			h.peer = from
			c.originalID = bytes.Clone(packet.DCID)
			c.remoteID = bytes.Clone(packet.SCID)
			if _, err = c.start(ctx); err != nil {
				return err
			}
		}
		if streams != nil && !lingerUntil.IsZero() && streams.pollsApplication() {
			lingerUntil = time.Now().Add(500 * time.Millisecond)
		}
		c.received += n
		for i := range c.recovery {
			c.recovery[i].blocked = false
		}
		if err = c.receive(buf[:n], readECN(oob[:oobN])); err != nil {
			if errors.Is(err, errPeerClosed) && streams != nil && streams.started && streams.applicationDone {
				return nil
			}
			return err
		}
		if err = c.recover(time.Now()); err != nil {
			return err
		}
	}
}

func (c *udpHandshake) receive(datagram []byte, mark byte) error {
	minInitial := len(datagram) >= 1200
	for len(datagram) > 0 {
		packet, err := ParsePacket(datagram, len(c.localID))
		if err != nil {
			return nil
		}
		datagram = datagram[len(packet.Wire):]
		initial := packet.Long && packet.Type == 0
		if initial && c.server && (!minInitial || len(packet.Token) != 0) {
			continue
		}
		if !bytes.Equal(packet.DCID, c.localID) && !(initial && c.server && bytes.Equal(packet.DCID, c.originalID)) {
			continue
		}
		slot, level, keys := 0, tls.QUICEncryptionLevelInitial, c.initialRead
		if !packet.Long {
			if c.streams == nil || !c.tls.Done || !c.parametersValidated {
				continue
			}
			slot, level = 2, tls.QUICEncryptionLevelApplication
			keys = c.tls.ReadKeys[level]
		} else if !initial {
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
		if packet.Long && !bytes.Equal(packet.SCID, c.remoteID) {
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
		if !duplicate {
			r.marks.received(mark)
		}
		var out []CryptoData
		for len(payload) > 0 && !duplicate {
			reader := bytes.NewReader(payload)
			kind, err := quicvarint.Read(reader)
			if err != nil {
				return errPacket
			}
			switch kind {
			case 0, 1, 0x1e:
				if kind == 0x1e && (slot != 2 || c.server) {
					return errPacket
				}
				elicits = elicits || kind != 0
				payload = payload[len(payload)-reader.Len():]
				continue
			case 2, 3:
				var counts ecnCounts
				ranges, rest, err := parseACK(payload, c.sendPN[slot], &counts)
				if err != nil {
					return fmt.Errorf("quiclab: frame %#x in space %d: %w", kind, slot, err)
				}
				now := time.Now()
				c.processECN(r, ranges, counts, pn, now)
				if r.acknowledge(ranges, now, &c.rtt, &c.congestion) && (!c.server || c.validated) {
					c.ptoCount = 0
				}
				if slot == 2 {
					c.retireAcknowledgedStreams()
				}
				payload = rest
				continue
			}
			if slot == 2 {
				if kind == 0x18 {
					sequence, e := quicvarint.Read(reader)
					prior, v := quicvarint.Read(reader)
					size, w := reader.ReadByte()
					if e != nil || v != nil || w != nil || prior != 0 || prior > sequence || size == 0 || size > 20 || reader.Len() < int(size)+16 {
						return errPacket
					}
					// The loopback path keeps using the initial peer CID.
					_, _ = reader.Seek(int64(size)+16, io.SeekCurrent)
					payload = payload[len(payload)-reader.Len():]
					elicits = true
					continue
				}
				if kind == 0x1c || kind == 0x1d {
					return c.peerClose(reader, kind)
				}
				var frames [][]byte
				var err error
				if kind >= 8 && kind <= 15 {
					payload, frames, err = c.streams.receive(payload, kind, reader)
				} else {
					frames, err = c.streams.control(kind, reader)
					payload = payload[len(payload)-reader.Len():]
				}
				if err != nil {
					return fmt.Errorf("quiclab: frame %#x in space %d: %w", kind, slot, err)
				}
				c.queueStreamFrames(frames)
				elicits = true
				continue
			}
			elicits = true
			offset, data, rest, err := ParseCryptoFrame(payload)
			if err != nil {
				return fmt.Errorf("quiclab: frame %#x in space %d: %w", kind, slot, err)
			}
			payload = rest
			ordered, err := c.rx[slot].add(offset, data)
			if err != nil {
				return fmt.Errorf("quiclab: frame %#x in space %d: %w", kind, slot, err)
			}
			if len(ordered) == 0 {
				continue
			}
			reply, err := c.tls.Handle(CryptoData{Level: level, Data: ordered})
			if err != nil {
				return fmt.Errorf("quiclab: frame %#x in space %d: %w", kind, slot, err)
			}
			out = append(out, reply...)
		}
		if !c.parametersValidated && (len(c.tls.PeerParameters) > 0 || c.tls.Done) {
			var original []byte
			if !c.server {
				original = c.originalID
			}
			var flow *flowLimits
			if c.streams != nil {
				flow = &c.streams.peer
			}
			if err := readTransportParameters(c.tls.PeerParameters, c.remoteID, original, flow); err != nil {
				return err
			}
			c.parametersValidated = true
		}
		r.seen[pn] = elicits
		if elicits {
			if _, _, err := c.sendPacket(slot, singleACK(pn, r.marks), false, false); err != nil && err != errAmplification {
				return err
			}
		}
		if c.streams != nil && !c.streams.started && c.tls.Done && c.parametersValidated {
			frames, err := c.streams.prepare(c.streams.plan.Open)
			if err != nil {
				return err
			}
			if err := c.streams.registerProducers(); err != nil {
				return err
			}
			c.streams.started = true
			if c.server && !c.handshakeDoneSent {
				c.queueStreamFrames([][]byte{{0x1e}})
				c.handshakeDoneSent = true
			}
			c.queueStreamFrames(frames)
		}
		if err := c.send(out); err != nil {
			return err
		}
	}
	return nil
}

// A peer-initiated bidirectional stream only returns credit after both
// directions terminate and all queued outgoing frames are acknowledged.
func (c *udpHandshake) retireAcknowledgedStreams() {
	for id, d := range c.streams.incoming {
		if !d.delivered || c.streams.local(id) || id&2 != 0 || !c.streams.sent[id] && !c.streams.resetSent[id] {
			continue
		}
		pending := false
		for _, w := range c.streams.writes {
			if w.message.ID == id {
				pending = true
				break
			}
		}
		for _, flight := range c.recovery[2].pending {
			frame := flight.frame
			if len(frame) == 0 || frame[0] != 4 && (frame[0] < 8 || frame[0] > 15) {
				continue
			}
			streamID, _ := quicvarint.Read(bytes.NewReader(frame[1:]))
			if streamID == id {
				pending = true
				break
			}
		}
		if !pending {
			c.streams.outgoingDone[id] = true
			c.queueStreamFrames(c.streams.retire(id))
		}
	}
}

func (c *udpHandshake) queueStreamFrames(frames [][]byte) {
	recovery := &c.recovery[2]
	for _, flight := range recovery.pending {
		if len(flight.frame) == 0 || flight.frame[0] < 8 || flight.frame[0] > 15 {
			continue
		}
		id, _ := quicvarint.Read(bytes.NewReader(flight.frame[1:]))
		if c.streams.resetSent[id] {
			flight.acked = true
			flight.frame = nil
		}
	}
	recovery.pending = compactFlights(recovery.pending)
	for _, frame := range frames {
		if frame[0] >= 8 && frame[0] <= 15 {
			id, _ := quicvarint.Read(bytes.NewReader(frame[1:]))
			if c.streams.resetSent[id] {
				continue
			}
		}
		recovery.pending = append(recovery.pending, &cryptoFlight{frame: frame})
	}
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

func (c *udpHandshake) sendPacket(slot int, frame []byte, eliciting, probe bool) (uint64, int, error) {
	kind, keys := uint8(0), c.initialWrite
	if slot == 1 {
		kind, keys = 2, c.tls.WriteKeys[tls.QUICEncryptionLevelHandshake]
	}
	if slot == 2 {
		keys = c.tls.WriteKeys[tls.QUICEncryptionLevelApplication]
	}
	pn := c.sendPN[slot]
	if keys == nil || pn >= maxLabPackets {
		return 0, 0, errPacket
	}
	if slot == 0 && (!c.server || eliciting) {
		frame = append(append([]byte(nil), frame...), make([]byte, 1200-len(frame))...)
	}
	var packet []byte
	var err error
	if slot == 2 {
		header := append([]byte{0x43}, c.remoteID...)
		header = append(header, 0, 0, 0, 0)
		packet, err = keys.Seal(header, frame, pn)
	} else {
		packet, err = SealLong(keys, kind, c.remoteID, c.localID, nil, frame, pn)
	}
	if err != nil {
		return 0, 0, err
	}
	if c.server && !c.validated && len(packet) > 3*c.received-c.sent {
		return 0, 0, errAmplification
	}
	if eliciting && !probe && !c.congestion.canSend(len(packet)) {
		return 0, 0, errCongested
	}
	if eliciting && !probe && time.Now().Before(c.paceAt) {
		if !c.pacingBlocked {
			updateMetrics(func(m *Metrics) { m.Paced++ })
		}
		c.pacingBlocked = true
		return 0, 0, errPaced
	}
	var control []byte
	if eliciting && c.ecn {
		control = ecnControl(c.peer.Addr(), 2)
	}
	n, _, err := c.socket.WriteMsgUDPAddrPort(packet, control, c.peer)
	if err != nil {
		return 0, 0, err
	}
	c.sent += n
	c.sendPN[slot]++
	return pn, n, nil
}

var errPeerClosed = errors.New("quiclab: peer closed the connection")

func (c *udpHandshake) peerClose(r *bytes.Reader, kind uint64) error {
	code, err := quicvarint.Read(r)
	if err != nil {
		return errPacket
	}
	if kind == 0x1c {
		if _, err = quicvarint.Read(r); err != nil {
			return errPacket
		}
	}
	size, err := quicvarint.Read(r)
	if err != nil || size > uint64(r.Len()) {
		return errPacket
	}
	if code == 0 || kind == 0x1d && code == 0x100 {
		return errPeerClosed
	}
	return fmt.Errorf("quiclab: peer closed with code %#x", code)
}

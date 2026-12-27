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
	authenticated                  bool
	application                    applicationKeys
	idle                           time.Duration
	candidate                      pathCandidate
	largestPathPacket              uint64
	localCIDs                      []issuedCID
	peerCIDs                       map[uint64]peerCID
	peerSequence, retirePrior      uint64
	handshakeDoneSent              bool
	streams                        *streamSession
	ecn                            bool
	paceAt, persistentThrough      time.Time
	pacingBlocked                  bool
	socket                         udpSessionSocket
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
	batch                          packetBatch
	ackRanges                      []ackRange
	ackDue                         bool
	clock                          time.Time
}

// now is the time of the current loop step. Reading the clock for every packet
// is expensive on systems without a fast time source.
func (c *udpHandshake) now() time.Time {
	if c.clock.IsZero() {
		return time.Now()
	}
	return c.clock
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
	connection, stream := uint64(connectionWindow), uint64(streamWindow)
	if c.idle > 0 {
		connection, stream = liveConnectionWindow, liveStreamWindow
	}
	params := transportParameters(c.localID, original, connection, stream)
	if c.idle > 0 {
		params = append(params, intsFrame(3, 2, liveDatagramSize)...)
		value, _ := quicvarint.Append(nil, uint64(max(1, c.idle.Milliseconds())))
		params = append(append(params, 1, byte(len(value))), value...)
	}
	if socket, ok := c.socket.(*labSessionSocket); ok && c.server && c.idle > 0 {
		token := resetToken(&socket.registry.resetKey, c.localID)
		params = append(append(params, 2, 16), token[:]...)
	}
	return c.tls.Start(ctx, params)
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
	if err := validateExchange(plan); err != nil {
		return err
	}
	return runUDP(ctx, socket, peer, h, newStreamSession(plan, !peer.IsValid()))
}

func newStreamSession(plan StreamExchange, server bool) *streamSession {
	credit := uint64(connectionWindow)
	if plan.live != nil {
		credit = liveConnectionWindow
	}
	return &streamSession{plan: plan, server: server, dynamic: true, localCredit: credit,
		localCounts: [2]uint64{streamCount, streamCount}, opened: make(map[uint64]bool), sent: make(map[uint64]bool),
		incoming: make(map[uint64]*streamDirection), sendLimits: make(map[uint64]uint64), sendFinal: make(map[uint64]uint64),
		resetSent: make(map[uint64]bool), retired: make(map[uint64]bool), outgoingDone: make(map[uint64]bool)}
}

func validateExchange(plan StreamExchange) error {
	if plan.Expected < 0 || plan.Expected > 2*labStreamCount {
		return errStreamState
	}
	for id, code := range plan.Stop {
		if id/4 >= labStreamCount || code > quicvarint.Max {
			return errStreamState
		}
	}
	return nil
}

func runUDP(ctx context.Context, socket *net.UDPConn, peer netip.AddrPort, h *Handshake, streams *streamSession) (runErr error) {
	if socket == nil || h == nil || !loopback(socket.LocalAddr().(*net.UDPAddr).AddrPort()) ||
		peer.IsValid() && !loopback(peer) {
		return errPacket
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := socket.SetWriteDeadline(time.Now().Add(5 * time.Second)); err != nil {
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
	return runSession(ctx, udpHandshake{streams: streams, socket: socket, peer: peer, tls: h, server: !peer.IsValid(), localID: make([]byte, 8), ecn: enableECN(socket)}, true)
}

type udpSessionSocket interface {
	SetReadDeadline(time.Time) error
	ReadMsgUDPAddrPort([]byte, []byte) (int, int, int, netip.AddrPort, error)
	WriteMsgUDPAddrPort([]byte, []byte, netip.AddrPort) (int, int, error)
}

func runSession(ctx context.Context, c udpHandshake, randomID bool) (runErr error) {
	socket, peer, h, streams := c.socket, c.peer, c.tls, c.streams
	defer h.Close()
	deadline := time.Now().Add(5 * time.Second)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	h.peer = peer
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
	if randomID {
		if _, err := rand.Read(c.localID); err != nil {
			return err
		}
	}
	if c.server && peer.IsValid() {
		if _, err := c.start(ctx); err != nil {
			return err
		}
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
	size := 65535
	if c.idle > 0 {
		size = liveDatagramSize
	}
	buf := make([]byte, size)
	drained := 0
	var lingerUntil, nextAppPoll time.Time
	var oob [128]byte
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		if drained == 0 {
			now := time.Now()
			c.clock = now
			c.application.expire(now)
			if err := c.sendACK(); err != nil {
				return err
			}
			if streams != nil && streams.started && streams.pollsApplication() && !nextAppPoll.After(now) {
				if streams.plan.live != nil {
					streams.plan.live.setBackpressure(len(c.recovery[2].pending) >= c.congestion.flightLimit())
				}
				frames, err := streams.pollApplication()
				if err != nil {
					return err
				}
				c.queueStreamFrames(frames)
				c.retireAcknowledgedStreams()
				if err = c.recover(now); err != nil {
					return err
				}
				nextAppPoll = now.Add(time.Millisecond)
				if streams.plan.live != nil {
					// Streams wake the loop, so an idle connection does not poll.
					nextAppPoll = now.Add(liveIdlePoll)
					if len(frames) > 0 {
						// Keep moving data while the application and the window allow it.
						nextAppPoll = now
					}
				}
			}
			if c.idle > 0 && streams.started {
				if code, reason, closing := streams.plan.live.closeRequest(); closing {
					frame := intsFrame(0x1d, code, uint64(len(reason)))
					streams.plan.live.cancel()
					return c.finishClosing(ctx, append(frame, reason...))
				}
			}
			if c.idle == 0 && h.Done && c.parametersValidated && len(c.recovery[1].pending) == 0 && (streams == nil || streams.started && (streams.plan.Poll == nil || streams.applicationDone) && streams.delivered >= streams.plan.Expected && streams.writesDrained() && len(c.recovery[2].pending) == 0) {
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
		}
		n, oobN, _, from, err := socket.ReadMsgUDPAddrPort(buf, oob[:])
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			c.clock, drained = time.Now(), 0
			if errors.Is(err, errWoken) {
				nextAppPoll = c.clock
				continue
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
		if drained == 0 {
			c.clock = time.Now()
		}
		if c.idle == 0 && !loopback(from) {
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
		if from != c.peer {
			drained = 0
			if _, ok := c.socket.(*labSessionSocket); ok && c.validated && h.Done {
				if err := c.validatePath(buf[:n], from, time.Now()); err != nil {
					return err
				}
			}
			continue
		}
		if streams != nil && !lingerUntil.IsZero() && streams.pollsApplication() {
			lingerUntil = time.Now().Add(500 * time.Millisecond)
		}
		c.received += n
		for i := range c.recovery {
			c.recovery[i].blocked = false
		}
		previous := c.expected
		c.authenticated = false
		if err = c.receive(buf[:n], readECN(oob[:oobN])); err != nil {
			var peerClose *peerCloseError
			if c.idle > 0 && errors.As(err, &peerClose) {
				streams.plan.live.cancel()
				_ = c.finishClosing(ctx, nil)
				return err
			}
			if errors.Is(err, errPeerClosed) && streams != nil && streams.started && streams.applicationDone {
				return nil
			}
			return err
		}
		if c.idle > 0 && streams.started && !c.authenticated && c.matchesReset(buf[:n]) {
			streams.plan.live.cancel()
			_ = c.finishClosing(ctx, nil)
			return errStatelessReset
		}
		if c.idle > 0 && streams.started && c.expected != previous {
			deadline = c.clock.Add(c.idleTimeout())
			// An ACK can open the window and new data can unblock a reader.
			nextAppPoll = c.clock
			if drained < maxDrain && c.hasQueued() {
				drained++
				continue
			}
		}
		drained = 0
		if err := c.sendACK(); err != nil {
			return err
		}
		if err = c.recover(c.clock); err != nil {
			return err
		}
	}
}

// liveIdlePoll is a safety net; activity wakes the loop without waiting for it.
const liveIdlePoll = 250 * time.Millisecond

// idleTimeout is the smaller of both endpoints' limits, as RFC 9000 requires,
// but never so short that a lost packet cannot be repeated.
func (c *udpHandshake) idleTimeout() time.Duration {
	idle := c.idle
	if peer := c.streams.peer.idle; peer > 0 && peer < uint64(idle.Milliseconds()) {
		idle = time.Duration(peer) * time.Millisecond
	}
	return max(idle, 3*c.rtt.pto(0))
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
		if !c.acceptsCID(packet.DCID, initial, packet.Long) {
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
		var pn uint64
		var payload []byte
		if slot == 2 && c.application.read != nil {
			phase := c.application.readPhase
			pn, payload, err = c.application.open(packet.Wire, packet.PNOffset, c.expected[2], c.sendPN[2], c.now(), 3*c.rtt.pto(0), true)
			if err == nil && phase != c.application.readPhase {
				updateMetrics(func(m *Metrics) { m.KeyUpdates++ })
			}
		} else {
			_, pn, payload, err = keys.Open(packet.Wire, packet.PNOffset, c.expected[slot])
		}
		if err != nil {
			if errors.Is(err, errKeyLimit) {
				return err
			}
			continue
		}
		c.authenticated = true
		if !c.server && initial && c.expected[0] == 0 {
			c.remoteID = bytes.Clone(packet.SCID)
		}
		if packet.Long && !bytes.Equal(packet.SCID, c.remoteID) {
			continue
		}
		if pn >= c.packetLimit() {
			return errPacket
		}
		if c.idle > 0 && pn+packetHistory < c.expected[slot] {
			continue
		}
		c.expected[slot] = max(c.expected[slot], pn+1)
		if slot == 2 {
			c.largestPathPacket = max(c.largestPathPacket, pn)
		}
		if !initial {
			c.validated = true
		}
		r := &c.recovery[slot]
		if c.idle > 0 && r.seenRing == nil {
			r.seenRing = make([]receivedPacket, packetHistory)
		}
		elicits, duplicate := r.seenPacket(pn)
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
				now := c.now()
				c.processECN(r, ranges, counts, pn, now)
				if r.acknowledge(ranges, now, &c.rtt, &c.congestion) && (!c.server || c.validated) {
					c.ptoCount = 0
				}
				if slot == 2 {
					if c.application.write != nil && c.application.readPhase == c.application.writePhase && pn >= c.application.firstRead {
						c.application.acknowledge(ranges[0].last, now, 3*c.rtt.pto(0))
					}
					c.retireAcknowledgedStreams()
				}
				payload = rest
				continue
			}
			if kind == 0x1c || kind == 0x1d && slot == 2 {
				return c.peerClose(reader, kind)
			}
			if slot == 2 {
				if kind == pathChallenge || kind == pathResponse {
					var token [8]byte
					if _, err := io.ReadFull(reader, token[:]); err != nil {
						return errPacket
					}
					if kind == pathChallenge {
						if err := c.sendPathProbe(c.peer, pathResponse, token, 1200); err != nil {
							return err
						}
					}
					payload = payload[len(payload)-reader.Len():]
					elicits = true
					continue
				}
				if kind == newConnectionID || kind == retireConnectionID {
					var err error
					if kind == newConnectionID {
						err = c.receiveCID(reader)
					} else {
						err = c.retireCID(reader, packet.DCID)
					}
					if err != nil {
						return err
					}
					payload = payload[len(payload)-reader.Len():]
					elicits = true
					continue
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
		r.recordPacket(pn, elicits)
		if c.idle > 0 && slot == 2 {
			c.ackRanges = addRange(c.ackRanges, pn)
			c.ackDue = c.ackDue || elicits
		} else if elicits {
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
			c.localCIDs = []issuedCID{{id: c.localID}}
			if _, ok := c.socket.(*labSessionSocket); ok {
				if err := c.issueCID(); err != nil {
					return err
				}
			}
			if c.server && !c.handshakeDoneSent {
				c.queueStreamFrames([][]byte{{0x1e}})
				c.handshakeDoneSent = true
			}
			c.queueStreamFrames(frames)
			if live := c.streams.plan.live; live != nil {
				if err := c.application.init(c.tls.ReadKeys[tls.QUICEncryptionLevelApplication], c.tls.WriteKeys[tls.QUICEncryptionLevelApplication]); err != nil {
					return err
				}
				live.ready(c.peer, c.tls.TLSState())
			}
		}
		if len(out) == 0 && c.idle > 0 && c.streams.started {
			continue // The session loop sends once per group of datagrams.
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
	if c.streams != nil && len(c.streams.resetSent) > 0 {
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
	}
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

func (c *udpHandshake) packetLimit() uint64 {
	if c.idle > 0 {
		return MaxPacketNumber + 1
	}
	return maxLabPackets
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
	if keys == nil || pn >= c.packetLimit() || slot != 2 && pn >= maxLivePackets {
		return 0, 0, errPacket
	}
	// Check pacing before spending an encryption on a packet that has to wait.
	if eliciting && !probe && c.paceAt.After(c.now().Add(pacingBurst)) {
		if !c.pacingBlocked {
			updateMetrics(func(m *Metrics) { m.Paced++ })
		}
		c.pacingBlocked = true
		return 0, 0, errPaced
	}
	if slot == 0 && (!c.server || eliciting) {
		frame = append(append([]byte(nil), frame...), make([]byte, 1200-len(frame))...)
	}
	var packet []byte
	var err error
	if slot == 2 {
		destination := c.remoteID
		if c.peerSequence != 0 {
			destination = c.peerCIDs[c.peerSequence].id
		}
		first := byte(0x43)
		if c.application.write != nil {
			var phase byte
			keys, phase, err = c.application.sending(pn, c.now())
			if err != nil {
				return 0, 0, err
			}
			first |= phase
		}
		header := append([]byte{first}, destination...)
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
	if c.batch.enabled && slot == 2 && eliciting && !probe {
		if err := c.queuePacket(packet); err != nil {
			return 0, 0, err
		}
		c.sent += len(packet)
		c.sendPN[slot]++
		return pn, len(packet), nil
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

type peerCloseError struct{ code uint64 }

func (e *peerCloseError) Error() string {
	return fmt.Sprintf("quiclab: peer closed with code %#x", e.code)
}
func (e *peerCloseError) Unwrap() error { return errPeerClosed }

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
	return &peerCloseError{code}
}

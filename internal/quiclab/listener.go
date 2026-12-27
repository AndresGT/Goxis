package quiclab

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"net"
	"net/netip"
	"os"
	"sync"
	"time"
)

const (
	labInbox = 32
	// A full receive window can arrive in one burst. Bounding the datagram size
	// keeps the larger queue from holding more memory.
	liveInbox        = 512
	liveDatagramSize = 2048
	// Every connection shares one socket, whose default buffer only holds a few
	// hundred packets. The system may grant less than requested.
	liveSocketBuffer = 4 << 20
)

type labDatagram struct {
	data, control []byte
	from          netip.AddrPort
}
type labSessionSocket struct {
	*net.UDPConn
	ctx         context.Context
	peer        netip.AddrPort
	inbox       chan labDatagram
	wake        <-chan struct{}
	deadline    time.Time
	registry    *labRegistry
	resetRoutes []resetRoute
}

// errWoken interrupts a read because the application needs the connection loop.
var errWoken = errors.New("quiclab: application activity")

func (s *labSessionSocket) SetReadDeadline(t time.Time) error { s.deadline = t; return nil }

func (s *labSessionSocket) ReadMsgUDPAddrPort(data, control []byte) (int, int, int, netip.AddrPort, error) {
	// Prefer queued packets over an expired deadline so busy senders see ACKs.
	select {
	case d := <-s.inbox:
		return copy(data, d.data), copy(control, d.control), 0, d.from, nil
	default:
	}
	wait := time.Until(s.deadline)
	if wait <= 0 {
		return 0, 0, 0, s.peer, os.ErrDeadlineExceeded
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-s.ctx.Done():
		return 0, 0, 0, s.peer, s.ctx.Err()
	case <-timer.C:
		return 0, 0, 0, s.peer, os.ErrDeadlineExceeded
	case <-s.wake:
		return 0, 0, 0, s.peer, errWoken
	case d := <-s.inbox:
		return copy(data, d.data), copy(control, d.control), 0, d.from, nil
	}
}

type labRoute struct {
	peer netip.AddrPort
	cid  string
}

type resetRoute struct {
	peer  netip.AddrPort
	token [16]byte
}

type labRegistry struct {
	resetKey [32]byte
	resets   map[resetRoute]*labSessionSocket
	sync.Mutex
	routes map[labRoute]*labSessionSocket
	short  map[string]*labSessionSocket
}

func (s *labSessionSocket) routeCID(cid []byte, add bool) bool {
	r := s.registry
	r.Lock()
	defer r.Unlock()
	key := labRoute{s.peer, string(cid)}
	if add {
		if r.routes[key] != nil || r.short[key.cid] != nil {
			return false
		}
		r.routes[key] = s
		r.short[key.cid] = s
	} else if r.routes[key] == s {
		delete(r.routes, key)
		delete(r.short, key.cid)
	}
	return true
}

// ServeUDPStreams runs bounded sessions on a shared loopback UDP socket.
// The caller owns the socket. Closing shutdown stops admission and drains
// existing sessions through their respective exchange plans.
func ServeUDPStreams(ctx context.Context, socket *net.UDPConn, config *tls.Config, shutdown <-chan struct{}, limit int,
	exchange func(context.Context, *Handshake) StreamExchange, report func(error)) error {
	return serveUDPStreams(ctx, socket, config, shutdown, limit, exchange, report, 0)
}

func serveUDPStreams(ctx context.Context, socket *net.UDPConn, config *tls.Config, shutdown <-chan struct{}, limit int,
	exchange func(context.Context, *Handshake) StreamExchange, report func(error), idle time.Duration) error {
	if socket == nil || config == nil || idle == 0 && !loopback(socket.LocalAddr().(*net.UDPAddr).AddrPort()) || limit < 1 {
		return errPacket
	}
	ctx, cancel := context.WithCancel(ctx)
	var workers sync.WaitGroup
	defer func() { cancel(); workers.Wait(); _ = socket.SetReadDeadline(time.Time{}) }()
	ecn, gso := enableECN(socket), false
	registry := &labRegistry{routes: make(map[labRoute]*labSessionSocket), short: make(map[string]*labSessionSocket)}
	if idle > 0 {
		_ = socket.SetReadBuffer(liveSocketBuffer)
		gso = supportsGSO(socket)
		registry.resets = make(map[resetRoute]*labSessionSocket)
		if _, err := rand.Read(registry.resetKey[:]); err != nil {
			return err
		}
	}
	completed := make(chan *labSessionSocket, limit)
	active := 0
	draining := false
	expired := true // Renewing the deadline for each datagram is costly.
	data, control := make([]byte, 65535), make([]byte, 128)
	for {
		for i := len(completed); i > 0; i-- {
			session := <-completed
			if idle > 0 {
				session.syncResetTokens(session.peer, nil)
			}
			registry.Lock()
			for key, owner := range registry.routes {
				if owner == session {
					delete(registry.routes, key)
					delete(registry.short, key.cid)
				}
			}
			registry.Unlock()
			active--
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		select {
		case <-shutdown:
			draining = true
		default:
		}
		if draining && active == 0 {
			return nil
		}
		if expired {
			if err := socket.SetReadDeadline(time.Now().Add(25 * time.Millisecond)); err != nil {
				return err
			}
			expired = false
		}
		n, oobN, _, peer, err := socket.ReadMsgUDPAddrPort(data, control)
		if errors.Is(err, os.ErrDeadlineExceeded) {
			expired = true
			continue
		}
		if err != nil {
			return err
		}
		if idle == 0 && !loopback(peer) || idle > 0 && n > liveDatagramSize {
			continue
		}
		packet, parseErr := ParsePacket(data[:n], 8)
		key := labRoute{peer, string(packet.DCID)}
		registry.Lock()
		var session *labSessionSocket
		if parseErr == nil {
			session = registry.routes[key]
			if !packet.Long {
				session = registry.short[key.cid]
			}
		}
		if session == nil && idle > 0 && n >= minResetSize {
			token := [16]byte(data[n-16 : n])
			session = registry.resets[resetRoute{peer, token}]
		}
		registry.Unlock()
		if parseErr != nil && session == nil {
			continue
		}
		if session == nil && idle > 0 && !packet.Long && !draining {
			reset, err := makeStatelessReset(&registry.resetKey, packet.DCID, n)
			if err != nil {
				return err
			}
			if len(reset) > 0 {
				_, _, _ = socket.WriteMsgUDPAddrPort(reset, nil, peer)
			}
			continue
		}
		if session == nil {
			select {
			case <-shutdown:
				draining = true
			default:
			}
			if draining || active >= limit || !packet.Long || packet.Type != 0 || n < 1200 || len(packet.DCID) < 8 || len(packet.Token) != 0 {
				continue
			}
			keys, err := InitialKeys(packet.DCID, false)
			if err != nil {
				continue
			}
			if _, _, _, err := keys.Open(packet.Wire, packet.PNOffset, 0); err != nil {
				continue
			}
			local := make([]byte, 8)
			if _, err := rand.Read(local); err != nil {
				return err
			}
			if bytes.Equal(local, packet.DCID) {
				continue
			}
			inbox := labInbox
			if idle > 0 {
				inbox = liveInbox
			}
			session = &labSessionSocket{UDPConn: socket, ctx: ctx, peer: peer, inbox: make(chan labDatagram, inbox), registry: registry}
			if !session.routeCID(local, true) {
				continue
			}
			if !session.routeCID(packet.DCID, true) {
				session.routeCID(local, false)
				continue
			}
			h := NewServerHandshake(config)
			active++
			c := udpHandshake{socket: session, tls: h, server: true, peer: peer, localID: local, originalID: bytes.Clone(packet.DCID), remoteID: bytes.Clone(packet.SCID), ecn: ecn}
			workers.Go(func() {
				sessionCtx, stop := context.WithCancel(ctx)
				defer stop()
				plan := exchange(sessionCtx, h)
				if plan.live != nil {
					c.idle = idle
					c.batch.enabled = gso
					session.wake = plan.live.wake
					defer plan.live.cancel()
				}
				err := validateExchange(plan)
				if err == nil {
					c.streams = newStreamSession(plan, true)
					err = runSession(sessionCtx, c, false)
				} else {
					_ = h.Close()
				}
				if err != nil && !errors.Is(err, errPeerClosed) && !errors.Is(err, errStatelessReset) && ctx.Err() == nil && report != nil {
					report(err)
				}
				completed <- session
			})
		}
		if len(session.inbox) < cap(session.inbox) {
			session.inbox <- labDatagram{bytes.Clone(data[:n]), bytes.Clone(control[:oobN]), peer}
		}
	}
}

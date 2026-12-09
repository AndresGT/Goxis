package quiclab

import (
	"bytes"
	"context"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestUDPPortRebindingPreservesSession(t *testing.T) {
	open := func() *net.UDPConn {
		s, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = s.Close() })
		return s
	}
	addr := func(s *net.UDPConn) netip.AddrPort { return s.LocalAddr().(*net.UDPAddr).AddrPort() }
	server, client, front, oldPath, newPath := open(), open(), open(), open(), open()
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	var relay sync.WaitGroup
	defer func() {
		cancel()
		for _, socket := range []*net.UDPConn{front, oldPath, newPath} {
			_ = socket.Close()
		}
		relay.Wait()
	}()
	var rebound atomic.Bool
	for _, path := range []*net.UDPConn{oldPath, newPath} {
		relay.Go(func() {
			buf := make([]byte, 2048)
			for {
				n, _, err := path.ReadFromUDPAddrPort(buf)
				if err != nil {
					return
				}
				_, _ = front.WriteToUDPAddrPort(buf[:n], addr(client))
			}
		})
	}
	relay.Go(func() {
		buf := make([]byte, 2048)
		for {
			n, _, err := front.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			path := oldPath
			if rebound.Load() {
				path = newPath
			}
			_, _ = path.WriteToUDPAddrPort(buf[:n], addr(server))
		}
	})
	clientTLS, serverTLS := testTLSConfigs(t)
	shutdown := make(chan struct{})
	done := make(chan error, 1)
	peers := make(chan netip.AddrPort, 2)
	before := Snapshot()
	go func() {
		done <- ServeUDPStreams(ctx, server, serverTLS, shutdown, 2, func(_ context.Context, h *Handshake) StreamExchange {
			return StreamExchange{Expected: 2, Receive: func(m StreamMessage) ([]StreamMessage, error) {
				peers <- h.Peer()
				return []StreamMessage{m}, nil
			}}
		}, nil)
	}()
	payload := bytes.Repeat([]byte("x"), 2400)
	replies := 0
	err := RunUDPStreams(ctx, client, addr(front), NewClientHandshake(clientTLS), StreamExchange{
		Open: []StreamMessage{{ID: 0, Data: []byte("first")}}, Expected: 2,
		Receive: func(m StreamMessage) ([]StreamMessage, error) {
			replies++
			switch {
			case m.ID == 0 && string(m.Data) == "first":
				rebound.Store(true)
				return []StreamMessage{{ID: 4, Data: payload}}, nil
			case m.ID == 4 && bytes.Equal(m.Data, payload):
				return nil, nil
			default:
				return nil, errPacket
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	close(shutdown)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if replies != 2 || len(peers) != 2 || <-peers != addr(oldPath) || <-peers != addr(newPath) ||
		Snapshot().PathChanges-before.PathChanges != 1 {
		t.Fatal("exchange did not continue on the validated replacement port")
	}
}

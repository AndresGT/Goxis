package quiclab

import (
	"bytes"
	"context"
	"net"
	"testing"
	"time"
)

func TestConnectionIDRetirementSharedUDP(t *testing.T) {
	open := func() *net.UDPConn {
		s, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = s.Close() })
		return s
	}
	server, a, b := open(), open(), open()
	peer := server.LocalAddr().(*net.UDPAddr).AddrPort()
	clientTLS, serverTLS := testTLSConfigs(t)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	shutdown := make(chan struct{})
	reports := make(chan error, 2)
	done := make(chan error, 1)
	before := Snapshot()
	go func() {
		done <- ServeUDPStreams(ctx, server, serverTLS, shutdown, 2, func(context.Context, *Handshake) StreamExchange {
			return StreamExchange{Expected: 1, Receive: func(m StreamMessage) ([]StreamMessage, error) { return []StreamMessage{m}, nil }}
		}, func(err error) { reports <- err })
	}()
	results := make(chan error, 2)
	for i, socket := range []*net.UDPConn{a, b} {
		go func() {
			payload := bytes.Repeat([]byte{byte(i + 1)}, 9000)
			results <- RunUDPStreams(ctx, socket, peer, NewClientHandshake(clientTLS), StreamExchange{
				Open: []StreamMessage{{ID: 0, Data: payload}}, Expected: 1,
				Receive: func(m StreamMessage) ([]StreamMessage, error) {
					if !bytes.Equal(m.Data, payload) {
						return nil, errPacket
					}
					return nil, nil
				},
			})
		}()
	}
	for range 2 {
		if err := <-results; err != nil {
			t.Fatal(err)
		}
	}
	close(shutdown)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-reports:
		t.Fatal(err)
	default:
	}
	after := Snapshot()
	if after.CIDRetired-before.CIDRetired != 2 || after.CIDRotated-before.CIDRotated != 2 {
		t.Fatalf("CID counters before=%+v after=%+v", before, after)
	}
}

func TestConnectionIDRetirementValidation(t *testing.T) {
	cid := []byte("original")
	c := udpHandshake{localCIDs: []issuedCID{{id: cid}}}
	for _, tc := range []struct {
		seq         byte
		destination []byte
	}{
		{0, cid}, {1, []byte("another!")},
	} {
		if err := c.retireCID(bytes.NewReader([]byte{tc.seq}), tc.destination); err != errConnectionID {
			t.Fatal(err)
		}
	}
	if c.localCIDs[0].retired {
		t.Fatal("invalid frame retired an active ID")
	}
}

func TestRetiredCIDRemovedFromSharedRoutes(t *testing.T) {
	registry := &labRegistry{routes: make(map[labRoute]*labSessionSocket), short: make(map[string]*labSessionSocket)}
	socket := &labSessionSocket{registry: registry}
	old, current := []byte("first-id"), []byte("other-id")
	if !socket.routeCID(old, true) || !socket.routeCID(current, true) {
		t.Fatal("route registration")
	}
	c := udpHandshake{socket: socket, localID: old, localCIDs: []issuedCID{{id: old}, {id: current}}}
	if err := c.retireCID(bytes.NewReader([]byte{0}), current); err != nil {
		t.Fatal(err)
	}
	if registry.routes[labRoute{cid: string(old)}] != nil || c.acceptsCID(old, false, false) {
		t.Fatal("retired destination still accepted")
	}
	if len(c.localCIDs) != 3 || len(registry.routes) != 2 || !c.acceptsCID(current, false, false) {
		t.Fatal("missing replacement or surviving route")
	}
	if err := c.retireCID(bytes.NewReader([]byte{0}), current); err != nil || len(c.localCIDs) != 3 {
		t.Fatalf("duplicate retirement: %v", err)
	}
}

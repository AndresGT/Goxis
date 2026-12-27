package quiclab

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestUDPHandshake(t *testing.T) {
	open := func() *net.UDPConn {
		socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = socket.Close() })
		return socket
	}
	client, server := testHandshakes(t)
	serverSocket, clientSocket, unrelated := open(), open(), open()
	addr := serverSocket.LocalAddr().(*net.UDPAddr).AddrPort()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	// A datagram from an unrelated socket must not pin the peer.
	if _, err := unrelated.WriteToUDPAddrPort([]byte{0xc0}, addr); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- RunUDPHandshake(ctx, serverSocket, netip.AddrPort{}, server) }()
	if err := RunUDPHandshake(ctx, clientSocket, addr, client); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	level := tls.QUICEncryptionLevelApplication
	if !client.Done || !server.Done || client.WriteKeys[level] == nil || server.ReadKeys[level] == nil {
		t.Fatal("UDP handshake did not establish application keys")
	}
}

func TestCryptoReassembly(t *testing.T) {
	var b cryptoBuffer
	for _, tc := range []struct {
		offset     uint64
		data, want string
	}{
		{3, "def", ""}, {4, "ef", ""}, {0, "abcd", "abcdef"}, {1, "bc", ""}, {6, "g", "g"},
	} {
		got, err := b.add(tc.offset, []byte(tc.data))
		if err != nil || string(got) != tc.want {
			t.Fatalf("offset %d: %q %v", tc.offset, got, err)
		}
	}
	for _, offset := range []uint64{1, maxCryptoBytes, ^uint64(0)} {
		if _, err := b.add(offset, []byte("x")); !errors.Is(err, errCryptoBuffer) {
			t.Fatalf("offset %d: %v", offset, err)
		}
	}
}

func TestTransportParameters(t *testing.T) {
	initial, original := []byte("initial"), []byte("original")
	valid := transportParameters(initial, original, connectionWindow, streamWindow)
	if err := validateTransportParameters(valid, initial, original); err != nil {
		t.Fatal(err)
	}
	for _, data := range [][]byte{
		nil, valid[:len(valid)-1], append(append([]byte(nil), valid...), 0x0c, 0),
		append(append([]byte(nil), valid...), 3, 1, 1), transportParameters([]byte("wrong"), original, connectionWindow, streamWindow),
		transportParameters(initial, nil, connectionWindow, streamWindow),
	} {
		if err := validateTransportParameters(data, initial, original); !errors.Is(err, errParameters) {
			t.Fatalf("%x: %v", data, err)
		}
	}
	if err := validateTransportParameters(valid, initial, nil); !errors.Is(err, errParameters) {
		t.Fatalf("server-only parameter: %v", err)
	}
}

func TestUDPAmplificationLimit(t *testing.T) {
	keys, err := InitialKeys([]byte("original"), true)
	if err != nil {
		t.Fatal(err)
	}
	c := udpHandshake{server: true, received: 1200, sent: 3000, initialWrite: keys}
	_, _, err = c.sendPacket(0, []byte("hello"), true, true)
	if !errors.Is(err, errAmplification) {
		t.Fatalf("amplification limit: %v", err)
	}
}

func TestUDPHandshakeCancellation(t *testing.T) {
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	_, server := testHandshakes(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- RunUDPHandshake(ctx, socket, netip.AddrPort{}, server) }()
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("cancellation did not unblock UDP handshake")
	}
}

func TestUDPHandshakeWithVariableLatencyLossAndReordering(t *testing.T) {
	open := func() *net.UDPConn {
		s, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = s.Close() })
		return s
	}
	clientSocket, serverSocket, relay := open(), open(), open()
	clientAddr := clientSocket.LocalAddr().(*net.UDPAddr).AddrPort()
	serverAddr := serverSocket.LocalAddr().(*net.UDPAddr).AddrPort()
	ecn := enableECN(relay)
	before := Snapshot()
	relayAddr := relay.LocalAddr().(*net.UDPAddr).AddrPort()

	type observed struct {
		initialLoss, handshakeLoss, reordered bool
		forwarded, ce                         int
	}
	relayDone := make(chan observed, 1)
	go func() {
		var result observed
		defer func() { relayDone <- result }()
		var held []byte
		var heldMark byte
		var oob [128]byte
		var buf [2048]byte
		for {
			n, oobN, _, from, err := relay.ReadMsgUDPAddrPort(buf[:], oob[:])
			if err != nil {
				return
			}
			wire := buf[:n]
			mark := readECN(oob[:oobN])
			packet, err := ParsePacket(wire, 0)
			if err != nil || !packet.Long {
				continue
			}
			to := serverAddr
			if from == serverAddr {
				to = clientAddr
			}
			switch {
			case from == clientAddr && packet.Type == 0 && !result.initialLoss:
				result.initialLoss = true
				continue
			case from == serverAddr && packet.Type == 0 && n >= 1200 && !result.reordered && held == nil:
				held = append([]byte(nil), wire...)
				heldMark = mark
				continue
			case from == clientAddr && packet.Type == 2 && n > 60 && !result.handshakeLoss:
				result.handshakeLoss = true
				continue
			}
			delays := [...]time.Duration{8 * time.Millisecond, 32 * time.Millisecond, 16 * time.Millisecond}
			time.Sleep(delays[result.forwarded%len(delays)])
			result.forwarded++
			if mark == 2 && result.ce == 0 {
				mark = 3
				result.ce++
			}
			var control []byte
			if ecn {
				control = ecnControl(to.Addr(), mark)
			}
			if _, _, err = relay.WriteMsgUDPAddrPort(wire, control, to); err != nil {
				return
			}
			if from == serverAddr && packet.Type == 2 && held != nil {
				var control []byte
				if ecn {
					control = ecnControl(to.Addr(), heldMark)
				}
				if _, _, err = relay.WriteMsgUDPAddrPort(held, control, to); err != nil {
					return
				}
				held = nil
				result.reordered = true
			}
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	client, server := testHandshakes(t)
	serverDone := make(chan error, 1)
	go func() { serverDone <- RunUDPHandshake(ctx, serverSocket, netip.AddrPort{}, server) }()
	clientErr := RunUDPHandshake(ctx, clientSocket, relayAddr, client)
	serverErr := <-serverDone
	_ = relay.Close()
	result := <-relayDone
	if clientErr != nil || serverErr != nil || !result.initialLoss || !result.handshakeLoss || !result.reordered || result.forwarded < 3 {
		t.Fatalf("client=%v server=%v relay=%+v", clientErr, serverErr, result)
	}
	after := Snapshot()
	if ecn && (result.ce != 1 || after.CE <= before.CE) {
		t.Fatalf("CE did not traverse UDP and ACK_ECN: relay=%+v before=%+v after=%+v", result, before, after)
	}
	if after.Paced <= before.Paced || after.Completed != before.Completed+2 {
		t.Fatalf("missing pacing or completed telemetry: before=%+v after=%+v", before, after)
	}
	level := tls.QUICEncryptionLevelApplication
	if client.WriteKeys[level] == nil || server.ReadKeys[level] == nil {
		t.Fatal("handshake completed without application traffic keys")
	}
}

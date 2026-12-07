package quiclab

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AndresGT/Goxis/internal/quicvarint"
)

func TestUDPStreamExchange(t *testing.T) {
	open := func() *net.UDPConn {
		socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = socket.Close() })
		return socket
	}
	clientSocket, serverSocket, relay := open(), open(), open()
	clientAddr := clientSocket.LocalAddr().(*net.UDPAddr).AddrPort()
	serverAddr := serverSocket.LocalAddr().(*net.UDPAddr).AddrPort()
	relayAddr := relay.LocalAddr().(*net.UDPAddr).AddrPort()
	relayDone := make(chan bool, 1)
	go func() {
		dropped := false
		defer func() { relayDone <- dropped }()
		var wire [2048]byte
		var oob [128]byte
		ecn := enableECN(relay)
		for {
			n, oobN, _, from, err := relay.ReadMsgUDPAddrPort(wire[:], oob[:])
			if err != nil {
				return
			}
			to := clientAddr
			if from == clientAddr {
				to = serverAddr
				if n > 60 && wire[0]&0x80 == 0 && !dropped {
					dropped = true
					continue
				}
			}
			var control []byte
			if ecn {
				control = ecnControl(to.Addr(), readECN(oob[:oobN]))
			}
			if _, _, err = relay.WriteMsgUDPAddrPort(wire[:n], control, to); err != nil {
				return
			}
		}
	}()
	client, server := testHandshakes(t)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	request := bytes.Repeat([]byte("request"), 1200)
	notice := bytes.Repeat([]byte("notice"), 1300)
	reply := bytes.Repeat([]byte("reply"), 1400)
	received := map[uint64][]byte{}
	done := make(chan error, 1)
	go func() {
		done <- RunUDPStreams(ctx, serverSocket, netip.AddrPort{}, server, StreamExchange{
			Open: []StreamMessage{{ID: 3, Data: notice}}, Expected: 2,
			Receive: func(m StreamMessage) ([]StreamMessage, error) {
				if m.ID == 0 && bytes.Equal(m.Data, request) {
					return []StreamMessage{{ID: 0, Data: reply}}, nil
				}
				if m.ID == 2 && len(m.Data) == 0 {
					return nil, nil
				}
				return nil, errors.New("unexpected client stream")
			},
		})
	}()
	err := RunUDPStreams(ctx, clientSocket, relayAddr, client, StreamExchange{
		Open: []StreamMessage{{ID: 0, Data: request}, {ID: 2}}, Expected: 2,
		Receive: func(m StreamMessage) ([]StreamMessage, error) {
			received[m.ID] = m.Data
			return nil, nil
		},
	})
	if err != nil {
		cancel()
	}
	serverErr := <-done
	_ = relay.Close()
	if dropped := <-relayDone; err != nil || serverErr != nil || !dropped {
		t.Fatalf("client=%v server=%v dropped 1-RTT=%v", err, serverErr, dropped)
	}
	if !bytes.Equal(received[0], reply) || !bytes.Equal(received[3], notice) {
		t.Fatal("incorrect stream payloads")
	}
}

func TestStreamFlowAndFinalSize(t *testing.T) {
	s := &streamSession{server: true, opened: map[uint64]bool{}, sent: map[uint64]bool{}, incoming: map[uint64]*streamDirection{},
		peer: flowLimits{connection: 5, bidiRemote: 4, uni: 4, bidiCount: 1, uniCount: 1}}
	if _, err := s.prepare([]StreamMessage{{ID: 1, Data: []byte("1234")}}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.prepare([]StreamMessage{{ID: 3, Data: []byte("12")}}); !errors.Is(err, errFlowControl) {
		t.Fatal(err)
	}
	if _, err := s.prepare([]StreamMessage{{ID: 5}}); !errors.Is(err, errFlowControl) {
		t.Fatal(err)
	}
	if _, err := s.prepare([]StreamMessage{{ID: 2}}); !errors.Is(err, errStreamState) {
		t.Fatal(err)
	}

	var got []byte
	s.plan.Receive = func(m StreamMessage) ([]StreamMessage, error) { got = m.Data; return nil, nil }
	receive := func(kind byte, id, offset uint64, data string) error {
		wire, _ := quicvarint.Append(nil, id)
		wire, _ = quicvarint.Append(wire, offset)
		wire, _ = quicvarint.Append(wire, uint64(len(data)))
		wire = append(wire, data...)
		_, _, err := s.receive(wire, uint64(kind), bytes.NewReader(wire))
		return err
	}
	if err := receive(15, 0, 3, "def"); err != nil || got != nil {
		t.Fatalf("premature FIN: %v", err)
	}
	if err := receive(14, 0, 0, "abc"); err != nil || string(got) != "abcdef" {
		t.Fatalf("reassembly %q: %v", got, err)
	}
	if err := receive(15, 0, 6, "x"); !errors.Is(err, errStreamState) {
		t.Fatal(err)
	}
	if err := receive(14, 2, streamWindow, "x"); !errors.Is(err, errFlowControl) {
		t.Fatal(err)
	}
	if err := receive(14, 2, streamWindow-1, "x"); err != nil {
		t.Fatal(err)
	}
	if err := receive(14, 4, streamWindow-1, "x"); !errors.Is(err, errFlowControl) {
		t.Fatalf("connection credit: %v", err)
	}
}

func TestUDPDynamicCreditAndCancellation(t *testing.T) {
	open := func() *net.UDPConn {
		s, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = s.Close() })
		return s
	}
	clientSocket, serverSocket := open(), open()
	client, server := testHandshakes(t)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	payload := bytes.Repeat([]byte("flow"), 10000) // exceeds both initial byte limits
	var messages []StreamMessage
	for _, id := range []uint64{2, 6, 10, 14, 18} {
		messages = append(messages, StreamMessage{ID: id, Data: payload})
	}
	messages = append([]StreamMessage{{ID: 0, Data: payload}}, messages...)
	received := map[uint64]bool{}
	reset := false
	done := make(chan error, 1)
	go func() {
		done <- RunUDPStreams(ctx, serverSocket, netip.AddrPort{}, server, StreamExchange{
			Expected: 6, Stop: map[uint64]uint64{0: 42},
			Reset: func(id, code uint64) { reset = id == 0 && code == 42 },
			Receive: func(m StreamMessage) ([]StreamMessage, error) {
				if m.ID == 0 || !bytes.Equal(m.Data, payload) {
					return nil, errors.New("unexpected stream data")
				}
				received[m.ID] = true
				return nil, nil
			},
		})
	}()
	err := RunUDPStreams(ctx, clientSocket, serverSocket.LocalAddr().(*net.UDPAddr).AddrPort(), client, StreamExchange{Open: messages})
	if err != nil {
		cancel()
	}
	if serverErr := <-done; err != nil || serverErr != nil {
		t.Fatalf("client=%v server=%v", err, serverErr)
	}
	if !reset || len(received) != 5 || !received[18] {
		t.Fatalf("reset=%v received=%v", reset, received)
	}
}

func TestUDPIncrementalSlowReader(t *testing.T) {
	open := func() *net.UDPConn {
		s, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = s.Close() })
		return s
	}
	clientSocket, serverSocket := open(), open()
	client, server := testHandshakes(t)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	data := bytes.Repeat([]byte("stream"), 8000)
	var produced atomic.Int64
	var received bytes.Buffer
	var started, nextRead time.Time
	var pausedAt int64
	done := make(chan error, 1)
	go func() {
		done <- RunUDPStreams(ctx, serverSocket, netip.AddrPort{}, server, StreamExchange{
			Expected: 1,
			Consume: func(id uint64, chunk []byte, fin bool) (int, error) {
				if id != 2 {
					return 0, errStreamState
				}
				now := time.Now()
				if started.IsZero() {
					started = now
				}
				if now.Sub(started) < 90*time.Millisecond {
					return 0, nil
				}
				if pausedAt == 0 {
					pausedAt = produced.Load()
				}
				if now.Before(nextRead) {
					return 0, nil
				}
				nextRead = now.Add(3 * time.Millisecond)
				return received.Write(chunk[:min(512, len(chunk))])
			},
		})
	}()
	err := RunUDPStreams(ctx, clientSocket, serverSocket.LocalAddr().(*net.UDPAddr).AddrPort(), client, StreamExchange{
		Produce: map[uint64]func(int) ([]byte, bool, error){
			2: func(maxBytes int) ([]byte, bool, error) {
				first := int(produced.Load())
				end := min(first+maxBytes, len(data))
				produced.Store(int64(end))
				return data[first:end], end == len(data), nil
			},
		},
	})
	if err != nil {
		cancel()
	}
	if serverErr := <-done; err != nil || serverErr != nil {
		t.Fatalf("client=%v server=%v", err, serverErr)
	}
	if pausedAt != streamWindow {
		t.Fatalf("before application read, producer generated %d bytes, want %d", pausedAt, streamWindow)
	}
	if !bytes.Equal(data, received.Bytes()) {
		t.Fatalf("received %d bytes, expected %d", received.Len(), len(data))
	}
}

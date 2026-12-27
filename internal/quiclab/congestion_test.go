package quiclab

import (
	"net"
	"testing"
	"time"
)

func TestTimeThresholdLoss(t *testing.T) {
	start := time.Unix(10, 0)
	c := udpHandshake{rtt: rttEstimate{latest: 80 * time.Millisecond, smoothed: 64 * time.Millisecond}}
	r := &c.recovery[0]
	flight := &cryptoFlight{latest: 4, transmitted: true}
	r.largestAck = 5
	r.sent = map[uint64]sentCryptoPacket{
		4: {flight: flight, at: start, size: 1000},
		6: {flight: &cryptoFlight{latest: 6, transmitted: true}, at: start, size: 1000},
	}
	c.congestion.sent(2000)
	want := start.Add(90 * time.Millisecond)
	if got := c.lossDeadline(); !got.Equal(want) {
		t.Fatalf("loss deadline = %s, want %s", got, want)
	}
	r.detectLoss(want.Add(-time.Nanosecond), c.rtt.lossDelay(), &c.congestion)
	if !flight.transmitted || c.congestion.inFlight != 2000 {
		t.Fatal("packet declared lost before threshold")
	}
	r.detectLoss(want, c.rtt.lossDelay(), &c.congestion)
	if flight.transmitted || !r.sent[4].lost || r.sent[6].lost || c.congestion.inFlight != 1000 {
		t.Fatal("time threshold did not select only the older packet")
	}
	r.acknowledge([]ackRange{{4, 4}}, want.Add(time.Millisecond), &c.rtt, &c.congestion)
	if !flight.acked || c.congestion.inFlight != 1000 {
		t.Fatal("late ACK failed to retire CRYPTO or removed bytes twice")
	}
}

func TestCongestionWindow(t *testing.T) {
	var c congestion
	start := time.Unix(10, 0)
	c.sent(initialWindow)
	if c.canSend(1) {
		t.Fatal("accepted data beyond initial window")
	}
	c.acknowledged(labMaxDatagramSize, start)
	if c.window != initialWindow+labMaxDatagramSize || !c.canSend(labMaxDatagramSize) {
		t.Fatal("slow start did not open the window")
	}
	now := start.Add(time.Second)
	c.lost(labMaxDatagramSize, start, now)
	window := c.window
	if window != (initialWindow+labMaxDatagramSize)/2 {
		t.Fatalf("window after loss = %d", window)
	}
	c.lost(labMaxDatagramSize, start, now)
	c.acknowledged(labMaxDatagramSize, start)
	if c.window != window {
		t.Fatal("window changed again within the same recovery epoch")
	}
	c.sent(labMaxDatagramSize)
	c.acknowledged(labMaxDatagramSize, now.Add(time.Millisecond))
	if c.window <= window || c.window >= window+labMaxDatagramSize {
		t.Fatal("congestion avoidance must grow slower than slow start")
	}
	for i := 1; i <= 8; i++ {
		sent := now.Add(time.Duration(2*i) * time.Millisecond)
		c.sent(labMaxDatagramSize)
		c.lost(labMaxDatagramSize, sent, sent.Add(time.Millisecond))
	}
	if c.window != minimumWindow {
		t.Fatalf("minimum window = %d", c.window)
	}
}

func TestCongestionAdmissionAndProbe(t *testing.T) {
	sender, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()
	receiver, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer receiver.Close()
	keys, err := InitialKeys([]byte("original"), false)
	if err != nil {
		t.Fatal(err)
	}
	c := udpHandshake{socket: sender, peer: receiver.LocalAddr().(*net.UDPAddr).AddrPort(), initialWrite: keys}
	c.congestion.sent(initialWindow)
	if _, _, err := c.sendPacket(0, []byte{1}, true, false); err != errCongested || c.sendPN[0] != 0 {
		t.Fatalf("ordinary send with full window: %v", err)
	}
	pn, n, err := c.sendPacket(0, []byte{1}, true, true)
	if err != nil || pn != 0 || n < 1200 {
		t.Fatalf("PTO probe with full window: packet=%d bytes=%d err=%v", pn, n, err)
	}
}

func TestPersistentCongestionAcrossSpaces(t *testing.T) {
	start := time.Unix(10, 0)
	c := udpHandshake{rtt: rttEstimate{firstSample: start, minimum: 10 * time.Millisecond, smoothed: 10 * time.Millisecond}, congestion: congestion{window: initialWindow}}
	c.recovery[0].sent = map[uint64]sentCryptoPacket{1: {at: start, lost: true}}
	c.recovery[1].sent = map[uint64]sentCryptoPacket{2: {at: start.Add(40 * time.Millisecond), lost: true}, 1: {at: start.Add(20 * time.Millisecond), acked: true}}
	c.detectPersistentCongestion()
	if c.congestion.window != initialWindow {
		t.Fatal("ACK did not break loss period")
	}
	delete(c.recovery[1].sent, 1)
	before := Snapshot().Persistent
	c.detectPersistentCongestion()
	c.detectPersistentCongestion()
	if c.congestion.window != minimumWindow || Snapshot().Persistent != before+1 {
		t.Fatal("persistent congestion failed to collapse the window once")
	}
}

func TestECNFeedbackAndFallback(t *testing.T) {
	start := time.Unix(10, 0)
	c := udpHandshake{ecn: true, congestion: congestion{window: initialWindow}}
	r := packetRecovery{markedSent: 2, sent: map[uint64]sentCryptoPacket{0: {at: start, marked: true, flight: &cryptoFlight{}}, 1: {at: start, marked: true, flight: &cryptoFlight{}}}}
	c.processECN(&r, []ackRange{{0, 0}}, ecnCounts{ce: 1}, 1, start.Add(time.Millisecond))
	if !c.ecn || c.congestion.window != initialWindow/2 {
		t.Fatal("valid CE feedback failed")
	}
	r.acknowledge([]ackRange{{0, 0}}, start.Add(time.Millisecond), &c.rtt, &c.congestion)
	c.processECN(&r, []ackRange{{1, 1}}, ecnCounts{ce: 1}, 2, start.Add(2*time.Millisecond))
	if c.ecn {
		t.Fatal("bleached ECN was not disabled")
	}
}

func TestFlightLimitFollowsBoundedWindow(t *testing.T) {
	c := congestion{window: initialWindow}
	if c.flightLimit() != minimumFlight {
		t.Fatalf("initial flight limit = %d", c.flightLimit())
	}
	for range 2048 {
		c.sent(labMaxDatagramSize)
		c.acknowledged(labMaxDatagramSize, time.Unix(10, 0))
	}
	if c.window != maximumWindow || c.flightLimit()*liveChunk < c.window {
		t.Fatalf("window = %d, flight limit = %d", c.window, c.flightLimit())
	}
}

func TestLateACKBelowLossFloor(t *testing.T) {
	now := time.Unix(10, 0)
	flight := &cryptoFlight{frame: []byte{1}, latest: 1, transmitted: true}
	r := packetRecovery{largestAck: 9, pending: []*cryptoFlight{flight}, sent: map[uint64]sentCryptoPacket{
		0: {flight: &cryptoFlight{}, at: now, acked: true},
		1: {flight: flight, at: now, size: 900},
		9: {flight: &cryptoFlight{}, at: now, acked: true},
	}}
	c := congestion{window: initialWindow, inFlight: 900}
	if !r.detectLoss(now, time.Second, &c) || r.detectLoss(now, time.Second, &c) {
		t.Fatal("packet must be declared lost exactly once")
	}
	if r.lossFloor != 9 || r.ackFloor != 1 {
		t.Fatalf("floors = %d, %d", r.lossFloor, r.ackFloor)
	}
	if !r.acknowledge([]ackRange{{0, 9}}, now, &rttEstimate{}, &c) || len(r.pending) != 0 || c.inFlight != 0 {
		t.Fatal("late ACK did not retire the lost packet")
	}
}

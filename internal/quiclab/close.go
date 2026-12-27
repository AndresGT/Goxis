package quiclab

import (
	"context"
	"errors"
	"net"
	"time"
)

// A local close can be repeated on authenticated traffic from the validated
// path. Peer close and stateless reset enter draining without sending replies.
func (c *udpHandshake) finishClosing(ctx context.Context, frame []byte) error {
	pto := c.rtt.pto(0)
	deadline := time.Now().Add(3 * pto)
	var nextSend time.Time
	send := func() error {
		nextSend = time.Now().Add(pto)
		_, _, err := c.sendPacket(2, frame, false, false)
		return err
	}
	if frame != nil {
		if err := send(); err != nil {
			return err
		}
	}
	if socket, ok := c.socket.(*labSessionSocket); ok {
		socket.wake = nil // The application has nothing left to send.
	}
	buf := make([]byte, liveDatagramSize)
	if err := c.socket.SetReadDeadline(deadline); err != nil {
		return err
	}
	for ctx.Err() == nil && time.Now().Before(deadline) {
		n, _, _, from, err := c.socket.ReadMsgUDPAddrPort(buf, nil)
		if err != nil {
			var timeout net.Error
			if ctx.Err() != nil || errors.As(err, &timeout) && timeout.Timeout() {
				return nil
			}
			return err
		}
		now := time.Now()
		if frame == nil || from != c.peer || now.Before(nextSend) {
			continue
		}
		packet, err := ParsePacket(buf[:n], len(c.localID))
		if err != nil || packet.Long || !c.acceptsCID(packet.DCID, false, false) {
			continue
		}
		pn, plain, err := c.application.open(packet.Wire, packet.PNOffset, c.expected[2], c.sendPN[2], now, 3*pto, false)
		if err != nil {
			continue
		}
		c.expected[2] = max(c.expected[2], pn+1)
		for len(plain) > 0 && plain[0] == 0 {
			plain = plain[1:]
		}
		if len(plain) > 0 && (plain[0] == 0x1c || plain[0] == 0x1d) {
			frame = nil
			continue
		}
		if err := send(); err != nil {
			return err
		}
	}
	return nil
}

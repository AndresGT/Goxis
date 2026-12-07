package quiclab

import "time"

const (
	labMaxDatagramSize = 1280
	initialWindow      = min(10*labMaxDatagramSize, max(14720, 2*labMaxDatagramSize))
	minimumWindow      = 2 * labMaxDatagramSize
)

type congestion struct {
	window, inFlight, threshold, credit int
	recoveryStart                       time.Time
}

func (c *congestion) canSend(size int) bool {
	window := c.window
	if window == 0 {
		window = initialWindow
	}
	return c.inFlight+size <= window
}

func (c *congestion) sent(size int) {
	if c.window == 0 {
		c.window = initialWindow
	}
	c.inFlight += size
}

func (c *congestion) acknowledged(size int, sent time.Time) {
	c.inFlight -= size
	if !sent.After(c.recoveryStart) {
		return
	}
	if c.threshold == 0 || c.window < c.threshold {
		c.window += size
		return
	}
	// Carry the fractional increase across ACKs.
	c.credit += size * labMaxDatagramSize
	growth := c.credit / c.window
	c.credit %= c.window
	c.window += growth
}

func (c *congestion) lost(size int, sent, now time.Time) {
	c.inFlight -= size
	c.event(sent, now)
}

func (c *congestion) event(sent, now time.Time) {
	if !sent.After(c.recoveryStart) {
		return
	}
	c.recoveryStart = now
	c.window = max(c.window/2, minimumWindow)
	c.threshold = c.window
	c.credit = 0
}

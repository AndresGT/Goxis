package quiclab

import "time"

const (
	labMaxDatagramSize = 1280
	initialWindow      = min(10*labMaxDatagramSize, max(14720, 2*labMaxDatagramSize))
	minimumWindow      = 2 * labMaxDatagramSize
	// Bound the retransmission data and packet state retained per connection.
	maximumWindow = 1024 * labMaxDatagramSize
	minimumFlight = 24
	// Timers cannot wake for each packet on fast paths, so allow short bursts.
	pacingBurst = time.Millisecond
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

// flightLimit is the number of queued packets needed to fill the window, plus
// a small reserve that can leave as soon as an ACK arrives.
func (c *congestion) flightLimit() int {
	return max(minimumFlight, c.window/liveChunk+8)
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
		c.window = min(c.window+size, maximumWindow)
		return
	}
	// Carry the fractional increase across ACKs.
	c.credit += size * labMaxDatagramSize
	growth := c.credit / c.window
	c.credit %= c.window
	c.window = min(c.window+growth, maximumWindow)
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

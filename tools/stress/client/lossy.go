package main

import (
	"bytes"
	"math/rand/v2"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// lossyRelay forwards UDP to the server with a delay, and drops or reorders
// some datagrams in both directions.
type lossyRelay struct {
	front            *net.UDPConn
	loss             float64
	delay            time.Duration
	dropped, carried atomic.Int64
	mu               sync.Mutex
	peers            map[string]*relayPeer
}

func newLossyRelay(loss float64, delay time.Duration) (*lossyRelay, error) {
	front, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return nil, err
	}
	_ = front.SetReadBuffer(4 << 20)
	r := &lossyRelay{front: front, loss: loss, delay: delay, peers: map[string]*relayPeer{}}
	go r.run()
	return r, nil
}

type datagram struct {
	data []byte
	due  time.Time
}

// line returns the input of one direction. It keeps the order, like a link.
func line(send func([]byte)) chan<- datagram {
	queue := make(chan datagram, 1<<14)
	go func() {
		for d := range queue {
			time.Sleep(time.Until(d.due))
			send(d.data)
		}
	}()
	return queue
}

func (r *lossyRelay) forward(data []byte, queue chan<- datagram, send func([]byte)) {
	r.carried.Add(1)
	if rand.Float64() < r.loss {
		r.dropped.Add(1)
		return
	}
	data = bytes.Clone(data)
	if rand.IntN(1000) == 0 {
		// A few datagrams take a slower path and arrive out of order.
		time.AfterFunc(r.delay+r.delay/5, func() { send(data) })
		return
	}
	select {
	case queue <- datagram{data, time.Now().Add(r.delay)}:
	default:
		r.dropped.Add(1)
	}
}

type relayPeer struct {
	conn  *net.UDPConn
	queue chan<- datagram
}

func (p *relayPeer) send(b []byte) { _, _ = p.conn.Write(b) }

func (r *lossyRelay) run() {
	buf := make([]byte, 65535)
	for {
		n, client, err := r.front.ReadFromUDP(buf)
		if err != nil {
			return
		}
		r.mu.Lock()
		back := r.peers[client.String()]
		if back == nil {
			server, _ := net.ResolveUDPAddr("udp4", secureAddr)
			conn, err := net.DialUDP("udp4", nil, server)
			if err != nil {
				r.mu.Unlock()
				continue
			}
			_ = conn.SetReadBuffer(4 << 20)
			back = &relayPeer{conn: conn}
			back.queue = line(back.send)
			r.peers[client.String()] = back
			go func() {
				buf := make([]byte, 65535)
				reply := func(b []byte) { _, _ = r.front.WriteToUDP(b, client) }
				queue := line(reply)
				defer close(queue)
				for {
					n, err := conn.Read(buf)
					if err != nil {
						return
					}
					r.forward(buf[:n], queue, reply)
				}
			}()
		}
		r.mu.Unlock()
		r.forward(buf[:n], back.queue, back.send)
	}
}

func (r *lossyRelay) close() {
	_ = r.front.Close()
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, back := range r.peers {
		_ = back.conn.Close()
	}
}

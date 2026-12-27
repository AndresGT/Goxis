package engine

import (
	"bufio"
	"errors"
	"io"
	"net"
	"os"
	"testing"
	"time"
)

func TestSlowReaderRenewsWriteDeadline(t *testing.T) {
	const size = 256 << 10
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()
	cfg := DefaultConfig()
	cfg.WriteTimeout = 150 * time.Millisecond
	response := newResponse(server, bufio.NewWriter(server), cfg, false, true, "")
	if _, err := response.Write(make([]byte, size)); err != nil {
		t.Fatal(err)
	}
	received := make(chan int64, 1)
	go func() {
		var total int64
		for {
			n, err := io.CopyN(io.Discard, client, 16<<10)
			total += n
			if err != nil {
				received <- total
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
	}()
	start := time.Now()
	if err := response.finish(); err != nil {
		t.Fatalf("slow reader making progress: %v", err)
	}
	if elapsed := time.Since(start); elapsed <= cfg.WriteTimeout {
		t.Fatalf("transfer took %s, too short to exercise renewal", elapsed)
	}
	_ = server.Close()
	if total := <-received; total <= size {
		t.Fatalf("received %d bytes", total)
	}
}

func TestStalledReaderHitsWriteDeadline(t *testing.T) {
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()
	w := progressWriter{server, server.SetWriteDeadline, 50 * time.Millisecond}
	start := time.Now()
	n, err := w.Write(make([]byte, 1<<20))
	if n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) || time.Since(start) > time.Second {
		t.Fatalf("stalled write: %d, %v after %s", n, err, time.Since(start))
	}
}

func TestWriteDeadlineHasMinimumRate(t *testing.T) {
	const timeout = time.Hour
	var deadlines []time.Time
	w := progressWriter{io.Discard, func(d time.Time) error { deadlines = append(deadlines, d); return nil }, timeout}
	if n, err := w.Write(make([]byte, 64<<10)); n != 64<<10 || err != nil || len(deadlines) != 4 {
		t.Fatalf("write: %d, %v, %d deadlines", n, err, len(deadlines))
	}
	// Chunks delayed by more than 64 KiB / 32 KiB/s must not extend the limit.
	deadlines = nil
	w.timeout = 10 * time.Millisecond
	w.Writer = writerFunc(func(p []byte) (int, error) { time.Sleep(800 * time.Millisecond); return len(p), nil })
	start := time.Now()
	if _, err := w.Write(make([]byte, 64<<10)); err != nil {
		t.Fatal(err)
	}
	limit := start.Add(2*time.Second + w.timeout + 100*time.Millisecond)
	if last := deadlines[len(deadlines)-1]; last.After(limit) {
		t.Fatalf("last deadline exceeds the total limit by %s", last.Sub(limit))
	}
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

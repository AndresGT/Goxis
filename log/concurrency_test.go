package log

import (
	"bytes"
	"io"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestConcurrentWritersAndDestinations(t *testing.T) {
	var output bytes.Buffer
	l := New(WithWriter(&output), WithColor(false), WithTimeFormat(""))
	ring := NewRingBuffer(5000)
	l.AddWriter(ring)
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				detach := l.AddWriter(io.Discard)
				l.Info("record")
				detach()
				detach()
			}
		}()
	}
	wg.Wait()
	if n := strings.Count(output.String(), "\n"); n != 3200 {
		t.Fatalf("records=%d", n)
	}
	if n := len(ring.Snapshot()); n != 3200 {
		t.Fatalf("ring records=%d", n)
	}
}

func TestConcurrentGlobalLoggerReplacement(t *testing.T) {
	previous := GetDefault()
	defer SetDefault(previous)
	a := New(WithWriter(io.Discard))
	b := New(WithWriter(io.Discard), WithFormat(FormatJSON))
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				SetDefault(a)
				Info("message")
				SetDefault(b)
				HTTPRequest("GET", "/", 200, "local", time.Millisecond)
				GetDefault().Info("message")
			}
		}()
	}
	wg.Wait()
}

func TestRingBufferConcurrentCallbacks(t *testing.T) {
	ring := NewRingBuffer(100)
	var mu sync.Mutex
	lines := 0
	callback := func(string) { _ = ring.Snapshot(); mu.Lock(); lines++; mu.Unlock() }
	ring.SetOnLine(callback)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				ring.SetOnLine(callback)
				_, _ = ring.Write([]byte("line\n"))
				_ = ring.Snapshot()
			}
		}()
	}
	wg.Wait()
	ring.SetOnLine(nil)
	_, _ = ring.Write([]byte("last\n"))
	if lines != 800 || len(ring.Snapshot()) != 100 {
		t.Fatalf("callbacks=%d snapshot=%d", lines, len(ring.Snapshot()))
	}
}

func TestIndependentLoggerInstances(t *testing.T) {
	var a, b bytes.Buffer
	l1 := New(WithWriter(&a), WithLevel(LevelError))
	l2 := New(WithWriter(&b), WithLevel(LevelInfo))
	l1.Info("hidden")
	l2.Info("visible")
	if a.Len() != 0 || !strings.Contains(b.String(), "visible") {
		t.Fatal("instances shared configuration")
	}
}

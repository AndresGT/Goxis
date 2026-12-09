package qpack

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"testing"
	"time"
)

func TestDynamicBlockedSections(t *testing.T) {
	table := NewTable(128, 1)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	block := []byte{2, 0, 0x80}
	done := make(chan error, 1)
	go func() {
		fields, required, err := table.Decode(ctx, block, 128)
		if err == nil && (required != 1 || len(fields) != 1 || fields[0] != (HeaderField{":authority", "example.com"})) {
			err = ErrDecompression
		}
		done <- err
	}()
	ticker := time.NewTicker(time.Millisecond)
	defer ticker.Stop()
	for {
		table.mu.Lock()
		waiting := table.blocked
		table.mu.Unlock()
		if waiting == 1 {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("section did not block")
		case <-ticker.C:
		}
	}
	if _, _, err := table.Decode(ctx, block, 128); !errors.Is(err, ErrDecompression) {
		t.Fatalf("blocked limit: %v", err)
	}
	wire := appendInteger(nil, 0x20, 5, 64)
	wire = appendInteger(wire, 0xc0, 6, 0)
	wire = appendString(wire, 0, 7, "example.com")
	reader := bufio.NewReader(bytes.NewReader(wire))
	for i := 0; i < 2; i++ {
		if err := table.ReadInstruction(reader); err != nil {
			t.Fatal(err)
		}
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	post := []byte{2, 0x80, 0x10}
	if f, _, err := table.Decode(ctx, post, 128); err != nil || len(f) != 1 {
		t.Fatalf("post-base: %v %v", f, err)
	}
	if err := table.ReadInstruction(bufio.NewReader(bytes.NewReader([]byte{0x20}))); err != nil {
		t.Fatal(err)
	}
	if _, _, err := table.Decode(ctx, block, 128); !errors.Is(err, ErrDecompression) {
		t.Fatalf("evicted entry: %v", err)
	}
}

func TestDynamicCapacityAndCancellation(t *testing.T) {
	table := NewTable(64, 1)
	if err := table.ReadInstruction(bufio.NewReader(bytes.NewReader(appendInteger(nil, 0x20, 5, 65)))); err == nil {
		t.Fatal("accepted capacity above SETTINGS")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, required, err := table.Decode(ctx, []byte{2, 0, 0x80}, 128); required != 1 || !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled section: required=%d err=%v", required, err)
	}
	if table.blocked != 0 {
		t.Fatal("blocked slot leaked")
	}
}

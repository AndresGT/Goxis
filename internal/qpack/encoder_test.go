package qpack

import (
	"bufio"
	"bytes"
	"context"
	"testing"
)

func TestEncoderBlockedBudgetAndFeedback(t *testing.T) {
	e := NewEncoder(4096, 1)
	d := NewTable(4096, 1)
	field := HeaderField{"content-type", "application/vnd.goxis+json"}
	inserts, first, required := e.Encode(0, []HeaderField{field})
	if len(inserts) == 0 || required != 1 {
		t.Fatalf("first insert: %x, required=%d", inserts, required)
	}
	_, _, required = e.Encode(4, []HeaderField{field})
	if required != 0 {
		t.Fatal("encoder exceeded the blocked stream limit")
	}
	wire := bufio.NewReader(bytes.NewReader(append(e.CapacityInstruction(), inserts...)))
	for range 2 {
		if err := d.ReadInstruction(wire); err != nil {
			t.Fatal(err)
		}
	}
	fields, required, err := d.Decode(context.Background(), first, 4096)
	if err != nil || required != 1 || len(fields) != 1 || fields[0] != field {
		t.Fatalf("decode: %v count=%d error=%v", fields, required, err)
	}
	if err := e.Feedback(0x80, 0); err != nil {
		t.Fatal(err)
	}
	inserts, section, required := e.Encode(8, []HeaderField{field, {"set-cookie", "secret=123"}})
	if len(inserts) != 0 || required != 1 {
		t.Fatal("expected reuse of the acknowledged entry without indexing the cookie")
	}
	if fields, _, err := d.Decode(context.Background(), section, 4096); err != nil || len(fields) != 2 {
		t.Fatalf("reused fields: %v %v", fields, err)
	}
	if err := e.Feedback(0, 1); err == nil {
		t.Fatal("accepted increment beyond sent inserts")
	}
	if err := e.Feedback(0x40, 8); err != nil || len(e.outstanding) != 0 {
		t.Fatal("cancellation failed to release the field section")
	}
}

func TestEncoderZeroBlockedUsesAcknowledgedEntries(t *testing.T) {
	e := NewEncoder(128, 0)
	fields := []HeaderField{{"server", "goxis-example"}}
	if inserts, _, required := e.Encode(0, fields); len(inserts) == 0 || required != 0 {
		t.Fatal("first section must be static pending insert feedback")
	}
	if err := e.Feedback(0, 1); err != nil {
		t.Fatal(err)
	}
	if inserts, _, required := e.Encode(4, fields); len(inserts) != 0 || required != 1 {
		t.Fatal("expected reference after insert feedback")
	}
}

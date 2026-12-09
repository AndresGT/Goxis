package qpack

import (
	"encoding/hex"
	"io"
	"testing"
)

func TestRFC9204Literal(t *testing.T) {
	wire, err := hex.DecodeString("0000510b2f696e6465782e68746d6c")
	if err != nil {
		t.Fatal(err)
	}
	next := Decode(wire)
	if field, err := next(); err != nil || field != (HeaderField{":path", "/index.html"}) {
		t.Fatalf("field=%v err=%v", field, err)
	}
	if _, err := next(); err != io.EOF {
		t.Fatalf("end=%v", err)
	}
}

func TestRepresentations(t *testing.T) {
	for _, field := range []HeaderField{
		{":method", "GET"}, {"x-frame-options", "sameorigin"},
		{"content-type", "text/plain;charset=utf-8"}, {"content-type", "application/example"},
		{"x-long-custom-header", "with a Huffman-encoded value"},
		{"x-example", string([]byte{0xff})},
	} {
		wire := Append([]byte{0, 0}, field)
		if got, err := Decode(wire)(); err != nil || field != got {
			t.Fatalf("wire=%x field=%v got=%v err=%v", wire, field, got, err)
		}
	}
}

func TestInvalidFieldSections(t *testing.T) {
	for _, wire := range [][]byte{
		nil, {0}, {1, 0}, {0, 128}, {0, 0, 0x80},
		{0, 0, 0x40}, {0, 0, 0x10}, {0, 0, 0xff, 36},
		{0, 0, 0xff, 0x80}, {0, 0, 0x51, 2, 'x'},
		{0, 0, 0x51, 0x81, 0xff},
		{0, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x02},
	} {
		if _, err := Decode(wire)(); err == nil || err == io.EOF {
			t.Errorf("accepted %x: %v", wire, err)
		}
	}
}

func TestStaticFieldWithPositiveBase(t *testing.T) {
	field, err := Decode([]byte{0, 1, 0xd1})()
	if err != nil || field != (HeaderField{":method", "GET"}) {
		t.Fatalf("field=%v err=%v", field, err)
	}
}

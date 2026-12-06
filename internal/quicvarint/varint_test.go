package quicvarint

import (
	"bytes"
	"encoding/hex"
	"errors"
	"io"
	"testing"
)

func TestQUICVarint(t *testing.T) {
	for _, tc := range []struct {
		wire  string
		value uint64
	}{
		{"00", 0},
		{"3f", 63},
		{"4040", 64},
		{"7fff", 16383},
		{"80004000", 16384},
		{"bfffffff", 1<<30 - 1},
		{"c000000040000000", 1 << 30},
		{"ffffffffffffffff", Max},
		{"9d7f3e7d", 494878333},
		{"c2197c5eff14e88c", 151288809941952652},
	} {
		t.Run(tc.wire, func(t *testing.T) {
			want, err := hex.DecodeString(tc.wire)
			if err != nil {
				t.Fatal(err)
			}
			got, err := Append([]byte{0xab}, tc.value)
			if err != nil || !bytes.Equal(got, append([]byte{0xab}, want...)) {
				t.Fatalf("encoding %d: %x, %v", tc.value, got, err)
			}
			r := bytes.NewReader(append(want, 0xef))
			value, err := Read(r)
			if value != tc.value || err != nil || r.Len() != 1 {
				t.Fatalf("decoding %x: %d, %v, remaining=%d", want, value, err, r.Len())
			}
			for n := 1; n < len(want); n++ {
				if _, err := Read(bytes.NewReader(want[:n])); !errors.Is(err, io.ErrUnexpectedEOF) {
					t.Fatalf("truncated at %d: %v", n, err)
				}
			}
		})
	}
	if _, err := Read(bytes.NewReader(nil)); !errors.Is(err, io.EOF) {
		t.Fatalf("empty input: %v", err)
	}
	if got, err := Read(bytes.NewReader([]byte{0x40, 0x25})); got != 37 || err != nil {
		t.Fatalf("non-minimal encoding: %d, %v", got, err)
	}
	prefix := []byte{0xab}
	if got, err := Append(prefix, Max+1); !errors.Is(err, ErrOverflow) || !bytes.Equal(got, prefix) {
		t.Fatalf("overflow: %x, %v", got, err)
	}
}

package engine

import (
	"bytes"
	"errors"
	"io"
	"testing"
)

func TestH2FrameWire(t *testing.T) {
	// RFC 9113 section 6.7 defines an eight-byte connection-level PING.
	wire := []byte{0, 0, 8, 6, 1, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8}
	got, err := readH2Frame(bytes.NewReader(wire), h2DefaultFrameSize)
	if err != nil || got.kind != 6 || got.flags != 1 || got.streamID != 0 || !bytes.Equal(got.payload, wire[9:]) {
		t.Fatalf("frame=%+v err=%v", got, err)
	}
	var out bytes.Buffer
	if err = writeH2Frame(&out, got); err != nil || !bytes.Equal(out.Bytes(), wire) {
		t.Fatalf("wire=%x err=%v", out.Bytes(), err)
	}
	if _, err = readH2Frame(bytes.NewReader(wire), 7); !errors.Is(err, errH2FrameSize) {
		t.Fatal(err)
	}
	if _, err = readH2Frame(bytes.NewReader(wire[:16]), h2DefaultFrameSize); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatal(err)
	}
}

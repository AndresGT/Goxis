package engine

import (
	"encoding/binary"
	"errors"
	"io"
)

const h2ClientPreface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
const h2DefaultFrameSize = 16384
const h2MaxFrameSize = 1<<24 - 1

var errH2FrameSize = errors.New("engine: invalid HTTP/2 frame size")

type h2Frame struct {
	kind, flags byte
	streamID    uint32
	payload     []byte
}

func readH2Frame(reader io.Reader, limit int) (h2Frame, error) {
	var header [9]byte
	if _, err := io.ReadFull(reader, header[:]); err != nil {
		return h2Frame{}, err
	}
	size := int(header[0])<<16 | int(header[1])<<8 | int(header[2])
	if size > limit {
		return h2Frame{}, errH2FrameSize
	}
	frame := h2Frame{kind: header[3], flags: header[4], streamID: binary.BigEndian.Uint32(header[5:]) & 0x7fffffff, payload: make([]byte, size)}
	if _, err := io.ReadFull(reader, frame.payload); err != nil {
		return h2Frame{}, err
	}
	return frame, nil
}

func writeH2Frame(writer io.Writer, frame h2Frame) error {
	size := len(frame.payload)
	if size > h2MaxFrameSize || frame.streamID > 0x7fffffff {
		return errH2FrameSize
	}
	header := [9]byte{byte(size >> 16), byte(size >> 8), byte(size), frame.kind, frame.flags}
	binary.BigEndian.PutUint32(header[5:], frame.streamID)
	if n, err := writer.Write(header[:]); err != nil {
		return err
	} else if n != len(header) {
		return io.ErrShortWrite
	}
	if size == 0 {
		return nil
	}
	if n, err := writer.Write(frame.payload); err != nil {
		return err
	} else if n != size {
		return io.ErrShortWrite
	}
	return nil
}

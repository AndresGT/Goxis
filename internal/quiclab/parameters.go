package quiclab

import (
	"bytes"
	"errors"
	"io"

	"github.com/AndresGT/Goxis/internal/quicvarint"
)

var errParameters = errors.New("quiclab: invalid or unsupported transport parameters")

func transportParameters(initial, original []byte, connection, stream uint64) []byte {
	data := append([]byte{0x0f, byte(len(initial))}, initial...)
	if original != nil {
		data = append(data, 0, byte(len(original)))
		data = append(data, original...)
	}
	// disable_active_migration
	data = append(data, 0x0c, 0)
	for i, value := range []uint64{connection, stream, stream, stream, streamCount, streamCount} {
		encoded, _ := quicvarint.Append(nil, value)
		data = append(data, byte(4+i), byte(len(encoded)))
		data = append(data, encoded...)
	}
	return data
}

// validateTransportParameters checks the supported v1 parameters and binds
// connection IDs advertised inside TLS to those observed on the wire.
func validateTransportParameters(data, initial, original []byte) error {
	return readTransportParameters(data, initial, original, nil)
}

func readTransportParameters(data, initial, original []byte, flow *flowLimits) error {
	if len(data) > 65535 {
		return errParameters
	}
	r := bytes.NewReader(data)
	seen := make(map[uint64]bool)
	for r.Len() > 0 {
		id, e := quicvarint.Read(r)
		n, err := quicvarint.Read(r)
		if e != nil || err != nil || n > uint64(r.Len()) || seen[id] {
			return errParameters
		}
		seen[id] = true
		pos := len(data) - r.Len()
		value := data[pos : pos+int(n)]
		_, _ = r.Seek(int64(n), io.SeekCurrent)
		switch id {
		case 0:
			if original == nil || !bytes.Equal(value, original) {
				return errParameters
			}
		case 0x0f:
			if !bytes.Equal(value, initial) {
				return errParameters
			}
		case 0x02:
			if original == nil || len(value) != 16 {
				return errParameters
			}
		case 0x0d, 0x10:
			// Preferred addresses and Retry are outside the lab's scope.
			return errParameters
		case 0x0c:
			if n != 0 {
				return errParameters
			}
		case 1, 3, 4, 5, 6, 7, 8, 9, 0x0a, 0x0b, 0x0e:
			v := bytes.NewReader(value)
			number, err := quicvarint.Read(v)
			if err != nil || v.Len() != 0 ||
				id == 3 && (number < 1200 || number > 65527) ||
				(id == 8 || id == 9) && number > 1<<60 ||
				id == 0x0a && number > 20 || id == 0x0b && number >= 1<<14 || id == 0x0e && number < 2 {
				return errParameters
			}
			if flow != nil {
				flow.set(id, number)
			}
		}
	}
	if !seen[0x0f] || original != nil && !seen[0] {
		return errParameters
	}
	return nil
}

package engine

import (
	"bufio"
	"context"
	"errors"
	"io"
	"sync"
	"time"

	"github.com/AndresGT/Goxis/internal/qpack"
)

type h3QPACK struct {
	reported      uint64
	encodeMu      sync.Mutex
	encoder       *qpack.Encoder
	encoderStream h3SendStream
	encodeErr     error
	table         *qpack.Table
	conn          h3Connection
	timeout       time.Duration
	mu            sync.Mutex
	decoder       h3SendStream
}

func (q *h3QPACK) feedback(instruction []byte, required uint64) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	if instruction == nil {
		count := q.table.InsertCount()
		if count <= q.reported {
			return nil
		}
		instruction = qpack.InsertCountIncrement(count - q.reported)
		required = count
	}
	if q.decoder == nil {
		ctx, cancel := context.WithTimeout(q.conn.Context(), q.timeout)
		defer cancel()
		stream, err := q.conn.OpenUniStreamSync(ctx)
		if err != nil {
			return err
		}
		q.decoder = stream
		instruction = append([]byte{3}, instruction...)
	}
	if err := q.decoder.SetWriteDeadline(time.Now().Add(q.timeout)); err != nil {
		return err
	}
	_, err := q.decoder.Write(instruction)
	if err == nil {
		q.reported = max(q.reported, required)
	}
	return err
}

func (q *h3QPACK) receiveEncoder(reader *bufio.Reader) {
	for q.conn.Context().Err() == nil {
		err := q.table.ReadInstruction(reader)
		if err == nil {
			if err = q.feedback(nil, 0); err == nil {
				continue
			}
			_ = q.conn.CloseWithError(0x102, "QPACK feedback failed")
			return
		}
		if errors.Is(err, io.EOF) {
			_ = q.conn.CloseWithError(0x104, "critical stream closed")
		} else {
			_ = q.conn.CloseWithError(0x201, "invalid QPACK encoder instruction")
		}
		return
	}
}

func (q *h3QPACK) configureEncoder(capacity, blocked uint64) {
	q.encodeMu.Lock()
	defer q.encodeMu.Unlock()
	q.encoder = qpack.NewEncoder(capacity, blocked)
}

func (q *h3QPACK) encode(id uint64, fields []qpack.HeaderField) (_ []byte, err error) {
	q.encodeMu.Lock()
	defer q.encodeMu.Unlock()
	if q.encodeErr != nil {
		return nil, q.encodeErr
	}
	defer func() {
		if err != nil {
			q.encodeErr = err
		}
	}()
	if q.encoder == nil {
		var section = []byte{0, 0}
		for _, field := range fields {
			section = qpack.Append(section, field)
		}
		return section, nil
	}
	instructions, section, _ := q.encoder.Encode(id, fields)
	if len(instructions) == 0 {
		return section, nil
	}
	if q.encoderStream == nil {
		ctx, cancel := context.WithTimeout(q.conn.Context(), q.timeout)
		defer cancel()
		stream, err := q.conn.OpenUniStreamSync(ctx)
		if err != nil {
			return nil, err
		}
		q.encoderStream = stream
		instructions = append(append([]byte{2}, q.encoder.CapacityInstruction()...), instructions...)
	}
	if err := q.encoderStream.SetWriteDeadline(time.Now().Add(q.timeout)); err != nil {
		return nil, err
	}
	_, err = q.encoderStream.Write(instructions)
	return section, err
}

func (q *h3QPACK) receiveDecoder(reader *bufio.Reader) {
	for q.conn.Context().Err() == nil {
		kind, value, err := qpack.ReadDecoderInstruction(reader)
		if err == nil {
			q.encodeMu.Lock()
			if q.encoder != nil {
				err = q.encoder.Feedback(kind, value)
			} else if kind != 0x40 {
				err = qpack.ErrDecompression
			}
			q.encodeMu.Unlock()
		}
		if err == nil {
			continue
		}
		if errors.Is(err, io.EOF) {
			_ = q.conn.CloseWithError(0x104, "critical stream closed")
		} else {
			_ = q.conn.CloseWithError(0x202, "invalid QPACK decoder instruction")
		}
		return
	}
}

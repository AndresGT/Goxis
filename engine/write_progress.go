package engine

import (
	"io"
	"time"
)

const (
	writeProgressChunk = 16 << 10
	// A slow reader cannot hold a handler by accepting one chunk per timeout.
	minimumWriteRate = 32 << 10 // bytes per second
)

// progressWriter renews the write deadline as the transport accepts data. A
// stalled peer fails after timeout. The whole write is also bounded by timeout
// plus the time its size takes at minimumWriteRate.
type progressWriter struct {
	io.Writer
	setDeadline func(time.Time) error
	timeout     time.Duration
}

func (w progressWriter) Write(data []byte) (int, error) {
	limit := time.Now().Add(w.timeout + time.Duration(len(data))*time.Second/minimumWriteRate)
	written := 0
	for written < len(data) {
		if err := w.setDeadline(minTime(time.Now().Add(w.timeout), limit)); err != nil {
			return written, err
		}
		n, err := w.Writer.Write(data[written:min(len(data), written+writeProgressChunk)])
		written += n
		if err != nil {
			return written, err
		}
	}
	return written, nil
}

// body returns the transport writer for response content.
func (w *Response) body() io.Writer {
	if w.h3 != nil {
		return progressWriter{w.h3, w.h3.SetWriteDeadline, w.config.WriteTimeout}
	}
	return progressWriter{w.wire, w.conn.SetWriteDeadline, w.config.WriteTimeout}
}

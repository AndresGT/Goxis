package log

import (
	"errors"
	"fmt"
)

var (
	ErrInvalidLevel  = errors.New("log: invalid level")
	ErrInvalidFormat = errors.New("log: invalid format")
	ErrWriteFailed   = errors.New("log: failed to write log record")
)

// NewError constructs an error without logging or consulting the default logger.
func NewError(message string) error { return errors.New(message) }

// WrapError adds context while preserving the original cause for errors.Is/As.
// A nil cause returns nil. It never logs or changes shared state.
func WrapError(message string, err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("%s: %w", message, err)
}

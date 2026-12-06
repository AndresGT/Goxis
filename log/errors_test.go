package log

import (
	"bytes"
	"errors"
	"sync"
	"testing"
)

type causeError struct{ code int }

func (e *causeError) Error() string { return "original cause" }

func TestErrorHelpers(t *testing.T) {
	previous := GetDefault()
	defer SetDefault(previous)
	var output bytes.Buffer
	SetDefault(New(WithWriter(&output)))
	a, b := NewError("missing configuration"), NewError("missing configuration")
	if a.Error() != "missing configuration" || errors.Is(a, b) {
		t.Fatal("NewError must construct distinct errors")
	}
	if WrapError("context", nil) != nil {
		t.Fatal("nil cause must return nil")
	}
	cause := &causeError{42}
	wrapped := WrapError("database", cause)
	if wrapped.Error() != "database: original cause" || !errors.Is(wrapped, cause) || errors.Unwrap(wrapped) != cause {
		t.Fatal("cause not preserved")
	}
	var typed *causeError
	if !errors.As(wrapped, &typed) || typed != cause || typed.code != 42 {
		t.Fatal("errors.As failed")
	}
	if cause.Error() != "original cause" {
		t.Fatal("original error modified")
	}
	if NewError("").Error() != "" || WrapError("", cause).Error() != ": original cause" {
		t.Fatal("empty message contract")
	}
	if output.Len() != 0 {
		t.Fatal("helpers logged automatically")
	}
}

func TestErrorHelpersConcurrentAndIndependentOfLogger(t *testing.T) {
	previous := GetDefault()
	defer SetDefault(previous)
	SetDefault(New(WithWriter(writerFunc(func([]byte) (int, error) { panic("helper touched logger") }))))
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				cause := NewError("cause")
				if !errors.Is(WrapError("context", cause), cause) {
					t.Error("lost cause")
				}
			}
		}()
	}
	wg.Wait()
}

package goxis

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"reflect"
	"strings"

	"github.com/AndresGT/Goxis/engine"
)

// NoInput marks a typed route that expects no request body.
type NoInput struct{}

// NoContent marks a typed route whose successful response has no body.
type NoContent struct{}

// Validator is implemented by input types that enforce application rules.
// Validation errors are kept out of the response.
type Validator interface {
	Validate() error
}

// TypedHandler receives decoded input and the native context for path and query
// parameters, identity, and request cancellation.
type TypedHandler[In, Out any] func(*Context, In) (Out, error)

// RegisterTyped registers one typed route with the normal router and policies.
// Use status 0 for the default (200, or 204 for NoContent).
func RegisterTyped[In, Out any](group *Group, route Route, status int, handler TypedHandler[In, Out], parameters ...QueryParameter) error {
	if group == nil || handler == nil || route.Handler != nil {
		return fmt.Errorf("%w: typed route requires a group and exactly one handler", ErrInvalidRoute)
	}
	var outputType Out
	_, noContent := any(outputType).(NoContent)
	if status == 0 {
		status = engine.StatusOK
		if noContent {
			status = engine.StatusNoContent
		}
	}
	if noContent && status != 204 || !noContent && (status < 200 || status >= 300 || status == 204 || status == 205) {
		return fmt.Errorf("%w: incompatible typed response status %d", ErrInvalidRoute, status)
	}

	route.Handler = func(ctx *Context) error {
		input, failure := decodeTyped[In](ctx)
		if failure != "" {
			status := engine.StatusBadRequest
			if failure == "unsupported_media_type" {
				status = 415
			}
			writeJSONError(ctx.Writer, status, failure)
			return nil
		}
		output, err := handler(ctx, input)
		if err != nil {
			return err
		}
		if ctx.Written() {
			return nil
		}
		if noContent {
			return ctx.Writer.WriteHeader(status)
		}
		// Encode before starting the response so errors can use the normal envelope.
		body, err := json.Marshal(output)
		if err != nil {
			return err
		}
		ctx.Writer.Header().Set("Content-Type", "application/json; charset=utf-8")
		if err := ctx.Writer.WriteHeader(status); err != nil {
			return err
		}
		_, err = ctx.Writer.Write(append(body, '\n'))
		return err
	}
	contract := &typedContract{input: reflect.TypeFor[In](), output: reflect.TypeFor[Out](), status: status, query: append([]QueryParameter(nil), parameters...)}
	if err := contract.validate(); err != nil {
		return err
	}
	return group.registerRoutes([]Route{route}, contract)
}

// Post registers a JSON POST handler with status 201 (204 for NoContent).
func Post[In, Out any](group *Group, path string, handler TypedHandler[In, Out], parameters ...QueryParameter) error {
	var output Out
	status := engine.StatusCreated
	if _, ok := any(output).(NoContent); ok {
		status = engine.StatusNoContent
	}
	return RegisterTyped(group, Route{Method: POST, Path: path}, status, handler, parameters...)
}

// Get registers a bodyless GET handler with a typed response.
func Get[Out any](group *Group, path string, handler func(*Context) (Out, error), parameters ...QueryParameter) error {
	if handler == nil {
		return fmt.Errorf("%w: missing typed handler", ErrInvalidRoute)
	}
	return RegisterTyped(group, Route{Method: GET, Path: path}, 0, func(ctx *Context, _ NoInput) (Out, error) {
		return handler(ctx)
	}, parameters...)
}

func decodeTyped[In any](ctx *Context) (In, string) {
	var input In
	body := bytes.Trim(ctx.Request.Body, " \t\r\n")
	if _, noInput := any(input).(NoInput); noInput {
		if len(ctx.Request.Body) != 0 {
			return input, "unexpected_body"
		}
		return input, ""
	}
	if len(body) == 0 || bytes.Equal(body, []byte("null")) {
		return input, "invalid_json"
	}
	types := ctx.Request.Header.Values("Content-Type")
	if len(types) != 1 || !isJSONType(types[0]) {
		return input, "unsupported_media_type"
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil {
		return input, "invalid_json"
	}
	if err := decoder.Decode(new(json.RawMessage)); err != io.EOF {
		return input, "invalid_json"
	}
	validator, ok := any(&input).(Validator)
	if !ok {
		validator, ok = any(input).(Validator)
	}
	if ok && validator.Validate() != nil {
		return input, "validation_failed"
	}
	return input, ""
}

func isJSONType(value string) bool {
	mediaType, _, err := mime.ParseMediaType(value)
	return err == nil && (mediaType == "application/json" ||
		strings.HasPrefix(mediaType, "application/") && strings.HasSuffix(mediaType, "+json"))
}

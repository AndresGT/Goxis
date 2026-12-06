package goxis

import (
	"errors"
	"testing"

	"github.com/AndresGT/Goxis/engine"
	"github.com/AndresGT/Goxis/internal/apptest"
	"net/http/httptest"
	"strings"
)

type typedInput struct {
	Name string `json:"name"`
}

func (in *typedInput) Validate() error {
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" {
		return errors.New("private validation detail")
	}
	return nil
}

type typedOutput struct {
	ID   string
	Name string
}

func TestTypedRoutes(t *testing.T) {
	app := New()
	api := app.Group("/api", WithMiddleware(func(next Handler) Handler {
		return func(ctx *Context) error { ctx.Writer.Header().Set("X-Middleware", "yes"); return next(ctx) }
	}))
	calls := 0
	err := Post(api, "/users/:id", func(ctx *Context, in typedInput) (typedOutput, error) {
		calls++
		return typedOutput{ctx.Param("id"), in.Name}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := RegisterTyped(api, Route{Method: POST, Path: "/private", Protected: true}, 0, func(*Context, typedInput) (NoContent, error) {
		t.Fatal("protected handler ran")
		return NoContent{}, nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := Get(api, "/empty", func(*Context) (NoContent, error) { return NoContent{}, nil }); err != nil {
		t.Fatal(err)
	}
	handler := apptest.Handler(app.Dispatch, func(w *apptest.Writer) ResponseWriter { return w })
	for _, tc := range []struct {
		name, method, path, media, body, want string
		status                                int
	}{
		{"valid", POST, "/users/42", "application/vnd.test+json; charset=utf-8", `{"name":" Ana "}`, `"ID":"42","Name":"Ana"`, 201},
		{"missing type", POST, "/users/42", "", `{"name":"Ana"}`, "unsupported_media_type", 415},
		{"validation", POST, "/users/42", "application/json", `{}`, "validation_failed", 400},
		{"unknown", POST, "/users/42", "application/json", `{"name":"Ana","extra":1}`, "invalid_json", 400},
		{"trailing", POST, "/users/42", "application/json", `{"name":"Ana"} {}`, "invalid_json", 400},
		{"null", POST, "/users/42", "application/json", `null`, "invalid_json", 400},
		{"protected", POST, "/private", "", "bad", "unauthorized", 401},
		{"no content", GET, "/empty", "", "", "", 204},
		{"unexpected body", GET, "/empty", "application/json", `{}`, "unexpected_body", 400},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, "/api"+tc.path, strings.NewReader(tc.body))
			if tc.media != "" {
				req.Header.Set("Content-Type", tc.media)
			}
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, req)
			if w.Code != tc.status || !strings.Contains(w.Body.String(), tc.want) || w.Header().Get("X-Middleware") != "yes" || strings.Contains(w.Body.String(), "private validation detail") {
				t.Fatalf("status=%d headers=%v body=%s", w.Code, w.Header(), w.Body.String())
			}
			if tc.status == engine.StatusNoContent && w.Body.Len() != 0 {
				t.Fatal("unexpected response body")
			}
		})
	}
	if calls != 1 {
		t.Fatalf("handler ran %d times", calls)
	}
}

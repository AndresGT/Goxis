package goxis

import (
	"errors"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/AndresGT/Goxis/internal/apptest"
)

func TestDocumentationAssetsAndOptOut(t *testing.T) {
	for _, tc := range []struct {
		path, media, body string
		status            int
	}{
		{"/docs", "text/html", "/docs/explorer.js", 200},
		{"/docs/", "text/html", "/openapi.json", 200},
		{"/docs/explorer.js", "text/javascript", "additionalOperations", 200},
		{"/docs/style.css", "text/css", "color-scheme", 200},
		{"/docs/unknown", "application/json", "not_found", 404},
	} {
		app := New()
		handler := apptest.Handler(app.Dispatch, func(w *apptest.Writer) ResponseWriter { return w })
		out := httptest.NewRecorder()
		handler.ServeHTTP(out, httptest.NewRequest(GET, tc.path, nil))
		if out.Code != tc.status || !strings.HasPrefix(out.Header().Get("Content-Type"), tc.media) || !strings.Contains(out.Body.String(), tc.body) {
			t.Fatalf("%s: status=%d content-type=%s", tc.path, out.Code, out.Header().Get("Content-Type"))
		}
		if tc.status == 200 && !strings.Contains(out.Header().Get("Content-Security-Policy"), "connect-src 'self'") {
			t.Fatal("missing same-origin policy")
		}
	}
	route := Route{Method: GET, Path: DocsPath, Handler: func(ctx *Context) error { return ctx.Text(200, "custom") }}
	if err := New().Group("/").RegisterRoutes([]Route{route}); !errors.Is(err, ErrDuplicateRoute) {
		t.Fatalf("expected reserved path error, got %v", err)
	}
	app := New(WithoutOpenAPI())
	handler := apptest.Handler(app.Dispatch, func(w *apptest.Writer) ResponseWriter { return w })
	out := httptest.NewRecorder()
	handler.ServeHTTP(out, httptest.NewRequest(GET, DocsPath, nil))
	if out.Code != 404 {
		t.Fatal(out.Code)
	}
	if err := app.Group("/").RegisterRoutes([]Route{route}); err != nil {
		t.Fatal(err)
	}
}

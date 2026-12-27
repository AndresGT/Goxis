package middleware

import (
	"fmt"
	"net/http/httptest"
	"testing"

	goxis "github.com/AndresGT/Goxis/app"
	"github.com/AndresGT/Goxis/internal/apptest"
	"github.com/AndresGT/Goxis/security/token"
)

type failingValidator struct{ err error }

func (v failingValidator) ValidateAccessToken(string) (token.Claims, error) {
	return token.Claims{}, v.err
}

func TestRevocationResponses(t *testing.T) {
	for err, want := range map[error]int{
		token.ErrRevoked: 401,
		fmt.Errorf("%w: down", token.ErrRevocationUnavailable): 503,
	} {
		v := failingValidator{err}
		app := goxis.New(goxis.WithAuthorizer(NewRBAC(v)))
		handler := func(c *goxis.Context) error { return c.Text(200, "ok") }
		if e := app.Group("/").RegisterRoutes([]goxis.Route{
			{Method: "GET", Path: "/rbac", Protected: true, Handler: handler},
			{Method: "GET", Path: "/auth", Middleware: []goxis.Middleware{RequireAuth(v)}, Handler: handler},
		}); e != nil {
			t.Fatal(e)
		}
		for _, path := range []string{"/rbac", "/auth"} {
			r := httptest.NewRequest("GET", path, nil)
			r.Header.Set("Authorization", "Bearer x")
			w := httptest.NewRecorder()
			apptest.Handler(app.Dispatch, func(w *apptest.Writer) goxis.ResponseWriter { return w }).ServeHTTP(w, r)
			if w.Code != want {
				t.Errorf("%s with %v: %d, want %d", path, err, w.Code, want)
			}
		}
	}
}

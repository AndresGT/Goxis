package middleware

import (
	"github.com/AndresGT/Goxis/internal/apptest"
	"net/http/httptest"
	"sync"
	"testing"

	goxis "github.com/AndresGT/Goxis/app"
	"github.com/AndresGT/Goxis/security/token"
)

type identityValidator struct{ claims token.Claims }

func (v identityValidator) ValidateAccessToken(string) (token.Claims, error) { return v.claims, nil }

func TestCustomDataCannotOverwriteInternalIdentity(t *testing.T) {
	for _, mode := range []string{"RequireAuth", "RBAC"} {
		t.Run(mode, func(t *testing.T) {
			fake := token.Claims{UserID: "attacker", Roles: []string{"admin"}}
			claims := token.Claims{UserID: "verified", Roles: []string{"viewer"}, CustomData: map[string]any{
				ClaimsContextKey: fake, UserIDContextKey: "attacker", "user_claims": fake, "user_id": "attacker", "display_name": "Alice",
			}}
			validator := identityValidator{claims}
			rbac := NewRBAC(validator)
			a := goxis.New()
			handler := func(c *goxis.Context) error {
				if c.Identity() != "verified" || !c.Authenticated() {
					t.Error("verified identity changed")
				}
				for _, key := range []string{UserIDContextKey, "user_id"} {
					v, _ := c.Get(key)
					if v != "verified" {
						t.Errorf("%s=%v", key, v)
					}
				}
				for _, key := range []string{ClaimsContextKey, "user_claims"} {
					v, _ := c.Get(key)
					x, ok := v.(token.Claims)
					if !ok || x.UserID != "verified" {
						t.Errorf("%s=%v", key, v)
					}
				}
				x, ok := ClaimsFromContext(c)
				if !ok || x.UserID != "verified" {
					t.Error("invalid trusted claims")
				}
				if MustClaims(c).Roles[0] != "viewer" {
					t.Error("role overwritten")
				}
				if e := rbac.Authorize(c, goxis.Policy{Roles: []string{"admin"}}); e != goxis.ErrForbidden {
					t.Errorf("role escalation: %v", e)
				}
				if v, _ := c.Get("display_name"); v != "Alice" {
					t.Error("custom field lost")
				}
				// Original custom data stays available in the validated claims object.
				if x.CustomData["user_id"] != "attacker" {
					t.Error("claims payload unexpectedly changed")
				}
				return c.Text(200, "ok")
			}
			route := goxis.Route{Method: "GET", Path: "/", Handler: handler}
			if mode == "RequireAuth" {
				route.Middleware = []goxis.Middleware{RequireAuth(validator)}
			} else {
				a = goxis.New(goxis.WithAuthorizer(rbac))
				route.Protected = true
			}
			if e := a.Group("/").RegisterRoutes([]goxis.Route{route}); e != nil {
				t.Fatal(e)
			}
			var wg sync.WaitGroup
			for i := 0; i < 16; i++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					r := httptest.NewRequest("GET", "/", nil)
					r.Header.Set("Authorization", "Bearer valid")
					w := httptest.NewRecorder()
					apptest.Handler(a.Dispatch, func(w *apptest.Writer) goxis.ResponseWriter { return w }).ServeHTTP(w, r)
					if w.Code != 200 {
						t.Errorf("status=%d body=%s", w.Code, w.Body.String())
					}
				}()
			}
			wg.Wait()
		})
	}
}

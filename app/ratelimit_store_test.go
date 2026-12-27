package goxis_test

import (
	"context"
	"errors"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	goxis "github.com/AndresGT/Goxis/app"
	"github.com/AndresGT/Goxis/internal/apptest"
)

type fakeRateStore struct {
	mu     sync.Mutex
	counts map[string]int
	calls  int
	err    error
}

func (s *fakeRateStore) Allow(ctx context.Context, key string, limit int, _ time.Duration) (bool, time.Duration, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls++
	if err := ctx.Err(); err != nil {
		return false, 0, err
	}
	if s.err != nil {
		return false, 0, s.err
	}
	s.counts[key]++
	return s.counts[key] <= limit, 1500 * time.Millisecond, nil
}

func limitedApp(t *testing.T, store goxis.RateLimitStore) func(context.Context, string) *httptest.ResponseRecorder {
	t.Helper()
	app := goxis.New(goxis.WithRateLimitStore(store))
	handler := func(ctx *goxis.Context) error { return ctx.Text(200, "ok") }
	if err := app.Group("/").RegisterRoutes([]goxis.Route{
		{Method: goxis.GET, Path: "/a", RateLimit: 2, Handler: handler},
		{Method: goxis.GET, Path: "/b", RateLimit: 2, Handler: handler},
	}); err != nil {
		t.Fatal(err)
	}
	return func(ctx context.Context, path string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		apptest.Handler(app.Dispatch, func(w *apptest.Writer) goxis.ResponseWriter { return w }).ServeHTTP(w, httptest.NewRequest("GET", path, nil).WithContext(ctx))
		return w
	}
}

func TestSharedRateLimitAcrossInstances(t *testing.T) {
	store := &fakeRateStore{counts: map[string]int{}}
	one, two := limitedApp(t, store), limitedApp(t, store)
	// A disconnected client still consumes its quota.
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	one(canceled, "/a")
	if w := two(t.Context(), "/a"); w.Code != 200 {
		t.Fatalf("second request: %d", w.Code)
	}
	w := one(t.Context(), "/a")
	if w.Code != 429 || w.Header().Get("Retry-After") != "2" {
		t.Fatalf("third request: %d, Retry-After %q", w.Code, w.Header().Get("Retry-After"))
	}
	if w := two(t.Context(), "/b"); w.Code != 200 {
		t.Fatalf("routes share a counter: %d", w.Code)
	}
}

func TestSharedRateLimitFallsBackToLocalCounters(t *testing.T) {
	store := &fakeRateStore{err: errors.New("down")}
	request := limitedApp(t, store)
	for i, want := range []int{200, 200, 429} {
		if w := request(t.Context(), "/a"); w.Code != want {
			t.Fatalf("request %d: %d, want %d", i, w.Code, want)
		}
	}
	if store.calls != 1 {
		t.Fatalf("failing store was called %d times", store.calls)
	}
}

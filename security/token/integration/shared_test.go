package integration

import (
	"context"
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	goxis "github.com/AndresGT/Goxis/app"
	"github.com/AndresGT/Goxis/security/token"
	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
)

func eachRedis(t *testing.T, run func(t *testing.T, eval func(context.Context, string, []string, ...any) (any, error), prefix string)) {
	servers := map[string]string{"miniredis": miniredis.RunT(t).Addr()}
	if addr := os.Getenv("GOXIS_TEST_REDIS_ADDR"); addr != "" {
		servers["redis"] = addr
	}
	for name, addr := range servers {
		t.Run(name, func(t *testing.T) {
			client := redis.NewClient(&redis.Options{Addr: addr})
			t.Cleanup(func() { _ = client.Close() })
			var used sync.Map
			t.Cleanup(func() {
				used.Range(func(k, _ any) bool { client.Del(context.Background(), k.(string)); return true })
			})
			run(t, func(ctx context.Context, script string, keys []string, args ...any) (any, error) {
				for _, k := range keys {
					used.Store(k, true)
				}
				return client.Eval(ctx, script, keys, args...).Result()
			}, fmt.Sprintf("goxis-test-%d", time.Now().UnixNano()))
		})
	}
}

func TestRedisRateLimit(t *testing.T) {
	eachRedis(t, func(t *testing.T, eval func(context.Context, string, []string, ...any) (any, error), prefix string) {
		s, err := goxis.NewRedisRateLimitStore(eval, prefix)
		must(t, err)
		var allowed atomic.Int64
		var wg sync.WaitGroup
		for range 30 {
			wg.Go(func() {
				ok, retry, err := s.Allow(context.Background(), "a", 10, time.Minute)
				if err != nil || (!ok && (retry <= 0 || retry > time.Minute)) {
					t.Errorf("retry %v, %v", retry, err)
				}
				if ok {
					allowed.Add(1)
				}
			})
		}
		wg.Wait()
		if allowed.Load() != 10 {
			t.Fatalf("allowed %d requests, want 10", allowed.Load())
		}
		if ok, _, err := s.Allow(context.Background(), "b", 1, time.Minute); err != nil || !ok {
			t.Fatalf("independent key: %v, %v", ok, err)
		}
	})
}

func TestRedisAccessRevocations(t *testing.T) {
	eachRedis(t, func(t *testing.T, eval func(context.Context, string, []string, ...any) (any, error), prefix string) {
		s, err := token.NewRedisAccessRevocations(eval, prefix)
		must(t, err)
		accessRevocations(t, s)
	})
}

func TestSQLAccessRevocations(t *testing.T) {
	for _, b := range backends {
		t.Run(b.name, func(t *testing.T) {
			dsn := os.Getenv(b.env)
			if dsn == "" {
				t.Skip("set " + b.env + " to an isolated database")
			}
			db := openDB(t, b, dsn, "READ COMMITTED")
			s, err := token.NewSQLAccessRevocations(db, b.dialect)
			must(t, err)
			_, err = db.Exec("DROP TABLE IF EXISTS goxis_access_revocations")
			must(t, err)
			_, err = db.Exec(s.SchemaSQL())
			must(t, err)
			accessRevocations(t, s)
			must(t, s.RevokeUser("expired", -time.Hour))
			if v, _, err := s.AccessStatus("expired", "x"); err != nil || v != 0 {
				t.Fatalf("expired record: %d, %v", v, err)
			}
			if n, err := s.DeleteExpired(); err != nil || n != 1 {
				t.Fatalf("deleted %d, %v", n, err)
			}
			if v, _, err := s.AccessStatus("u", "x"); err != nil || v == 0 {
				t.Fatalf("live record: %d, %v", v, err)
			}
		})
	}
}

func accessRevocations(t *testing.T, s token.AccessRevocationStore) {
	t.Helper()
	status := func(user, session string) (int64, bool) {
		t.Helper()
		v, revoked, err := s.AccessStatus(user, session)
		must(t, err)
		return v, revoked
	}
	if v, revoked := status("u", "s"); v != 0 || revoked {
		t.Fatalf("initial status: %d %v", v, revoked)
	}
	last := int64(0)
	for range 20 {
		must(t, s.RevokeUser("u", time.Hour))
		v, revoked := status("u", "s")
		if v <= last || revoked {
			t.Fatalf("version %d after %d, session revoked %v", v, last, revoked)
		}
		last = v
	}
	must(t, s.RevokeSession("s", time.Hour))
	if _, revoked := status("u", "s"); !revoked {
		t.Fatal("session is still active")
	}
	// Identifiers of users and sessions are independent and case sensitive.
	if v, revoked := status("s", "u"); v != 0 || revoked {
		t.Fatalf("mixed identifiers: %d %v", v, revoked)
	}
	if v, revoked := status("U", "S"); v != 0 || revoked {
		t.Fatalf("case: %d %v", v, revoked)
	}
	// Managers on different instances share the store.
	managers := make([]*token.JWTManager, 2)
	refresh := token.NewMemoryStore()
	for i := range managers {
		m, err := token.NewJWTManager(token.JWTConfig{SecretKey: []byte("0123456789abcdef0123456789abcdef"), Store: refresh, AccessRevocations: s})
		must(t, err)
		managers[i] = m
	}
	pair, err := managers[0].GenerateTokenPair(token.Claims{UserID: "u"})
	must(t, err)
	_, err = managers[1].ValidateAccessToken(pair.AccessToken)
	must(t, err)
	must(t, managers[1].RevokeUser("u"))
	if _, err = managers[0].ValidateAccessToken(pair.AccessToken); err != token.ErrRevoked {
		t.Fatalf("after revocation: %v", err)
	}
	pair, err = managers[0].GenerateTokenPair(token.Claims{UserID: "u"})
	must(t, err)
	_, err = managers[1].ValidateAccessToken(pair.AccessToken)
	must(t, err)
}

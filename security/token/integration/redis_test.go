package integration

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/AndresGT/Goxis/security/token"
	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
)

// The in-process server always runs. GOXIS_TEST_REDIS_ADDR adds a real one.
// Each test uses its own key prefix and removes it.
func TestRedisStore(t *testing.T) {
	servers := map[string]string{"miniredis": miniredis.RunT(t).Addr()}
	if addr := os.Getenv("GOXIS_TEST_REDIS_ADDR"); addr != "" {
		servers["redis"] = addr
	}
	for name, addr := range servers {
		t.Run(name, func(t *testing.T) {
			client := redis.NewClient(&redis.Options{Addr: addr})
			t.Cleanup(func() { _ = client.Close() })
			must(t, client.Ping(context.Background()).Err())
			for _, tc := range []struct {
				name string
				run  func(*testing.T, *redis.Client, *token.RedisStore, []string)
			}{
				{"rotation", redisRotation}, {"revocation", redisRevocation},
				{"expiration", redisExpiration}, {"legacy records", redisLegacy},
			} {
				t.Run(tc.name, func(t *testing.T) {
					var keys []string
					var once sync.Once
					store, err := token.NewRedisStore(func(ctx context.Context, script string, k []string, args ...any) (any, error) {
						once.Do(func() { keys = k })
						return client.Eval(ctx, script, k, args...).Result()
					}, fmt.Sprintf("goxis-test-%d", time.Now().UnixNano()))
					must(t, err)
					must(t, store.RevokeUser("nobody")) // Learn the key names.
					t.Cleanup(func() { client.Del(context.Background(), keys...) })
					tc.run(t, client, store, keys)
				})
			}
		})
	}
}

func redisRecord(id, family, user, session string, ttl time.Duration) token.RefreshRecord {
	return token.RefreshRecord{TokenID: id, FamilyID: family, UserID: user, SessionID: session, ExpiresAt: time.Now().Add(ttl)}
}

func expectRotation(t *testing.T, s *token.RedisStore, old string, next token.RefreshRecord, want token.RotationStatus) {
	t.Helper()
	if got, err := s.Rotate(old, next); err != nil || got != want {
		t.Fatalf("rotate %s: %v, %v; want %v", old, got, err, want)
	}
}

func redisRotation(t *testing.T, _ *redis.Client, s *token.RedisStore, _ []string) {
	must(t, s.Store(redisRecord("a", "f", "u", "s", time.Hour)))
	if s.Store(redisRecord("a", "f", "u", "s", time.Hour)) == nil {
		t.Fatal("accepted duplicate")
	}
	expectRotation(t, s, "a", redisRecord("x", "f", "other", "s", time.Hour), token.RotationRejected)
	var mu sync.Mutex
	var wg sync.WaitGroup
	counts := map[token.RotationStatus]int{}
	for i := range 16 {
		wg.Go(func() {
			status, err := s.Rotate("a", redisRecord(fmt.Sprint("b", i), "f", "u", "s", time.Hour))
			if err != nil {
				t.Error(err)
			}
			mu.Lock()
			counts[status]++
			mu.Unlock()
		})
	}
	wg.Wait()
	if counts[token.RotationSucceeded] != 1 || counts[token.RotationReuseDetected] != 15 {
		t.Fatalf("concurrent rotation: %v", counts)
	}
	for i := range 16 {
		expectRotation(t, s, fmt.Sprint("b", i), redisRecord("c", "f", "u", "s", time.Hour), token.RotationRejected)
	}
}

func redisRevocation(t *testing.T, _ *redis.Client, s *token.RedisStore, _ []string) {
	// Identifiers that are wildcards, prefixes or separators of others.
	users := []string{"*", "u", "u:1", "u:1:x", "ñ", "2:u"}
	for i, user := range users {
		must(t, s.Store(redisRecord(fmt.Sprint("t", i), fmt.Sprint("f", i), user, fmt.Sprint("s", i), time.Hour)))
	}
	for _, revoked := range []int{0, 1} {
		must(t, s.RevokeUser(users[revoked]))
	}
	must(t, s.RevokeSession("s4"))
	for i, user := range users {
		want := token.RotationSucceeded
		if i == 0 || i == 1 || i == 4 {
			want = token.RotationRejected
		}
		expectRotation(t, s, fmt.Sprint("t", i), redisRecord(fmt.Sprint("n", i), fmt.Sprint("f", i), user, fmt.Sprint("s", i), time.Hour), want)
	}
}

func redisExpiration(t *testing.T, c *redis.Client, s *token.RedisStore, keys []string) {
	must(t, s.Store(redisRecord("live", "f", "u", "s", time.Hour)))
	for i := range 300 {
		must(t, s.Store(redisRecord(fmt.Sprint("e", i), "f", "u", "s", -time.Second)))
	}
	expectRotation(t, s, "live", redisRecord("next", "f", "u", "s", time.Hour), token.RotationSucceeded)
	ctx := context.Background()
	records, expiry, index := c.HLen(ctx, keys[0]).Val(), c.ZCard(ctx, keys[1]).Val(), c.ZCard(ctx, keys[2]).Val()
	if records != 2 || expiry != records || index != 3*records {
		t.Fatalf("after cleanup: %d records, %d expirations, %d index entries", records, expiry, index)
	}
}

func redisLegacy(t *testing.T, c *redis.Client, s *token.RedisStore, keys []string) {
	// Earlier versions only wrote this hash.
	if !strings.HasSuffix(keys[0], ":records") || strings.Contains(keys[0], "{") {
		t.Fatalf("records key changed: %q", keys[0])
	}
	add := func(id, user string) {
		raw, err := json.Marshal(map[string]any{"token_id": id, "family_id": "f" + id, "user_id": user, "session_id": "s" + id,
			"expires_at": time.Now().Add(time.Hour).Unix(), "active": true, "consumed": false})
		must(t, err)
		must(t, c.HSet(context.Background(), keys[0], id, raw).Err())
	}
	add("1", "u1")
	add("2", "u2")
	must(t, s.RevokeUser("u1"))
	add("3", "u1") // An instance of the earlier version is still running.
	must(t, s.RevokeUser("u1"))
	for id, want := range map[string]token.RotationStatus{"1": token.RotationRejected, "2": token.RotationSucceeded, "3": token.RotationRejected} {
		user := "u1"
		if id == "2" {
			user = "u2"
		}
		expectRotation(t, s, id, redisRecord("n"+id, "f"+id, user, "s"+id, time.Hour), want)
	}
}

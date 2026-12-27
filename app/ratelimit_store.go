package goxis

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"sync/atomic"
	"time"

	goxislog "github.com/AndresGT/Goxis/log"
)

const (
	rateLimitWindow       = time.Minute
	rateLimitStoreTimeout = 500 * time.Millisecond
	rateLimitStoreRetry   = 5 * time.Second
)

// RateLimitStore counts requests across every instance that shares it. Allow
// atomically consumes one request for key and, when the limit of the current
// window is exhausted, returns how long remains until it resets.
type RateLimitStore interface {
	Allow(ctx context.Context, key string, limit int, window time.Duration) (allowed bool, retryAfter time.Duration, err error)
}

// WithRateLimitStore shares Route.RateLimit counters between instances. Without
// it every instance counts on its own. If the store fails, each instance uses
// its local counters and tries the store again after a few seconds.
func WithRateLimitStore(store RateLimitStore) Option {
	return func(app *App) {
		app.rateStore = nil
		if store != nil {
			app.rateStore = &sharedRateLimit{store: store}
		}
	}
}

// sharedRateLimit stops calling a failing store for a while, so an outage does
// not add its timeout to every request.
type sharedRateLimit struct {
	store   RateLimitStore
	retryAt atomic.Int64
}

// allow reports ok=false when the caller must use its local counters.
func (s *sharedRateLimit) allow(ctx context.Context, key string, limit int) (allowed bool, retryAfter time.Duration, ok bool) {
	retryAt := s.retryAt.Load()
	if time.Now().UnixNano() < retryAt {
		return false, 0, false
	}
	// A client that disconnects must not look like a store failure.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), rateLimitStoreTimeout)
	defer cancel()
	allowed, retryAfter, err := s.store.Allow(ctx, key, limit, rateLimitWindow)
	if err != nil {
		if s.retryAt.CompareAndSwap(retryAt, time.Now().Add(rateLimitStoreRetry).UnixNano()) {
			goxislog.Warn("Goxis: rate limit compartido no disponible, se usan contadores locales: " + err.Error())
		}
		return false, 0, false
	}
	return allowed, retryAfter, true
}

func retryAfterSeconds(d time.Duration) string {
	return strconv.FormatInt(max(1, int64((d+time.Second-1)/time.Second)), 10)
}

// RedisEvalFunc adapts a Redis client's Eval call without adding a dependency.
type RedisEvalFunc func(context.Context, string, []string, ...any) (any, error)

// RedisRateLimitStore is a RateLimitStore for Redis.
type RedisRateLimitStore struct {
	eval   RedisEvalFunc
	prefix string
}

// NewRedisRateLimitStore creates a store. Applications that share a Redis
// server need different prefixes; the default is "goxis:ratelimit".
func NewRedisRateLimitStore(eval RedisEvalFunc, prefix string) (*RedisRateLimitStore, error) {
	if eval == nil {
		return nil, errors.New("goxis: Redis Eval function is required")
	}
	if prefix == "" {
		prefix = "goxis:ratelimit"
	}
	return &RedisRateLimitStore{eval: eval, prefix: prefix}, nil
}

// The script returns zero when allowed or the milliseconds left in the window.
const redisRateLimitScript = `local n=redis.call('INCR',KEYS[1])
local ttl=redis.call('PTTL',KEYS[1])
if n==1 or ttl<0 then redis.call('PEXPIRE',KEYS[1],ARGV[2]); ttl=tonumber(ARGV[2]) end
if n<=tonumber(ARGV[1]) then return 0 end
if ttl<1 then return 1 end
return ttl`

func (s *RedisRateLimitStore) Allow(ctx context.Context, key string, limit int, window time.Duration) (bool, time.Duration, error) {
	// Hashing bounds the key and keeps user IDs and addresses out of Redis.
	sum := sha256.Sum256([]byte(key))
	v, err := s.eval(ctx, redisRateLimitScript, []string{s.prefix + ":" + hex.EncodeToString(sum[:])}, limit, window.Milliseconds())
	if err != nil {
		return false, 0, err
	}
	var ms int64
	switch n := v.(type) {
	case int64:
		ms = n
	case int:
		ms = int64(n)
	default:
		return false, 0, fmt.Errorf("goxis: unexpected Redis rate limit reply %T", v)
	}
	return ms == 0, time.Duration(ms) * time.Millisecond, nil
}

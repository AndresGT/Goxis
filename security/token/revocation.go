package token

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"sync"
	"time"
)

var (
	ErrRevoked = errors.New("token: revoked token")
	// ErrRevocationUnavailable means the token could not be checked. It is not
	// a verdict about the token, but the token must not be accepted.
	ErrRevocationUnavailable = errors.New("token: access revocation store is unavailable")
)

// accessRevocationMargin keeps a revocation longer than the tokens it affects,
// so clock differences between instances cannot bring one back.
const accessRevocationMargin = 5 * time.Minute

// AccessRevocationStore makes the revocation of already issued access tokens
// take effect at once. Instances that issue, revoke or validate share it.
//
// Users have a version that grows on every revocation. Access tokens carry the
// version read when they were issued and are rejected once it is higher, which
// lets the user sign in again immediately. Sessions are revoked for good.
type AccessRevocationStore interface {
	// RevokeUser raises the version of the user and keeps it for at least ttl.
	// A version must exceed every earlier one, including those that expired.
	RevokeUser(userID string, ttl time.Duration) error
	// RevokeSession marks the session as revoked for at least ttl.
	RevokeSession(sessionID string, ttl time.Duration) error
	// AccessStatus returns the user's version, zero without revocations, and
	// whether the session is revoked.
	AccessStatus(userID, sessionID string) (userVersion int64, sessionRevoked bool, err error)
}

func (m *Manager) accessVersion(userID, sessionID string) (int64, error) {
	if m.cfg.AccessRevocations == nil {
		return 0, nil
	}
	version, _, err := m.cfg.AccessRevocations.AccessStatus(userID, sessionID)
	if err != nil {
		return 0, fmt.Errorf("%w: %w", ErrRevocationUnavailable, err)
	}
	return version, nil
}

func (m *Manager) checkAccess(c Claims) error {
	if m.cfg.AccessRevocations == nil {
		return nil
	}
	version, revoked, err := m.cfg.AccessRevocations.AccessStatus(c.Subject, c.SessionID)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrRevocationUnavailable, err)
	}
	if revoked || c.AccessVersion < version {
		return ErrRevoked
	}
	return nil
}

func (m *Manager) revokeAccess(revoke func(AccessRevocationStore, time.Duration) error) error {
	if m.cfg.AccessRevocations == nil {
		return nil
	}
	if err := revoke(m.cfg.AccessRevocations, m.cfg.AccessTTL+accessRevocationMargin); err != nil {
		return fmt.Errorf("%w: %w", ErrRevocationUnavailable, err)
	}
	return nil
}

// nextVersion uses the clock so versions keep growing after a record expires.
// Microseconds stay exact in JSON and Lua numbers.
func nextVersion(previous int64) int64 { return max(previous+1, time.Now().UnixMicro()) }

func revocationKeys(userID, sessionID string) (user, session string) {
	return revocationKey("u", userID), revocationKey("s", sessionID)
}
func revocationKey(kind, id string) string {
	sum := sha256.Sum256([]byte(id))
	return kind + ":" + hex.EncodeToString(sum[:])
}

type memoryRevocation struct {
	version int64
	expires time.Time
}

// MemoryAccessRevocations is an AccessRevocationStore for a single process.
type MemoryAccessRevocations struct {
	mu      sync.RWMutex
	entries map[string]memoryRevocation
	sweepAt int
}

func NewMemoryAccessRevocations() *MemoryAccessRevocations {
	return &MemoryAccessRevocations{entries: make(map[string]memoryRevocation)}
}
func (s *MemoryAccessRevocations) revoke(key string, ttl time.Duration) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	if len(s.entries) >= max(s.sweepAt, memoryStoreSweep) {
		for k, e := range s.entries {
			if !now.Before(e.expires) {
				delete(s.entries, k)
			}
		}
		s.sweepAt = 2 * len(s.entries)
	}
	e := s.entries[key]
	e.version = nextVersion(e.version)
	if expires := now.Add(ttl); expires.After(e.expires) {
		e.expires = expires
	}
	s.entries[key] = e
	return nil
}
func (s *MemoryAccessRevocations) RevokeUser(id string, ttl time.Duration) error {
	return s.revoke(revocationKey("u", id), ttl)
}
func (s *MemoryAccessRevocations) RevokeSession(id string, ttl time.Duration) error {
	return s.revoke(revocationKey("s", id), ttl)
}
func (s *MemoryAccessRevocations) AccessStatus(userID, sessionID string) (int64, bool, error) {
	user, session := revocationKeys(userID, sessionID)
	now := time.Now()
	s.mu.RLock()
	defer s.mu.RUnlock()
	version := int64(0)
	if e := s.entries[user]; now.Before(e.expires) {
		version = e.version
	}
	return version, now.Before(s.entries[session].expires), nil
}

// RedisAccessRevocations is an AccessRevocationStore for Redis. Records expire
// on their own; the server needs the noeviction policy to keep them until then.
type RedisAccessRevocations struct {
	eval RedisEvalFunc
	base string
}

func NewRedisAccessRevocations(eval RedisEvalFunc, prefix string) (*RedisAccessRevocations, error) {
	if eval == nil {
		return nil, errors.New("token: Redis Eval function is required")
	}
	if prefix == "" {
		prefix = "goxis:security:revoked"
	}
	return &RedisAccessRevocations{eval: eval, base: redisSlot(prefix)}, nil
}

const redisAccessTimeout = 2 * time.Second

const redisAccessRevokeScript = `local v,p=tonumber(ARGV[1]),tonumber(redis.call('GET',KEYS[1]) or '0')
if v<=p then v=p+1 end
local ttl=math.max(tonumber(ARGV[2]),redis.call('PTTL',KEYS[1]))
redis.call('SET',KEYS[1],string.format('%.0f',v),'PX',string.format('%.0f',ttl))
return 1`

// The status is the user's version, or -1 for a revoked session.
const redisAccessStatusScript = `if redis.call('EXISTS',KEYS[2])==1 then return '-1' end
return redis.call('GET',KEYS[1]) or '0'`

func (s *RedisAccessRevocations) revoke(key string, ttl time.Duration) error {
	ctx, cancel := context.WithTimeout(context.Background(), redisAccessTimeout)
	defer cancel()
	_, err := s.eval(ctx, redisAccessRevokeScript, []string{s.base + ":" + key}, nextVersion(0), ttl.Milliseconds())
	return err
}
func (s *RedisAccessRevocations) RevokeUser(id string, ttl time.Duration) error {
	return s.revoke(revocationKey("u", id), ttl)
}
func (s *RedisAccessRevocations) RevokeSession(id string, ttl time.Duration) error {
	return s.revoke(revocationKey("s", id), ttl)
}
func (s *RedisAccessRevocations) AccessStatus(userID, sessionID string) (int64, bool, error) {
	user, session := revocationKeys(userID, sessionID)
	ctx, cancel := context.WithTimeout(context.Background(), redisAccessTimeout)
	defer cancel()
	v, err := s.eval(ctx, redisAccessStatusScript, []string{s.base + ":" + user, s.base + ":" + session})
	if err != nil {
		return 0, false, err
	}
	// An unknown reply must not read as "not revoked".
	raw, ok := v.(string)
	if b, isBytes := v.([]byte); isBytes {
		raw, ok = string(b), true
	}
	if !ok {
		return 0, false, fmt.Errorf("token: unexpected Redis revocation reply %T", v)
	}
	version, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		return 0, false, errors.New("token: invalid Redis revocation reply")
	}
	return max(version, 0), version < 0, nil
}

// SQLAccessRevocations is an AccessRevocationStore for database/sql. Every
// validated access token costs one primary key lookup.
type SQLAccessRevocations struct{ sql SQLStore }

func NewSQLAccessRevocations(db *sql.DB, dialect SQLDialect) (*SQLAccessRevocations, error) {
	base, err := NewSQLStore(db, dialect)
	if err != nil {
		return nil, err
	}
	base.table = "goxis_access_revocations"
	return &SQLAccessRevocations{sql: *base}, nil
}

// SchemaSQL returns the table definition for the application's migrations.
func (s *SQLAccessRevocations) SchemaSQL() string {
	return `CREATE TABLE IF NOT EXISTS goxis_access_revocations (id VARCHAR(80) PRIMARY KEY, version BIGINT NOT NULL, expires_at BIGINT NOT NULL)`
}
func (s *SQLAccessRevocations) revoke(key string, ttl time.Duration) error {
	q := `INSERT INTO goxis_access_revocations AS r (id,version,expires_at) VALUES ($1,$2,$3) ON CONFLICT (id) DO UPDATE SET version=GREATEST(r.version+1,EXCLUDED.version),expires_at=GREATEST(r.expires_at,EXCLUDED.expires_at)`
	if s.sql.dialect == MySQL {
		q = `INSERT INTO goxis_access_revocations (id,version,expires_at) VALUES (?,?,?) ON DUPLICATE KEY UPDATE version=GREATEST(version+1,VALUES(version)),expires_at=GREATEST(expires_at,VALUES(expires_at))`
	}
	_, err := s.sql.db.Exec(q, key, nextVersion(0), time.Now().Add(ttl).Unix()+1)
	return err
}
func (s *SQLAccessRevocations) RevokeUser(id string, ttl time.Duration) error {
	return s.revoke(revocationKey("u", id), ttl)
}
func (s *SQLAccessRevocations) RevokeSession(id string, ttl time.Duration) error {
	return s.revoke(revocationKey("s", id), ttl)
}
func (s *SQLAccessRevocations) AccessStatus(userID, sessionID string) (version int64, revoked bool, err error) {
	user, session := revocationKeys(userID, sessionID)
	rows, err := s.sql.db.Query(fmt.Sprintf("SELECT id,version FROM goxis_access_revocations WHERE id IN (%s,%s) AND expires_at>%s", s.sql.q(1), s.sql.q(2), s.sql.q(3)), user, session, time.Now().Unix())
	if err != nil {
		return 0, false, err
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var v int64
		if err := rows.Scan(&id, &v); err != nil {
			return 0, false, err
		}
		if id == session {
			revoked = true
		} else {
			version = v
		}
	}
	return version, revoked, rows.Err()
}

// DeleteExpired removes expired records and returns how many it deleted.
func (s *SQLAccessRevocations) DeleteExpired() (int64, error) { return s.sql.DeleteExpired() }

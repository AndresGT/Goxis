package token

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/AndresGT/Goxis/security"
)

func testConfig() Config {
	return Config{Issuer: "test", Audience: []string{"api"}, Level: security.High,
		SigningKeyID: "s1", SigningKey: ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, 32)),
		EncryptionKeyID: "e1", EncryptionKeys: map[string][]byte{"e1": bytes.Repeat([]byte{2}, 32)}, Store: NewMemoryStore()}
}

func testManager(t *testing.T, cfg Config) *Manager {
	t.Helper()
	m, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestIssueAndValidate(t *testing.T) {
	m := testManager(t, testConfig())
	pair, err := m.Issue(IssueOptions{UserID: "u1", Roles: []string{"admin"}, Permissions: []string{"users:read"}})
	if err != nil {
		t.Fatal(err)
	}
	claims, err := m.ValidateAccessToken(pair.AccessToken)
	if err != nil || claims.UserID != "u1" || claims.Roles[0] != "admin" || claims.SessionID == "" || pair.ExpiresIn != 900 {
		t.Fatalf("claims: %+v, %v", claims, err)
	}
	if _, err := m.ValidateAccessToken(pair.RefreshToken); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("refresh used as access: %v", err)
	}
	if _, err := m.Refresh(pair.AccessToken); !errors.Is(err, ErrRefreshRejected) {
		t.Fatalf("access used as refresh: %v", err)
	}
	parts := strings.Split(pair.AccessToken, ".")
	for i := range parts {
		changed := append([]string(nil), parts...)
		if i == 1 {
			changed[i] = "AAAA" // "dir" requires an empty encrypted key.
		} else if changed[i][0] == 'A' {
			changed[i] = "B" + changed[i][1:]
		} else {
			changed[i] = "A" + changed[i][1:]
		}
		if _, err := m.ValidateAccessToken(strings.Join(changed, ".")); !errors.Is(err, ErrInvalidToken) {
			t.Errorf("part %d changed: %v", i, err)
		}
	}
	for name, change := range map[string]func(*Config){
		"issuer":         func(c *Config) { c.Issuer = "other" },
		"audience":       func(c *Config) { c.Audience = []string{"other"} },
		"signing key":    func(c *Config) { c.SigningKey = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, 32)) },
		"encryption key": func(c *Config) { c.EncryptionKeys = map[string][]byte{"e1": bytes.Repeat([]byte{9}, 32)} },
	} {
		cfg := testConfig()
		change(&cfg)
		if _, err := testManager(t, cfg).ValidateAccessToken(pair.AccessToken); !errors.Is(err, ErrInvalidToken) {
			t.Errorf("different %s: %v", name, err)
		}
	}
}

func TestTokenExpirationAndClock(t *testing.T) {
	now := time.Now()
	cfg := testConfig()
	cfg.Now = func() time.Time { return now }
	m := testManager(t, cfg)
	pair, err := m.Issue(IssueOptions{UserID: "u1"})
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(15*time.Minute + time.Second)
	if _, err := m.ValidateAccessToken(pair.AccessToken); !errors.Is(err, ErrExpired) {
		t.Fatalf("expired access: %v", err)
	}
	if _, err := m.Validate(pair.RefreshToken, RefreshToken); err != nil {
		t.Fatalf("refresh within its lifetime: %v", err)
	}
	now = now.Add(-time.Hour)
	if _, err := m.ValidateAccessToken(pair.AccessToken); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("token from the future: %v", err)
	}
}

func TestKeyRotationKeepsCallerMaps(t *testing.T) {
	old := testConfig()
	pair, err := testManager(t, old).Issue(IssueOptions{UserID: "u1"})
	if err != nil {
		t.Fatal(err)
	}
	cfg := testConfig()
	cfg.SigningKeyID, cfg.SigningKey = "s2", ed25519.NewKeyFromSeed(bytes.Repeat([]byte{3}, 32))
	cfg.VerificationKeys = map[string]ed25519.PublicKey{"s1": old.SigningKey.Public().(ed25519.PublicKey)}
	cfg.EncryptionKeyID = "e2"
	cfg.EncryptionKeys["e2"] = bytes.Repeat([]byte{4}, 32)
	m := testManager(t, cfg)
	if len(cfg.VerificationKeys) != 1 {
		t.Fatal("New changed the caller's verification keys")
	}
	delete(cfg.VerificationKeys, "s1")
	delete(cfg.EncryptionKeys, "e1")
	if _, err := m.ValidateAccessToken(pair.AccessToken); err != nil {
		t.Fatalf("token signed with the previous key: %v", err)
	}
}

func TestRefreshRotationAndReuse(t *testing.T) {
	m := testManager(t, testConfig())
	first, _ := m.Issue(IssueOptions{UserID: "u1", Roles: []string{"r"}})
	other, _ := m.Issue(IssueOptions{UserID: "u1"})
	second, err := m.Refresh(first.RefreshToken)
	if err != nil {
		t.Fatal(err)
	}
	if claims, err := m.ValidateAccessToken(second.AccessToken); err != nil || claims.UserID != "u1" || claims.Roles[0] != "r" {
		t.Fatalf("refreshed claims: %+v, %v", claims, err)
	}
	if _, err := m.Refresh(first.RefreshToken); !errors.Is(err, ErrRefreshRejected) {
		t.Fatalf("reused token: %v", err)
	}
	if _, err := m.Refresh(second.RefreshToken); !errors.Is(err, ErrRefreshRejected) {
		t.Fatalf("reuse did not revoke its family: %v", err)
	}
	if other, err = m.Refresh(other.RefreshToken); err != nil {
		t.Fatalf("reuse revoked another family: %v", err)
	}
	if err := m.RevokeUser("u1"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Refresh(other.RefreshToken); !errors.Is(err, ErrRefreshRejected) {
		t.Fatalf("refresh after RevokeUser: %v", err)
	}
}

func TestConcurrentRefreshHasOneWinner(t *testing.T) {
	m := testManager(t, testConfig())
	pair, _ := m.Issue(IssueOptions{UserID: "u1"})
	results := make(chan error, 16)
	var wg sync.WaitGroup
	for range cap(results) {
		wg.Go(func() { _, err := m.Refresh(pair.RefreshToken); results <- err })
	}
	wg.Wait()
	close(results)
	won := 0
	for err := range results {
		if err == nil {
			won++
		} else if !errors.Is(err, ErrRefreshRejected) {
			t.Error(err)
		}
	}
	if won != 1 {
		t.Fatalf("%d refreshes succeeded", won)
	}
}

func TestMemoryStoreDropsExpiredRecords(t *testing.T) {
	s := NewMemoryStore()
	record := func(id string, ttl time.Duration) RefreshRecord {
		return RefreshRecord{TokenID: id, FamilyID: "f" + id, UserID: "u", SessionID: "s", ExpiresAt: time.Now().Add(ttl)}
	}
	if err := s.Store(record("live", time.Hour)); err != nil {
		t.Fatal(err)
	}
	for i := range 5000 {
		if err := s.Store(record(fmt.Sprint(i), -time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	if n := len(s.entries); n > 2*memoryStoreSweep {
		t.Fatalf("store kept %d expired records", n)
	}
	next := record("next", time.Hour)
	next.FamilyID = "flive"
	if status, err := s.Rotate("live", next); status != RotationSucceeded || err != nil {
		t.Fatalf("live record after cleanup: %v, %v", status, err)
	}
}

func TestJWTManager(t *testing.T) {
	if _, err := NewJWTManager(JWTConfig{SecretKey: make([]byte, 31)}); err == nil {
		t.Fatal("accepted short secret")
	}
	secret := bytes.Repeat([]byte{7}, 32)
	m, err := NewJWTManager(JWTConfig{SecretKey: secret, AccessTokenDuration: time.Minute, RefreshTokenDuration: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	pair, err := m.GenerateTokenPair(Claims{UserID: "u1", Email: "a@example.test", CustomData: map[string]any{"tenant": "t"}})
	if err != nil {
		t.Fatal(err)
	}
	access, err := m.ValidateToken(pair.AccessToken)
	refresh, refreshErr := m.ValidateToken(pair.RefreshToken)
	if err != nil || refreshErr != nil || access.SessionID != refresh.SessionID || access.Email != "a@example.test" || access.CustomData["tenant"] != "t" {
		t.Fatalf("pair: %+v, %+v, %v, %v", access, refresh, err, refreshErr)
	}
	// Another instance with the same secret can validate.
	peer, _ := NewJWTManager(JWTConfig{SecretKey: secret})
	if _, err := peer.ValidateAccessToken(pair.AccessToken); err != nil {
		t.Fatal(err)
	}
	next, err := m.RefreshTokens(pair.RefreshToken)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.RevokeSession(access.SessionID); err != nil {
		t.Fatal(err)
	}
	if _, err := m.RefreshTokens(next.RefreshToken); !errors.Is(err, ErrRefreshRejected) {
		t.Fatalf("refresh after RevokeSession: %v", err)
	}
	if _, err := m.GenerateAccessToken(Claims{UserID: " "}); err == nil {
		t.Fatal("accepted blank user")
	}
}

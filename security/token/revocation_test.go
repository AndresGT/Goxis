package token

import (
	"errors"
	"testing"
	"time"
)

type brokenRevocations struct{ AccessRevocationStore }

func (brokenRevocations) AccessStatus(string, string) (int64, bool, error) {
	return 0, false, errors.New("down")
}
func (brokenRevocations) RevokeUser(string, time.Duration) error { return errors.New("down") }

func revocationManager(t *testing.T, refresh RefreshStore, access AccessRevocationStore) *JWTManager {
	t.Helper()
	m, err := NewJWTManager(JWTConfig{SecretKey: []byte("0123456789abcdef0123456789abcdef"), AccessTokenDuration: time.Hour, RefreshTokenDuration: time.Hour, Store: refresh, AccessRevocations: access})
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func issue(t *testing.T, m *JWTManager, user, session string) Pair {
	t.Helper()
	// A version supplied by the caller must not be trusted.
	p, err := m.GenerateTokenPair(Claims{UserID: user, SessionID: session, AccessVersion: 1 << 60})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func expectAccess(t *testing.T, m *JWTManager, p Pair, want error) {
	t.Helper()
	if _, err := m.ValidateAccessToken(p.AccessToken); !errors.Is(err, want) {
		t.Fatalf("access: %v, want %v", err, want)
	}
	if _, err := m.ValidateToken(p.AccessToken); !errors.Is(err, want) {
		t.Fatalf("token: %v, want %v", err, want)
	}
}

func TestAccessRevocation(t *testing.T) {
	refresh, access := NewMemoryStore(), NewMemoryAccessRevocations()
	m, legacy := revocationManager(t, refresh, access), revocationManager(t, refresh, nil)
	one, two, other, old := issue(t, m, "u", "1"), issue(t, m, "u", "2"), issue(t, m, "v", "3"), issue(t, legacy, "u", "4")
	expectAccess(t, m, old, nil)
	if err := m.RevokeSession("1"); err != nil {
		t.Fatal(err)
	}
	expectAccess(t, m, one, ErrRevoked)
	expectAccess(t, m, two, nil)
	for range 100 { // Signing in right after a revocation works every time.
		before := two
		if err := m.RevokeUser("u"); err != nil {
			t.Fatal(err)
		}
		two = issue(t, m, "u", "2")
		expectAccess(t, m, before, ErrRevoked)
		expectAccess(t, m, two, nil)
	}
	expectAccess(t, m, old, ErrRevoked)
	expectAccess(t, m, other, nil)
	next, err := m.RefreshTokens(two.RefreshToken)
	if err != nil {
		t.Fatal(err)
	}
	expectAccess(t, m, next, nil)
	if _, err := m.RefreshTokens(two.RefreshToken); !errors.Is(err, ErrRefreshRejected) {
		t.Fatalf("reuse: %v", err)
	}
	expectAccess(t, m, next, ErrRevoked)
}

func TestExplicitManagerAccessRevocation(t *testing.T) {
	m := revocationManager(t, NewMemoryStore(), NewMemoryAccessRevocations()).manager
	for range 2 {
		p, err := m.Issue(IssueOptions{UserID: "u"})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := m.ValidateAccessToken(p.AccessToken); err != nil {
			t.Fatal(err)
		}
		if err := m.RevokeUser("u"); err != nil {
			t.Fatal(err)
		}
		if _, err := m.ValidateAccessToken(p.AccessToken); !errors.Is(err, ErrRevoked) {
			t.Fatalf("after revocation: %v", err)
		}
	}
}

func TestAccessRevocationFailsClosed(t *testing.T) {
	refresh := NewMemoryStore()
	p := issue(t, revocationManager(t, refresh, nil), "u", "1")
	m := revocationManager(t, refresh, brokenRevocations{})
	expectAccess(t, m, p, ErrRevocationUnavailable)
	if _, err := m.GenerateAccessToken(Claims{UserID: "u"}); !errors.Is(err, ErrRevocationUnavailable) {
		t.Fatalf("issue: %v", err)
	}
	if err := m.RevokeUser("u"); !errors.Is(err, ErrRevocationUnavailable) {
		t.Fatalf("revoke: %v", err)
	}
	if _, err := revocationManager(t, refresh, nil).RefreshTokens(p.RefreshToken); !errors.Is(err, ErrRefreshRejected) {
		t.Fatalf("refresh survived a partial revocation: %v", err)
	}
}

func TestMemoryAccessRevocationsDropsExpired(t *testing.T) {
	s := NewMemoryAccessRevocations()
	for i := range memoryStoreSweep {
		_ = s.RevokeUser(string(rune(i+1)), -time.Second)
	}
	_ = s.RevokeUser("live", time.Hour)
	if len(s.entries) != 1 {
		t.Fatalf("%d entries remain", len(s.entries))
	}
}

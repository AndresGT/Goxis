package token

import (
	"errors"
	"testing"
)

// An explicit wrapper deliberately exposes only the legacy contract.
type legacySessionStore struct {
	inner *MemorySessionStore
	calls int
}

func (s *legacySessionStore) Save(x *Session) error           { s.calls++; return s.inner.Save(x) }
func (s *legacySessionStore) Get(id string) (*Session, error) { s.calls++; return s.inner.Get(id) }
func (s *legacySessionStore) GetByUserID(id string) ([]*Session, error) {
	s.calls++
	return s.inner.GetByUserID(id)
}
func (s *legacySessionStore) Delete(id string) error { s.calls++; return s.inner.Delete(id) }
func (s *legacySessionStore) DeleteByUserID(id string) error {
	s.calls++
	return s.inner.DeleteByUserID(id)
}
func (s *legacySessionStore) CleanExpired() (int, error) { s.calls++; return s.inner.CleanExpired() }

func TestStrictSessionStoreRejectsBeforeAccess(t *testing.T) {
	s := &legacySessionStore{inner: NewMemorySessionStore()}
	m := NewSessionManager(SessionConfig{Store: s, RequireAtomicStore: true})
	if m.Atomicity() != SessionAtomicityNone {
		t.Fatal("legacy store advertised atomicity")
	}
	_, a := m.CreateSession(SessionInfo{UserID: "u"})
	_, b := m.ValidateSession("s")
	c := m.RevokeSession("s", "r")
	d := m.RevokeAllUserSessions("u", "r")
	_, e := m.CleanExpiredSessions()
	for _, err := range []error{a, b, c, d, e} {
		if !errors.Is(err, ErrAtomicSessionStoreRequired) {
			t.Fatalf("wrong strict error: %v", err)
		}
	}
	if s.calls != 0 {
		t.Fatalf("strict rejection touched backend %d times", s.calls)
	}
}
func TestLegacySessionStoreCompatibility(t *testing.T) {
	s := &legacySessionStore{inner: NewMemorySessionStore()}
	m := NewSessionManager(SessionConfig{Store: s})
	id, e := m.CreateSession(SessionInfo{UserID: "u"})
	if e != nil {
		t.Fatal(e)
	}
	if _, e = m.ValidateSession(id); e != nil {
		t.Fatal(e)
	}
	if e = m.RevokeSession(id, "logout"); e != nil {
		t.Fatal(e)
	}
}

type unknownAtomicScope struct{ *MemorySessionStore }

func (s *unknownAtomicScope) SessionAtomicity() SessionAtomicity { return SessionAtomicity(99) }
func TestUnknownAtomicScopeRejected(t *testing.T) {
	m := NewSessionManager(SessionConfig{Store: &unknownAtomicScope{NewMemorySessionStore()}, RequireAtomicStore: true})
	if m.Atomicity() != SessionAtomicityNone {
		t.Fatal("unknown scope advertised")
	}
	if _, e := m.CreateSession(SessionInfo{}); !errors.Is(e, ErrAtomicSessionStoreRequired) {
		t.Fatal(e)
	}
}

func TestStrictInitPreservesGlobalManager(t *testing.T) {
	before := GetDefaultSession()
	s := &legacySessionStore{inner: NewMemorySessionStore()}
	err := InitSession(SessionConfig{Store: s, RequireAtomicStore: true})
	if !errors.Is(err, ErrAtomicSessionStoreRequired) || GetDefaultSession() != before || s.calls != 0 {
		t.Fatal("strict InitSession changed global state", err)
	}
}

func TestGlobalSessionAccessConcurrentWithInit(t *testing.T) {
	original := GetDefaultSession()
	t.Cleanup(func() { defaultSessionMu.Lock(); defaultSessionManager = original; defaultSessionMu.Unlock() })
	store := NewMemorySessionStore()
	cfg := SessionConfig{Store: store, RequireAtomicStore: true}
	if err := InitSession(cfg); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 100; i++ {
			if err := InitSession(cfg); err != nil {
				t.Error(err)
			}
		}
	}()
	for i := 0; i < 100; i++ {
		id, e := CreateQuickSession(SessionInfo{UserID: "u"})
		if e != nil {
			t.Fatal(e)
		}
		_, _ = ValidateQuickSession(id)
		_ = RevokeQuickSession(id, "logout")
		_ = GetSessionUserID(id)
		_ = QuickSessionExists(id)
		_, _ = GetQuickUserSessions("u")
		_ = RevokeAllQuickSessions("u", "logout")
	}
	<-done
}

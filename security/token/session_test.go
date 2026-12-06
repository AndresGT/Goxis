package token

import (
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/AndresGT/Goxis/security"
)

func TestMemorySessionStoreDetachedValues(t *testing.T) {
	s := NewMemorySessionStore()
	input := &Session{ID: "s", UserID: "u", IsValid: true, ExpiresAt: time.Now().Add(time.Hour)}
	if err := s.Save(input); err != nil {
		t.Fatal(err)
	}
	input.IsValid = false
	got, _ := s.Get("s")
	if !got.IsValid {
		t.Fatal("Save retained caller pointer")
	}
	got.IsValid = false
	all, _ := s.GetByUserID("u")
	if !all[0].IsValid {
		t.Fatal("Get exposed internal state")
	}
	all[0].IsValid = false
	got, _ = s.Get("s")
	if !got.IsValid {
		t.Fatal("GetByUserID exposed internal state")
	}
}

func TestConcurrentSessionCreationAcrossManagers(t *testing.T) {
	store := NewMemorySessionStore()
	const limit = 3
	managers := []*SessionManager{NewSessionManager(SessionConfig{Store: store, MaxConcurrentSessions: limit, RequireAtomicStore: true}), NewSessionManager(SessionConfig{Store: store, MaxConcurrentSessions: limit, RequireAtomicStore: true})}
	if managers[0].Atomicity() != SessionAtomicityInstance {
		t.Fatal("memory must report instance scope")
	}
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			if _, err := managers[i%2].CreateSession(SessionInfo{UserID: "u"}); err != nil {
				t.Error(err)
			}
			active, err := managers[i%2].GetUserSessions("u")
			if err != nil || len(active) > limit {
				t.Errorf("limit exceeded: %d, %v", len(active), err)
			}
		}(i)
	}
	close(start)
	wg.Wait()
	active, _ := managers[0].GetUserSessions("u")
	if len(active) != limit {
		t.Fatalf("active=%d", len(active))
	}
}

// auditGapStore intercepts the old Get/Save path. The atomic manager must never
// use that path for validation; this converts the resurrection reproduction
// into a deterministic regression without depending on goroutine scheduling.
type auditGapStore struct {
	*MemorySessionStore
	legacyReads int
}

func (s *auditGapStore) Get(id string) (*Session, error) {
	s.legacyReads++
	v, e := s.MemorySessionStore.Get(id)
	if e == nil {
		s.MemorySessionStore.RevokeSessionAtomic(id, "concurrent_logout")
	}
	return v, e
}
func TestValidateDoesNotUseLegacyReadSave(t *testing.T) {
	s := &auditGapStore{MemorySessionStore: NewMemorySessionStore()}
	m := NewSessionManager(SessionConfig{Store: s, RequireAtomicStore: true})
	id, err := m.CreateSession(SessionInfo{UserID: "u"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = m.ValidateSession(id); err != nil {
		t.Fatal(err)
	}
	if s.legacyReads != 0 {
		t.Fatal("atomic validation used legacy Get")
	}
	if err = m.RevokeSession(id, "logout"); err != nil {
		t.Fatal(err)
	}
	if _, err = m.ValidateSession(id); !errors.Is(err, security.ErrSessionExpired) {
		t.Fatalf("revoked session accepted: %v", err)
	}
}

func TestConcurrentValidationAndRevocation(t *testing.T) {
	for _, global := range []bool{false, true} {
		t.Run(map[bool]string{false: "session", true: "user"}[global], func(t *testing.T) {
			s := NewMemorySessionStore()
			m := NewSessionManager(SessionConfig{Store: s, RequireAtomicStore: true})
			other := NewSessionManager(SessionConfig{Store: s})
			id, e := m.CreateSession(SessionInfo{UserID: "u"})
			if e != nil {
				t.Fatal(e)
			}
			unrelated, e := m.CreateSession(SessionInfo{UserID: "other"})
			if e != nil {
				t.Fatal(e)
			}
			start := make(chan struct{})
			var wg sync.WaitGroup
			for i := 0; i < 32; i++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					<-start
					for j := 0; j < 32; j++ {
						_, err := other.ValidateSession(id)
						if err != nil && !errors.Is(err, security.ErrSessionExpired) {
							t.Error(err)
						}
					}
				}()
			}
			close(start)
			if global {
				e = m.RevokeAllUserSessions("u", "logout")
			} else {
				e = m.RevokeSession(id, "logout")
			}
			if e != nil {
				t.Fatal(e)
			}
			wg.Wait()
			v, _ := s.Get(id)
			if v.IsActive() || v.RevokedAt.IsZero() {
				t.Fatal("validation resurrected session")
			}
			if _, err := other.ValidateSession(id); !errors.Is(err, security.ErrSessionExpired) {
				t.Fatal("revocation not visible")
			}
			if _, err := other.ValidateSession(unrelated); err != nil {
				t.Fatal("unrelated user revoked", err)
			}
		})
	}
}

func TestAtomicSessionCreationEvictsOldest(t *testing.T) {
	s := NewMemorySessionStore()
	now := time.Now()
	for _, x := range []struct {
		id  string
		age time.Duration
	}{{"newer", time.Minute}, {"oldest", time.Hour}} {
		if e := s.CreateSessionAtomic(&Session{ID: x.id, UserID: "u", CreatedAt: now.Add(-x.age), ExpiresAt: now.Add(time.Hour), IsValid: true}, 2); e != nil {
			t.Fatal(e)
		}
	}
	if e := s.CreateSessionAtomic(&Session{ID: "latest", UserID: "u", CreatedAt: now, ExpiresAt: now.Add(time.Hour), IsValid: true}, 2); e != nil {
		t.Fatal(e)
	}
	old, _ := s.Get("oldest")
	if old.IsActive() || old.RevokeReason != "max_concurrent_sessions_exceeded" {
		t.Fatal("oldest not revoked")
	}
	newer, _ := s.Get("newer")
	if !newer.IsActive() {
		t.Fatal("wrong session revoked")
	}
}

func TestAtomicValidationExpirationAndCopies(t *testing.T) {
	s := NewMemorySessionStore()
	m := NewSessionManager(SessionConfig{Store: s})
	for _, x := range []Session{{ID: "absolute", ExpiresAt: time.Now().Add(-time.Second), IsValid: true}, {ID: "idle", ExpiresAt: time.Now().Add(time.Hour), LastActivityAt: time.Now().Add(-time.Hour), IdleTimeout: time.Minute, IsValid: true}} {
		s.Save(&x)
		if _, e := m.ValidateSession(x.ID); !errors.Is(e, security.ErrSessionExpired) {
			t.Fatalf("expired accepted: %v", e)
		}
	}
	id, e := m.CreateSession(SessionInfo{UserID: "u"})
	if e != nil {
		t.Fatal(e)
	}
	got, e := m.ValidateSession(id)
	if e != nil {
		t.Fatal(e)
	}
	got.IsValid = false
	saved, _ := s.Get(id)
	if !saved.IsValid {
		t.Fatal("atomic validation returned alias")
	}
	if _, e = m.ValidateSession("missing"); !errors.Is(e, ErrSessionNotFound) {
		t.Fatal(e)
	}
}

func TestAtomicCreateFailureDoesNotRevokeExistingSession(t *testing.T) {
	s := NewMemorySessionStore()
	input := &Session{ID: "s", UserID: "u", IsValid: true, ExpiresAt: time.Now().Add(time.Hour)}
	if e := s.CreateSessionAtomic(input, 1); e != nil {
		t.Fatal(e)
	}
	input.IsValid = false
	saved, _ := s.Get("s")
	if !saved.IsValid {
		t.Fatal("atomic create retained input pointer")
	}
	if e := s.CreateSessionAtomic(saved, 1); e == nil {
		t.Fatal("duplicate accepted")
	}
	saved, _ = s.Get("s")
	if !saved.IsActive() {
		t.Fatal("duplicate revoked existing session")
	}
	for _, limit := range []int{0, -1} {
		if e := s.CreateSessionAtomic(&Session{ID: "other", UserID: "u"}, limit); e == nil {
			t.Fatal("invalid limit accepted")
		}
	}
	if e := s.CreateSessionAtomic(nil, 1); e == nil {
		t.Fatal("nil session accepted")
	}
	saved, _ = s.Get("s")
	if !saved.IsActive() {
		t.Fatal("invalid creation changed existing state")
	}
}

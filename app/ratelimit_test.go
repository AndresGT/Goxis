package goxis

import (
	"fmt"
	"testing"
	"time"
)

func TestRouteLimiterEvictsSoonestExpiringWhenFull(t *testing.T) {
	l := newRouteLimiter(1)
	base := time.Unix(1_700_000_000, 0)

	for i := 0; i < maxRouteLimiterClients; i++ {
		if !l.allow(fmt.Sprintf("client-%d", i), base.Add(time.Duration(i)*time.Millisecond)) {
			t.Fatalf("client-%d should be allowed while filling the table", i)
		}
	}
	if got := len(l.clients); got != maxRouteLimiterClients {
		t.Fatalf("table size = %d, want %d", got, maxRouteLimiterClients)
	}

	now := base.Add(maxRouteLimiterClients * time.Millisecond)
	if !l.allow("newcomer", now) {
		t.Fatal("new client was rejected while the table was full")
	}
	if got := len(l.clients); got != maxRouteLimiterClients {
		t.Fatalf("table size = %d after eviction, want %d (cap must not grow)", got, maxRouteLimiterClients)
	}
	if _, ok := l.clients["client-0"]; ok {
		t.Fatal("client-0 (soonest to expire) should have been evicted")
	}
	if _, ok := l.clients["client-1"]; !ok {
		t.Fatal("client-1 should still be tracked")
	}

	if l.allow("client-1", now) {
		t.Fatal("client-1 should still be rate limited")
	}
}

func TestRouteLimiterDropsExpiredEntriesWhenFull(t *testing.T) {
	l := newRouteLimiter(1)
	base := time.Unix(1_700_000_000, 0)
	for i := 0; i < maxRouteLimiterClients; i++ {
		l.allow(fmt.Sprintf("client-%d", i), base)
	}
	now := base.Add(time.Minute)
	if !l.allow("newcomer", now) {
		t.Fatal("new client was rejected after all entries expired")
	}
	if got := len(l.clients); got != 1 {
		t.Fatalf("table size = %d, want 1 after expired entries are swept", got)
	}
}

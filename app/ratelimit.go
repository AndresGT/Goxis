package goxis

import (
	"net"
	"sync"
	"time"
)

const maxRouteLimiterClients = 4096

type routeRateEntry struct {
	count   int
	expires time.Time
}
type routeLimiter struct {
	mu      sync.Mutex
	limit   int
	clients map[string]routeRateEntry
}

func newRouteLimiter(limit int) *routeLimiter {
	if limit <= 0 {
		return nil
	}
	return &routeLimiter{limit: limit, clients: make(map[string]routeRateEntry)}
}

func (l *routeLimiter) allow(key string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	entry, exists := l.clients[key]
	if !exists || !now.Before(entry.expires) {
		if !exists && len(l.clients) >= maxRouteLimiterClients {
			l.evict(now)
		}
		entry = routeRateEntry{expires: now.Add(time.Minute)}
	}
	if entry.count >= l.limit {
		l.clients[key] = entry
		return false
	}
	entry.count++
	l.clients[key] = entry
	return true
}

func (l *routeLimiter) evict(now time.Time) {
	var oldestKey string
	var oldestExpires time.Time
	found := false
	for client, item := range l.clients {
		if !now.Before(item.expires) {
			delete(l.clients, client)
			continue
		}
		if !found || item.expires.Before(oldestExpires) {
			oldestKey, oldestExpires, found = client, item.expires, true
		}
	}
	if found && len(l.clients) >= maxRouteLimiterClients {
		delete(l.clients, oldestKey)
	}
}

func remoteIP(remoteAddr string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err == nil {
		return host
	}
	return remoteAddr
}

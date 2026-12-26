package api

import (
	"sync"
	"time"
)

const defaultLimiterMaxKeys = 4096

// loginLimiter is a bounded per-key sliding-window counter. Expired buckets are
// removed on access, and the key table is capped so hostile callers cannot grow
// process memory without bound.
type loginLimiter struct {
	mu       sync.Mutex
	limit    int
	window   time.Duration
	maxKeys  int
	attempts map[string][]time.Time
}

func newLoginLimiter(limit int, window time.Duration) *loginLimiter {
	return newBoundedLimiter(limit, window, defaultLimiterMaxKeys)
}

func newBoundedLimiter(limit int, window time.Duration, maxKeys int) *loginLimiter {
	if maxKeys <= 0 {
		maxKeys = defaultLimiterMaxKeys
	}
	return &loginLimiter{
		limit:    limit,
		window:   window,
		maxKeys:  maxKeys,
		attempts: make(map[string][]time.Time),
	}
}

// liveEntriesLocked filters stale timestamps out of one key's bucket and
// removes the key when nothing remains inside the window.
func (l *loginLimiter) liveEntriesLocked(key string, cutoff time.Time) []time.Time {
	entries := l.attempts[key]
	if len(entries) == 0 {
		return nil
	}
	kept := entries[:0]
	for _, seenAt := range entries {
		if seenAt.After(cutoff) {
			kept = append(kept, seenAt)
		}
	}
	if len(kept) == 0 {
		delete(l.attempts, key)
		return nil
	}
	l.attempts[key] = kept
	return kept
}

// makeRoomLocked keeps the key table under maxKeys. It first discards expired
// buckets, then evicts the least-recently-active bucket when still full.
func (l *loginLimiter) makeRoomLocked(key string, cutoff time.Time) {
	if _, exists := l.attempts[key]; exists || l.maxKeys <= 0 || len(l.attempts) < l.maxKeys {
		return
	}
	for existing := range l.attempts {
		l.liveEntriesLocked(existing, cutoff)
	}
	if len(l.attempts) < l.maxKeys {
		return
	}
	victim := ""
	var victimNewest time.Time
	for candidate, entries := range l.attempts {
		if len(entries) == 0 {
			delete(l.attempts, candidate)
			return
		}
		newest := entries[len(entries)-1]
		if victim == "" || newest.Before(victimNewest) {
			victim, victimNewest = candidate, newest
		}
	}
	if victim != "" {
		delete(l.attempts, victim)
	}
}

// appendEntryLocked records one timestamp while keeping each bucket bounded by
// the configured limit.
func (l *loginLimiter) appendEntryLocked(key string, live []time.Time, now time.Time) {
	if l.limit > 0 && len(live) >= l.limit {
		live = live[len(live)-l.limit+1:]
	}
	l.attempts[key] = append(live, now)
}

func (l *loginLimiter) allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	live := l.liveEntriesLocked(key, time.Now().Add(-l.window))
	return len(live) < l.limit
}

func (l *loginLimiter) record(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	cutoff := now.Add(-l.window)
	live := l.liveEntriesLocked(key, cutoff)
	l.makeRoomLocked(key, cutoff)
	l.appendEntryLocked(key, live, now)
}

func (l *loginLimiter) checkAndRecord(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	cutoff := now.Add(-l.window)
	live := l.liveEntriesLocked(key, cutoff)
	if len(live) >= l.limit {
		return false
	}
	l.makeRoomLocked(key, cutoff)
	l.appendEntryLocked(key, live, now)
	return true
}

func (l *loginLimiter) reset(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.attempts, key)
}

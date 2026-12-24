package server

import (
	"sync"
	"time"
)

// Login throttling: five failures within a minute lock the key out, and each further
// lockout doubles in length up to an hour. A success clears the key.
const (
	maxFailures   = 5
	failureWindow = time.Minute
	baseLockout   = time.Minute
	maxLockout    = time.Hour
	forgetAfter   = 24 * time.Hour
	sweepAbove    = 10000
)

type limiterEntry struct {
	failures    []time.Time
	lockedUntil time.Time
	lockouts    int
	lastFailure time.Time
}

// limiter tracks failed attempts per key (a client address or an account) in memory.
// State is lost on restart, which only ever makes the limiter more lenient.
type limiter struct {
	mu      sync.Mutex
	entries map[string]*limiterEntry
	now     func() time.Time
}

func newLimiter(now func() time.Time) *limiter {
	return &limiter{entries: make(map[string]*limiterEntry), now: now}
}

// retryAfter returns how long the key is still locked out, or zero if it may try.
func (l *limiter) retryAfter(key string) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	e := l.entries[key]
	if e == nil {
		return 0
	}
	if d := e.lockedUntil.Sub(l.now()); d > 0 {
		return d
	}
	return 0
}

// fail records a failed attempt and locks the key out once it has too many.
func (l *limiter) fail(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	if len(l.entries) > sweepAbove {
		l.sweepLocked(now)
		if len(l.entries) > sweepAbove {
			// A flood of distinct keys must not grow the table without bound. Forgetting
			// the keys that are not locked out only resets their short failure window.
			for k, e := range l.entries {
				if !now.Before(e.lockedUntil) {
					delete(l.entries, k)
				}
			}
		}
	}
	e := l.entries[key]
	if e == nil {
		e = &limiterEntry{}
		l.entries[key] = e
	}
	recent := e.failures[:0]
	for _, t := range e.failures {
		if now.Sub(t) < failureWindow {
			recent = append(recent, t)
		}
	}
	e.failures = append(recent, now)
	e.lastFailure = now
	if len(e.failures) >= maxFailures {
		lock := baseLockout << min(e.lockouts, 10)
		if lock > maxLockout {
			lock = maxLockout
		}
		e.lockedUntil = now.Add(lock)
		e.lockouts++
		e.failures = nil
	}
}

// reset forgets a key after a successful attempt.
func (l *limiter) reset(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.entries, key)
}

// sweep drops keys that have been quiet for a day.
func (l *limiter) sweep() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.sweepLocked(l.now())
}

func (l *limiter) sweepLocked(now time.Time) {
	for k, e := range l.entries {
		if now.Sub(e.lastFailure) > forgetAfter && !now.Before(e.lockedUntil) {
			delete(l.entries, k)
		}
	}
}

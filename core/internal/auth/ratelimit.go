package auth

import (
	"sync"
	"time"
)

type attemptRecord struct {
	tokens       float64
	lastRefill   time.Time
	failures     int
	lockedUntil  time.Time
	lockoutTier  int
}

// AuthRateLimiter enforces token-bucket rate limiting and exponential backoff lockout
// (5 failures -> 1m -> 5m -> 30m) per Section 4.3 of the architecture specification.
type AuthRateLimiter struct {
	mu      sync.Mutex
	records map[string]*attemptRecord
	nowFunc func() time.Time
}

func NewAuthRateLimiter() *AuthRateLimiter {
	return &AuthRateLimiter{
		records: make(map[string]*attemptRecord),
		nowFunc: time.Now,
	}
}

// SetNowFunc overrides time source for deterministic unit testing.
func (l *AuthRateLimiter) SetNowFunc(fn func() time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.nowFunc = fn
}

// Allow checks whether an auth attempt for key (e.g. clientIP + ":" + roomID) is currently allowed.
// Returns (allowed, retryAfterSeconds).
func (l *AuthRateLimiter) Allow(key string) (bool, int) {
	l.mu.Lock()
	defer l.mu.Unlock()

	now := l.nowFunc()
	rec := l.getOrCreateLocked(key, now)

	if now.Before(rec.lockedUntil) {
		rem := int(rec.lockedUntil.Sub(now).Seconds()) + 1
		return false, rem
	}

	// Token bucket: capacity 10, refill 0.5 tokens/sec (prevents rapid burst brute-force).
	elapsed := now.Sub(rec.lastRefill).Seconds()
	if elapsed > 0 {
		rec.tokens += elapsed * 0.5
		if rec.tokens > 10 {
			rec.tokens = 10
		}
		rec.lastRefill = now
	}
	if rec.tokens < 1.0 {
		return false, 2
	}
	rec.tokens -= 1.0
	return true, 0
}

// RecordFailure increments consecutive failure count and triggers 1m -> 5m -> 30m lockout at multiples of 5 failures.
func (l *AuthRateLimiter) RecordFailure(key string) (locked bool, retryAfterSec int) {
	l.mu.Lock()
	defer l.mu.Unlock()

	now := l.nowFunc()
	rec := l.getOrCreateLocked(key, now)
	rec.failures++

	if rec.failures >= 5 {
		rec.failures = 0
		rec.lockoutTier++
		var dur time.Duration
		switch rec.lockoutTier {
		case 1:
			dur = 1 * time.Minute
		case 2:
			dur = 5 * time.Minute
		default:
			dur = 30 * time.Minute
		}
		rec.lockedUntil = now.Add(dur)
		return true, int(dur.Seconds())
	}
	return false, 0
}

// RecordSuccess resets failure and lockout counters upon successful authentication.
func (l *AuthRateLimiter) RecordSuccess(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.records, key)
}

func (l *AuthRateLimiter) getOrCreateLocked(key string, now time.Time) *attemptRecord {
	rec, ok := l.records[key]
	if !ok {
		rec = &attemptRecord{
			tokens:     10,
			lastRefill: now,
		}
		l.records[key] = rec
	}
	return rec
}

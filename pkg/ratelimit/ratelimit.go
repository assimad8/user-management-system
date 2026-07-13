package ratelimit

import (
	"sync"
	"time"
)

// bucket tracks one key's (one IP's) available tokens and
// when it was last refilled
type bucket struct {
	tokens     float64
	lastRefill time.Time
	lastAccess time.Time
}

// Limiter is a thread-safe token-bucket rate limiter keyed
// by string (typically an IP adress, but any string key wokrs)
// e.g "userID:x" for per-account limits later
type Limiter struct {
	mu         sync.Mutex
	buckets    map[string]*bucket
	maxTokens  float64
	refillRate float64
}

// New creates a limiter allowing `maxTokens` requests, refilling at
// `refillRate` tokens per second. E.g. New(5, 5.0/60.0)
// allows bursts
// of 5, replenished at a steady 5-per-minute after that.
func New(maxTokens float64, refillRate float64) *Limiter {
	l := &Limiter{
		buckets:    make(map[string]*bucket),
		maxTokens:  maxTokens,
		refillRate: refillRate,
	}
	go l.cleanupLoop()
	return l
}

func (l *Limiter) Allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()

	now := time.Now()
	b, exists := l.buckets[key]
	if !exists {
		b := &bucket{tokens: l.maxTokens - 1, lastRefill: now, lastAccess: now}
		l.buckets[key] = b
		return true
	}
	// Refill based on elapsed time since last refill, capped at maxTokens —
	// this is what makes it a "leaky/token bucket" rather than a fixed
	// window: a key that's been idle for a while gets its full burst
	// capacity back gradually, not all-at-once on a clock boundary.
	elapsed := now.Sub(b.lastRefill).Seconds()
	b.tokens += elapsed * l.refillRate
	if b.tokens > l.maxTokens {
		b.tokens = l.maxTokens
	}
	b.lastAccess = now
	b.lastRefill = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}
func (l *Limiter) cleanupLoop() {
	ticker := time.NewTicker(10 * time.Minute)
	defer ticker.Stop()
	for range ticker.C {
		l.mu.Lock()
		cutoff := time.Now().Add(-30 * time.Minute)
		for key, b := range l.buckets {
			if b.lastAccess.Before(cutoff) {
				delete(l.buckets, key)
			}
		}
		l.mu.Unlock()
	}
}

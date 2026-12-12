package security

import (
	"sync"
	"time"
)

type bucket struct {
	tokens   float64
	lastSeen time.Time
}

// RateLimiter enforces per-client queries-per-second (QPS) limits using a token bucket.
type RateLimiter struct {
	mu          sync.Mutex
	defaultQPS  float64
	buckets     map[string]*bucket
	lastCleanup time.Time
	nowFunc     func() time.Time
}

// NewRateLimiter creates a RateLimiter with defaultQPS (<= 0 disables rate limiting).
func NewRateLimiter(defaultQPS int) *RateLimiter {
	now := time.Now()
	return &RateLimiter{
		defaultQPS:  float64(defaultQPS),
		buckets:     make(map[string]*bucket, 64),
		lastCleanup: now,
		nowFunc:     time.Now,
	}
}

// Allow checks whether clientIP may execute one query under overrideQPS (or defaultQPS if <= 0).
func (rl *RateLimiter) Allow(clientIP string, overrideQPS int) bool {
	qps := rl.defaultQPS
	if overrideQPS > 0 {
		qps = float64(overrideQPS)
	}
	if qps <= 0 {
		return true
	}
	burst := qps * 2.0
	if burst < 5 {
		burst = 5
	}

	rl.mu.Lock()
	defer rl.mu.Unlock()

	now := rl.nowFunc()
	if now.Sub(rl.lastCleanup) > 2*time.Minute && len(rl.buckets) > 256 {
		for k, b := range rl.buckets {
			if now.Sub(b.lastSeen) > 5*time.Minute {
				delete(rl.buckets, k)
			}
		}
		rl.lastCleanup = now
	}

	b, ok := rl.buckets[clientIP]
	if !ok {
		rl.buckets[clientIP] = &bucket{
			tokens:   burst - 1.0,
			lastSeen: now,
		}
		return true
	}

	elapsed := now.Sub(b.lastSeen).Seconds()
	if elapsed > 0 {
		b.tokens += elapsed * qps
		if b.tokens > burst {
			b.tokens = burst
		}
	}
	b.lastSeen = now

	if b.tokens < 1.0 {
		return false
	}
	b.tokens -= 1.0
	return true
}

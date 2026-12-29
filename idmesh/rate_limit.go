// In-memory fixed-window rate limiting.
package idmesh

import (
	"sync"
	"time"
)

type rateWindow struct {
	count   int
	resetAt int64
}

// RateLimiter counts requests per key in fixed windows.
type RateLimiter struct {
	mu      sync.Mutex
	windows map[string]rateWindow
}

// Allow records a request and reports whether it is within the limit.
func (r *RateLimiter) Allow(key string, limit int, windowSeconds int64) bool {
	if limit <= 0 {
		return false
	}
	now := time.Now().Unix()
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.windows == nil {
		r.windows = make(map[string]rateWindow)
	}
	w := r.windows[key]
	if w.resetAt <= now {
		w = rateWindow{resetAt: now + windowSeconds}
	}
	if w.count >= limit {
		r.windows[key] = w
		return false
	}
	w.count++
	r.windows[key] = w
	return true
}

// Reset clears all windows (tests, config reload).
func (r *RateLimiter) Reset() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.windows = make(map[string]rateWindow)
}

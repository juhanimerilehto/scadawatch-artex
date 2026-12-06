// Package ratelimit paces requests per target host (the "quiet" noise
// profile): a token bucket per host, so short bursts such as a page load are
// fine but sustained traffic stays at the configured rate.
package ratelimit

import (
	"context"
	"strings"
	"sync"
	"time"
)

// PerHost is a set of token buckets keyed by host name. A nil *PerHost does
// not limit.
type PerHost struct {
	rate  float64 // tokens per second
	burst float64
	now   func() time.Time

	mu      sync.Mutex
	buckets map[string]*bucket
}

type bucket struct {
	tokens float64
	last   time.Time
}

// New returns a limiter allowing rps requests per second per host, with bursts
// up to burst. rps <= 0 returns nil (no limit).
func New(rps float64, burst int) *PerHost {
	if rps <= 0 {
		return nil
	}
	if burst < 1 {
		burst = 1
	}
	return &PerHost{rate: rps, burst: float64(burst), now: time.Now, buckets: map[string]*bucket{}}
}

// Wait blocks until host may get one more request, or ctx ends.
func (l *PerHost) Wait(ctx context.Context, host string) error {
	if l == nil {
		return nil
	}
	host = strings.ToLower(host)
	for {
		l.mu.Lock()
		now := l.now()
		b := l.buckets[host]
		if b == nil {
			b = &bucket{tokens: l.burst, last: now}
			l.buckets[host] = b
		}
		b.tokens = min(l.burst, b.tokens+now.Sub(b.last).Seconds()*l.rate)
		b.last = now
		if b.tokens >= 1 {
			b.tokens--
			l.mu.Unlock()
			return nil
		}
		wait := time.Duration((1 - b.tokens) / l.rate * float64(time.Second))
		l.mu.Unlock()
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return ctx.Err()
		case <-t.C:
		}
	}
}

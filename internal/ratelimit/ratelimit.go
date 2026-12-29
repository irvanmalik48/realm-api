// Package ratelimit bounds how often a client or account may do something. REST, gRPC and
// the OIDC endpoints share one Limiter, so switching transport does not reset a count.
//
// Counts live in memory: they start over when the process restarts and each instance
// keeps its own.
package ratelimit

import (
	"hash/maphash"
	"math"
	"sync"
	"time"
)

const (
	shardCount   = 32
	keysPerShard = 4096 // 131,072 keys in total, roughly 20 MB
	sweepEvery   = time.Minute
)

// Rule allows Burst events at once and refills them evenly over Per.
type Rule struct {
	Per   time.Duration
	Burst int
}

// bucket is a token bucket. tokens is as of last.
type bucket struct {
	last   time.Time
	rule   Rule
	tokens float64
}

func (b *bucket) refill(now time.Time) {
	if elapsed := now.Sub(b.last); elapsed > 0 {
		b.tokens = math.Min(float64(b.rule.Burst), b.tokens+float64(b.rule.Burst)*elapsed.Seconds()/b.rule.Per.Seconds())
		b.last = now
	}
}

type shard struct {
	swept   time.Time
	buckets map[string]*bucket
	mu      sync.Mutex
}

// Limiter holds the buckets. Create it with New.
type Limiter struct {
	now    func() time.Time
	stop   chan struct{}
	shared map[string]Rule
	shards [shardCount]shard
	seed   maphash.Seed
	once   sync.Once
}

// New returns a running Limiter; Close stops its background sweep.
func New() *Limiter { return NewWithClock(time.Now) }

// NewWithClock is New with another source of time, for tests that must not see a refill.
func NewWithClock(now func() time.Time) *Limiter {
	l := &Limiter{now: now, stop: make(chan struct{}), seed: maphash.MakeSeed()}
	for i := range l.shards {
		l.shards[i].buckets = make(map[string]*bucket)
	}
	go l.sweepLoop()
	return l
}

// Take spends one event of rule for key. When none is left it reports how long to wait.
func (l *Limiter) Take(key string, rule Rule) (wait time.Duration, ok bool) {
	return l.take(key, rule, 1)
}

func (l *Limiter) take(key string, rule Rule, amount int) (wait time.Duration, ok bool) {
	if l == nil || rule.Burst <= 0 || rule.Per <= 0 {
		return 0, true
	}
	s := &l.shards[maphash.String(l.seed, key)%shardCount]
	s.mu.Lock()
	defer s.mu.Unlock()

	now := l.now()
	b := s.buckets[key]
	if b == nil || b.rule != rule {
		if b == nil && len(s.buckets) >= keysPerShard {
			s.makeRoom(now)
		}
		b = &bucket{last: now, rule: rule, tokens: float64(rule.Burst)}
		s.buckets[key] = b
	}
	b.refill(now)
	// More than the whole bucket could never be granted, so that takes all of it
	need := float64(min(amount, rule.Burst))
	if b.tokens < need {
		missing := (need - b.tokens) * rule.Per.Seconds() / float64(rule.Burst)
		return time.Duration(missing * float64(time.Second)), false
	}
	b.tokens -= need
	return 0, true
}

// makeRoom drops buckets that are full again. If every one is in use it drops the fullest
// of a sample, so a flood of new keys does not free the clients that are being held back.
func (s *shard) makeRoom(now time.Time) {
	if now.Sub(s.swept) > time.Second {
		s.sweep(now)
	}
	if len(s.buckets) < keysPerShard {
		return
	}
	victim, best, seen := "", -1.0, 0
	for key, b := range s.buckets {
		if left := b.tokens / float64(b.rule.Burst); left > best {
			victim, best = key, left
		}
		if seen++; seen == 32 {
			break
		}
	}
	delete(s.buckets, victim)
}

// sweep removes buckets that refilled completely; a new one would behave the same.
func (s *shard) sweep(now time.Time) {
	s.swept = now
	for key, b := range s.buckets {
		b.refill(now)
		if b.tokens >= float64(b.rule.Burst) {
			delete(s.buckets, key)
		}
	}
}

func (l *Limiter) sweepLoop() {
	ticker := time.NewTicker(sweepEvery)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			now := l.now()
			for i := range l.shards {
				s := &l.shards[i]
				s.mu.Lock()
				s.sweep(now)
				s.mu.Unlock()
			}
		case <-l.stop:
			return
		}
	}
}

// Close stops the background sweep. It is safe to call more than once.
func (l *Limiter) Close() {
	l.once.Do(func() { close(l.stop) })
}

// RetryAfter is wait as the whole seconds of a Retry-After header, at least 1.
func RetryAfter(wait time.Duration) int {
	return max(1, int(math.Ceil(wait.Seconds())))
}

// Refund gives an event back, for attempts that turned out to be legitimate.
func (l *Limiter) Refund(key string, rule Rule) {
	if l == nil {
		return
	}
	s := &l.shards[maphash.String(l.seed, key)%shardCount]
	s.mu.Lock()
	defer s.mu.Unlock()
	if b := s.buckets[key]; b != nil && b.rule == rule {
		b.tokens = math.Min(float64(rule.Burst), b.tokens+1)
	}
}

// Exceeded is the error of an operation that was refused by a limit.
type Exceeded struct {
	Reason error
	Wait   time.Duration
}

func (e *Exceeded) Error() string { return e.Reason.Error() }
func (e *Exceeded) Unwrap() error { return e.Reason }

package ratelimit

import (
	"net/netip"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/irvanmalik48/realm-api/internal/clientip"
)

type clock struct {
	at time.Time
	mu sync.Mutex
}

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.at
}

func (c *clock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.at = c.at.Add(d)
}

func newTest(t *testing.T) (*Limiter, *clock) {
	t.Helper()
	c := &clock{at: time.Unix(1_700_000_000, 0)}
	l := New()
	l.now = c.now
	t.Cleanup(l.Close)
	return l, c
}

func TestTake(t *testing.T) {
	l, c := newTest(t)
	rule := Rule{Burst: 5, Per: 10 * time.Minute}
	for i := range 5 {
		if _, ok := l.Take("a", rule); !ok {
			t.Fatalf("event %d refused", i)
		}
	}
	wait, ok := l.Take("a", rule)
	if ok || wait != 2*time.Minute {
		t.Fatalf("sixth event: ok=%v wait=%v, want a two minute wait", ok, wait)
	}
	if _, ok := l.Take("b", rule); !ok {
		t.Error("another key must have its own count")
	}
	// Refused attempts must not push the wait further out
	c.advance(wait)
	if _, ok := l.Take("a", rule); !ok {
		t.Error("still refused after the advertised wait")
	}
}

func TestLongWindowSurvivesSweep(t *testing.T) {
	l, c := newTest(t)
	rule := Rule{Burst: 1, Per: time.Hour}
	l.Take("a", rule)
	c.advance(30 * time.Minute)
	for i := range l.shards {
		l.shards[i].mu.Lock()
		l.shards[i].sweep(c.now())
		l.shards[i].mu.Unlock()
	}
	if _, ok := l.Take("a", rule); ok {
		t.Error("sweeping must not reset a count that is still running")
	}
}

func TestMemoryIsBounded(t *testing.T) {
	l, _ := newTest(t)
	rule := Rule{Burst: 2, Per: time.Hour}
	l.Take("held", rule)
	l.Take("held", rule)
	for i := range shardCount * keysPerShard / 4 * 5 {
		l.Take("flood"+strconv.Itoa(i), rule)
	}
	total := 0
	for i := range l.shards {
		total += len(l.shards[i].buckets)
	}
	if total > shardCount*keysPerShard {
		t.Errorf("%d buckets exceed the bound", total)
	}
	if _, ok := l.Take("held", rule); ok {
		t.Error("a flood of new keys must not release a client that is being held back")
	}
}

func TestCheckKeys(t *testing.T) {
	l, _ := newTest(t)
	p := Policy{Name: "p", Rule: Rule{Burst: 1, Per: time.Hour}}
	perAccount := Policy{Name: "acc", Rule: Rule{Burst: 1, Per: time.Hour}, PerAccount: true}
	a := clientip.Client{Addr: netip.MustParseAddr("2001:db8::1")}
	neighbour := clientip.Client{Addr: netip.MustParseAddr("2001:db8::2")}
	app := clientip.Client{Addr: netip.MustParseAddr("198.51.100.1"), App: "portal"}

	if _, ok := l.Check(a, "", p); !ok {
		t.Fatal("first event refused")
	}
	if _, ok := l.Check(neighbour, "", p); ok {
		t.Error("addresses in one /64 must share a count")
	}
	if _, ok := l.Check(a, "u1", perAccount); !ok {
		t.Fatal("first account event refused")
	}
	if _, ok := l.Check(app, "u1", perAccount); ok {
		t.Error("changing address must not reset an account's count")
	}
	for i := range appShare {
		if _, ok := l.Check(app, "", p); !ok {
			t.Fatalf("an app without a visitor was refused after %d calls", i)
		}
	}
	if _, ok := l.Check(app, "", p); ok {
		t.Error("an app without a visitor still needs a limit")
	}
}

// TestSharedRule covers addresses that many people may be behind, and the operator's override.
func TestSharedRule(t *testing.T) {
	l, c := newTest(t)
	p := Policy{Name: "p", Rule: Rule{Burst: 1, Per: time.Hour}, Shared: Rule{Burst: 60, Per: time.Hour}}
	count := func(client clientip.Client) (n int) {
		for ; n < 1000; n++ {
			if _, ok := l.Check(client, "", p); !ok {
				break
			}
		}
		return n
	}
	addr := netip.MustParseAddr("203.0.113.1")
	if n := count(clientip.Client{Addr: addr}); n != 60 {
		t.Errorf("shared address got %d", n)
	}
	c.advance(time.Minute)
	if n := count(clientip.Client{Addr: addr}); n != 1 {
		t.Errorf("after a minute it got %d, want a steady refill", n)
	}
	if n := count(clientip.Client{App: "pbin", Vouched: true, Addr: netip.MustParseAddr("203.0.113.9")}); n != 1 {
		t.Errorf("named visitor got %d", n)
	}
	l.SetShared(p, 5)
	l.SetShared(p, 0) // unset, so it changes nothing
	if n := count(clientip.Client{Addr: netip.MustParseAddr("203.0.113.2")}); n != 5 {
		t.Errorf("with the override it got %d", n)
	}
}

func TestCheckAmount(t *testing.T) {
	l, _ := newTest(t)
	p := Policy{Name: "bytes", Rule: Rule{Burst: 100, Per: time.Hour}}
	client := clientip.Client{Addr: netip.MustParseAddr("203.0.113.1")}
	if _, ok := l.CheckAmount(client, 70, p); !ok {
		t.Fatal("refused within the limit")
	}
	if wait, ok := l.CheckAmount(client, 80, p); ok || wait != 30*time.Minute {
		t.Errorf("got %v after %v", ok, wait)
	}
	if _, ok := l.CheckAmount(client, 30, p); !ok {
		t.Error("a refused amount must not be spent")
	}
}

func TestNilLimiterAllows(t *testing.T) {
	var l *Limiter
	if _, ok := l.Take("a", Rule{Burst: 1, Per: time.Second}); !ok {
		t.Error("a nil limiter must allow")
	}
}

func TestRetryAfter(t *testing.T) {
	for wait, want := range map[time.Duration]int{0: 1, time.Millisecond: 1, 1500 * time.Millisecond: 2, time.Minute: 60} {
		if got := RetryAfter(wait); got != want {
			t.Errorf("RetryAfter(%v) = %d, want %d", wait, got, want)
		}
	}
}

func TestConcurrentTake(t *testing.T) {
	l, _ := newTest(t)
	rule := Rule{Burst: 100, Per: time.Hour}
	var wg sync.WaitGroup
	var mu sync.Mutex
	allowed := 0
	for range 20 {
		wg.Go(func() {
			for range 20 {
				if _, ok := l.Take("a", rule); ok {
					mu.Lock()
					allowed++
					mu.Unlock()
				}
			}
		})
	}
	wg.Wait()
	if allowed != 100 {
		t.Errorf("%d events allowed, want 100", allowed)
	}
}

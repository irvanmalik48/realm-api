package service

import (
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/irvanmalik48/realm-api/internal/ratelimit"
)

// totpReuseWindow is longer than a code is ever accepted (its own 30 seconds and one step
// to either side).
const totpReuseWindow = 2 * time.Minute

// LoginGuard remembers sign-in attempts and used codes. REST, gRPC and single sign-on share
// one, so neither the limits nor the replay check can be bypassed by switching between them.
type LoginGuard struct {
	limiter *ratelimit.Limiter
	used    map[uuid.UUID]usedCode
	swept   time.Time
	mu      sync.Mutex
}

type usedCode struct {
	at      time.Time
	counter uint64
}

// NewLoginGuard returns a LoginGuard that counts attempts in limiter.
func NewLoginGuard(limiter *ratelimit.Limiter) *LoginGuard {
	return &LoginGuard{limiter: limiter, used: make(map[uuid.UUID]usedCode)}
}

// firstUse records an accepted TOTP time step and reports whether it is newer than the last.
func (g *LoginGuard) firstUse(userID uuid.UUID, counter uint64) bool {
	g.mu.Lock()
	defer g.mu.Unlock()

	now := time.Now()
	if now.Sub(g.swept) > totpReuseWindow {
		g.swept = now
		for id, code := range g.used {
			if now.Sub(code.at) > totpReuseWindow {
				delete(g.used, id)
			}
		}
	}
	if last, seen := g.used[userID]; seen && counter <= last.counter {
		return false
	}
	g.used[userID] = usedCode{counter: counter, at: now}
	return true
}

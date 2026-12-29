package auth

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/irvanmalik48/realm-api/internal/model"
)

// ErrSessionUnavailable is returned when session state cannot be checked. Callers must fail closed.
var ErrSessionUnavailable = errors.New("session state unavailable")

// SessionStore is the persistent source of truth for login sessions.
type SessionStore interface {
	GetSessionState(ctx context.Context, sessionID string) (*model.SessionState, error)
	GetUserActive(ctx context.Context, userID uuid.UUID) (bool, error)
}

type sessionCacheEntry struct {
	checkedAt time.Time
	err       error
}

// SessionValidator checks that a token's session is still live and its user still active.
// Results are cached briefly so the hot path does not hit the database on every request.
type SessionValidator struct {
	store   SessionStore
	entries map[string]sessionCacheEntry
	ttl     time.Duration
	mu      sync.RWMutex
}

const maxSessionCacheEntries = 20000

func NewSessionValidator(store SessionStore, ttl time.Duration) *SessionValidator {
	if ttl <= 0 {
		ttl = 15 * time.Second
	}
	return &SessionValidator{
		store:   store,
		entries: make(map[string]sessionCacheEntry),
		ttl:     ttl,
	}
}

func (v *SessionValidator) SetStore(store SessionStore) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.store = store
	v.entries = make(map[string]sessionCacheEntry)
}

func (v *SessionValidator) Forget(sessionID string) {
	if sessionID == "" {
		return
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	delete(v.entries, "s:"+sessionID)
}

func (v *SessionValidator) ForgetAll() {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.entries = make(map[string]sessionCacheEntry)
}

// Validate returns nil when the claims belong to a live session (or, for session-less tokens, an active user).
// Without a configured store (tests, no database) every verified token is accepted.
func (v *SessionValidator) Validate(ctx context.Context, claims *model.UserClaims) error {
	v.mu.RLock()
	store := v.store
	v.mu.RUnlock()
	if store == nil || claims == nil {
		return nil
	}

	key := "u:" + claims.ID
	if sid := claims.Session(); sid != "" {
		key = "s:" + sid
	}

	now := time.Now()
	v.mu.RLock()
	entry, ok := v.entries[key]
	v.mu.RUnlock()
	if ok && now.Sub(entry.checkedAt) < v.ttl {
		return entry.err
	}

	result := v.lookup(ctx, store, claims)
	if errors.Is(result, ErrSessionUnavailable) {
		// Never cache transient failures
		return result
	}

	v.mu.Lock()
	if len(v.entries) >= maxSessionCacheEntries {
		v.entries = make(map[string]sessionCacheEntry)
	}
	v.entries[key] = sessionCacheEntry{checkedAt: now, err: result}
	v.mu.Unlock()

	return result
}

func (v *SessionValidator) lookup(ctx context.Context, store SessionStore, claims *model.UserClaims) error {
	userID, err := uuid.Parse(claims.ID)
	if err != nil {
		return ErrInvalidToken
	}

	sid := claims.Session()
	if sid == "" {
		if claims.Purpose == PurposeAuth {
			// Legacy auth tokens without a session ID cannot be revoked; reject them.
			return ErrSessionRevoked
		}
		active, err := store.GetUserActive(ctx, userID)
		if err != nil {
			if isNotFound(err) {
				return ErrSessionRevoked
			}
			return ErrSessionUnavailable
		}
		if !active {
			return ErrSessionRevoked
		}
		return nil
	}

	state, err := store.GetSessionState(ctx, sid)
	if err != nil {
		if isNotFound(err) {
			return ErrSessionRevoked
		}
		return ErrSessionUnavailable
	}
	if state == nil || state.Revoked || !state.UserActive || state.UserID != userID || time.Now().After(state.ExpiresAt) {
		return ErrSessionRevoked
	}
	return nil
}

// ErrSessionNotFound should be returned (or wrapped) by stores when a session or user does not exist.
var ErrSessionNotFound = errors.New("session not found")

func isNotFound(err error) bool {
	return errors.Is(err, ErrSessionNotFound)
}

type sessionCtxKey struct{}

// SSOSessionPrefix marks session ids that belong to the OpenID Connect provider's SSO
// sessions rather than to user_sessions, so derived tokens (such as upload tokens) issued
// to an OIDC caller live and die with that SSO session.
const SSOSessionPrefix = "oidc:"

// WithSessionID attaches the caller's current session ID to the context.
func WithSessionID(ctx context.Context, sessionID string) context.Context {
	if sessionID == "" {
		return ctx
	}
	return context.WithValue(ctx, sessionCtxKey{}, sessionID)
}

// SessionIDFromContext returns the caller's current session ID, if any.
func SessionIDFromContext(ctx context.Context) string {
	if v, ok := ctx.Value(sessionCtxKey{}).(string); ok {
		return v
	}
	return ""
}

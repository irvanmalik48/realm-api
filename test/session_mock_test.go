package test

import (
	"context"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/irvanmalik48/realm-api/internal/auth"
	"github.com/irvanmalik48/realm-api/internal/model"
)

// mockSessions is the in-memory session table backing mockUserRepo.
var mockSessions = struct {
	byID map[string]*model.SessionState
	mu   sync.Mutex
}{byID: make(map[string]*model.SessionState)}

func (m *mockUserRepo) CreateSession(ctx context.Context, sessionID string, userID uuid.UUID, expiresAt time.Time) error {
	mockSessions.mu.Lock()
	defer mockSessions.mu.Unlock()
	mockSessions.byID[sessionID] = &model.SessionState{UserID: userID, ExpiresAt: expiresAt}
	return nil
}

func (m *mockUserRepo) GetSessionState(ctx context.Context, sessionID string) (*model.SessionState, error) {
	mockSessions.mu.Lock()
	defer mockSessions.mu.Unlock()
	st, ok := mockSessions.byID[sessionID]
	if !ok {
		return nil, auth.ErrSessionNotFound
	}
	u, ok := m.usersByID[st.UserID]
	if !ok {
		return nil, auth.ErrSessionNotFound
	}
	cp := *st
	cp.UserActive = u.IsActive
	return &cp, nil
}

// SessionStartedAt reads the start back from the expiry, as CreateSession is only given that.
func (m *mockUserRepo) SessionStartedAt(ctx context.Context, sessionID string, userID uuid.UUID) (time.Time, error) {
	mockSessions.mu.Lock()
	defer mockSessions.mu.Unlock()
	st, ok := mockSessions.byID[sessionID]
	if !ok || st.UserID != userID || st.Revoked {
		return time.Time{}, auth.ErrSessionNotFound
	}
	return st.ExpiresAt.Add(-7 * 24 * time.Hour), nil
}

func (m *mockUserRepo) GetUserActive(ctx context.Context, userID uuid.UUID) (bool, error) {
	u, ok := m.usersByID[userID]
	if !ok {
		return false, auth.ErrSessionNotFound
	}
	return u.IsActive, nil
}

func (m *mockUserRepo) RevokeSession(ctx context.Context, sessionID string, userID uuid.UUID) error {
	mockSessions.mu.Lock()
	defer mockSessions.mu.Unlock()
	if st, ok := mockSessions.byID[sessionID]; ok && st.UserID == userID {
		st.Revoked = true
	}
	return nil
}

func (m *mockUserRepo) RevokeUserSessions(ctx context.Context, userID uuid.UUID, exceptSessionID string) error {
	mockSessions.mu.Lock()
	defer mockSessions.mu.Unlock()
	for id, st := range mockSessions.byID {
		if st.UserID == userID && id != exceptSessionID {
			st.Revoked = true
		}
	}
	return nil
}

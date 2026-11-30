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

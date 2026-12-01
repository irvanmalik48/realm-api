package oidc

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/irvanmalik48/realm-api/internal/auth"
	"github.com/irvanmalik48/realm-api/internal/model"
	"github.com/jackc/pgx/v5"
)

// ssoSessionPrefix marks session ids that belong to the provider's SSO sessions rather
// than to user_sessions, so derived tokens (such as upload tokens) issued to an OIDC
// caller live and die with that SSO session.
const ssoSessionPrefix = "oidc:"

// pasetoBridge lets every PASETO-protected route also accept this provider's access
// tokens. PASETO tokens start with "v2."; anything else is checked as an OIDC access
// token and turned into "auth" claims whose session is the caller's SSO session.
type pasetoBridge struct {
	auth.PasetoService
	srv *Server
}

// WrapPaseto returns inner extended to accept OIDC access tokens, and installs store
// (wrapped so SSO sessions resolve too) as its session store.
func (s *Server) WrapPaseto(inner auth.PasetoService, store auth.SessionStore) auth.PasetoService {
	b := &pasetoBridge{PasetoService: inner, srv: s}
	b.SetSessionStore(store)
	return b
}

func (b *pasetoBridge) SetSessionStore(store auth.SessionStore) {
	if store == nil {
		b.PasetoService.SetSessionStore(nil)
		return
	}
	b.PasetoService.SetSessionStore(&bridgeStore{SessionStore: store, srv: b.srv})
}

func (b *pasetoBridge) VerifySession(ctx context.Context, raw string, purposes ...string) (*model.UserClaims, error) {
	if strings.HasPrefix(raw, "v2.") {
		return b.PasetoService.VerifySession(ctx, raw, purposes...)
	}
	if len(purposes) > 0 && !slices.Contains(purposes, auth.PurposeAuth) {
		return nil, auth.ErrWrongPurpose
	}
	info, err := b.srv.VerifyAccessToken(ctx, raw)
	if err != nil {
		if errors.Is(err, ErrInvalidAccessToken) {
			return nil, auth.ErrInvalidToken
		}
		return nil, auth.ErrSessionUnavailable
	}
	user, err := b.srv.storage.users.GetByID(ctx, info.UserID)
	if err != nil {
		return nil, auth.ErrSessionUnavailable
	}
	claims := &model.UserClaims{
		ID:        user.ID.String(),
		Subject:   user.ID.String(),
		Email:     user.Email,
		Username:  user.Username,
		FullName:  user.FullName,
		Provider:  user.Provider,
		Purpose:   auth.PurposeAuth,
		IssuedAt:  time.Now().UTC(),
		ExpiresAt: info.ExpiresAt,
		Issuer:    b.srv.issuer,
	}
	if user.AvatarURL != nil {
		claims.AvatarURL = *user.AvatarURL
	}
	if info.SessionID != nil {
		claims.TokenID = ssoSessionPrefix + info.SessionID.String()
	}
	return claims, nil
}

// bridgeStore resolves "oidc:" session ids against the provider's SSO sessions.
type bridgeStore struct {
	auth.SessionStore
	srv *Server
}

func (s *bridgeStore) GetSessionState(ctx context.Context, sessionID string) (*model.SessionState, error) {
	rest, ok := strings.CutPrefix(sessionID, ssoSessionPrefix)
	if !ok {
		return s.SessionStore.GetSessionState(ctx, sessionID)
	}
	id, err := uuid.Parse(rest)
	if err != nil {
		return nil, auth.ErrSessionNotFound
	}
	state := &model.SessionState{}
	var revokedAt *time.Time
	err = s.srv.storage.db.Pool.QueryRow(ctx, `
		SELECT os.user_id, os.expires_at, os.revoked_at, u.is_active
		FROM oidc_sessions os JOIN users u ON u.id = os.user_id
		WHERE os.id = $1`, id).Scan(&state.UserID, &state.ExpiresAt, &revokedAt, &state.UserActive)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, auth.ErrSessionNotFound
	}
	if err != nil {
		return nil, err
	}
	state.Revoked = revokedAt != nil
	return state, nil
}

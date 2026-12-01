package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/irvanmalik48/realm-api/internal/model"
	"github.com/o1egl/paseto"
)

var (
	ErrInvalidToken   = errors.New("invalid or malformed PASETO token")
	ErrExpiredToken   = errors.New("PASETO token has expired")
	ErrWrongPurpose   = errors.New("token is not valid for this operation")
	ErrSessionRevoked = errors.New("session has been revoked or the account is inactive")
)

// Token purposes. Every token carries exactly one purpose and is only accepted where that purpose is expected.
const (
	PurposeAuth          = "auth"
	Purpose2FAChallenge  = "2fa_challenge"
	PurposeOAuthLink     = "oauth_link"
	PurposeOAuthExchange = "oauth_exchange"
	PurposeUpload        = "upload"

	tokenIssuer   = "realm-api"
	tokenAudience = "realm-frontend"
	clockSkew     = 30 * time.Second
)

type PasetoService interface {
	GenerateToken(user *model.User, duration time.Duration) (string, error)
	// IssueSessionToken creates an "auth" token whose jti is the server-side session ID.
	IssueSessionToken(user *model.User, duration time.Duration) (token string, sessionID string, expiresAt time.Time, err error)
	Generate2FATempToken(user *model.User, duration time.Duration) (string, error)
	// GenerateDerivedToken creates a short-lived token for a specific purpose, optionally bound to a parent session and a nonce.
	GenerateDerivedToken(user *model.User, purpose, sessionID, nonce string, duration time.Duration) (string, error)
	// VerifyToken checks signature, expiry, issuer and audience only. It does not check purpose or session state.
	VerifyToken(tokenString string) (*model.UserClaims, error)
	// VerifySession verifies the token, requires one of the allowed purposes (default: auth) and checks server-side session state.
	VerifySession(ctx context.Context, tokenString string, purposes ...string) (*model.UserClaims, error)
	// CheckSession validates the server-side session state of already-verified claims.
	CheckSession(ctx context.Context, claims *model.UserClaims) error
	SetSessionStore(store SessionStore)
	// ForgetSession drops cached state for one session so the next check hits the store.
	ForgetSession(sessionID string)
	// ForgetAllSessions drops every cached session state.
	ForgetAllSessions()
}

type pasetoService struct {
	paseto       *paseto.V2
	sessions     *SessionValidator
	symmetricKey []byte
}

// DecodeSymmetricKey parses a PASETO key. The canonical format is 64 hex characters (32 bytes).
// strict rejects any other format; non-strict mode keeps the legacy fallbacks for local development.
func DecodeSymmetricKey(symmetricKeyHex string, strict bool) ([]byte, error) {
	key, err := hex.DecodeString(symmetricKeyHex)
	if err == nil && len(key) == 32 {
		return key, nil
	}
	if strict {
		return nil, errors.New("PASETO_SYMMETRIC_KEY must be exactly 64 hex characters (32 bytes)")
	}
	if len(symmetricKeyHex) == 32 {
		return []byte(symmetricKeyHex), nil
	}
	h := sha256.Sum256([]byte(symmetricKeyHex))
	return h[:], nil
}

func NewPasetoService(symmetricKeyHex string) (PasetoService, error) {
	var key []byte

	if symmetricKeyHex != "" {
		decoded, err := DecodeSymmetricKey(symmetricKeyHex, false)
		if err != nil {
			return nil, err
		}
		key = decoded
	} else {
		// Generate random 32-byte key for local development
		key = make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			return nil, fmt.Errorf("failed to generate random paseto key: %w", err)
		}
	}

	return &pasetoService{
		paseto:       paseto.NewV2(),
		symmetricKey: key,
		sessions:     NewSessionValidator(nil, 0),
	}, nil
}

func (s *pasetoService) SetSessionStore(store SessionStore) {
	s.sessions.SetStore(store)
}

func (s *pasetoService) ForgetSession(sessionID string) {
	s.sessions.Forget(sessionID)
}

func (s *pasetoService) ForgetAllSessions() {
	s.sessions.ForgetAll()
}

func (s *pasetoService) baseClaims(user *model.User, purpose string, duration time.Duration) model.UserClaims {
	now := time.Now().UTC()
	avatar := ""
	if user.AvatarURL != nil {
		avatar = *user.AvatarURL
	}
	return model.UserClaims{
		ID:        user.ID.String(),
		Email:     user.Email,
		Username:  user.Username,
		FullName:  user.FullName,
		AvatarURL: avatar,
		Provider:  user.Provider,
		Purpose:   purpose,
		Issuer:    tokenIssuer,
		Subject:   user.ID.String(),
		Audience:  tokenAudience,
		IssuedAt:  now,
		ExpiresAt: now.Add(duration),
		TokenID:   uuid.NewString(),
	}
}

func (s *pasetoService) encrypt(claims *model.UserClaims) (string, error) {
	token, err := s.paseto.Encrypt(s.symmetricKey, claims, nil)
	if err != nil {
		return "", fmt.Errorf("failed to encrypt paseto token: %w", err)
	}
	return token, nil
}

func (s *pasetoService) GenerateToken(user *model.User, duration time.Duration) (string, error) {
	token, _, _, err := s.IssueSessionToken(user, duration)
	return token, err
}

func (s *pasetoService) IssueSessionToken(user *model.User, duration time.Duration) (string, string, time.Time, error) {
	claims := s.baseClaims(user, PurposeAuth, duration)
	token, err := s.encrypt(&claims)
	if err != nil {
		return "", "", time.Time{}, err
	}
	return token, claims.TokenID, claims.ExpiresAt, nil
}

func (s *pasetoService) Generate2FATempToken(user *model.User, duration time.Duration) (string, error) {
	return s.GenerateDerivedToken(user, Purpose2FAChallenge, "", "", duration)
}

func (s *pasetoService) GenerateDerivedToken(user *model.User, purpose, sessionID, nonce string, duration time.Duration) (string, error) {
	if purpose == "" || purpose == PurposeAuth {
		return "", errors.New("derived tokens require a non-auth purpose")
	}
	claims := s.baseClaims(user, purpose, duration)
	claims.SessionID = sessionID
	claims.Nonce = nonce
	return s.encrypt(&claims)
}

func (s *pasetoService) VerifyToken(tokenString string) (*model.UserClaims, error) {
	var claims model.UserClaims
	var footer string

	if err := s.paseto.Decrypt(tokenString, s.symmetricKey, &claims, &footer); err != nil {
		return nil, ErrInvalidToken
	}

	now := time.Now().UTC()
	if now.After(claims.ExpiresAt) {
		return nil, ErrExpiredToken
	}
	if claims.Issuer != tokenIssuer || claims.Audience != tokenAudience {
		return nil, ErrInvalidToken
	}
	if claims.IssuedAt.After(now.Add(clockSkew)) {
		return nil, ErrInvalidToken
	}
	if _, err := uuid.Parse(claims.ID); err != nil || claims.Subject != claims.ID {
		return nil, ErrInvalidToken
	}

	return &claims, nil
}

func (s *pasetoService) VerifySession(ctx context.Context, tokenString string, purposes ...string) (*model.UserClaims, error) {
	claims, err := s.VerifyToken(tokenString)
	if err != nil {
		return nil, err
	}

	if len(purposes) == 0 {
		purposes = []string{PurposeAuth}
	}
	allowed := false
	for _, p := range purposes {
		if claims.Purpose == p {
			allowed = true
			break
		}
	}
	if !allowed {
		return nil, ErrWrongPurpose
	}

	if err := s.CheckSession(ctx, claims); err != nil {
		return nil, err
	}
	return claims, nil
}

func (s *pasetoService) CheckSession(ctx context.Context, claims *model.UserClaims) error {
	return s.sessions.Validate(ctx, claims)
}

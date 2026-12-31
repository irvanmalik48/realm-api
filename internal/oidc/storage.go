package oidc

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/google/uuid"
	"github.com/irvanmalik48/realm-api/internal/database"
	"github.com/irvanmalik48/realm-api/internal/model"
	"github.com/irvanmalik48/realm-api/internal/repository"
	"github.com/jackc/pgx/v5"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"
)

var (
	errNotFound        = errors.New("not found")
	errRefreshReused   = errors.New("refresh token reuse detected; the token family was revoked")
	errGrantNotAllowed = errors.New("the grant is no longer valid")
)

// Storage implements op.Storage on Postgres.
type Storage struct {
	db       *database.DB
	keys     *keyStore
	users    repository.UserRepository
	loginURL func(string) string
	hmacKey  [32]byte
}

var _ op.Storage = (*Storage)(nil)

func newStorage(db *database.DB, users repository.UserRepository, keys *keyStore, s *secrets, loginURL func(string) string) *Storage {
	return &Storage{db: db, users: users, keys: keys, hmacKey: s.hmac, loginURL: loginURL}
}

// hash returns a keyed hash of a high-entropy secret (codes, tokens, tickets, cookies),
// so a database leak alone does not yield usable values.
func (s *Storage) hash(value string) string {
	m := hmac.New(sha256.New, s.hmacKey[:])
	m.Write([]byte(value))
	return hex.EncodeToString(m.Sum(nil))
}

func randomToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// HashClientSecret is how client secrets are stored.
func HashClientSecret(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:])
}

// ---- Clients ----

func (s *Storage) loadClient(ctx context.Context, clientID string) (*Client, string, error) {
	c := &Client{loginURL: s.loginURL}
	var secretHash string
	err := s.db.Pool.QueryRow(ctx, `
		SELECT id, name, secret_hash, redirect_uris, post_logout_redirect_uris, allowed_scopes,
		       first_party, allow_refresh, require_mfa, dev_mode
		FROM oidc_clients WHERE id = $1 AND disabled_at IS NULL`, clientID,
	).Scan(&c.id, &c.name, &secretHash, &c.redirectURIs, &c.postLogoutURIs, &c.allowedScopes,
		&c.firstParty, &c.allowRefresh, &c.requireMFA, &c.devMode)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, "", fmt.Errorf("client %q: %w", clientID, errNotFound)
	}
	if err != nil {
		return nil, "", oidc.ErrServerError().WithParent(err)
	}
	return c, secretHash, nil
}

func (s *Storage) GetClientByClientID(ctx context.Context, clientID string) (op.Client, error) {
	c, _, err := s.loadClient(ctx, clientID)
	if err != nil {
		return nil, err
	}
	return c, nil
}

func (s *Storage) AuthorizeClientIDSecret(ctx context.Context, clientID, clientSecret string) error {
	_, secretHash, err := s.loadClient(ctx, clientID)
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare([]byte(HashClientSecret(clientSecret)), []byte(secretHash)) != 1 {
		return errors.New("invalid client secret")
	}
	return nil
}

// ---- Authorization requests ----

const authRequestColumns = `id, client_id, redirect_uri, scopes, state, nonce, response_type, response_mode,
	code_challenge, code_challenge_method, prompt, max_age, login_hint, acr_values,
	user_id, session_id, auth_time, amr, acr, pending_user_id, pending_amr, done`

func scanAuthRequest(row pgx.Row) (*AuthRequest, error) {
	a := &AuthRequest{}
	var authTime *time.Time
	err := row.Scan(&a.ID, &a.ClientID, &a.RedirectURI, &a.Scopes, &a.State, &a.Nonce, &a.ResponseType, &a.ResponseMode,
		&a.CodeChallenge, &a.CodeChallengeMethod, &a.Prompt, &a.MaxAge, &a.LoginHint, &a.ACRValues,
		&a.UserID, &a.SessionID, &authTime, &a.AMR, &a.ACR, &a.PendingUserID, &a.PendingAMR, &a.IsDone)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, errNotFound
	}
	if err != nil {
		return nil, err
	}
	if authTime != nil {
		a.AuthTime = *authTime
	}
	return a, nil
}

func (s *Storage) CreateAuthRequest(ctx context.Context, req *oidc.AuthRequest, _ string) (op.AuthRequest, error) {
	if req.ResponseType != oidc.ResponseTypeCode {
		return nil, oidc.ErrInvalidRequest().WithDescription("only the authorization code flow is supported")
	}
	if req.CodeChallenge == "" || req.CodeChallengeMethod != oidc.CodeChallengeMethodS256 {
		return nil, oidc.ErrInvalidRequest().WithDescription("PKCE with code_challenge_method=S256 is required")
	}
	var maxAge *int
	if req.MaxAge != nil {
		v := int(min(*req.MaxAge, uint(1<<31-1)))
		maxAge = &v
	}
	row := s.db.Pool.QueryRow(ctx, `
		INSERT INTO oidc_auth_requests (client_id, redirect_uri, scopes, state, nonce, response_type, response_mode,
			code_challenge, code_challenge_method, prompt, max_age, login_hint, acr_values, expires_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
		RETURNING `+authRequestColumns,
		req.ClientID, req.RedirectURI, nonNil(req.Scopes), req.State, req.Nonce, string(req.ResponseType), string(req.ResponseMode),
		req.CodeChallenge, string(req.CodeChallengeMethod), nonNil(req.Prompt), maxAge, req.LoginHint, nonNil(req.ACRValues),
		time.Now().Add(authRequestTTL))
	a, err := scanAuthRequest(row)
	if err != nil {
		return nil, oidc.ErrServerError().WithParent(err)
	}
	return a, nil
}

func (s *Storage) authRequestByID(ctx context.Context, id string) (*AuthRequest, error) {
	uid, err := uuid.Parse(id)
	if err != nil {
		return nil, errNotFound
	}
	return scanAuthRequest(s.db.Pool.QueryRow(ctx,
		`SELECT `+authRequestColumns+` FROM oidc_auth_requests WHERE id = $1 AND expires_at > NOW()`, uid))
}

func (s *Storage) AuthRequestByID(ctx context.Context, id string) (op.AuthRequest, error) {
	return s.authRequestByID(ctx, id)
}

// AuthRequestByCode consumes the code: the row is deleted in the same statement, so two
// concurrent exchanges of one code cannot both succeed.
func (s *Storage) AuthRequestByCode(ctx context.Context, code string) (op.AuthRequest, error) {
	return scanAuthRequest(s.db.Pool.QueryRow(ctx,
		`DELETE FROM oidc_auth_requests WHERE code_hash = $1 AND done AND expires_at > NOW() RETURNING `+authRequestColumns,
		s.hash(code)))
}

func (s *Storage) SaveAuthCode(ctx context.Context, id, code string) error {
	uid, err := uuid.Parse(id)
	if err != nil {
		return errNotFound
	}
	tag, err := s.db.Pool.Exec(ctx,
		`UPDATE oidc_auth_requests SET code_hash = $2, expires_at = LEAST(expires_at, NOW() + INTERVAL '1 minute')
		 WHERE id = $1 AND done AND code_hash IS NULL`, uid, s.hash(code))
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return errNotFound
	}
	return nil
}

func (s *Storage) DeleteAuthRequest(ctx context.Context, id string) error {
	uid, err := uuid.Parse(id)
	if err != nil {
		return nil
	}
	_, err = s.db.Pool.Exec(ctx, `DELETE FROM oidc_auth_requests WHERE id = $1`, uid)
	return err
}

// ---- Tokens ----

type grant struct {
	authTime  time.Time
	clientID  string
	sessionID *uuid.UUID
	familyID  *uuid.UUID
	scopes    []string
	audience  []string
	amr       []string
	userID    uuid.UUID
}

func grantFrom(request op.TokenRequest) (*grant, error) {
	switch r := request.(type) {
	case *AuthRequest:
		if r.UserID == nil {
			return nil, errGrantNotAllowed
		}
		return &grant{clientID: r.ClientID, userID: *r.UserID, sessionID: r.SessionID, scopes: r.Scopes,
			audience: r.GetAudience(), amr: r.AMR, authTime: r.AuthTime}, nil
	case *RefreshTokenRequest:
		family := r.FamilyID
		return &grant{clientID: r.ClientID, userID: r.UserID, sessionID: r.SessionID, scopes: r.Scopes,
			audience: r.Audience, amr: r.AMR, authTime: r.AuthTime, familyID: &family}, nil
	default:
		return nil, fmt.Errorf("unsupported token request %T", request)
	}
}

// checkGrantLive refuses tokens for deactivated users or ended SSO sessions.
func (s *Storage) checkGrantLive(ctx context.Context, q pgxQuerier, g *grant) error {
	var ok bool
	err := q.QueryRow(ctx, `
		SELECT u.is_active AND ($2::uuid IS NULL OR EXISTS (
			SELECT 1 FROM oidc_sessions os WHERE os.id = $2 AND os.revoked_at IS NULL AND os.expires_at > NOW()))
		FROM users u WHERE u.id = $1`, g.userID, g.sessionID).Scan(&ok)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && !ok) {
		return errGrantNotAllowed
	}
	return err
}

type pgxQuerier interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

func (s *Storage) insertAccessToken(ctx context.Context, q pgxQuerier, g *grant) (string, time.Time, error) {
	exp := time.Now().Add(accessTokenLifetime)
	var id uuid.UUID
	err := q.QueryRow(ctx, `
		INSERT INTO oidc_access_tokens (client_id, user_id, session_id, refresh_family_id, scopes, audience, expires_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING id`,
		g.clientID, g.userID, g.sessionID, g.familyID, nonNil(g.scopes), nonNil(g.audience), exp).Scan(&id)
	if err != nil {
		return "", time.Time{}, err
	}
	return id.String(), exp, nil
}

func (s *Storage) CreateAccessToken(ctx context.Context, request op.TokenRequest) (string, time.Time, error) {
	g, err := grantFrom(request)
	if err != nil {
		return "", time.Time{}, err
	}
	if err := s.checkGrantLive(ctx, s.db.Pool, g); err != nil {
		return "", time.Time{}, err
	}
	return s.insertAccessToken(ctx, s.db.Pool, g)
}

// CreateAccessAndRefreshTokens issues a refresh token, rotating currentRefreshToken when
// set. Rotation claims the old token with a conditional UPDATE, so a token can be used
// once; a second use is treated as theft and revokes the whole family.
func (s *Storage) CreateAccessAndRefreshTokens(ctx context.Context, request op.TokenRequest, currentRefreshToken string) (string, string, time.Time, error) {
	g, err := grantFrom(request)
	if err != nil {
		return "", "", time.Time{}, err
	}

	tx, err := s.db.Pool.Begin(ctx)
	if err != nil {
		return "", "", time.Time{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if currentRefreshToken != "" {
		var familyID uuid.UUID
		err := tx.QueryRow(ctx, `
			UPDATE oidc_refresh_tokens SET used_at = NOW()
			WHERE token_hash = $1 AND client_id = $2 AND used_at IS NULL AND revoked_at IS NULL AND expires_at > NOW()
			RETURNING family_id`, s.hash(currentRefreshToken), g.clientID).Scan(&familyID)
		if errors.Is(err, pgx.ErrNoRows) {
			// Already rotated: a concurrent refresh moments ago continues the family,
			// anything later is treated as theft.
			err = tx.QueryRow(ctx, `
				SELECT family_id FROM oidc_refresh_tokens
				WHERE token_hash = $1 AND client_id = $2 AND revoked_at IS NULL AND expires_at > NOW()
				  AND used_at > NOW() - make_interval(secs => $3)`,
				s.hash(currentRefreshToken), g.clientID, refreshReuseGrace.Seconds()).Scan(&familyID)
			if errors.Is(err, pgx.ErrNoRows) {
				_ = tx.Rollback(ctx)
				s.revokeFamilyOf(ctx, currentRefreshToken)
				return "", "", time.Time{}, oidc.ErrInvalidGrant().WithParent(errRefreshReused)
			}
		}
		if err != nil {
			return "", "", time.Time{}, err
		}
		g.familyID = &familyID
	} else {
		family := uuid.New()
		g.familyID = &family
	}

	if err := s.checkGrantLive(ctx, tx, g); err != nil {
		return "", "", time.Time{}, oidc.ErrInvalidGrant().WithParent(err)
	}

	refreshToken, err := randomToken()
	if err != nil {
		return "", "", time.Time{}, err
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO oidc_refresh_tokens (token_hash, family_id, client_id, user_id, session_id, scopes, audience, amr, auth_time, expires_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
		s.hash(refreshToken), *g.familyID, g.clientID, g.userID, g.sessionID, nonNil(g.scopes), nonNil(g.audience),
		nonNil(g.amr), g.authTime, time.Now().Add(refreshTokenTTL)); err != nil {
		return "", "", time.Time{}, err
	}
	accessID, exp, err := s.insertAccessToken(ctx, tx, g)
	if err != nil {
		return "", "", time.Time{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return "", "", time.Time{}, err
	}
	return accessID, refreshToken, exp, nil
}

// revokeFamilyOf revokes every refresh and access token descended from the same login.
func (s *Storage) revokeFamilyOf(ctx context.Context, refreshToken string) {
	_, _ = s.db.Pool.Exec(ctx, `
		WITH fam AS (SELECT family_id FROM oidc_refresh_tokens WHERE token_hash = $1),
		     r AS (UPDATE oidc_refresh_tokens SET revoked_at = NOW()
		           WHERE family_id IN (SELECT family_id FROM fam) AND revoked_at IS NULL)
		UPDATE oidc_access_tokens SET revoked_at = NOW()
		WHERE refresh_family_id IN (SELECT family_id FROM fam) AND revoked_at IS NULL`, s.hash(refreshToken))
}

func (s *Storage) TokenRequestByRefreshToken(ctx context.Context, refreshToken string) (op.RefreshTokenRequest, error) {
	r := &RefreshTokenRequest{}
	var usedAt, revokedAt *time.Time
	var expiresAt time.Time
	err := s.db.Pool.QueryRow(ctx, `
		SELECT id, family_id, client_id, user_id, session_id, scopes, audience, amr, auth_time, expires_at, used_at, revoked_at
		FROM oidc_refresh_tokens WHERE token_hash = $1`, s.hash(refreshToken),
	).Scan(&r.ID, &r.FamilyID, &r.ClientID, &r.UserID, &r.SessionID, &r.Scopes, &r.Audience, &r.AMR, &r.AuthTime,
		&expiresAt, &usedAt, &revokedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, op.ErrInvalidRefreshToken
	}
	if err != nil {
		return nil, err
	}
	if usedAt != nil && time.Since(*usedAt) > refreshReuseGrace {
		s.revokeFamilyOf(ctx, refreshToken)
		return nil, errRefreshReused
	}
	if revokedAt != nil || time.Now().After(expiresAt) {
		return nil, op.ErrInvalidRefreshToken
	}
	return r, nil
}

func (s *Storage) GetRefreshTokenInfo(ctx context.Context, clientID, token string) (string, string, error) {
	var userID, id uuid.UUID
	err := s.db.Pool.QueryRow(ctx,
		`SELECT user_id, id FROM oidc_refresh_tokens WHERE token_hash = $1 AND client_id = $2`,
		s.hash(token), clientID).Scan(&userID, &id)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", "", op.ErrInvalidRefreshToken
	}
	if err != nil {
		return "", "", err
	}
	return userID.String(), id.String(), nil
}

func (s *Storage) RevokeToken(ctx context.Context, tokenOrTokenID, userID, clientID string) *oidc.Error {
	if userID != "" {
		id, err := uuid.Parse(tokenOrTokenID)
		if err != nil {
			return nil
		}
		if _, err := s.db.Pool.Exec(ctx,
			`UPDATE oidc_access_tokens SET revoked_at = NOW() WHERE id = $1 AND client_id = $2 AND revoked_at IS NULL`,
			id, clientID); err != nil {
			return oidc.ErrServerError().WithParent(err)
		}
		return nil
	}
	var owner string
	err := s.db.Pool.QueryRow(ctx, `SELECT client_id FROM oidc_refresh_tokens WHERE token_hash = $1`, s.hash(tokenOrTokenID)).Scan(&owner)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil // RFC 7009: unknown tokens are not an error
	}
	if err != nil {
		return oidc.ErrServerError().WithParent(err)
	}
	if owner != clientID {
		return oidc.ErrInvalidClient().WithDescription("token was not issued to this client")
	}
	s.revokeFamilyOf(ctx, tokenOrTokenID)
	return nil
}

// TerminateSession ends the SSO sessions in which clientID signed userID in, and every
// token issued under them, for every client.
func (s *Storage) TerminateSession(ctx context.Context, userID, clientID string) error {
	uid, err := uuid.Parse(userID)
	if err != nil {
		return nil
	}
	_, err = s.db.Pool.Exec(ctx, `
		WITH sess AS (
			SELECT session_id FROM oidc_refresh_tokens WHERE user_id = $1 AND client_id = $2 AND session_id IS NOT NULL
			UNION SELECT session_id FROM oidc_access_tokens WHERE user_id = $1 AND client_id = $2 AND session_id IS NOT NULL
		),
		s AS (UPDATE oidc_sessions SET revoked_at = NOW() WHERE id IN (SELECT session_id FROM sess) AND revoked_at IS NULL),
		r AS (UPDATE oidc_refresh_tokens SET revoked_at = NOW()
		      WHERE (session_id IN (SELECT session_id FROM sess) OR (user_id = $1 AND client_id = $2)) AND revoked_at IS NULL)
		UPDATE oidc_access_tokens SET revoked_at = NOW()
		WHERE (session_id IN (SELECT session_id FROM sess) OR (user_id = $1 AND client_id = $2)) AND revoked_at IS NULL`,
		uid, clientID)
	return err
}

// ---- Keys ----

func (s *Storage) SigningKey(ctx context.Context) (op.SigningKey, error) {
	return s.keys.SigningKey(ctx)
}

func (s *Storage) SignatureAlgorithms(context.Context) ([]jose.SignatureAlgorithm, error) {
	return []jose.SignatureAlgorithm{jose.EdDSA}, nil
}

func (s *Storage) KeySet(ctx context.Context) ([]op.Key, error) {
	return s.keys.KeySet(ctx)
}

// ---- Userinfo and introspection ----

type accessToken struct {
	expiresAt  time.Time
	createdAt  time.Time
	sessionID  *uuid.UUID
	clientID   string
	scopes     []string
	audience   []string
	userID     uuid.UUID
	firstParty bool
}

// liveAccessToken loads an access token that is unexpired, unrevoked, belongs to an
// active user and, when tied to an SSO session, whose session is still open.
func (s *Storage) liveAccessToken(ctx context.Context, tokenID, subject string) (*accessToken, error) {
	id, err := uuid.Parse(tokenID)
	if err != nil {
		return nil, errNotFound
	}
	t := &accessToken{}
	err = s.db.Pool.QueryRow(ctx, `
		SELECT t.client_id, t.user_id, t.session_id, t.scopes, t.audience, t.created_at, t.expires_at, c.first_party
		FROM oidc_access_tokens t
		JOIN oidc_clients c ON c.id = t.client_id
		JOIN users u ON u.id = t.user_id AND u.is_active
		LEFT JOIN oidc_sessions os ON os.id = t.session_id
		WHERE t.id = $1 AND t.revoked_at IS NULL AND t.expires_at > NOW()
		  AND (t.session_id IS NULL OR (os.revoked_at IS NULL AND os.expires_at > NOW()))`, id,
	).Scan(&t.clientID, &t.userID, &t.sessionID, &t.scopes, &t.audience, &t.createdAt, &t.expiresAt, &t.firstParty)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, errNotFound
	}
	if err != nil {
		return nil, err
	}
	if t.userID.String() != subject {
		return nil, errNotFound
	}
	return t, nil
}

func (s *Storage) fillUserinfo(ctx context.Context, info *oidc.UserInfo, userID uuid.UUID, scopes []string) error {
	user, err := s.users.GetByID(ctx, userID)
	if err != nil {
		return err
	}
	info.Subject = user.ID.String()
	if slices.Contains(scopes, oidc.ScopeProfile) {
		info.Name = user.FullName
		info.PreferredUsername = user.Username
		if user.AvatarURL != nil {
			info.Picture = *user.AvatarURL
		}
		info.UpdatedAt = oidc.FromTime(user.UpdatedAt)
	}
	if slices.Contains(scopes, oidc.ScopeEmail) {
		info.Email = user.Email
		info.EmailVerified = oidc.Bool(s.emailVerified(ctx, user))
	}
	return nil
}

// emailVerified is true only when a linked OAuth identity proves the address; local
// registration never verifies email.
func (s *Storage) emailVerified(ctx context.Context, user *model.User) bool {
	accounts, err := s.users.GetOAuthAccounts(ctx, user.ID)
	if err != nil {
		return false
	}
	for _, a := range accounts {
		if a.Email != nil && strings.EqualFold(*a.Email, user.Email) {
			return true
		}
	}
	return false
}

func (s *Storage) SetUserinfoFromScopes(context.Context, *oidc.UserInfo, string, string, []string) error {
	return nil
}

func (s *Storage) SetUserinfoFromRequest(ctx context.Context, info *oidc.UserInfo, request op.IDTokenRequest, scopes []string) error {
	uid, err := uuid.Parse(request.GetSubject())
	if err != nil {
		return err
	}
	return s.fillUserinfo(ctx, info, uid, scopes)
}

func (s *Storage) SetUserinfoFromToken(ctx context.Context, info *oidc.UserInfo, tokenID, subject, _ string) error {
	t, err := s.liveAccessToken(ctx, tokenID, subject)
	if err != nil {
		return err
	}
	return s.fillUserinfo(ctx, info, t.userID, t.scopes)
}

func (s *Storage) SetIntrospectionFromToken(ctx context.Context, resp *oidc.IntrospectionResponse, tokenID, subject, clientID string) error {
	t, err := s.liveAccessToken(ctx, tokenID, subject)
	if err != nil {
		return err
	}
	if t.clientID != clientID && !slices.Contains(t.audience, clientID) {
		return errors.New("token was not issued to this client")
	}
	info := &oidc.UserInfo{}
	if err := s.fillUserinfo(ctx, info, t.userID, t.scopes); err != nil {
		return err
	}
	resp.SetUserInfo(info)
	resp.Scope = t.scopes
	resp.ClientID = t.clientID
	resp.Audience = t.audience
	resp.Expiration = oidc.FromTime(t.expiresAt)
	resp.IssuedAt = oidc.FromTime(t.createdAt)
	resp.TokenType = oidc.BearerToken
	resp.Active = true
	return nil
}

func (s *Storage) GetPrivateClaimsFromScopes(context.Context, string, string, []string) (map[string]any, error) {
	return nil, nil
}

func (s *Storage) GetKeyByIDAndClientID(context.Context, string, string) (*jose.JSONWebKey, error) {
	return nil, errors.New("JWT profile client authentication is not supported")
}

func (s *Storage) ValidateJWTProfileScopes(context.Context, string, []string) ([]string, error) {
	return nil, errors.New("JWT profile grant is not supported")
}

func (s *Storage) Health(ctx context.Context) error {
	return s.db.Ping(ctx)
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

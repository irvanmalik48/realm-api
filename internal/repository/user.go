package repository

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/irvanmalik48/realm-api/internal/auth"
	"github.com/irvanmalik48/realm-api/internal/database"
	"github.com/irvanmalik48/realm-api/internal/model"
	"github.com/jackc/pgx/v5"
)

var uuidPattern = regexp.MustCompile(`(?i)[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}`)

var (
	ErrUserNotFound         = errors.New("user not found")
	ErrSuperadminAccount    = errors.New("superadmin accounts cannot be deleted")
	ErrUserAlreadyExists    = errors.New("user with this email or username already exists")
	ErrOAuthAccountLinked   = errors.New("this social account is already linked to another user")
	ErrCannotUnlinkLastAuth = errors.New("cannot disconnect the only login method; set a password first")
	ErrSessionNotFound      = auth.ErrSessionNotFound
)

type UserRepository interface {
	Create(ctx context.Context, user *model.User) error
	GetByID(ctx context.Context, id uuid.UUID) (*model.User, error)
	GetByEmail(ctx context.Context, email string) (*model.User, error)
	GetByUsername(ctx context.Context, username string) (*model.User, error)
	GetByIdentifier(ctx context.Context, identifier string) (*model.User, error)
	GetByProvider(ctx context.Context, provider, providerID string) (*model.User, error)
	Update(ctx context.Context, user *model.User) error
	UpdatePassword(ctx context.Context, userID uuid.UUID, passwordHash string) error
	GetOAuthAccounts(ctx context.Context, userID uuid.UUID) ([]model.OAuthAccount, error)
	LinkOAuthAccount(ctx context.Context, account *model.OAuthAccount) error
	UnlinkOAuthAccount(ctx context.Context, userID uuid.UUID, provider string) error
	GetByOAuthAccount(ctx context.Context, provider, providerID string) (*model.User, error)
	Update2FASecret(ctx context.Context, userID uuid.UUID, secret string) error
	Enable2FA(ctx context.Context, userID uuid.UUID, secret string, recoveryCodes []string) error
	Disable2FA(ctx context.Context, userID uuid.UUID) error
	ConsumeRecoveryCode(ctx context.Context, userID uuid.UUID, code string) (bool, error)
	ListUsers(ctx context.Context, search, provider string, limit, offset int) ([]model.UserDTO, int, error)
	UpdateUser(ctx context.Context, id uuid.UUID, input model.UpdateUserInput) (*model.User, error)
	DeleteUser(ctx context.Context, id uuid.UUID) error
	// DeleteAccount removes a user at their own request, with everything they own. It returns
	// the stored file of their profile picture when nobody else uses it.
	DeleteAccount(ctx context.Context, id uuid.UUID) (avatarFile *uuid.UUID, err error)

	// Server-side login sessions (also satisfies auth.SessionStore)
	CreateSession(ctx context.Context, sessionID string, userID uuid.UUID, expiresAt time.Time) error
	GetSessionState(ctx context.Context, sessionID string) (*model.SessionState, error)
	GetUserActive(ctx context.Context, userID uuid.UUID) (bool, error)
	SessionStartedAt(ctx context.Context, sessionID string, userID uuid.UUID) (time.Time, error)
	RevokeSession(ctx context.Context, sessionID string, userID uuid.UUID) error
	RevokeUserSessions(ctx context.Context, userID uuid.UUID, exceptSessionID string) error
}

// HashRecoveryCode normalizes and hashes a 2FA recovery code for storage and comparison.
func HashRecoveryCode(code string) string {
	sum := sha256.Sum256([]byte(strings.ToUpper(strings.TrimSpace(code))))
	return "sha256:" + hex.EncodeToString(sum[:])
}

type userRepository struct {
	db *database.DB
}

func NewUserRepository(db *database.DB) UserRepository {
	return &userRepository{db: db}
}

func (r *userRepository) Create(ctx context.Context, user *model.User) error {
	isActive := user.IsActive
	if !isActive {
		isActive = true
	}
	query := `
		INSERT INTO users (id, email, username, full_name, password_hash, avatar_url, provider, provider_id, is_active, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
	`
	_, err := r.db.Pool.Exec(ctx, query,
		user.ID,
		strings.ToLower(strings.TrimSpace(user.Email)),
		strings.ToLower(strings.TrimSpace(user.Username)),
		user.FullName,
		user.PasswordHash,
		user.AvatarURL,
		user.Provider,
		user.ProviderID,
		isActive,
		user.CreatedAt,
		user.UpdatedAt,
	)
	if err != nil {
		if strings.Contains(err.Error(), "duplicate key") || strings.Contains(err.Error(), "23505") {
			return ErrUserAlreadyExists
		}
		return fmt.Errorf("failed to insert user: %w", err)
	}

	// If provider is OAuth (not local), also record in user_oauth_accounts
	if user.Provider != "" && user.Provider != "local" && user.ProviderID != nil {
		oauthAcct := &model.OAuthAccount{
			ID:         uuid.New(),
			UserID:     user.ID,
			Provider:   user.Provider,
			ProviderID: *user.ProviderID,
			Email:      &user.Email,
			AvatarURL:  user.AvatarURL,
			CreatedAt:  user.CreatedAt,
		}
		_ = r.LinkOAuthAccount(ctx, oauthAcct)
	}

	return nil
}

func (r *userRepository) GetByID(ctx context.Context, id uuid.UUID) (*model.User, error) {
	query := `
		SELECT id, email, username, full_name, password_hash, avatar_url, provider, provider_id, two_factor_enabled, two_factor_secret, COALESCE(two_factor_recovery_codes, '{}'), is_active, created_at, updated_at
		FROM users
		WHERE id = $1
	`
	var u model.User
	err := r.db.Pool.QueryRow(ctx, query, id).Scan(
		&u.ID,
		&u.Email,
		&u.Username,
		&u.FullName,
		&u.PasswordHash,
		&u.AvatarURL,
		&u.Provider,
		&u.ProviderID,
		&u.TwoFactorEnabled,
		&u.TwoFactorSecret,
		&u.TwoFactorRecoveryCodes,
		&u.IsActive,
		&u.CreatedAt,
		&u.UpdatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrUserNotFound
		}
		return nil, fmt.Errorf("failed to query user by id: %w", err)
	}
	return &u, nil
}

func (r *userRepository) GetByEmail(ctx context.Context, email string) (*model.User, error) {
	query := `
		SELECT id, email, username, full_name, password_hash, avatar_url, provider, provider_id, two_factor_enabled, two_factor_secret, COALESCE(two_factor_recovery_codes, '{}'), is_active, created_at, updated_at
		FROM users
		WHERE LOWER(email) = LOWER($1)
	`
	var u model.User
	err := r.db.Pool.QueryRow(ctx, query, strings.TrimSpace(email)).Scan(
		&u.ID,
		&u.Email,
		&u.Username,
		&u.FullName,
		&u.PasswordHash,
		&u.AvatarURL,
		&u.Provider,
		&u.ProviderID,
		&u.TwoFactorEnabled,
		&u.TwoFactorSecret,
		&u.TwoFactorRecoveryCodes,
		&u.IsActive,
		&u.CreatedAt,
		&u.UpdatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrUserNotFound
		}
		return nil, fmt.Errorf("failed to query user by email: %w", err)
	}
	return &u, nil
}

func (r *userRepository) GetByUsername(ctx context.Context, username string) (*model.User, error) {
	query := `
		SELECT id, email, username, full_name, password_hash, avatar_url, provider, provider_id, two_factor_enabled, two_factor_secret, COALESCE(two_factor_recovery_codes, '{}'), is_active, created_at, updated_at
		FROM users
		WHERE LOWER(username) = LOWER($1)
	`
	var u model.User
	err := r.db.Pool.QueryRow(ctx, query, strings.TrimSpace(username)).Scan(
		&u.ID,
		&u.Email,
		&u.Username,
		&u.FullName,
		&u.PasswordHash,
		&u.AvatarURL,
		&u.Provider,
		&u.ProviderID,
		&u.TwoFactorEnabled,
		&u.TwoFactorSecret,
		&u.TwoFactorRecoveryCodes,
		&u.IsActive,
		&u.CreatedAt,
		&u.UpdatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrUserNotFound
		}
		return nil, fmt.Errorf("failed to query user by username: %w", err)
	}
	return &u, nil
}

func (r *userRepository) GetByIdentifier(ctx context.Context, identifier string) (*model.User, error) {
	norm := strings.ToLower(strings.TrimSpace(identifier))
	query := `
		SELECT id, email, username, full_name, password_hash, avatar_url, provider, provider_id, two_factor_enabled, two_factor_secret, COALESCE(two_factor_recovery_codes, '{}'), is_active, created_at, updated_at
		FROM users
		WHERE email = $1 OR username = $1
		LIMIT 1
	`
	var u model.User
	err := r.db.Pool.QueryRow(ctx, query, norm).Scan(
		&u.ID,
		&u.Email,
		&u.Username,
		&u.FullName,
		&u.PasswordHash,
		&u.AvatarURL,
		&u.Provider,
		&u.ProviderID,
		&u.TwoFactorEnabled,
		&u.TwoFactorSecret,
		&u.TwoFactorRecoveryCodes,
		&u.IsActive,
		&u.CreatedAt,
		&u.UpdatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrUserNotFound
		}
		return nil, fmt.Errorf("failed to query user by identifier: %w", err)
	}
	return &u, nil
}

func (r *userRepository) GetByProvider(ctx context.Context, provider, providerID string) (*model.User, error) {
	return r.GetByOAuthAccount(ctx, provider, providerID)
}

func (r *userRepository) GetByOAuthAccount(ctx context.Context, provider, providerID string) (*model.User, error) {
	// First check user_oauth_accounts table
	query := `
		SELECT u.id, u.email, u.username, u.full_name, u.password_hash, u.avatar_url, u.provider, u.provider_id, u.two_factor_enabled, u.two_factor_secret, COALESCE(u.two_factor_recovery_codes, '{}'), u.is_active, u.created_at, u.updated_at
		FROM users u
		JOIN user_oauth_accounts oa ON u.id = oa.user_id
		WHERE oa.provider = $1 AND oa.provider_id = $2
		LIMIT 1
	`
	var u model.User
	err := r.db.Pool.QueryRow(ctx, query, provider, providerID).Scan(
		&u.ID,
		&u.Email,
		&u.Username,
		&u.FullName,
		&u.PasswordHash,
		&u.AvatarURL,
		&u.Provider,
		&u.ProviderID,
		&u.TwoFactorEnabled,
		&u.TwoFactorSecret,
		&u.TwoFactorRecoveryCodes,
		&u.IsActive,
		&u.CreatedAt,
		&u.UpdatedAt,
	)
	if err == nil {
		return &u, nil
	}

	// Fallback to users table direct columns for backwards compatibility
	fallbackQuery := `
		SELECT id, email, username, full_name, password_hash, avatar_url, provider, provider_id, two_factor_enabled, two_factor_secret, COALESCE(two_factor_recovery_codes, '{}'), is_active, created_at, updated_at
		FROM users
		WHERE provider = $1 AND provider_id = $2
		LIMIT 1
	`
	err = r.db.Pool.QueryRow(ctx, fallbackQuery, provider, providerID).Scan(
		&u.ID,
		&u.Email,
		&u.Username,
		&u.FullName,
		&u.PasswordHash,
		&u.AvatarURL,
		&u.Provider,
		&u.ProviderID,
		&u.TwoFactorEnabled,
		&u.TwoFactorSecret,
		&u.TwoFactorRecoveryCodes,
		&u.IsActive,
		&u.CreatedAt,
		&u.UpdatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrUserNotFound
		}
		return nil, fmt.Errorf("failed to query user by oauth account: %w", err)
	}

	return &u, nil
}

func (r *userRepository) Update(ctx context.Context, user *model.User) error {
	query := `
		UPDATE users
		SET email = $1, username = $2, full_name = $3, avatar_url = $4, updated_at = $5
		WHERE id = $6
	`
	_, err := r.db.Pool.Exec(ctx, query,
		user.Email,
		user.Username,
		user.FullName,
		user.AvatarURL,
		user.UpdatedAt,
		user.ID,
	)
	if err != nil {
		return fmt.Errorf("failed to update user: %w", err)
	}
	return nil
}

func (r *userRepository) UpdatePassword(ctx context.Context, userID uuid.UUID, passwordHash string) error {
	query := `
		UPDATE users
		SET password_hash = $1, updated_at = $2
		WHERE id = $3
	`
	res, err := r.db.Pool.Exec(ctx, query, passwordHash, time.Now().UTC(), userID)
	if err != nil {
		return fmt.Errorf("failed to update user password: %w", err)
	}
	if res.RowsAffected() == 0 {
		return ErrUserNotFound
	}
	return nil
}

func (r *userRepository) GetOAuthAccounts(ctx context.Context, userID uuid.UUID) ([]model.OAuthAccount, error) {
	query := `
		SELECT id, user_id, provider, provider_id, email, avatar_url, created_at
		FROM user_oauth_accounts
		WHERE user_id = $1
		ORDER BY created_at ASC
	`
	rows, err := r.db.Pool.Query(ctx, query, userID)
	if err != nil {
		return nil, fmt.Errorf("failed to query oauth accounts: %w", err)
	}
	defer rows.Close()

	var accounts []model.OAuthAccount
	for rows.Next() {
		var a model.OAuthAccount
		if err := rows.Scan(&a.ID, &a.UserID, &a.Provider, &a.ProviderID, &a.Email, &a.AvatarURL, &a.CreatedAt); err != nil {
			return nil, fmt.Errorf("failed to scan oauth account: %w", err)
		}
		accounts = append(accounts, a)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("failed to read oauth accounts: %w", err)
	}

	return accounts, nil
}

func (r *userRepository) LinkOAuthAccount(ctx context.Context, account *model.OAuthAccount) error {
	if account.ID == uuid.Nil {
		account.ID = uuid.New()
	}
	if account.CreatedAt.IsZero() {
		account.CreatedAt = time.Now().UTC()
	}

	// Verify the provider account is not already linked to a different user
	var existingUserID uuid.UUID
	checkQuery := `SELECT user_id FROM user_oauth_accounts WHERE provider = $1 AND provider_id = $2`
	err := r.db.Pool.QueryRow(ctx, checkQuery, account.Provider, account.ProviderID).Scan(&existingUserID)
	if err == nil && existingUserID != account.UserID {
		return ErrOAuthAccountLinked
	}

	query := `
		INSERT INTO user_oauth_accounts (id, user_id, provider, provider_id, email, avatar_url, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
		ON CONFLICT (provider, provider_id) DO UPDATE
		SET email = EXCLUDED.email, avatar_url = COALESCE(EXCLUDED.avatar_url, user_oauth_accounts.avatar_url)
		WHERE user_oauth_accounts.user_id = EXCLUDED.user_id
	`
	_, err = r.db.Pool.Exec(ctx, query,
		account.ID,
		account.UserID,
		account.Provider,
		account.ProviderID,
		account.Email,
		account.AvatarURL,
		account.CreatedAt,
	)
	if err != nil {
		if strings.Contains(err.Error(), "duplicate key") || strings.Contains(err.Error(), "23505") {
			return ErrOAuthAccountLinked
		}
		return fmt.Errorf("failed to link oauth account: %w", err)
	}
	return nil
}

func (r *userRepository) UnlinkOAuthAccount(ctx context.Context, userID uuid.UUID, provider string) error {
	// First check that user still has another login method (password or another OAuth provider)
	user, err := r.GetByID(ctx, userID)
	if err != nil {
		return err
	}

	accounts, err := r.GetOAuthAccounts(ctx, userID)
	if err != nil {
		return err
	}

	hasPassword := user.PasswordHash != nil && *user.PasswordHash != ""
	if !hasPassword && len(accounts) <= 1 {
		return ErrCannotUnlinkLastAuth
	}

	query := `
		DELETE FROM user_oauth_accounts
		WHERE user_id = $1 AND provider = $2
	`
	res, err := r.db.Pool.Exec(ctx, query, userID, provider)
	if err != nil {
		return fmt.Errorf("failed to unlink oauth account: %w", err)
	}
	if res.RowsAffected() == 0 {
		return errors.New("oauth account not found")
	}

	return nil
}

// ErrTwoFactorAlreadyEnabled is returned when a pending 2FA secret would overwrite an active one.
var ErrTwoFactorAlreadyEnabled = errors.New("two-factor authentication is already enabled; disable it first")

func (r *userRepository) Update2FASecret(ctx context.Context, userID uuid.UUID, secret string) error {
	// Never overwrite the secret of an account that already has 2FA active
	query := `UPDATE users SET two_factor_secret = $1, updated_at = NOW() WHERE id = $2 AND two_factor_enabled = false`
	res, err := r.db.Pool.Exec(ctx, query, secret, userID)
	if err != nil {
		return fmt.Errorf("failed to store 2fa secret: %w", err)
	}
	if res.RowsAffected() == 0 {
		return ErrTwoFactorAlreadyEnabled
	}
	return nil
}

func (r *userRepository) Enable2FA(ctx context.Context, userID uuid.UUID, secret string, recoveryCodes []string) error {
	hashed := make([]string, len(recoveryCodes))
	for i, c := range recoveryCodes {
		hashed[i] = HashRecoveryCode(c)
	}
	query := `
		UPDATE users
		SET two_factor_enabled = true,
		    two_factor_secret = $1,
		    two_factor_recovery_codes = $2,
		    updated_at = NOW()
		WHERE id = $3 AND two_factor_enabled = false
	`
	res, err := r.db.Pool.Exec(ctx, query, secret, hashed, userID)
	if err != nil {
		return fmt.Errorf("failed to enable 2fa: %w", err)
	}
	if res.RowsAffected() == 0 {
		return ErrTwoFactorAlreadyEnabled
	}
	return nil
}

func (r *userRepository) Disable2FA(ctx context.Context, userID uuid.UUID) error {
	query := `
		UPDATE users
		SET two_factor_enabled = false,
		    two_factor_secret = NULL,
		    two_factor_recovery_codes = '{}',
		    updated_at = NOW()
		WHERE id = $1
	`
	_, err := r.db.Pool.Exec(ctx, query, userID)
	return err
}

// ConsumeRecoveryCode atomically removes a matching recovery code. Two concurrent requests with the
// same code cannot both succeed because the UPDATE only matches while the code is still present.
// Legacy plaintext codes are still honoured so existing users are not locked out.
func (r *userRepository) ConsumeRecoveryCode(ctx context.Context, userID uuid.UUID, code string) (bool, error) {
	normCode := strings.ToUpper(strings.TrimSpace(code))
	if normCode == "" {
		return false, nil
	}

	for _, candidate := range []string{HashRecoveryCode(normCode), normCode} {
		query := `
			UPDATE users
			SET two_factor_recovery_codes = array_remove(two_factor_recovery_codes, $1), updated_at = NOW()
			WHERE id = $2 AND two_factor_enabled = true AND $1 = ANY(two_factor_recovery_codes)
		`
		res, err := r.db.Pool.Exec(ctx, query, candidate, userID)
		if err != nil {
			return false, fmt.Errorf("failed to consume recovery code: %w", err)
		}
		if res.RowsAffected() == 1 {
			return true, nil
		}
	}

	return false, nil
}

func (r *userRepository) CreateSession(ctx context.Context, sessionID string, userID uuid.UUID, expiresAt time.Time) error {
	// Opportunistically prune long-expired sessions so the table stays small
	_, _ = r.db.Pool.Exec(ctx, `DELETE FROM user_sessions WHERE expires_at < NOW() - INTERVAL '1 day'`)

	_, err := r.db.Pool.Exec(ctx,
		`INSERT INTO user_sessions (id, user_id, expires_at) VALUES ($1, $2, $3)`,
		sessionID, userID, expiresAt,
	)
	if err != nil {
		return fmt.Errorf("failed to create session: %w", err)
	}
	return nil
}

func (r *userRepository) GetSessionState(ctx context.Context, sessionID string) (*model.SessionState, error) {
	query := `
		SELECT s.user_id, s.expires_at, s.revoked_at IS NOT NULL, u.is_active
		FROM user_sessions s
		JOIN users u ON u.id = s.user_id
		WHERE s.id = $1
	`
	var st model.SessionState
	err := r.db.Pool.QueryRow(ctx, query, sessionID).Scan(&st.UserID, &st.ExpiresAt, &st.Revoked, &st.UserActive)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrSessionNotFound
		}
		return nil, fmt.Errorf("failed to query session: %w", err)
	}
	return &st, nil
}

// SessionStartedAt is when the user signed in to the session: the last time they proved who
// they are, which refreshing tokens does not change.
func (r *userRepository) SessionStartedAt(ctx context.Context, sessionID string, userID uuid.UUID) (time.Time, error) {
	query := `SELECT created_at FROM user_sessions WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL`
	var id any = sessionID
	if raw, ok := strings.CutPrefix(sessionID, auth.SSOSessionPrefix); ok {
		parsed, err := uuid.Parse(raw)
		if err != nil {
			return time.Time{}, ErrSessionNotFound
		}
		id = parsed
		query = `SELECT auth_time FROM oidc_sessions WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL`
	}
	var at time.Time
	err := r.db.Pool.QueryRow(ctx, query, id, userID).Scan(&at)
	if errors.Is(err, pgx.ErrNoRows) {
		return time.Time{}, ErrSessionNotFound
	}
	if err != nil {
		return time.Time{}, fmt.Errorf("failed to query session start: %w", err)
	}
	return at, nil
}

func (r *userRepository) GetUserActive(ctx context.Context, userID uuid.UUID) (bool, error) {
	var active bool
	err := r.db.Pool.QueryRow(ctx, `SELECT is_active FROM users WHERE id = $1`, userID).Scan(&active)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return false, ErrSessionNotFound
		}
		return false, fmt.Errorf("failed to query user status: %w", err)
	}
	return active, nil
}

func (r *userRepository) RevokeSession(ctx context.Context, sessionID string, userID uuid.UUID) error {
	_, err := r.db.Pool.Exec(ctx,
		`UPDATE user_sessions SET revoked_at = NOW() WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL`,
		sessionID, userID,
	)
	if err != nil {
		return fmt.Errorf("failed to revoke session: %w", err)
	}
	return nil
}

// RevokeUserSessions ends every login of the user except exceptSessionID: direct sessions,
// single sign-on sessions with their tokens, and sign-ins that are not finished yet.
func (r *userRepository) RevokeUserSessions(ctx context.Context, userID uuid.UUID, exceptSessionID string) error {
	var keepSSO *uuid.UUID
	if raw, ok := strings.CutPrefix(exceptSessionID, auth.SSOSessionPrefix); ok {
		id, err := uuid.Parse(raw)
		if err != nil {
			return fmt.Errorf("invalid session id: %w", err)
		}
		keepSSO = &id
	}
	_, err := r.db.Pool.Exec(ctx, `
		WITH direct AS (
			UPDATE user_sessions SET revoked_at = NOW()
			WHERE user_id = $1 AND id <> $2 AND revoked_at IS NULL
		), sso AS (
			UPDATE oidc_sessions SET revoked_at = NOW()
			WHERE user_id = $1 AND id IS DISTINCT FROM $3::uuid AND revoked_at IS NULL
		), refresh AS (
			UPDATE oidc_refresh_tokens SET revoked_at = NOW()
			WHERE user_id = $1 AND (session_id IS NULL OR session_id IS DISTINCT FROM $3::uuid) AND revoked_at IS NULL
		), pending AS (
			DELETE FROM oidc_auth_requests
			WHERE (user_id = $1 OR pending_user_id = $1) AND (session_id IS NULL OR session_id IS DISTINCT FROM $3::uuid)
		)
		UPDATE oidc_access_tokens SET revoked_at = NOW()
		WHERE user_id = $1 AND (session_id IS NULL OR session_id IS DISTINCT FROM $3::uuid) AND revoked_at IS NULL`,
		userID, exceptSessionID, keepSSO,
	)
	if err != nil {
		return fmt.Errorf("failed to revoke user sessions: %w", err)
	}
	return nil
}

func (r *userRepository) ListUsers(ctx context.Context, search, provider string, limit, offset int) ([]model.UserDTO, int, error) {
	if limit <= 0 {
		limit = 20
	}
	if limit > 100 {
		limit = 100
	}
	if offset < 0 {
		offset = 0
	}

	whereClauses := []string{"1=1"}
	args := []interface{}{}
	argIdx := 1

	if s := strings.TrimSpace(search); s != "" {
		whereClauses = append(whereClauses, fmt.Sprintf("(LOWER(username) LIKE $%d OR LOWER(email) LIKE $%d OR LOWER(full_name) LIKE $%d)", argIdx, argIdx, argIdx))
		args = append(args, likePattern(strings.ToLower(s)))
		argIdx++
	}

	if p := strings.TrimSpace(provider); p != "" {
		whereClauses = append(whereClauses, fmt.Sprintf("(provider = $%d OR EXISTS (SELECT 1 FROM user_oauth_accounts WHERE user_oauth_accounts.user_id = users.id AND user_oauth_accounts.provider = $%d))", argIdx, argIdx))
		args = append(args, strings.ToLower(p))
		argIdx++
	}

	whereSQL := strings.Join(whereClauses, " AND ")

	var total int
	countQuery := "SELECT COUNT(*) FROM users WHERE " + whereSQL
	if err := r.db.Pool.QueryRow(ctx, countQuery, args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("failed to count users: %w", err)
	}

	selectQuery := fmt.Sprintf(`
		SELECT id, email, username, full_name, password_hash, avatar_url, provider, provider_id, two_factor_enabled, is_active, created_at, updated_at
		FROM users
		WHERE %s
		ORDER BY created_at DESC
		LIMIT $%d OFFSET $%d
	`, whereSQL, argIdx, argIdx+1)

	args = append(args, limit, offset)

	rows, err := r.db.Pool.Query(ctx, selectQuery, args...)
	if err != nil {
		return nil, 0, fmt.Errorf("failed to list users: %w", err)
	}
	defer rows.Close()

	var users []*model.User
	var userIDs []uuid.UUID

	for rows.Next() {
		var u model.User
		if err := rows.Scan(
			&u.ID, &u.Email, &u.Username, &u.FullName, &u.PasswordHash, &u.AvatarURL,
			&u.Provider, &u.ProviderID, &u.TwoFactorEnabled, &u.IsActive, &u.CreatedAt, &u.UpdatedAt,
		); err != nil {
			return nil, 0, fmt.Errorf("failed to scan user: %w", err)
		}
		users = append(users, &u)
		userIDs = append(userIDs, u.ID)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, fmt.Errorf("failed to read users: %w", err)
	}

	if len(users) == 0 {
		return []model.UserDTO{}, total, nil
	}

	accountsQuery := `
		SELECT id, user_id, provider, provider_id, email, avatar_url, created_at
		FROM user_oauth_accounts
		WHERE user_id = ANY($1)
	`
	accRows, err := r.db.Pool.Query(ctx, accountsQuery, userIDs)
	if err != nil {
		return nil, 0, fmt.Errorf("failed to list linked accounts: %w", err)
	}
	defer accRows.Close()

	oauthMap := make(map[uuid.UUID][]model.OAuthAccount)
	for accRows.Next() {
		var a model.OAuthAccount
		if err := accRows.Scan(&a.ID, &a.UserID, &a.Provider, &a.ProviderID, &a.Email, &a.AvatarURL, &a.CreatedAt); err != nil {
			return nil, 0, fmt.Errorf("failed to scan linked account: %w", err)
		}
		oauthMap[a.UserID] = append(oauthMap[a.UserID], a)
	}
	if err := accRows.Err(); err != nil {
		return nil, 0, fmt.Errorf("failed to read linked accounts: %w", err)
	}

	dtos := make([]model.UserDTO, 0, len(users))
	for _, u := range users {
		dto := u.ToDTOWithAccounts(oauthMap[u.ID])
		if dto != nil {
			dtos = append(dtos, *dto)
		}
	}

	return dtos, total, nil
}

// isSuperadmin covers both the legacy admin table and the superadmin role.
func (r *userRepository) isSuperadmin(ctx context.Context, id uuid.UUID) (bool, error) {
	var superadmin bool
	err := r.db.Pool.QueryRow(ctx, `
		SELECT EXISTS (SELECT 1 FROM admin_users WHERE user_id = $1 AND is_superadmin)
			OR EXISTS (SELECT 1 FROM authz_role_assignments ra JOIN authz_roles ro ON ro.id = ra.role_id
				WHERE ra.user_id = $1 AND ro.key = $2)`, id, SuperadminRoleKey).Scan(&superadmin)
	if err != nil {
		return false, fmt.Errorf("failed to check superadmin status: %w", err)
	}
	return superadmin, nil
}

func (r *userRepository) DeleteUser(ctx context.Context, id uuid.UUID) error {
	superadmin, err := r.isSuperadmin(ctx, id)
	if err != nil {
		return err
	}
	if superadmin {
		return errors.New("cannot delete superadmin user")
	}

	_, _ = r.db.Pool.Exec(ctx, `UPDATE admin_users SET created_by = NULL WHERE created_by = $1`, id)

	result, err := r.db.Pool.Exec(ctx, `DELETE FROM users WHERE id = $1`, id)
	if err != nil {
		return fmt.Errorf("failed to delete user: %w", err)
	}
	if result.RowsAffected() == 0 {
		return ErrUserNotFound
	}
	return nil
}

func (r *userRepository) DeleteAccount(ctx context.Context, id uuid.UUID) (*uuid.UUID, error) {
	tx, err := r.db.Pool.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to start account deletion: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var avatarURL string
	var superadmin bool
	err = tx.QueryRow(ctx, `
		SELECT COALESCE(u.avatar_url, ''),
			EXISTS (SELECT 1 FROM admin_users a WHERE a.user_id = u.id AND a.is_superadmin)
			OR EXISTS (SELECT 1 FROM authz_role_assignments ra JOIN authz_roles ro ON ro.id = ra.role_id
				WHERE ra.user_id = u.id AND ro.key = $2)
		FROM users u WHERE u.id = $1 FOR UPDATE OF u`, id, SuperadminRoleKey).Scan(&avatarURL, &superadmin)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrUserNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("failed to read account: %w", err)
	}
	if superadmin {
		return nil, ErrSuperadminAccount
	}

	// Pastes would otherwise stay online without an owner; everything else cascades
	for _, query := range []string{
		`UPDATE admin_users SET created_by = NULL WHERE created_by = $1`,
		`DELETE FROM pastes WHERE user_id = $1`,
		`DELETE FROM users WHERE id = $1`,
	} {
		if _, err := tx.Exec(ctx, query, id); err != nil {
			return nil, fmt.Errorf("failed to delete account: %w", err)
		}
	}

	// People can set any address as their picture, so the file only goes when it was
	// uploaded as one and no other account shows it
	var avatarFile *uuid.UUID
	if raw := uuidPattern.FindString(avatarURL); raw != "" {
		var orphaned bool
		if err := tx.QueryRow(ctx, `
			SELECT EXISTS (SELECT 1 FROM files WHERE id = $1::uuid AND filename = $2)
				AND NOT EXISTS (SELECT 1 FROM users WHERE avatar_url ILIKE '%' || $1::text || '%')`,
			raw, model.AvatarFilename).Scan(&orphaned); err != nil {
			return nil, fmt.Errorf("failed to check profile picture: %w", err)
		}
		if fileID, err := uuid.Parse(raw); err == nil && orphaned {
			avatarFile = &fileID
		}
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("failed to finish account deletion: %w", err)
	}
	return avatarFile, nil
}

func (r *userRepository) UpdateUser(ctx context.Context, id uuid.UUID, input model.UpdateUserInput) (*model.User, error) {
	targetUser, err := r.GetByID(ctx, id)
	if err != nil {
		return nil, err
	}

	if input.Email != nil && strings.TrimSpace(*input.Email) != "" {
		newEmail := strings.ToLower(strings.TrimSpace(*input.Email))
		if newEmail != strings.ToLower(targetUser.Email) {
			var exists bool
			err := r.db.Pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM users WHERE LOWER(email) = $1 AND id != $2)`, newEmail, id).Scan(&exists)
			if err != nil {
				return nil, fmt.Errorf("failed to check email uniqueness: %w", err)
			}
			if exists {
				return nil, ErrUserAlreadyExists
			}
		}
	}

	if input.Username != nil && strings.TrimSpace(*input.Username) != "" {
		newUsername := strings.ToLower(strings.TrimSpace(*input.Username))
		if newUsername != strings.ToLower(targetUser.Username) {
			var exists bool
			err := r.db.Pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM users WHERE LOWER(username) = $1 AND id != $2)`, newUsername, id).Scan(&exists)
			if err != nil {
				return nil, fmt.Errorf("failed to check username uniqueness: %w", err)
			}
			if exists {
				return nil, ErrUserAlreadyExists
			}
		}
	}

	if input.IsActive != nil && !*input.IsActive {
		superadmin, err := r.isSuperadmin(ctx, id)
		if err != nil {
			return nil, err
		}
		if superadmin {
			return nil, errors.New("cannot deactivate a superadmin account")
		}
	}

	setClauses := make([]string, 0)
	args := make([]interface{}, 0)
	argIdx := 1

	if input.Email != nil && strings.TrimSpace(*input.Email) != "" {
		setClauses = append(setClauses, fmt.Sprintf("email = $%d", argIdx))
		args = append(args, strings.ToLower(strings.TrimSpace(*input.Email)))
		argIdx++
	}
	if input.Username != nil && strings.TrimSpace(*input.Username) != "" {
		setClauses = append(setClauses, fmt.Sprintf("username = $%d", argIdx))
		args = append(args, strings.ToLower(strings.TrimSpace(*input.Username)))
		argIdx++
	}
	if input.FullName != nil && strings.TrimSpace(*input.FullName) != "" {
		setClauses = append(setClauses, fmt.Sprintf("full_name = $%d", argIdx))
		args = append(args, strings.TrimSpace(*input.FullName))
		argIdx++
	}
	if input.IsActive != nil {
		setClauses = append(setClauses, fmt.Sprintf("is_active = $%d", argIdx))
		args = append(args, *input.IsActive)
		argIdx++
	}

	if len(setClauses) == 0 {
		return targetUser, nil
	}

	setClauses = append(setClauses, fmt.Sprintf("updated_at = $%d", argIdx))
	args = append(args, time.Now().UTC())
	argIdx++

	args = append(args, id)
	query := fmt.Sprintf("UPDATE users SET %s WHERE id = $%d", strings.Join(setClauses, ", "), argIdx)

	if _, err := r.db.Pool.Exec(ctx, query, args...); err != nil {
		return nil, fmt.Errorf("failed to update user: %w", err)
	}

	return r.GetByID(ctx, id)
}

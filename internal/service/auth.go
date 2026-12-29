package service

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"image/png"
	"log"
	"net/mail"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/irvanmalik48/realm-api/internal/auth"
	"github.com/irvanmalik48/realm-api/internal/model"
	"github.com/irvanmalik48/realm-api/internal/repository"
	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
	"golang.org/x/crypto/bcrypt"
)

var (
	ErrInvalidCredentials   = errors.New("invalid email/username or password")
	ErrInvalidEmail         = errors.New("invalid email address format")
	ErrInvalidUsername      = errors.New("username must be 3-30 characters (alphanumeric and underscores only)")
	ErrPasswordTooShort     = errors.New("password must be at least 8 characters long")
	ErrPasswordTooLong      = errors.New("password must not exceed 72 characters")
	ErrFullNameRequired     = errors.New("full name must be between 2 and 100 characters")
	ErrUsernameTaken        = errors.New("username is already taken")
	ErrCurrentPasswordReq   = errors.New("current password is required to change password")
	ErrCurrentPasswordBad   = errors.New("incorrect current password")
	ErrDatabaseUnavailable  = errors.New("database repository unavailable")
	ErrUnverifiedOAuthEmail = errors.New("unverified email from OAuth provider cannot be used for authentication")
	ErrAccountDeactivated   = errors.New("user account has been deactivated")

	// ErrOAuthEmailConflict is returned when a social login's email matches an existing password account.
	// The owner must sign in with their password and link the provider from settings instead.
	ErrOAuthEmailConflict = errors.New("an account with this email already exists; sign in with your password and link this provider from settings")

	Err2FASessionInvalid   = errors.New("session expired or invalid; please log in again")
	Err2FANotActive        = errors.New("two-factor authentication is not active for this account")
	Err2FAInvalidCode      = errors.New("invalid verification code or recovery code")
	Err2FATooManyAttempts  = errors.New("too many verification attempts; please wait a few minutes and try again")
	Err2FAAlreadyEnabled   = errors.New("two-factor authentication is already enabled; disable it before setting it up again")
	Err2FANoPendingSecret  = errors.New("no 2fa secret found; please initiate setup first")
	Err2FASetupCodeInvalid = errors.New("invalid verification code; please check your authenticator app and try again")
	Err2FANotEnabled       = errors.New("two-factor authentication is not currently enabled")
	ErrDeleteUsername      = errors.New("the username does not match your account")
	ErrDeleteDenied        = errors.New("incorrect password or code")
	Err2FADisableDenied    = errors.New("invalid confirmation code or password")
	ErrSessionRequired     = errors.New("an authenticated session is required")
)

// Precomputed valid bcrypt hash used to prevent timing attacks when a user is not found
var dummyBcryptHash = []byte("$2a$10$wN9P321dKqM3gR13c8p2OeR5K3UqK9uRkR7c5c2Hqf7oW3h7aF3Ce")

var (
	boolTrue  = true
	boolFalse = false
)

var usernameRegex = regexp.MustCompile(`^[a-zA-Z0-9_]{3,30}$`)

const (
	twoFactorChallengeTTL   = 5 * time.Minute
	twoFactorAttemptsPerMin = 5
)

type AuthService interface {
	Register(ctx context.Context, input model.RegisterInput) (*model.AuthResponse, error)
	Login(ctx context.Context, input model.LoginInput) (*model.AuthResponse, error)
	HandleOAuthLogin(ctx context.Context, userInfo *OAuthUserInfo) (*model.AuthResponse, error)
	ResolveOAuthUser(ctx context.Context, userInfo *OAuthUserInfo) (*model.User, error)
	GetProfile(ctx context.Context, userID uuid.UUID) (*model.UserDTO, error)
	UpdateProfile(ctx context.Context, userID uuid.UUID, input model.UpdateProfileInput) (*model.UserDTO, error)
	SetPassword(ctx context.Context, userID uuid.UUID, input model.SetPasswordInput) error
	LinkOAuthAccount(ctx context.Context, userID uuid.UUID, userInfo *OAuthUserInfo) error
	UnlinkOAuthAccount(ctx context.Context, userID uuid.UUID, provider string) error
	CheckAvailability(ctx context.Context, username, email string) (*model.CheckAvailabilityResponse, error)
	Setup2FA(ctx context.Context, userID uuid.UUID) (*model.Setup2FAResponse, error)
	Enable2FA(ctx context.Context, userID uuid.UUID, code, secret string) (*model.Enable2FAResponse, error)
	Disable2FA(ctx context.Context, userID uuid.UUID, code, password string) error
	// DeleteAccount permanently deletes the caller's account. The username must be repeated,
	// and the password (or, without one, a 2FA code) proves it is them. It returns the
	// profile picture's stored file when it should be removed too.
	DeleteAccount(ctx context.Context, userID uuid.UUID, input model.DeleteAccountRequest) (avatarFile *uuid.UUID, err error)
	Verify2FA(ctx context.Context, tempToken, code string) (*model.AuthResponse, error)
	// IssueSessionForUser creates a fresh login session for an already-authenticated user (OAuth exchange).
	IssueSessionForUser(ctx context.Context, userID uuid.UUID) (*model.AuthResponse, error)
	// Logout revokes the caller's current session.
	Logout(ctx context.Context, userID uuid.UUID, sessionID string) error
	// LogoutOthers revokes every session of the user except the given one (pass "" to revoke all).
	LogoutOthers(ctx context.Context, userID uuid.UUID, exceptSessionID string) error
	// AuthenticatePassword checks a password login without issuing a session. It returns the
	// active user, whose TwoFactorEnabled flag says whether a second factor is still owed.
	AuthenticatePassword(ctx context.Context, identifier, password string) (*model.User, error)
	// VerifySecondFactor checks a TOTP or recovery code for an active user with 2FA enabled,
	// with per-account rate limiting and TOTP replay protection.
	VerifySecondFactor(ctx context.Context, userID uuid.UUID, code string) (*model.User, error)
}

type authService struct {
	userRepo     repository.UserRepository
	pasetoSvc    auth.PasetoService
	attempts     *auth.TokenRateLimiter
	totpReplay   map[uuid.UUID]uint64
	tokenTTL     time.Duration
	totpReplayMu sync.Mutex
}

func NewAuthService(userRepo repository.UserRepository, pasetoSvc auth.PasetoService) AuthService {
	return &authService{
		userRepo:   userRepo,
		pasetoSvc:  pasetoSvc,
		tokenTTL:   7 * 24 * time.Hour,
		attempts:   auth.NewTokenRateLimiter(),
		totpReplay: make(map[uuid.UUID]uint64),
	}
}

func (s *authService) getConnectedAccounts(ctx context.Context, userID uuid.UUID) []model.OAuthAccount {
	if s.userRepo == nil {
		return nil
	}
	accts, err := s.userRepo.GetOAuthAccounts(ctx, userID)
	if err != nil {
		return nil
	}
	return accts
}

// issueSession creates a server-side session row and the matching PASETO token.
func (s *authService) issueSession(ctx context.Context, user *model.User) (string, error) {
	token, sessionID, expiresAt, err := s.pasetoSvc.IssueSessionToken(user, s.tokenTTL)
	if err != nil {
		return "", fmt.Errorf("failed to generate token: %w", err)
	}
	if err := s.userRepo.CreateSession(ctx, sessionID, user.ID, expiresAt); err != nil {
		return "", err
	}
	return token, nil
}

// successResponse builds a full login response, or a 2FA challenge if the account requires it.
func (s *authService) loginResponse(ctx context.Context, user *model.User, message string) (*model.AuthResponse, error) {
	accounts := s.getConnectedAccounts(ctx, user.ID)

	if user.TwoFactorEnabled {
		tempToken, err := s.pasetoSvc.Generate2FATempToken(user, twoFactorChallengeTTL)
		if err != nil {
			return nil, fmt.Errorf("failed to generate 2fa challenge token: %w", err)
		}
		return &model.AuthResponse{
			Status:            "2fa_required",
			Message:           "Two-factor authentication verification required",
			TwoFactorRequired: true,
			TempToken:         tempToken,
			User:              user.ToDTOWithAccounts(accounts),
		}, nil
	}

	token, err := s.issueSession(ctx, user)
	if err != nil {
		return nil, err
	}
	return &model.AuthResponse{
		Status:  "success",
		Message: message,
		Token:   token,
		User:    user.ToDTOWithAccounts(accounts),
	}, nil
}

func (s *authService) Register(ctx context.Context, input model.RegisterInput) (*model.AuthResponse, error) {
	if s.userRepo == nil {
		return nil, ErrDatabaseUnavailable
	}

	email := strings.TrimSpace(input.Email)
	username := strings.TrimSpace(input.Username)
	fullName := strings.TrimSpace(input.FullName)

	// 1. Validation
	if _, err := mail.ParseAddress(email); err != nil || !strings.Contains(email, "@") {
		return nil, ErrInvalidEmail
	}
	if !usernameRegex.MatchString(username) {
		return nil, ErrInvalidUsername
	}
	if len(input.Password) < 8 {
		return nil, ErrPasswordTooShort
	}
	if len(input.Password) > 72 {
		return nil, ErrPasswordTooLong
	}
	if len(fullName) < 2 || len(fullName) > 100 {
		return nil, ErrFullNameRequired
	}

	// 2. Hash Password
	hashedPassword, err := bcrypt.GenerateFromPassword([]byte(input.Password), bcrypt.DefaultCost)
	if err != nil {
		return nil, fmt.Errorf("failed to hash password: %w", err)
	}
	hashStr := string(hashedPassword)

	// 3. Create User in Repository
	now := time.Now().UTC()
	user := &model.User{
		ID:           uuid.New(),
		Email:        strings.ToLower(email),
		Username:     strings.ToLower(username),
		FullName:     fullName,
		PasswordHash: &hashStr,
		AvatarURL:    input.AvatarURL,
		Provider:     "local",
		IsActive:     true,
		CreatedAt:    now,
		UpdatedAt:    now,
	}

	if err := s.userRepo.Create(ctx, user); err != nil {
		return nil, err
	}

	// 4. Generate PASETO Bearer Token backed by a server-side session
	token, err := s.issueSession(ctx, user)
	if err != nil {
		return nil, err
	}

	return &model.AuthResponse{
		Status:  "success",
		Message: "Registration successful",
		Token:   token,
		User:    user.ToDTO(),
	}, nil
}

func (s *authService) Login(ctx context.Context, input model.LoginInput) (*model.AuthResponse, error) {
	user, err := s.AuthenticatePassword(ctx, input.Identifier, input.Password)
	if err != nil {
		return nil, err
	}
	return s.loginResponse(ctx, user, "Login successful")
}

func (s *authService) AuthenticatePassword(ctx context.Context, identifier, password string) (*model.User, error) {
	if s.userRepo == nil {
		return nil, ErrDatabaseUnavailable
	}

	identifier = strings.TrimSpace(identifier)
	if identifier == "" || password == "" {
		return nil, ErrInvalidCredentials
	}

	user, err := s.userRepo.GetByIdentifier(ctx, identifier)
	if err != nil {
		if errors.Is(err, repository.ErrUserNotFound) {
			_ = bcrypt.CompareHashAndPassword(dummyBcryptHash, []byte(password))
			return nil, ErrInvalidCredentials
		}
		return nil, err
	}

	if user.PasswordHash == nil || *user.PasswordHash == "" {
		_ = bcrypt.CompareHashAndPassword(dummyBcryptHash, []byte(password))
		return nil, ErrInvalidCredentials
	}

	if err := bcrypt.CompareHashAndPassword([]byte(*user.PasswordHash), []byte(password)); err != nil {
		return nil, ErrInvalidCredentials
	}

	// Only reveal the deactivated state to someone who proved knowledge of the password
	if !user.IsActive {
		return nil, ErrAccountDeactivated
	}

	return user, nil
}

func (s *authService) HandleOAuthLogin(ctx context.Context, userInfo *OAuthUserInfo) (*model.AuthResponse, error) {
	user, message, err := s.resolveOAuthUser(ctx, userInfo)
	if err != nil {
		return nil, err
	}
	return s.loginResponse(ctx, user, message)
}

// ResolveOAuthUser finds, links or creates the account for a verified OAuth identity without issuing a session.
func (s *authService) ResolveOAuthUser(ctx context.Context, userInfo *OAuthUserInfo) (*model.User, error) {
	user, _, err := s.resolveOAuthUser(ctx, userInfo)
	return user, err
}

func (s *authService) resolveOAuthUser(ctx context.Context, userInfo *OAuthUserInfo) (*model.User, string, error) {
	if s.userRepo == nil {
		return nil, "", ErrDatabaseUnavailable
	}

	if !userInfo.EmailVerified {
		return nil, "", ErrUnverifiedOAuthEmail
	}

	var avatarPtr *string
	if userInfo.AvatarURL != "" {
		avatarPtr = &userInfo.AvatarURL
	}

	// 1. Try finding by OAuth account
	user, err := s.userRepo.GetByOAuthAccount(ctx, userInfo.Provider, userInfo.ProviderID)
	if err == nil && user != nil {
		if !user.IsActive {
			return nil, "", ErrAccountDeactivated
		}
		// Update avatar if provided
		if userInfo.AvatarURL != "" && (user.AvatarURL == nil || *user.AvatarURL == "") {
			user.AvatarURL = &userInfo.AvatarURL
			user.UpdatedAt = time.Now().UTC()
			_ = s.userRepo.Update(ctx, user)
		}

		// Also link/update avatar in oauth accounts table
		_ = s.userRepo.LinkOAuthAccount(ctx, &model.OAuthAccount{
			UserID:     user.ID,
			Provider:   userInfo.Provider,
			ProviderID: userInfo.ProviderID,
			Email:      &userInfo.Email,
			AvatarURL:  avatarPtr,
			CreatedAt:  time.Now().UTC(),
		})

		return user, "OAuth login successful", nil
	}
	if err != nil && !errors.Is(err, repository.ErrUserNotFound) {
		return nil, "", err
	}

	// 2. Try finding by email. Auto-linking is only safe when the existing account's email
	// was itself proven by a verified OAuth identity; local registrations never verify email,
	// so linking to them would let an attacker pre-register a victim's address.
	user, err = s.userRepo.GetByEmail(ctx, userInfo.Email)
	if err == nil && user != nil {
		if !user.IsActive {
			return nil, "", ErrAccountDeactivated
		}
		if !s.emailProvenByOAuth(ctx, user) {
			return nil, "", ErrOAuthEmailConflict
		}

		oauthAcct := &model.OAuthAccount{
			ID:         uuid.New(),
			UserID:     user.ID,
			Provider:   userInfo.Provider,
			ProviderID: userInfo.ProviderID,
			Email:      &userInfo.Email,
			AvatarURL:  avatarPtr,
			CreatedAt:  time.Now().UTC(),
		}
		if err := s.userRepo.LinkOAuthAccount(ctx, oauthAcct); err != nil {
			return nil, "", err
		}

		if user.AvatarURL == nil || *user.AvatarURL == "" {
			user.AvatarURL = avatarPtr
			user.UpdatedAt = time.Now().UTC()
			_ = s.userRepo.Update(ctx, user)
		}

		return user, "OAuth login successful", nil
	}
	if err != nil && !errors.Is(err, repository.ErrUserNotFound) {
		return nil, "", err
	}

	// 3. Register new user from OAuth info
	now := time.Now().UTC()
	cleanUsername := strings.ToLower(strings.TrimSpace(userInfo.Username))
	if !usernameRegex.MatchString(cleanUsername) {
		cleanUsername = "user_" + uuid.New().String()[:8]
	}

	// Ensure username uniqueness
	originalUsername := cleanUsername
	counter := 1
	for {
		_, err := s.userRepo.GetByUsername(ctx, cleanUsername)
		if errors.Is(err, repository.ErrUserNotFound) {
			break
		}
		cleanUsername = fmt.Sprintf("%s_%d", originalUsername[:min(len(originalUsername), 20)], counter)
		counter++
		if counter > 50 {
			cleanUsername = "user_" + uuid.New().String()[:8]
			break
		}
	}

	fullName := strings.TrimSpace(userInfo.FullName)
	if fullName == "" {
		fullName = cleanUsername
	}

	newUser := &model.User{
		ID:           uuid.New(),
		Email:        strings.ToLower(strings.TrimSpace(userInfo.Email)),
		Username:     cleanUsername,
		FullName:     fullName,
		PasswordHash: nil,
		AvatarURL:    avatarPtr,
		Provider:     userInfo.Provider,
		ProviderID:   &userInfo.ProviderID,
		IsActive:     true,
		CreatedAt:    now,
		UpdatedAt:    now,
	}

	if err := s.userRepo.Create(ctx, newUser); err != nil {
		return nil, "", fmt.Errorf("failed to create oauth user: %w", err)
	}

	// Also link in oauth accounts table
	oauthAcct := &model.OAuthAccount{
		ID:         uuid.New(),
		UserID:     newUser.ID,
		Provider:   userInfo.Provider,
		ProviderID: userInfo.ProviderID,
		Email:      &userInfo.Email,
		AvatarURL:  avatarPtr,
		CreatedAt:  now,
	}
	_ = s.userRepo.LinkOAuthAccount(ctx, oauthAcct)

	return newUser, "OAuth registration successful", nil
}

// emailProvenByOAuth reports whether one of the user's linked OAuth identities carries the account email.
func (s *authService) emailProvenByOAuth(ctx context.Context, user *model.User) bool {
	for _, acct := range s.getConnectedAccounts(ctx, user.ID) {
		if acct.Email != nil && strings.EqualFold(strings.TrimSpace(*acct.Email), strings.TrimSpace(user.Email)) {
			return true
		}
	}
	return false
}

func (s *authService) IssueSessionForUser(ctx context.Context, userID uuid.UUID) (*model.AuthResponse, error) {
	if s.userRepo == nil {
		return nil, ErrDatabaseUnavailable
	}
	user, err := s.userRepo.GetByID(ctx, userID)
	if err != nil {
		return nil, err
	}
	if !user.IsActive {
		return nil, ErrAccountDeactivated
	}
	return s.loginResponse(ctx, user, "OAuth login successful")
}

func (s *authService) Logout(ctx context.Context, userID uuid.UUID, sessionID string) error {
	if s.userRepo == nil {
		return ErrDatabaseUnavailable
	}
	if sessionID == "" {
		return ErrSessionRequired
	}
	if err := s.userRepo.RevokeSession(ctx, sessionID, userID); err != nil {
		return err
	}
	s.pasetoSvc.ForgetSession(sessionID)
	return nil
}

func (s *authService) LogoutOthers(ctx context.Context, userID uuid.UUID, exceptSessionID string) error {
	if s.userRepo == nil {
		return ErrDatabaseUnavailable
	}
	if err := s.userRepo.RevokeUserSessions(ctx, userID, exceptSessionID); err != nil {
		return err
	}
	s.pasetoSvc.ForgetAllSessions()
	return nil
}

// revokeOtherSessions is used after security-sensitive changes. Failures are logged, not fatal,
// because the change itself already succeeded.
func (s *authService) revokeOtherSessions(ctx context.Context, userID uuid.UUID) {
	if err := s.LogoutOthers(ctx, userID, auth.SessionIDFromContext(ctx)); err != nil {
		log.Printf("[Auth] failed to revoke other sessions for user %s: %v", userID, err)
	}
}

func (s *authService) GetProfile(ctx context.Context, userID uuid.UUID) (*model.UserDTO, error) {
	if s.userRepo == nil {
		return nil, ErrDatabaseUnavailable
	}
	user, err := s.userRepo.GetByID(ctx, userID)
	if err != nil {
		return nil, err
	}
	accounts := s.getConnectedAccounts(ctx, userID)
	return user.ToDTOWithAccounts(accounts), nil
}

func (s *authService) UpdateProfile(ctx context.Context, userID uuid.UUID, input model.UpdateProfileInput) (*model.UserDTO, error) {
	if s.userRepo == nil {
		return nil, ErrDatabaseUnavailable
	}

	user, err := s.userRepo.GetByID(ctx, userID)
	if err != nil {
		return nil, err
	}

	if input.FullName != nil && strings.TrimSpace(*input.FullName) != "" {
		trimmed := strings.TrimSpace(*input.FullName)
		if len(trimmed) < 2 || len(trimmed) > 100 {
			return nil, ErrFullNameRequired
		}
		user.FullName = trimmed
	}

	if input.Username != nil && strings.TrimSpace(*input.Username) != "" {
		cleanUsername := strings.ToLower(strings.TrimSpace(*input.Username))
		if cleanUsername != user.Username {
			if !usernameRegex.MatchString(cleanUsername) {
				return nil, ErrInvalidUsername
			}
			existing, err := s.userRepo.GetByUsername(ctx, cleanUsername)
			if err == nil && existing != nil && existing.ID != user.ID {
				return nil, ErrUsernameTaken
			}
			user.Username = cleanUsername
		}
	}

	if input.AvatarURL != nil {
		if strings.TrimSpace(*input.AvatarURL) == "" {
			user.AvatarURL = nil
		} else {
			trimmedURL := strings.TrimSpace(*input.AvatarURL)
			user.AvatarURL = &trimmedURL
		}
	}

	user.UpdatedAt = time.Now().UTC()
	if err := s.userRepo.Update(ctx, user); err != nil {
		return nil, err
	}

	accounts := s.getConnectedAccounts(ctx, userID)
	return user.ToDTOWithAccounts(accounts), nil
}

func (s *authService) SetPassword(ctx context.Context, userID uuid.UUID, input model.SetPasswordInput) error {
	if s.userRepo == nil {
		return ErrDatabaseUnavailable
	}

	if len(input.NewPassword) < 8 {
		return ErrPasswordTooShort
	}
	if len(input.NewPassword) > 72 {
		return ErrPasswordTooLong
	}

	user, err := s.userRepo.GetByID(ctx, userID)
	if err != nil {
		return err
	}

	// If user already has a password, verify current password
	if user.PasswordHash != nil && *user.PasswordHash != "" {
		if input.CurrentPassword == nil || *input.CurrentPassword == "" {
			return ErrCurrentPasswordReq
		}
		if err := bcrypt.CompareHashAndPassword([]byte(*user.PasswordHash), []byte(*input.CurrentPassword)); err != nil {
			return ErrCurrentPasswordBad
		}
	}

	// Hash new password
	newHash, err := bcrypt.GenerateFromPassword([]byte(input.NewPassword), bcrypt.DefaultCost)
	if err != nil {
		return fmt.Errorf("failed to hash password: %w", err)
	}

	if err := s.userRepo.UpdatePassword(ctx, userID, string(newHash)); err != nil {
		return err
	}

	// A password change signs out every other device but keeps the current session
	s.revokeOtherSessions(ctx, userID)
	return nil
}

func (s *authService) LinkOAuthAccount(ctx context.Context, userID uuid.UUID, userInfo *OAuthUserInfo) error {
	if s.userRepo == nil {
		return ErrDatabaseUnavailable
	}
	if !userInfo.EmailVerified {
		return ErrUnverifiedOAuthEmail
	}

	var avatarPtr *string
	if userInfo.AvatarURL != "" {
		avatarPtr = &userInfo.AvatarURL
	}

	oauthAcct := &model.OAuthAccount{
		ID:         uuid.New(),
		UserID:     userID,
		Provider:   userInfo.Provider,
		ProviderID: userInfo.ProviderID,
		Email:      &userInfo.Email,
		AvatarURL:  avatarPtr,
		CreatedAt:  time.Now().UTC(),
	}

	return s.userRepo.LinkOAuthAccount(ctx, oauthAcct)
}

func (s *authService) UnlinkOAuthAccount(ctx context.Context, userID uuid.UUID, provider string) error {
	if s.userRepo == nil {
		return ErrDatabaseUnavailable
	}

	return s.userRepo.UnlinkOAuthAccount(ctx, userID, provider)
}

func (s *authService) CheckAvailability(ctx context.Context, username, email string) (*model.CheckAvailabilityResponse, error) {
	resp := &model.CheckAvailabilityResponse{}

	if s.userRepo == nil {
		if username != "" {
			trimmedUsername := strings.TrimSpace(username)
			if !usernameRegex.MatchString(trimmedUsername) {
				resp.UsernameAvailable = &boolFalse
				resp.UsernameReason = "Username must be 3-30 characters (alphanumeric and underscores only)"
			} else {
				resp.UsernameAvailable = &boolTrue
			}
		}
		if email != "" {
			trimmedEmail := strings.TrimSpace(email)
			if _, err := mail.ParseAddress(trimmedEmail); err != nil || !strings.Contains(trimmedEmail, "@") {
				resp.EmailAvailable = &boolFalse
				resp.EmailReason = "Invalid email format"
			} else {
				resp.EmailAvailable = &boolTrue
			}
		}
		return resp, nil
	}

	if username != "" {
		trimmedUsername := strings.TrimSpace(username)
		if !usernameRegex.MatchString(trimmedUsername) {
			resp.UsernameAvailable = &boolFalse
			resp.UsernameReason = "Username must be 3-30 characters (alphanumeric and underscores only)"
		} else {
			_, err := s.userRepo.GetByUsername(ctx, trimmedUsername)
			switch {
			case errors.Is(err, repository.ErrUserNotFound):
				resp.UsernameAvailable = &boolTrue
			case err == nil:
				resp.UsernameAvailable = &boolFalse
				resp.UsernameReason = "Username is already taken"
			default:
				return nil, err
			}
		}
	}

	if email != "" {
		trimmedEmail := strings.TrimSpace(email)
		if _, err := mail.ParseAddress(trimmedEmail); err != nil || !strings.Contains(trimmedEmail, "@") {
			resp.EmailAvailable = &boolFalse
			resp.EmailReason = "Invalid email format"
		} else {
			_, err := s.userRepo.GetByEmail(ctx, trimmedEmail)
			switch {
			case errors.Is(err, repository.ErrUserNotFound):
				resp.EmailAvailable = &boolTrue
			case err == nil:
				resp.EmailAvailable = &boolFalse
				resp.EmailReason = "Email is already registered"
			default:
				return nil, err
			}
		}
	}

	return resp, nil
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

const recoveryCharset = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"

func generateRecoveryCodes(count int) []string {
	codes := make([]string, count)
	for i := 0; i < count; i++ {
		bytes := make([]byte, 8)
		_, _ = rand.Read(bytes)
		var sb strings.Builder
		for j, b := range bytes {
			if j == 4 {
				sb.WriteRune('-')
			}
			sb.WriteByte(recoveryCharset[int(b)%len(recoveryCharset)])
		}
		codes[i] = sb.String()
	}
	return codes
}

// validateTOTP checks a 6-digit code within ±1 time step and returns the matched step counter.
func validateTOTP(code, secret string) (uint64, bool) {
	code = strings.TrimSpace(code)
	if len(code) != 6 {
		return 0, false
	}
	now := time.Now().UTC()
	opts := totp.ValidateOpts{Period: 30, Skew: 0, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1}
	for _, offset := range []time.Duration{0, -30 * time.Second, 30 * time.Second} {
		t := now.Add(offset)
		if ok, err := totp.ValidateCustom(code, secret, t, opts); err == nil && ok {
			return uint64(t.Unix()) / 30, true
		}
	}
	return 0, false
}

// acceptTOTP validates a code and rejects reuse of a time step that was already accepted for this user.
func (s *authService) acceptTOTP(userID uuid.UUID, code, secret string) bool {
	counter, ok := validateTOTP(code, secret)
	if !ok {
		return false
	}
	s.totpReplayMu.Lock()
	defer s.totpReplayMu.Unlock()
	if last, seen := s.totpReplay[userID]; seen && counter <= last {
		return false
	}
	if len(s.totpReplay) > 50000 {
		s.totpReplay = make(map[uuid.UUID]uint64)
	}
	s.totpReplay[userID] = counter
	return true
}

func (s *authService) Setup2FA(ctx context.Context, userID uuid.UUID) (*model.Setup2FAResponse, error) {
	if s.userRepo == nil {
		return nil, ErrDatabaseUnavailable
	}

	user, err := s.userRepo.GetByID(ctx, userID)
	if err != nil {
		return nil, err
	}
	if user.TwoFactorEnabled {
		return nil, Err2FAAlreadyEnabled
	}

	key, err := totp.Generate(totp.GenerateOpts{
		Issuer:      "Realm HQ",
		AccountName: user.Email,
	})
	if err != nil {
		return nil, fmt.Errorf("failed to generate totp key: %w", err)
	}

	if err := s.userRepo.Update2FASecret(ctx, userID, key.Secret()); err != nil {
		if errors.Is(err, repository.ErrTwoFactorAlreadyEnabled) {
			return nil, Err2FAAlreadyEnabled
		}
		return nil, fmt.Errorf("failed to save 2fa secret: %w", err)
	}

	var buf bytes.Buffer
	img, err := key.Image(240, 240)
	if err != nil {
		return nil, fmt.Errorf("failed to generate qr code image: %w", err)
	}
	if err := png.Encode(&buf, img); err != nil {
		return nil, fmt.Errorf("failed to encode qr code png: %w", err)
	}

	qrBase64 := "data:image/png;base64," + base64.StdEncoding.EncodeToString(buf.Bytes())

	return &model.Setup2FAResponse{
		Secret:     key.Secret(),
		QRCode:     qrBase64,
		OtpauthURL: key.URL(),
	}, nil
}

// Enable2FA activates the pending secret created by Setup2FA. A client-supplied secret is ignored:
// only the server-generated secret may become active.
func (s *authService) Enable2FA(ctx context.Context, userID uuid.UUID, code, _ string) (*model.Enable2FAResponse, error) {
	if s.userRepo == nil {
		return nil, ErrDatabaseUnavailable
	}

	user, err := s.userRepo.GetByID(ctx, userID)
	if err != nil {
		return nil, err
	}
	if user.TwoFactorEnabled {
		return nil, Err2FAAlreadyEnabled
	}
	if user.TwoFactorSecret == nil || *user.TwoFactorSecret == "" {
		return nil, Err2FANoPendingSecret
	}

	if !s.acceptTOTP(userID, code, *user.TwoFactorSecret) {
		return nil, Err2FASetupCodeInvalid
	}

	recoveryCodes := generateRecoveryCodes(8)
	if err := s.userRepo.Enable2FA(ctx, userID, *user.TwoFactorSecret, recoveryCodes); err != nil {
		if errors.Is(err, repository.ErrTwoFactorAlreadyEnabled) {
			return nil, Err2FAAlreadyEnabled
		}
		return nil, fmt.Errorf("failed to enable 2fa: %w", err)
	}

	s.revokeOtherSessions(ctx, userID)

	return &model.Enable2FAResponse{
		Status:        "success",
		Message:       "Two-factor authentication has been enabled successfully",
		RecoveryCodes: recoveryCodes,
	}, nil
}

func (s *authService) DeleteAccount(ctx context.Context, userID uuid.UUID, input model.DeleteAccountRequest) (*uuid.UUID, error) {
	if s.userRepo == nil {
		return nil, ErrDatabaseUnavailable
	}
	if allowed, _, _ := s.attempts.Allow("delete-account:"+userID.String(), twoFactorAttemptsPerMin); !allowed {
		return nil, Err2FATooManyAttempts
	}
	user, err := s.userRepo.GetByID(ctx, userID)
	if err != nil {
		return nil, err
	}
	if !strings.EqualFold(strings.TrimSpace(input.Username), user.Username) {
		return nil, ErrDeleteUsername
	}

	switch {
	case user.PasswordHash != nil && *user.PasswordHash != "":
		if bcrypt.CompareHashAndPassword([]byte(*user.PasswordHash), []byte(input.Password)) != nil {
			return nil, ErrDeleteDenied
		}
	case user.TwoFactorEnabled && user.TwoFactorSecret != nil:
		if !s.acceptTOTP(userID, input.Code, *user.TwoFactorSecret) {
			return nil, ErrDeleteDenied
		}
	}

	avatarFile, err := s.userRepo.DeleteAccount(ctx, userID)
	if err != nil {
		return nil, err
	}
	// Its sessions are gone with it; drop what is still cached
	s.pasetoSvc.ForgetAllSessions()
	return avatarFile, nil
}

func (s *authService) Disable2FA(ctx context.Context, userID uuid.UUID, code, password string) error {
	if s.userRepo == nil {
		return ErrDatabaseUnavailable
	}

	if allowed, _, _ := s.attempts.Allow("2fa-disable:"+userID.String(), twoFactorAttemptsPerMin); !allowed {
		return Err2FATooManyAttempts
	}

	user, err := s.userRepo.GetByID(ctx, userID)
	if err != nil {
		return err
	}

	if !user.TwoFactorEnabled {
		return Err2FANotEnabled
	}

	valid := false
	if code != "" && user.TwoFactorSecret != nil {
		valid = s.acceptTOTP(userID, code, *user.TwoFactorSecret)
	}

	if !valid && password != "" && user.PasswordHash != nil {
		if err := bcrypt.CompareHashAndPassword([]byte(*user.PasswordHash), []byte(password)); err == nil {
			valid = true
		}
	}

	if !valid {
		return Err2FADisableDenied
	}

	if err := s.userRepo.Disable2FA(ctx, userID); err != nil {
		return err
	}
	s.revokeOtherSessions(ctx, userID)
	return nil
}

func (s *authService) Verify2FA(ctx context.Context, tempToken, code string) (*model.AuthResponse, error) {
	if s.userRepo == nil {
		return nil, ErrDatabaseUnavailable
	}

	claims, err := s.pasetoSvc.VerifyToken(tempToken)
	if err != nil || claims.Purpose != auth.Purpose2FAChallenge {
		return nil, Err2FASessionInvalid
	}

	userID, err := uuid.Parse(claims.ID)
	if err != nil {
		return nil, Err2FASessionInvalid
	}

	user, err := s.VerifySecondFactor(ctx, userID, code)
	if err != nil {
		if errors.Is(err, repository.ErrUserNotFound) {
			return nil, Err2FASessionInvalid
		}
		return nil, err
	}

	token, err := s.issueSession(ctx, user)
	if err != nil {
		return nil, err
	}

	accounts := s.getConnectedAccounts(ctx, user.ID)

	return &model.AuthResponse{
		Status:  "success",
		Message: "Authentication successful",
		Token:   token,
		User:    user.ToDTOWithAccounts(accounts),
	}, nil
}

func (s *authService) VerifySecondFactor(ctx context.Context, userID uuid.UUID, code string) (*model.User, error) {
	if s.userRepo == nil {
		return nil, ErrDatabaseUnavailable
	}

	// Per-account limit on top of the per-IP limiter, so distributed guessing cannot brute force 6 digits
	if allowed, _, _ := s.attempts.Allow("2fa-verify:"+userID.String(), twoFactorAttemptsPerMin); !allowed {
		return nil, Err2FATooManyAttempts
	}

	user, err := s.userRepo.GetByID(ctx, userID)
	if err != nil {
		return nil, err
	}

	if !user.IsActive {
		return nil, ErrAccountDeactivated
	}

	if !user.TwoFactorEnabled || user.TwoFactorSecret == nil {
		return nil, Err2FANotActive
	}

	trimmedCode := strings.TrimSpace(code)
	valid := s.acceptTOTP(userID, trimmedCode, *user.TwoFactorSecret)

	// Try recovery code validation
	if !valid {
		consumed, err := s.userRepo.ConsumeRecoveryCode(ctx, userID, trimmedCode)
		if err != nil {
			return nil, err
		}
		valid = consumed
	}

	if !valid {
		return nil, Err2FAInvalidCode
	}
	return user, nil
}

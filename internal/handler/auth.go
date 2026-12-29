package handler

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"io"
	"log"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
	"github.com/irvanmalik48/realm-api/internal/auth"
	"github.com/irvanmalik48/realm-api/internal/config"
	"github.com/irvanmalik48/realm-api/internal/model"
	"github.com/irvanmalik48/realm-api/internal/repository"
	"github.com/irvanmalik48/realm-api/internal/service"
	"github.com/irvanmalik48/realm-api/internal/storage"
)

const (
	oauthCookieTTL     = 300 // seconds
	oauthExchangeTTL   = 2 * time.Minute
	oauthLinkTicketTTL = 5 * time.Minute
	uploadTokenTTL     = 10 * time.Minute
	maxNonceLength     = 128
	maxAvatarBytes     = 2 << 20
)

func getUserIDFromLocals(c *fiber.Ctx) (uuid.UUID, bool) {
	val := c.Locals("user_id")
	if id, ok := val.(uuid.UUID); ok {
		return id, true
	}
	return uuid.Nil, false
}

func getSessionIDFromLocals(c *fiber.Ctx) string {
	if sid, ok := c.Locals("session_id").(string); ok {
		return sid
	}
	return ""
}

// sessionContext carries the caller's session ID into service calls.
func sessionContext(c *fiber.Ctx) context.Context {
	return auth.WithSessionID(c.Context(), getSessionIDFromLocals(c))
}

// internalError logs the real cause and returns a generic message to the client.
func internalError(c *fiber.Ctx, op string, err error) error {
	log.Printf("[Auth] %s failed: %v", op, err)
	return ErrorResponse(c, "An internal error occurred. Please try again later.", http.StatusInternalServerError)
}

// usedTokenSet remembers consumed one-time tokens until they expire.
type usedTokenSet struct {
	items map[string]time.Time
	mu    sync.Mutex
}

func (u *usedTokenSet) consume(id string, expiresAt time.Time) bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	now := time.Now()
	for k, exp := range u.items {
		if now.After(exp) {
			delete(u.items, k)
		}
	}
	if _, used := u.items[id]; used {
		return false
	}
	u.items[id] = expiresAt
	return true
}

type AuthHandler struct {
	cfg           *config.Config
	authSvc       service.AuthService
	oauthSvc      service.OAuthService
	pasetoSvc     auth.PasetoService
	adminRepo     repository.AdminRepository
	usedExchanges *usedTokenSet
	sso           UpstreamSignIn
	storageSvc    service.StorageService
}

// UpstreamSignIn is the part of the OIDC provider that Google and GitHub logins hand
// over to when they were started for a single sign-on request.
type UpstreamSignIn interface {
	UpstreamLoginRedirect(ctx context.Context, authRequestID string, user *model.User, provider string) (string, error)
	// WantsFreshSignIn reports whether the app asked for a new sign-in, not an existing one.
	WantsFreshSignIn(ctx context.Context, authRequestID string) bool
	PortalLoginURL(authRequestID, step, errCode string) string
}

// SetSSO lets Google and GitHub logins complete single sign-on requests.
func (h *AuthHandler) SetSSO(sso UpstreamSignIn) {
	h.sso = sso
}

func NewAuthHandler(cfg *config.Config, authSvc service.AuthService, oauthSvc service.OAuthService, pasetoSvc auth.PasetoService) *AuthHandler {
	return &AuthHandler{
		cfg:           cfg,
		authSvc:       authSvc,
		oauthSvc:      oauthSvc,
		pasetoSvc:     pasetoSvc,
		usedExchanges: &usedTokenSet{items: make(map[string]time.Time)},
	}
}

// SetAdminRepo lets GetMe report the caller's admin role.
func (h *AuthHandler) SetAdminRepo(repo repository.AdminRepository) {
	h.adminRepo = repo
}

// SetStorage enables profile picture uploads.
func (h *AuthHandler) SetStorage(svc service.StorageService) {
	h.storageSvc = svc
}

// accountURL is the realm-portal page where people manage their account.
func (h *AuthHandler) accountURL() string {
	return h.portalURL() + "/account"
}

func (h *AuthHandler) portalURL() string {
	if h.cfg != nil && h.cfg.PortalURL != "" {
		return strings.TrimRight(h.cfg.PortalURL, "/")
	}
	return "http://localhost:3002"
}

func (h *AuthHandler) frontendURL() string {
	if h.cfg != nil && h.cfg.FrontendURL != "" {
		return strings.TrimRight(h.cfg.FrontendURL, "/")
	}
	return "http://localhost:3000"
}

func (h *AuthHandler) secureCookies() bool {
	return h.cfg != nil && h.cfg.Environment == "production"
}

func (h *AuthHandler) setTempCookie(c *fiber.Ctx, name, value string) {
	maxAge := oauthCookieTTL
	if value == "" {
		maxAge = -1
	}
	c.Cookie(&fiber.Cookie{
		Name:     name,
		Value:    value,
		MaxAge:   maxAge,
		HTTPOnly: true,
		Secure:   h.secureCookies(),
		SameSite: "Lax",
	})
}

func (h *AuthHandler) Register(c *fiber.Ctx) error {
	var input model.RegisterInput
	if err := c.BodyParser(&input); err != nil {
		return ErrorResponse(c, "Invalid request body. Expected JSON.", http.StatusBadRequest)
	}

	resp, err := h.authSvc.Register(c.Context(), input)
	if err != nil {
		if done, resp := refused(c, err); done {
			return resp
		}
		if errors.Is(err, repository.ErrUserAlreadyExists) {
			return ErrorResponse(c, "An account with this email or username already exists.", http.StatusConflict)
		}
		if errors.Is(err, service.ErrInvalidEmail) || errors.Is(err, service.ErrInvalidUsername) ||
			errors.Is(err, service.ErrPasswordTooShort) || errors.Is(err, service.ErrPasswordTooLong) ||
			errors.Is(err, service.ErrFullNameRequired) || errors.Is(err, service.ErrInvalidAvatarURL) {
			return ErrorResponse(c, err.Error(), http.StatusBadRequest)
		}
		return internalError(c, "register", err)
	}

	return c.Status(http.StatusCreated).JSON(resp)
}

func (h *AuthHandler) Login(c *fiber.Ctx) error {
	var input model.LoginInput
	if err := c.BodyParser(&input); err != nil {
		return ErrorResponse(c, "Invalid request body. Expected JSON.", http.StatusBadRequest)
	}

	resp, err := h.authSvc.Login(c.Context(), input)
	if err != nil {
		if done, resp := refused(c, err); done {
			return resp
		}
		if errors.Is(err, service.ErrAccountDeactivated) {
			return ErrorResponse(c, "Your account has been deactivated. Please contact an administrator.", http.StatusForbidden)
		}
		if errors.Is(err, service.ErrInvalidCredentials) {
			return ErrorResponse(c, "Invalid email/username or password.", http.StatusUnauthorized)
		}
		return internalError(c, "login", err)
	}

	return c.Status(http.StatusOK).JSON(resp)
}

// Logout revokes the caller's current session server-side.
func (h *AuthHandler) Logout(c *fiber.Ctx) error {
	userID, ok := getUserIDFromLocals(c)
	if !ok {
		return ErrorResponse(c, "Unauthorized", http.StatusUnauthorized)
	}
	if err := h.authSvc.Logout(c.Context(), userID, getSessionIDFromLocals(c)); err != nil {
		if errors.Is(err, service.ErrSessionRequired) {
			return ErrorResponse(c, "Unauthorized: no active session", http.StatusUnauthorized)
		}
		return internalError(c, "logout", err)
	}
	return c.Status(http.StatusOK).JSON(fiber.Map{
		"status":  "success",
		"message": "Logged out successfully",
	})
}

// LogoutOthers revokes every session of the caller except the current one.
func (h *AuthHandler) LogoutOthers(c *fiber.Ctx) error {
	userID, ok := getUserIDFromLocals(c)
	if !ok {
		return ErrorResponse(c, "Unauthorized", http.StatusUnauthorized)
	}
	if err := h.authSvc.LogoutOthers(c.Context(), userID, getSessionIDFromLocals(c)); err != nil {
		return internalError(c, "logout other sessions", err)
	}
	return c.Status(http.StatusOK).JSON(fiber.Map{
		"status":  "success",
		"message": "All other sessions have been signed out",
	})
}

func (h *AuthHandler) GetMe(c *fiber.Ctx) error {
	userID, ok := getUserIDFromLocals(c)
	if !ok {
		return ErrorResponse(c, "Unauthorized", http.StatusUnauthorized)
	}

	userDTO, err := h.authSvc.GetProfile(c.Context(), userID)
	if err != nil {
		if errors.Is(err, repository.ErrUserNotFound) {
			return ErrorResponse(c, "User profile not found", http.StatusNotFound)
		}
		return internalError(c, "get profile", err)
	}

	resp := fiber.Map{
		"status": "success",
		"user":   userDTO,
		"admin":  nil,
	}

	if h.adminRepo != nil {
		admin, err := h.adminRepo.GetByUserID(c.Context(), userID)
		if err == nil && admin != nil {
			perms := admin.Permissions
			if perms == nil {
				perms = []string{}
			}
			resp["admin"] = fiber.Map{
				"id":            admin.ID,
				"is_superadmin": admin.IsSuperadmin,
				"permissions":   perms,
			}
		}
	}

	return c.Status(http.StatusOK).JSON(resp)
}

func (h *AuthHandler) UpdateProfile(c *fiber.Ctx) error {
	userID, ok := getUserIDFromLocals(c)
	if !ok {
		return ErrorResponse(c, "Unauthorized: missing user context", http.StatusUnauthorized)
	}

	var input model.UpdateProfileInput
	if err := c.BodyParser(&input); err != nil {
		return ErrorResponse(c, "Invalid request body. Expected JSON.", http.StatusBadRequest)
	}

	userDTO, err := h.authSvc.UpdateProfile(c.Context(), userID, input)
	if err != nil {
		if errors.Is(err, service.ErrFullNameRequired) || errors.Is(err, service.ErrInvalidUsername) || errors.Is(err, service.ErrInvalidAvatarURL) {
			return ErrorResponse(c, err.Error(), http.StatusBadRequest)
		}
		if errors.Is(err, service.ErrUsernameTaken) {
			return ErrorResponse(c, err.Error(), http.StatusConflict)
		}
		return internalError(c, "update profile", err)
	}

	return c.Status(http.StatusOK).JSON(fiber.Map{
		"status":  "success",
		"message": "Profile updated successfully",
		"user":    userDTO,
	})
}

// UploadAvatar stores a picture and makes it the caller's profile picture. The general
// upload endpoint needs the storage:write permission; this one is open to every account,
// so it only takes small files that really are images.
func (h *AuthHandler) UploadAvatar(c *fiber.Ctx) error {
	userID, ok := getUserIDFromLocals(c)
	if !ok {
		return ErrorResponse(c, "Unauthorized", http.StatusUnauthorized)
	}
	if h.storageSvc == nil {
		return ErrorResponse(c, "Picture uploads are unavailable", http.StatusServiceUnavailable)
	}

	header, err := c.FormFile("file")
	if err != nil {
		return ErrorResponse(c, "No picture uploaded. Please provide a 'file' form field.", http.StatusBadRequest)
	}
	if header.Size > maxAvatarBytes {
		return ErrorResponse(c, "The picture must not be larger than 2 MB.", http.StatusRequestEntityTooLarge)
	}
	file, err := header.Open()
	if err != nil {
		return internalError(c, "open avatar upload", err)
	}
	defer func() { _ = file.Close() }()
	data, err := io.ReadAll(file)
	if err != nil {
		return internalError(c, "read avatar upload", err)
	}

	contentType := http.DetectContentType(data)
	if !storage.IsImageMime(contentType) {
		return ErrorResponse(c, "The picture must be a PNG, JPEG, GIF or WebP image.", http.StatusBadRequest)
	}
	if _, imgErr := storage.ProcessImage(bytes.NewReader(data)); imgErr != nil {
		return ErrorResponse(c, "The picture could not be read. It must be a valid image of at most 4096x4096 pixels.", http.StatusBadRequest)
	}

	stored, err := h.storageSvc.Upload(c.Context(), model.AvatarFilename, bytes.NewReader(data), contentType)
	if err != nil {
		return internalError(c, "store avatar", err)
	}
	// Other apps show the picture too, so it needs a full URL whenever ours is known
	avatarURL := stored.URL
	if h.cfg != nil && h.cfg.OIDCIssuer != "" && strings.HasPrefix(avatarURL, "/") {
		avatarURL = strings.TrimRight(h.cfg.OIDCIssuer, "/") + avatarURL
	}
	userDTO, err := h.authSvc.UpdateProfile(c.Context(), userID, model.UpdateProfileInput{AvatarURL: &avatarURL})
	if err != nil {
		if delErr := h.storageSvc.Delete(c.Context(), stored.ID); delErr != nil {
			log.Printf("[Auth] could not remove unused avatar %s: %v", stored.ID, delErr)
		}
		return internalError(c, "set avatar", err)
	}

	return c.Status(http.StatusOK).JSON(fiber.Map{
		"status":  "success",
		"message": "Profile picture updated successfully",
		"user":    userDTO,
	})
}

// OAuthLinkTicket issues a short-lived, unforgeable ticket that lets the browser start an
// OAuth flow which links the provider to the caller's account.
func (h *AuthHandler) OAuthLinkTicket(c *fiber.Ctx) error {
	claims, _ := c.Locals("user_claims").(*model.UserClaims)
	userID, ok := getUserIDFromLocals(c)
	if !ok || claims == nil {
		return ErrorResponse(c, "Unauthorized", http.StatusUnauthorized)
	}

	// A linked account is a new way in, so a stolen session must not be enough to add one
	if err := h.authSvc.RequireRecentSignIn(sessionContext(c), userID); err != nil {
		if done, resp := refused(c, err); done {
			return resp
		}
		return internalError(c, "check sign-in age", err)
	}

	user := &model.User{ID: userID, Email: claims.Email, Username: claims.Username, FullName: claims.FullName, Provider: claims.Provider}
	ticket, err := h.pasetoSvc.GenerateDerivedToken(user, auth.PurposeOAuthLink, claims.Session(), "", oauthLinkTicketTTL)
	if err != nil {
		return internalError(c, "issue oauth link ticket", err)
	}
	return c.Status(http.StatusOK).JSON(fiber.Map{
		"status":     "success",
		"ticket":     ticket,
		"expires_in": int(oauthLinkTicketTTL.Seconds()),
	})
}

// UploadToken issues a short-lived token that is only accepted by the storage upload endpoint,
// so browsers never need to hold the long-lived session token.
func (h *AuthHandler) UploadToken(c *fiber.Ctx) error {
	claims, _ := c.Locals("user_claims").(*model.UserClaims)
	userID, ok := getUserIDFromLocals(c)
	if !ok || claims == nil {
		return ErrorResponse(c, "Unauthorized", http.StatusUnauthorized)
	}

	user := &model.User{ID: userID, Email: claims.Email, Username: claims.Username, FullName: claims.FullName, Provider: claims.Provider}
	token, err := h.pasetoSvc.GenerateDerivedToken(user, auth.PurposeUpload, claims.Session(), "", uploadTokenTTL)
	if err != nil {
		return internalError(c, "issue upload token", err)
	}
	return c.Status(http.StatusOK).JSON(fiber.Map{
		"status":     "success",
		"token":      token,
		"expires_in": int(uploadTokenTTL.Seconds()),
	})
}

func randomState() (string, error) {
	stateBytes := make([]byte, 16)
	if _, err := rand.Read(stateBytes); err != nil {
		return "", err
	}
	return hex.EncodeToString(stateBytes), nil
}

// startOAuth sets the state, link and nonce cookies and redirects to the provider.
func (h *AuthHandler) startOAuth(c *fiber.Ctx, provider string, authURL func(state string, pickAccount bool) string) error {
	state, err := randomState()
	if err != nil {
		return internalError(c, "generate oauth state", err)
	}

	// Linking requires a server-issued ticket; the raw session token is never accepted in the URL.
	linkValue := ""
	if ticket := c.Query("link"); ticket != "" && h.pasetoSvc != nil {
		if _, err := h.pasetoSvc.VerifySession(c.Context(), ticket, auth.PurposeOAuthLink); err != nil {
			return c.Redirect(h.accountURL()+"?error=link_expired", http.StatusTemporaryRedirect)
		}
		linkValue = ticket
	}
	h.setTempCookie(c, "oauth_link_"+provider, linkValue)

	// A single sign-on request (from realm-portal) this login should finish instead of
	// issuing a legacy session. It is only an id; the provider re-checks it at the end.
	ssoRequest := ""
	if id := c.Query("oidc"); id != "" && h.sso != nil && linkValue == "" {
		if _, err := uuid.Parse(id); err == nil {
			ssoRequest = id
		}
	}
	h.setTempCookie(c, "oauth_oidc_"+provider, ssoRequest)
	popup := ""
	if ssoRequest != "" && c.Query("display") == "popup" {
		popup = "1"
	}
	h.setTempCookie(c, "oauth_popup_"+provider, popup)

	// The nonce is generated by the frontend and also kept in its own cookie; it binds the
	// login result to the browser that started the flow (prevents login CSRF / session fixation).
	nonce := c.Query("nonce")
	if len(nonce) > maxNonceLength {
		nonce = ""
	}
	h.setTempCookie(c, "oauth_nonce_"+provider, nonce)
	h.setTempCookie(c, "oauth_state_"+provider, state)

	target := authURL(state, ssoRequest != "" && h.sso.WantsFreshSignIn(c.Context(), ssoRequest))
	if target == "" {
		return ErrorResponse(c, "OAuth provider is not configured on this server", http.StatusNotImplemented)
	}
	return c.Redirect(target, http.StatusTemporaryRedirect)
}

// finishOAuth validates state, then either links the provider or hands the frontend a one-time exchange code.
func (h *AuthHandler) finishOAuth(c *fiber.Ctx, provider string, exchange func(ctx context.Context, code string) (*service.OAuthUserInfo, error)) error {
	code := c.Query("code")
	state := c.Query("state")
	savedState := c.Cookies("oauth_state_" + provider)
	linkTicket := c.Cookies("oauth_link_" + provider)
	nonce := c.Cookies("oauth_nonce_" + provider)
	ssoRequest := c.Cookies("oauth_oidc_" + provider)
	popup := c.Cookies("oauth_popup_"+provider) != ""

	h.setTempCookie(c, "oauth_link_"+provider, "")
	h.setTempCookie(c, "oauth_state_"+provider, "")
	h.setTempCookie(c, "oauth_nonce_"+provider, "")
	h.setTempCookie(c, "oauth_oidc_"+provider, "")
	h.setTempCookie(c, "oauth_popup_"+provider, "")

	frontendURL := h.frontendURL()
	if ssoRequest != "" && h.sso == nil {
		ssoRequest = ""
	}

	if code == "" || state == "" || savedState == "" || subtle.ConstantTimeCompare([]byte(state), []byte(savedState)) != 1 {
		if ssoRequest != "" {
			return h.redirectSSO(c, popup, h.sso.PortalLoginURL(ssoRequest, "", "oauth_state"))
		}
		return c.Redirect(frontendURL+"/login?error=oauth_state", http.StatusTemporaryRedirect)
	}

	userInfo, err := exchange(c.Context(), code)
	if err != nil {
		log.Printf("[Auth] %s oauth exchange failed: %v", provider, err)
		if ssoRequest != "" {
			return h.redirectSSO(c, popup, h.sso.PortalLoginURL(ssoRequest, "", "oauth_failed"))
		}
		return c.Redirect(frontendURL+"/login?error=oauth_failed", http.StatusTemporaryRedirect)
	}

	if ssoRequest != "" {
		return h.finishSSO(c, ssoRequest, popup, provider, userInfo)
	}

	// Linking to an existing, authenticated account
	if linkTicket != "" {
		claims, err := h.pasetoSvc.VerifySession(c.Context(), linkTicket, auth.PurposeOAuthLink)
		if err != nil {
			return c.Redirect(h.accountURL()+"?error=link_expired", http.StatusTemporaryRedirect)
		}
		linkUserID, err := uuid.Parse(claims.ID)
		if err != nil {
			return c.Redirect(h.accountURL()+"?error=link_expired", http.StatusTemporaryRedirect)
		}
		if linkErr := h.authSvc.LinkOAuthAccount(c.Context(), linkUserID, userInfo); linkErr != nil {
			errCode := "link_failed"
			if errors.Is(linkErr, repository.ErrOAuthAccountLinked) {
				errCode = "already_linked"
			} else {
				log.Printf("[Auth] %s link failed: %v", provider, linkErr)
			}
			return c.Redirect(h.accountURL()+"?error="+errCode, http.StatusTemporaryRedirect)
		}
		return c.Redirect(h.accountURL()+"?linked="+provider, http.StatusTemporaryRedirect)
	}

	user, err := h.authSvc.ResolveOAuthUser(c.Context(), userInfo)
	if err != nil {
		errCode := "oauth_failed"
		switch {
		case errors.Is(err, service.ErrAccountDeactivated):
			errCode = "account_deactivated"
		case errors.Is(err, service.ErrOAuthEmailConflict):
			errCode = "email_conflict"
		case errors.Is(err, service.ErrUnverifiedOAuthEmail):
			errCode = "email_unverified"
		default:
			log.Printf("[Auth] %s oauth login failed: %v", provider, err)
		}
		return c.Redirect(frontendURL+"/login?error="+errCode, http.StatusTemporaryRedirect)
	}

	// Hand back a short-lived, single-use code instead of the session token itself.
	exchangeCode, err := h.pasetoSvc.GenerateDerivedToken(user, auth.PurposeOAuthExchange, "", nonce, oauthExchangeTTL)
	if err != nil {
		log.Printf("[Auth] failed to issue oauth exchange code: %v", err)
		return c.Redirect(frontendURL+"/login?error=oauth_failed", http.StatusTemporaryRedirect)
	}

	return c.Redirect(frontendURL+"/api/auth/callback?code="+url.QueryEscape(exchangeCode), http.StatusTemporaryRedirect)
}

// finishSSO resolves the provider identity to a Realm account (finding, linking or
// creating it exactly as a direct login would) and hands it to the OIDC provider, which
// still asks for the account's second factor before the sign-in completes.
func (h *AuthHandler) finishSSO(c *fiber.Ctx, ssoRequest string, popup bool, provider string, userInfo *service.OAuthUserInfo) error {
	user, err := h.authSvc.ResolveOAuthUser(c.Context(), userInfo)
	if err != nil {
		errCode := "oauth_failed"
		switch {
		case errors.Is(err, service.ErrAccountDeactivated):
			errCode = "account_deactivated"
		case errors.Is(err, service.ErrOAuthEmailConflict):
			errCode = "email_conflict"
		case errors.Is(err, service.ErrUnverifiedOAuthEmail):
			errCode = "email_unverified"
		default:
			log.Printf("[Auth] %s sso login failed: %v", provider, err)
		}
		return h.redirectSSO(c, popup, h.sso.PortalLoginURL(ssoRequest, "", errCode))
	}
	target, err := h.sso.UpstreamLoginRedirect(c.Context(), ssoRequest, user, provider)
	if err != nil {
		log.Printf("[Auth] %s sso hand-over failed: %v", provider, err)
		return h.redirectSSO(c, popup, h.sso.PortalLoginURL(ssoRequest, "", "request_expired"))
	}
	return h.redirectSSO(c, popup, target)
}

// redirectSSO sends the browser on to the next step of a single sign-on request. A login
// that ran in a popup ends on the portal's popup page instead, which passes the step's
// parameters to the sign-in page that opened it. They go in the fragment, so the one-time
// completion ticket stays out of server logs; it only works in this browser either way.
func (h *AuthHandler) redirectSSO(c *fiber.Ctx, popup bool, target string) error {
	if popup {
		if _, params, ok := strings.Cut(target, "?"); ok {
			target = h.portalURL() + "/login/popup#" + params
		}
	}
	return c.Redirect(target, http.StatusSeeOther)
}

// ExchangeOAuthCode trades a one-time OAuth exchange code (plus the browser's nonce) for a session,
// or a 2FA challenge when the account requires it.
func (h *AuthHandler) ExchangeOAuthCode(c *fiber.Ctx) error {
	var input struct {
		Code  string `json:"code"`
		Nonce string `json:"nonce"`
	}
	if err := c.BodyParser(&input); err != nil || input.Code == "" {
		return ErrorResponse(c, "Exchange code is required.", http.StatusBadRequest)
	}

	claims, err := h.pasetoSvc.VerifyToken(input.Code)
	if err != nil || claims.Purpose != auth.PurposeOAuthExchange || claims.TokenID == "" {
		return ErrorResponse(c, "Invalid or expired sign-in code. Please try again.", http.StatusUnauthorized)
	}
	if claims.Nonce == "" || subtle.ConstantTimeCompare([]byte(claims.Nonce), []byte(input.Nonce)) != 1 {
		return ErrorResponse(c, "This sign-in was not started from this browser. Please try again.", http.StatusUnauthorized)
	}
	if !h.usedExchanges.consume(claims.TokenID, claims.ExpiresAt) {
		return ErrorResponse(c, "This sign-in code has already been used.", http.StatusUnauthorized)
	}

	userID, err := uuid.Parse(claims.ID)
	if err != nil {
		return ErrorResponse(c, "Invalid or expired sign-in code. Please try again.", http.StatusUnauthorized)
	}

	resp, err := h.authSvc.IssueSessionForUser(c.Context(), userID)
	if err != nil {
		if errors.Is(err, service.ErrAccountDeactivated) {
			return ErrorResponse(c, "Your account has been deactivated. Please contact an administrator.", http.StatusForbidden)
		}
		if errors.Is(err, repository.ErrUserNotFound) {
			return ErrorResponse(c, "Invalid or expired sign-in code. Please try again.", http.StatusUnauthorized)
		}
		return internalError(c, "oauth exchange", err)
	}

	return c.Status(http.StatusOK).JSON(resp)
}

func (h *AuthHandler) GoogleLogin(c *fiber.Ctx) error {
	return h.startOAuth(c, "google", h.oauthSvc.GetGoogleAuthURL)
}

func (h *AuthHandler) GoogleCallback(c *fiber.Ctx) error {
	return h.finishOAuth(c, "google", h.oauthSvc.HandleGoogleCallback)
}

func (h *AuthHandler) GitHubLogin(c *fiber.Ctx) error {
	return h.startOAuth(c, "github", h.oauthSvc.GetGitHubAuthURL)
}

func (h *AuthHandler) GitHubCallback(c *fiber.Ctx) error {
	return h.finishOAuth(c, "github", h.oauthSvc.HandleGitHubCallback)
}

func (h *AuthHandler) CheckAvailability(c *fiber.Ctx) error {
	username := c.Query("username")
	email := c.Query("email")

	if username == "" && email == "" {
		return ErrorResponse(c, "Please provide 'username' or 'email' query parameter", http.StatusBadRequest)
	}

	resp, err := h.authSvc.CheckAvailability(c.Context(), username, email)
	if err != nil {
		return internalError(c, "check availability", err)
	}

	return c.Status(http.StatusOK).JSON(resp)
}

func (h *AuthHandler) SetPassword(c *fiber.Ctx) error {
	userID, ok := getUserIDFromLocals(c)
	if !ok {
		return ErrorResponse(c, "Unauthorized", http.StatusUnauthorized)
	}

	var input model.SetPasswordInput
	if err := c.BodyParser(&input); err != nil {
		return ErrorResponse(c, "Invalid request body. Expected JSON.", http.StatusBadRequest)
	}

	if err := h.authSvc.SetPassword(sessionContext(c), userID, input); err != nil {
		if done, resp := refused(c, err); done {
			return resp
		}
		if errors.Is(err, service.ErrPasswordTooShort) || errors.Is(err, service.ErrPasswordTooLong) ||
			errors.Is(err, service.ErrCurrentPasswordReq) || errors.Is(err, service.ErrCurrentPasswordBad) {
			return ErrorResponse(c, err.Error(), http.StatusBadRequest)
		}
		return internalError(c, "set password", err)
	}

	return c.Status(http.StatusOK).JSON(fiber.Map{
		"status":  "success",
		"message": "Password updated successfully",
	})
}

func (h *AuthHandler) UnlinkOAuth(c *fiber.Ctx) error {
	userID, ok := getUserIDFromLocals(c)
	if !ok {
		return ErrorResponse(c, "Unauthorized", http.StatusUnauthorized)
	}

	provider := strings.ToLower(c.Params("provider"))
	if provider != "google" && provider != "github" {
		return ErrorResponse(c, "Unsupported OAuth provider. Allowed: google, github", http.StatusBadRequest)
	}

	if err := h.authSvc.UnlinkOAuthAccount(sessionContext(c), userID, provider); err != nil {
		if done, resp := refused(c, err); done {
			return resp
		}
		if errors.Is(err, repository.ErrCannotUnlinkLastAuth) {
			return ErrorResponse(c, err.Error(), http.StatusBadRequest)
		}
		return internalError(c, "unlink oauth", err)
	}

	return c.Status(http.StatusOK).JSON(fiber.Map{
		"status":  "success",
		"message": provider + " account unlinked successfully",
	})
}

// twoFactorError maps known 2FA service errors to client-safe responses.
func twoFactorError(c *fiber.Ctx, op string, err error, fallbackStatus int) error {
	if done, resp := refused(c, err); done {
		return resp
	}
	switch {
	case errors.Is(err, service.ErrAccountDeactivated):
		return ErrorResponse(c, "Your account has been deactivated. Please contact an administrator.", http.StatusForbidden)
	case errors.Is(err, service.Err2FASessionInvalid),
		errors.Is(err, service.Err2FANotActive),
		errors.Is(err, service.Err2FAInvalidCode),
		errors.Is(err, service.Err2FAAlreadyEnabled),
		errors.Is(err, service.Err2FANoPendingSecret),
		errors.Is(err, service.Err2FASetupCodeInvalid),
		errors.Is(err, service.Err2FANotEnabled),
		errors.Is(err, service.Err2FADisableDenied):
		return ErrorResponse(c, err.Error(), fallbackStatus)
	default:
		return internalError(c, op, err)
	}
}

func (h *AuthHandler) Verify2FA(c *fiber.Ctx) error {
	var input model.Verify2FARequest
	if err := c.BodyParser(&input); err != nil {
		return ErrorResponse(c, "Invalid request body. Expected JSON.", http.StatusBadRequest)
	}

	if input.TempToken == "" || input.Code == "" {
		return ErrorResponse(c, "Temporary token and 2FA code are required.", http.StatusBadRequest)
	}

	resp, err := h.authSvc.Verify2FA(c.Context(), input.TempToken, input.Code)
	if err != nil {
		return twoFactorError(c, "verify 2fa", err, http.StatusUnauthorized)
	}

	return c.Status(http.StatusOK).JSON(resp)
}

func (h *AuthHandler) Setup2FA(c *fiber.Ctx) error {
	userID, ok := getUserIDFromLocals(c)
	if !ok {
		return ErrorResponse(c, "Unauthorized", http.StatusUnauthorized)
	}

	resp, err := h.authSvc.Setup2FA(sessionContext(c), userID)
	if err != nil {
		if done, resp := refused(c, err); done {
			return resp
		}
		if errors.Is(err, service.Err2FAAlreadyEnabled) {
			return ErrorResponse(c, err.Error(), http.StatusConflict)
		}
		return internalError(c, "setup 2fa", err)
	}

	return c.Status(http.StatusOK).JSON(fiber.Map{
		"status":      "success",
		"secret":      resp.Secret,
		"qr_code":     resp.QRCode,
		"otpauth_url": resp.OtpauthURL,
	})
}

func (h *AuthHandler) Enable2FA(c *fiber.Ctx) error {
	userID, ok := getUserIDFromLocals(c)
	if !ok {
		return ErrorResponse(c, "Unauthorized", http.StatusUnauthorized)
	}

	var input model.Enable2FARequest
	if err := c.BodyParser(&input); err != nil {
		return ErrorResponse(c, "Invalid request body. Expected JSON.", http.StatusBadRequest)
	}

	if input.Code == "" {
		return ErrorResponse(c, "Verification code is required.", http.StatusBadRequest)
	}

	resp, err := h.authSvc.Enable2FA(sessionContext(c), userID, input.Code, "")
	if err != nil {
		return twoFactorError(c, "enable 2fa", err, http.StatusBadRequest)
	}

	return c.Status(http.StatusOK).JSON(resp)
}

func (h *AuthHandler) DeleteAccount(c *fiber.Ctx) error {
	userID, ok := getUserIDFromLocals(c)
	if !ok {
		return ErrorResponse(c, "Unauthorized", http.StatusUnauthorized)
	}
	var input model.DeleteAccountRequest
	if err := c.BodyParser(&input); err != nil {
		return ErrorResponse(c, "Invalid request body. Expected JSON.", http.StatusBadRequest)
	}

	avatarFile, err := h.authSvc.DeleteAccount(sessionContext(c), userID, input)
	if done, resp := refused(c, err); done {
		return resp
	}
	switch {
	case err == nil:
	case errors.Is(err, service.ErrDeleteUsername), errors.Is(err, service.ErrDeleteDenied):
		return ErrorResponse(c, err.Error(), http.StatusBadRequest)
	case errors.Is(err, repository.ErrSuperadminAccount):
		return ErrorResponse(c, "Superadmin accounts cannot be deleted. Have another superadmin remove that role first.", http.StatusForbidden)
	default:
		return internalError(c, "delete account", err)
	}

	// The account is gone either way, so a leftover file is only logged
	if avatarFile != nil && h.storageSvc != nil {
		if err := h.storageSvc.Delete(c.Context(), *avatarFile); err != nil {
			log.Printf("[Auth] could not remove avatar %s of a deleted account: %v", *avatarFile, err)
		}
	}
	return c.Status(http.StatusOK).JSON(fiber.Map{
		"status":  "success",
		"message": "Your account has been deleted",
	})
}

func (h *AuthHandler) Disable2FA(c *fiber.Ctx) error {
	userID, ok := getUserIDFromLocals(c)
	if !ok {
		return ErrorResponse(c, "Unauthorized", http.StatusUnauthorized)
	}

	var input model.Disable2FARequest
	if err := c.BodyParser(&input); err != nil {
		return ErrorResponse(c, "Invalid request body. Expected JSON.", http.StatusBadRequest)
	}

	if input.Code == "" && input.Password == "" {
		return ErrorResponse(c, "A valid 2FA code or password is required to disable two-factor authentication.", http.StatusBadRequest)
	}

	if err := h.authSvc.Disable2FA(sessionContext(c), userID, input.Code, input.Password); err != nil {
		return twoFactorError(c, "disable 2fa", err, http.StatusBadRequest)
	}

	return c.Status(http.StatusOK).JSON(fiber.Map{
		"status":  "success",
		"message": "Two-factor authentication has been disabled successfully",
	})
}

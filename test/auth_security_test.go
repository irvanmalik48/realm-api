package test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
	"github.com/irvanmalik48/realm-api/internal/auth"
	"github.com/irvanmalik48/realm-api/internal/config"
	"github.com/irvanmalik48/realm-api/internal/handler"
	"github.com/irvanmalik48/realm-api/internal/middleware"
	"github.com/irvanmalik48/realm-api/internal/model"
	"github.com/irvanmalik48/realm-api/internal/service"
)

const testPasetoKey = "707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f"

// stubOAuth returns a fixed provider identity for any authorization code.
type stubOAuth struct {
	info *service.OAuthUserInfo
}

func (s *stubOAuth) GetGoogleAuthURL(state string, pickAccount bool) string {
	return "https://accounts.example/auth?state=" + state
}
func (s *stubOAuth) GetGitHubAuthURL(state string, pickAccount bool) string {
	return "https://github.example/auth?state=" + state
}
func (s *stubOAuth) HandleGoogleCallback(ctx context.Context, code string) (*service.OAuthUserInfo, error) {
	return s.info, nil
}
func (s *stubOAuth) HandleGitHubCallback(ctx context.Context, code string) (*service.OAuthUserInfo, error) {
	return s.info, nil
}

type securityEnv struct {
	app    *fiber.App
	repo   *mockUserRepo
	paseto auth.PasetoService
	svc    service.AuthService
	oauth  *stubOAuth
}

func newSecurityEnv(t *testing.T) *securityEnv {
	t.Helper()
	pasetoSvc, err := auth.NewPasetoService(testPasetoKey)
	if err != nil {
		t.Fatalf("paseto: %v", err)
	}
	repo := newMockUserRepo()
	pasetoSvc.SetSessionStore(repo)
	authSvc := service.NewAuthService(repo, pasetoSvc)
	oauth := &stubOAuth{}
	hdlr := handler.NewAuthHandler(&config.Config{FrontendURL: "https://site.example", PortalURL: "https://accounts.example"}, authSvc, oauth, pasetoSvc)

	app := fiber.New()
	v1 := app.Group("/v1/auth")
	v1.Post("/register", hdlr.Register)
	v1.Post("/login", hdlr.Login)
	v1.Post("/logout", middleware.RequireUserAuth(pasetoSvc), hdlr.Logout)
	v1.Get("/me", middleware.RequireUserAuth(pasetoSvc), hdlr.GetMe)
	v1.Patch("/profile", middleware.RequireUserAuth(pasetoSvc), hdlr.UpdateProfile)
	v1.Post("/oauth/link-ticket", middleware.RequireUserAuth(pasetoSvc), hdlr.OAuthLinkTicket)
	v1.Post("/oauth/exchange", hdlr.ExchangeOAuthCode)
	v1.Get("/github", hdlr.GitHubLogin)
	v1.Get("/github/callback", hdlr.GitHubCallback)

	return &securityEnv{app: app, repo: repo, paseto: pasetoSvc, svc: authSvc, oauth: oauth}
}

func (e *securityEnv) register(t *testing.T, email, username string) *model.AuthResponse {
	t.Helper()
	resp, err := e.svc.Register(context.Background(), model.RegisterInput{
		Email: email, Username: username, Password: "CorrectHorse123!", FullName: "Test User",
	})
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	return resp
}

func (e *securityEnv) do(t *testing.T, req *http.Request) *http.Response {
	t.Helper()
	resp, err := e.app.Test(req, -1)
	if err != nil {
		t.Fatalf("request %s %s: %v", req.Method, req.URL, err)
	}
	return resp
}

func bearer(method, path, token string, body any) *http.Request {
	var rdr io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rdr = bytes.NewReader(b)
	}
	req := httptest.NewRequest(method, path, rdr)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	return req
}

func TestSecurity_LogoutRevokesSession(t *testing.T) {
	env := newSecurityEnv(t)
	reg := env.register(t, "logout@example.com", "logoutuser")

	if r := env.do(t, bearer(http.MethodGet, "/v1/auth/me", reg.Token, nil)); r.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 before logout, got %d", r.StatusCode)
	}
	if r := env.do(t, bearer(http.MethodPost, "/v1/auth/logout", reg.Token, nil)); r.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 from logout, got %d", r.StatusCode)
	}
	if r := env.do(t, bearer(http.MethodGet, "/v1/auth/me", reg.Token, nil)); r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 after logout, got %d", r.StatusCode)
	}
}

func TestSecurity_DeactivatedUserTokenRejected(t *testing.T) {
	env := newSecurityEnv(t)
	reg := env.register(t, "deact@example.com", "deactuser")

	env.repo.usersByID[reg.User.ID].IsActive = false
	env.paseto.ForgetAllSessions()

	if r := env.do(t, bearer(http.MethodGet, "/v1/auth/me", reg.Token, nil)); r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for deactivated user, got %d", r.StatusCode)
	}
}

func TestSecurity_PasswordChangeRevokesOtherSessions(t *testing.T) {
	env := newSecurityEnv(t)
	reg := env.register(t, "pwchange@example.com", "pwchange")
	other, err := env.svc.Login(context.Background(), model.LoginInput{Identifier: "pwchange", Password: "CorrectHorse123!"})
	if err != nil {
		t.Fatalf("second login: %v", err)
	}

	current, err := env.paseto.VerifySession(context.Background(), reg.Token)
	if err != nil {
		t.Fatalf("verify current: %v", err)
	}
	ctx := auth.WithSessionID(context.Background(), current.Session())
	oldPw := "CorrectHorse123!"
	if err := env.svc.SetPassword(ctx, reg.User.ID, model.SetPasswordInput{CurrentPassword: &oldPw, NewPassword: "NewHorse456!!"}); err != nil {
		t.Fatalf("set password: %v", err)
	}

	if _, err := env.paseto.VerifySession(context.Background(), reg.Token); err != nil {
		t.Fatalf("current session should survive a password change: %v", err)
	}
	if _, err := env.paseto.VerifySession(context.Background(), other.Token); !errors.Is(err, auth.ErrSessionRevoked) {
		t.Fatalf("other session should be revoked after password change, got %v", err)
	}
}

func TestSecurity_TokenPurposeIsEnforced(t *testing.T) {
	env := newSecurityEnv(t)
	reg := env.register(t, "purpose@example.com", "purposeuser")
	user := env.repo.usersByID[reg.User.ID]
	if user == nil {
		t.Fatal("registered user missing from mock repository")
		return
	}

	challenge, _ := env.paseto.Generate2FATempToken(user, time.Minute)
	if r := env.do(t, bearer(http.MethodGet, "/v1/auth/me", challenge, nil)); r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("2fa challenge token must not authenticate, got %d", r.StatusCode)
	}

	claims, err := env.paseto.VerifySession(context.Background(), reg.Token)
	if err != nil || claims == nil {
		t.Fatalf("verify session: %v", err)
		return
	}
	upload, _ := env.paseto.GenerateDerivedToken(user, auth.PurposeUpload, claims.Session(), "", time.Minute)
	if r := env.do(t, bearer(http.MethodGet, "/v1/auth/me", upload, nil)); r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("upload token must not authenticate general endpoints, got %d", r.StatusCode)
	}
	if _, err := env.paseto.VerifySession(context.Background(), upload, auth.PurposeUpload); err != nil {
		t.Fatalf("upload token should be accepted where uploads are allowed: %v", err)
	}

	// Revoking the parent session kills derived tokens too
	_ = env.svc.Logout(context.Background(), reg.User.ID, claims.Session())
	if _, err := env.paseto.VerifySession(context.Background(), upload, auth.PurposeUpload); err == nil {
		t.Fatalf("upload token must die with its parent session")
	}
}

func TestSecurity_CookieAuthRequiresCSRFHeader(t *testing.T) {
	env := newSecurityEnv(t)
	reg := env.register(t, "csrf@example.com", "csrfuser")

	name := "Changed Name"
	req := httptest.NewRequest(http.MethodPatch, "/v1/auth/profile", strings.NewReader(`{"full_name":"`+name+`"}`))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(&http.Cookie{Name: "realm_auth_token", Value: reg.Token})
	if r := env.do(t, req); r.StatusCode != http.StatusForbidden {
		t.Fatalf("cookie-authenticated PATCH without CSRF header should be 403, got %d", r.StatusCode)
	}

	req2 := httptest.NewRequest(http.MethodPatch, "/v1/auth/profile", strings.NewReader(`{"full_name":"`+name+`"}`))
	req2.Header.Set("Content-Type", "application/json")
	req2.Header.Set("X-Realm-Request", "1")
	req2.AddCookie(&http.Cookie{Name: "realm_auth_token", Value: reg.Token})
	if r := env.do(t, req2); r.StatusCode != http.StatusOK {
		t.Fatalf("cookie-authenticated PATCH with CSRF header should succeed, got %d", r.StatusCode)
	}
}

func TestSecurity_OAuthLoginRespects2FA(t *testing.T) {
	env := newSecurityEnv(t)
	info := &service.OAuthUserInfo{Provider: "github", ProviderID: "gh-2fa", Email: "twofa@example.com", Username: "twofa", EmailVerified: true}
	first, err := env.svc.HandleOAuthLogin(context.Background(), info)
	if err != nil {
		t.Fatalf("first oauth login: %v", err)
	}
	env.repo.usersByID[first.User.ID].TwoFactorEnabled = true
	secret := "JBSWY3DPEHPK3PXP"
	env.repo.usersByID[first.User.ID].TwoFactorSecret = &secret

	resp, err := env.svc.HandleOAuthLogin(context.Background(), info)
	if err != nil {
		t.Fatalf("oauth login: %v", err)
	}
	if !resp.TwoFactorRequired || resp.Token != "" || resp.TempToken == "" {
		t.Fatalf("expected a 2FA challenge without a session token, got %+v", resp)
	}
}

func TestSecurity_OAuthDoesNotAutoLinkUnverifiedLocalAccount(t *testing.T) {
	env := newSecurityEnv(t)
	// Attacker pre-registers the victim's address locally (email is never verified)
	env.register(t, "victim@example.com", "squatter")

	_, err := env.svc.HandleOAuthLogin(context.Background(), &service.OAuthUserInfo{
		Provider: "google", ProviderID: "g-victim", Email: "victim@example.com", Username: "victim", EmailVerified: true,
	})
	if !errors.Is(err, service.ErrOAuthEmailConflict) {
		t.Fatalf("expected ErrOAuthEmailConflict, got %v", err)
	}
}

func callbackRedirect(t *testing.T, env *securityEnv, cookies map[string]string) string {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/v1/auth/github/callback?code=abc&state=st4te", nil)
	cookies["oauth_state_github"] = "st4te"
	for k, v := range cookies {
		req.AddCookie(&http.Cookie{Name: k, Value: v})
	}
	resp := env.do(t, req)
	if resp.StatusCode != http.StatusTemporaryRedirect {
		t.Fatalf("expected redirect from callback, got %d", resp.StatusCode)
	}
	return resp.Header.Get("Location")
}

func TestSecurity_ForgedOAuthLinkCookieIsRejected(t *testing.T) {
	env := newSecurityEnv(t)
	victim := env.register(t, "linkvictim@example.com", "linkvictim")
	env.oauth.info = &service.OAuthUserInfo{Provider: "github", ProviderID: "gh-attacker", Email: "attacker@example.com", Username: "attacker", EmailVerified: true}

	// The old exploit: put the victim's raw user ID in the link cookie
	loc := callbackRedirect(t, env, map[string]string{"oauth_link_github": victim.User.ID.String()})
	if loc != "https://accounts.example/account?error=link_expired" {
		t.Fatalf("forged link cookie must be rejected, redirected to %s", loc)
	}
	if accts := env.repo.oauthAccounts[victim.User.ID]; len(accts) != 0 {
		t.Fatalf("attacker identity was linked to the victim: %+v", accts)
	}
}

func TestSecurity_OAuthLinkWithTicket(t *testing.T) {
	env := newSecurityEnv(t)
	owner := env.register(t, "linkowner@example.com", "linkowner")
	env.oauth.info = &service.OAuthUserInfo{Provider: "github", ProviderID: "gh-owner", Email: "linkowner@example.com", Username: "linkowner", EmailVerified: true}

	r := env.do(t, bearer(http.MethodPost, "/v1/auth/oauth/link-ticket", owner.Token, nil))
	var body struct{ Ticket string }
	_ = json.NewDecoder(r.Body).Decode(&body)
	if body.Ticket == "" {
		t.Fatalf("expected a link ticket, status %d", r.StatusCode)
	}

	loc := callbackRedirect(t, env, map[string]string{"oauth_link_github": body.Ticket})
	if loc != "https://accounts.example/account?linked=github" {
		t.Fatalf("expected successful link, redirected to %s", loc)
	}
	if len(env.repo.oauthAccounts[owner.User.ID]) != 1 {
		t.Fatalf("expected github account linked to owner")
	}
}

func TestSecurity_OAuthExchangeNeedsNonceAndIsSingleUse(t *testing.T) {
	env := newSecurityEnv(t)
	env.oauth.info = &service.OAuthUserInfo{Provider: "github", ProviderID: "gh-exch", Email: "exch@example.com", Username: "exch", EmailVerified: true}

	loc := callbackRedirect(t, env, map[string]string{"oauth_nonce_github": "browser-nonce"})
	if !strings.Contains(loc, "/api/auth/callback?code=") || strings.Contains(loc, "token=") {
		t.Fatalf("callback must return an exchange code, not a session token: %s", loc)
	}
	code := loc[strings.Index(loc, "code=")+5:]
	code = strings.ReplaceAll(code, "%2F", "/")

	if r := env.do(t, bearer(http.MethodPost, "/v1/auth/oauth/exchange", "", map[string]string{"code": code, "nonce": "other-nonce"})); r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("exchange with wrong nonce must fail, got %d", r.StatusCode)
	}

	// Fresh code for the positive path (the failed attempt above did not consume it, but be explicit)
	loc = callbackRedirect(t, env, map[string]string{"oauth_nonce_github": "browser-nonce"})
	code = loc[strings.Index(loc, "code=")+5:]
	req := bearer(http.MethodPost, "/v1/auth/oauth/exchange", "", map[string]string{"code": code, "nonce": "browser-nonce"})
	r := env.do(t, req)
	if r.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(r.Body)
		t.Fatalf("valid exchange should succeed, got %d: %s", r.StatusCode, b)
	}
	var authResp model.AuthResponse
	_ = json.NewDecoder(r.Body).Decode(&authResp)
	if authResp.Token == "" {
		t.Fatalf("expected a session token from exchange")
	}

	if r := env.do(t, bearer(http.MethodPost, "/v1/auth/oauth/exchange", "", map[string]string{"code": code, "nonce": "browser-nonce"})); r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("exchange code reuse must fail, got %d", r.StatusCode)
	}
}

func TestSecurity_LegacyTokenWithoutSessionRejected(t *testing.T) {
	env := newSecurityEnv(t)
	reg := env.register(t, "legacy@example.com", "legacyuser")
	user := env.repo.usersByID[reg.User.ID]
	if user == nil {
		t.Fatal("registered user missing from mock repository")
		return
	}

	// A token minted without a stored session (e.g. before this change) cannot be revoked, so it is refused
	orphan, _ := env.paseto.GenerateToken(user, time.Hour)
	if _, err := env.paseto.VerifySession(context.Background(), orphan); !errors.Is(err, auth.ErrSessionRevoked) {
		t.Fatalf("expected orphan token to be rejected, got %v", err)
	}
	_ = uuid.Nil
}

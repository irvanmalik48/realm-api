package test

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/irvanmalik48/realm-api/internal/auth"
	"github.com/irvanmalik48/realm-api/internal/config"
	"github.com/irvanmalik48/realm-api/internal/repository"
	"github.com/irvanmalik48/realm-api/internal/router"
)

// TestPasswordChangeEndsOtherSSOSessions signs one user in from two browsers and another
// user from a third, then changes the first user's password: only their other browser is
// signed out, tokens included.
func TestPasswordChangeEndsOtherSSOSessions(t *testing.T) {
	e := setupOIDC(t)
	const password = "CorrectHorse123!"
	erin := e.newUser("erin", password, "")
	frank := e.newUser("frank", password, "")

	inner, err := auth.NewPasetoService("707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f")
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Load()
	cfg.StorageDir = t.TempDir()
	app := router.New(cfg, e.db, &router.ServerDeps{OIDC: e.srv, Paseto: e.srv.WrapPaseto(inner, repository.NewUserRepository(e.db))})

	signIn := func(user uuid.UUID) (*http.Client, tokenResponse) {
		t.Helper()
		browser := newBrowser()
		verifier, portal := e.authorize(browser, e.appID, nil)
		_, body := e.portalPost("/v1/oidc/login/password", map[string]string{"auth_request_id": portal.Query().Get("authRequestID"),
			"identifier": e.username(user), "password": password})
		completion, _ := body["redirect_url"].(string)
		status, tokens := e.exchange(e.appID, e.appSecret, e.finish(browser, completion), verifier)
		if status != http.StatusOK {
			t.Fatalf("exchange: %d", status)
		}
		return browser, tokens
	}
	call := func(method, path, token, body string) int {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Realm-Request", "1")
		resp, err := app.Test(req, 10000)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	refresh := func(token string) int {
		status, _ := e.token(e.appID, e.appSecret, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {token}})
		return status
	}
	// Without a usable session, an app's sign-in leads to the portal's sign-in page.
	asksToSignIn := func(browser *http.Client) bool {
		_, next := e.authorize(browser, e.appID, nil)
		return next.Host == "portal.test"
	}

	here, hereTokens := signIn(erin)
	there, thereTokens := signIn(erin)
	other, otherTokens := signIn(frank)

	// A sign-in that passed the old password but was not finished yet
	late := newBrowser()
	_, latePortal := e.authorize(late, e.appID, nil)
	_, lateBody := e.portalPost("/v1/oidc/login/password", map[string]string{"auth_request_id": latePortal.Query().Get("authRequestID"),
		"identifier": e.username(erin), "password": password})
	lateCompletion, _ := lateBody["redirect_url"].(string)
	if lateCompletion == "" {
		t.Fatalf("no completion url: %v", lateBody)
	}

	if got := call(http.MethodPost, "/v1/auth/password", hereTokens.AccessToken,
		`{"current_password":"`+password+`","new_password":"AnotherHorse456!"}`); got != http.StatusOK {
		t.Fatalf("change password: %d", got)
	}

	if got := call(http.MethodGet, "/v1/auth/me", thereTokens.AccessToken, ""); got != http.StatusUnauthorized {
		t.Errorf("other browser's access token still works: %d", got)
	}
	if got := refresh(thereTokens.RefreshToken); got == http.StatusOK {
		t.Error("other browser's refresh token still works")
	}
	if !asksToSignIn(there) {
		t.Error("other browser is still signed in")
	}

	if resp := mustGet(t, late, lateCompletion); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("sign-in started with the old password could be finished: %d", resp.StatusCode)
	}

	for name, s := range map[string]struct {
		browser *http.Client
		tokens  tokenResponse
	}{"changing browser": {here, hereTokens}, "another user": {other, otherTokens}} {
		if got := call(http.MethodGet, "/v1/auth/me", s.tokens.AccessToken, ""); got != http.StatusOK {
			t.Errorf("%s: access token refused: %d", name, got)
		}
		if got := refresh(s.tokens.RefreshToken); got != http.StatusOK {
			t.Errorf("%s: refresh refused: %d", name, got)
		}
		if asksToSignIn(s.browser) {
			t.Errorf("%s: signed out", name)
		}
	}
}

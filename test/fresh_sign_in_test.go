package test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
	"github.com/irvanmalik48/realm-api/internal/auth"
	"github.com/irvanmalik48/realm-api/internal/clientip"
	"github.com/irvanmalik48/realm-api/internal/config"
	"github.com/irvanmalik48/realm-api/internal/oidc"
	"github.com/irvanmalik48/realm-api/internal/ratelimit"
	"github.com/irvanmalik48/realm-api/internal/repository"
	"github.com/irvanmalik48/realm-api/internal/router"
)

// oidcApp serves REST with the provider of e and its registered first-party apps.
func oidcApp(t *testing.T, e *oidcEnv, limiter *ratelimit.Limiter) *fiber.App {
	t.Helper()
	inner, err := auth.NewPasetoService("707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f")
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Load()
	cfg.StorageDir = t.TempDir()
	cfg.StorageBackend = "local"
	cfg.GoogleClientID, cfg.GoogleClientSecret = "google-id", "google-secret"
	cfg.GitHubClientID, cfg.GitHubClientSecret = "github-id", "github-secret"
	return router.New(cfg, e.db, &router.ServerDeps{OIDC: e.srv, Limiter: limiter,
		Paseto:  e.srv.WrapPaseto(inner, repository.NewUserRepository(e.db)),
		Clients: clientip.NewResolver(clientip.PrivateNetworks, oidc.NewApps(e.db))})
}

// TestFreshSignInThroughProvider covers accounts that can only sign in with Google or
// GitHub: deleting one takes a new round trip to the provider as the same account.
func TestFreshSignInThroughProvider(t *testing.T) {
	e := setupOIDC(t)
	app := oidcApp(t, e, nil)
	users := repository.NewUserRepository(e.db)
	jane, kurt := e.newUser("jane", "CorrectHorse123!", ""), e.newUser("kurt", "CorrectHorse123!", "")
	exec := func(sql string) {
		t.Helper()
		if _, err := e.db.Pool.Exec(e.ctx, sql, jane); err != nil {
			t.Fatal(err)
		}
	}
	exec(`UPDATE users SET password_hash = NULL WHERE id = $1`)

	browser := newBrowser()
	// signIn completes the open request as user, the way the provider's callback does.
	signIn := func(user uuid.UUID, extra url.Values) string {
		t.Helper()
		verifier, portal := e.authorize(browser, e.appID, extra)
		if portal.Host != "portal.test" {
			t.Fatalf("an existing session was used instead of a new sign-in: %s", portal)
		}
		account, err := users.GetByID(e.ctx, user)
		if err != nil {
			t.Fatal(err)
		}
		next, err := e.srv.UpstreamLoginRedirect(e.ctx, portal.Query().Get("authRequestID"), account, "google")
		if err != nil {
			t.Fatal(err)
		}
		status, tokens := e.exchange(e.appID, e.appSecret, e.finish(browser, next), verifier)
		if status != http.StatusOK {
			t.Fatalf("exchange: %d", status)
		}
		return tokens.AccessToken
	}
	remove := func(token string, user uuid.UUID) (int, any) {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "/v1/auth/delete-account", strings.NewReader(`{"username":"`+e.username(user)+`"}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := app.Test(req, 10000)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		out := map[string]any{}
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out["code"]
	}
	denied := func(step, token string) {
		t.Helper()
		if status, code := remove(token, jane); status != http.StatusForbidden || code != "reauth_required" {
			t.Errorf("%s: %d %v", step, status, code)
		}
	}

	stolen := signIn(jane, nil)
	exec(`UPDATE oidc_sessions SET auth_time = NOW() - INTERVAL '20 minutes' WHERE user_id = $1`)
	denied("old sign-in", stolen)

	// Single sign-on through the existing session gives new tokens, but no newer sign-in.
	verifier, callback := e.authorize(browser, e.appID, nil)
	if callback.Host == "portal.test" {
		t.Fatal("the existing session was not used")
	}
	status, silent := e.exchange(e.appID, e.appSecret, e.codeFrom(browser, callback.String()), verifier)
	if status != http.StatusOK {
		t.Fatalf("exchange: %d", status)
	}
	denied("existing session", silent.AccessToken)

	// Somebody else's provider account signs that person in; jane's sign-in stays old. This
	// happens in a second browser, as signing in ends the first one's session.
	owner := browser
	browser = newBrowser()
	other := signIn(kurt, url.Values{"prompt": {"login"}})
	denied("another account signed in", stolen)
	if status, _ := remove(other, jane); status != http.StatusBadRequest {
		t.Errorf("another account's session with jane's username: %d", status)
	}

	browser = owner
	for name, extra := range map[string]url.Values{"prompt": {"prompt": {"login"}}, "max_age": {"max_age": {"900"}}} {
		exec(`UPDATE oidc_sessions SET auth_time = NOW() - INTERVAL '20 minutes' WHERE user_id = $1`)
		fresh := signIn(jane, extra)
		var recent bool
		if err := e.db.Pool.QueryRow(e.ctx, `SELECT max(auth_time) > NOW() - INTERVAL '1 minute' FROM oidc_sessions WHERE user_id = $1`, jane).Scan(&recent); err != nil || !recent {
			t.Fatalf("%s: the new sign-in was not recorded: %v", name, err)
		}
		stolen = fresh
	}
	if status, code := remove(stolen, jane); status != http.StatusOK {
		t.Errorf("after a new sign-in with the same account: %d %v", status, code)
	}
}

// TestProviderShowsAccountPicker checks what is asked of Google and GitHub.
func TestProviderShowsAccountPicker(t *testing.T) {
	e := setupOIDC(t)
	app := oidcApp(t, e, nil)
	for name, c := range map[string]struct {
		extra url.Values
		want  string
	}{
		"ordinary sign-in": {nil, ""},
		"prompt=login":     {url.Values{"prompt": {"login"}}, "select_account"},
		"max_age":          {url.Values{"max_age": {"900"}}, "select_account"},
	} {
		_, portal := e.authorize(newBrowser(), e.appID, c.extra)
		for _, provider := range []string{"google", "github"} {
			resp, err := app.Test(httptest.NewRequest(http.MethodGet, "/v1/auth/"+provider+"?oidc="+portal.Query().Get("authRequestID"), nil), 10000)
			if err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
			target, err := url.Parse(resp.Header.Get("Location"))
			if err != nil || target.Host == "" || target.Query().Get("prompt") != c.want {
				t.Errorf("%s with %s: %d %s", name, provider, resp.StatusCode, target)
			}
		}
	}
}

// TestVisitorHeadersBesideOtherCredentials checks that the two visitor headers work next to a
// user's bearer token and next to the token endpoint's own client login.
func TestVisitorHeadersBesideOtherCredentials(t *testing.T) {
	e := setupOIDC(t)
	limiter := ratelimit.New()
	t.Cleanup(limiter.Close)
	app := oidcApp(t, e, limiter)

	lena := e.newUser("lena", "CorrectHorse123!", "")
	browser := newBrowser()
	verifier, portal := e.authorize(browser, e.appID, nil)
	_, body := e.portalPost("/v1/oidc/login/password", map[string]string{"auth_request_id": portal.Query().Get("authRequestID"),
		"identifier": e.username(lena), "password": "CorrectHorse123!"})
	completion, _ := body["redirect_url"].(string)
	status, tokens := e.exchange(e.appID, e.appSecret, e.finish(browser, completion), verifier)
	if status != http.StatusOK || tokens.RefreshToken == "" {
		t.Fatalf("exchange: %d", status)
	}

	const busy, quiet = "203.0.113.1", "203.0.113.2"
	// spend uses up a policy for the busy visitor, as that visitor's own requests would.
	spend := func(policy ratelimit.Policy) {
		client := clientip.Client{}.Vouch(e.appID, busy)
		for range policy.Rule.Burst + 1 {
			limiter.Check(client, "", policy)
		}
	}
	send := func(req *http.Request, visitor, app1, secret string) int {
		t.Helper()
		req.Header.Set(clientip.HeaderVisitor, visitor)
		req.Header.Set(clientip.HeaderApp, appAuth(app1, secret))
		resp, err := app.Test(req, 10000)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	// limited retries, because the limits refill while a slow machine is still sending.
	limited := func(policy ratelimit.Policy, call func() int) bool {
		for range 20 {
			spend(policy)
			if call() == http.StatusTooManyRequests {
				return true
			}
		}
		return false
	}

	me := func(visitor, secret string) int {
		req := httptest.NewRequest(http.MethodGet, "/v1/auth/me", nil)
		req.Header.Set("Authorization", "Bearer "+tokens.AccessToken)
		return send(req, visitor, e.appID, secret)
	}
	if !limited(ratelimit.Overall, func() int { return me(busy, e.appSecret) }) {
		t.Error("the general limit does not count the named visitor")
	}
	if got := me(quiet, e.appSecret); got != http.StatusOK {
		t.Errorf("another visitor with a bearer token: %d", got)
	}
	spend(ratelimit.Overall)
	if got := me(busy, "wrong"); got != http.StatusOK {
		t.Errorf("wrong app secret must fall back to the connecting address: %d", got)
	}

	refresh := func(visitor, headerApp, headerSecret string, inForm bool) int {
		form := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tokens.RefreshToken}}
		if inForm {
			form.Set("client_id", e.appID)
			form.Set("client_secret", e.appSecret)
		}
		req := httptest.NewRequest(http.MethodPost, "/oauth2/token", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if !inForm {
			req.SetBasicAuth(url.QueryEscape(e.appID), url.QueryEscape(e.appSecret))
		}
		return send(req, visitor, headerApp, headerSecret)
	}
	for _, inForm := range []bool{false, true} {
		if !limited(ratelimit.Backchannel, func() int { return refresh(busy, e.appID, e.appSecret, inForm) }) {
			t.Errorf("client login in the form %v: refreshes do not count the named visitor", inForm)
		}
		// Another app's valid credentials do not count here, so this uses the connecting address
		if got := refresh(busy, e.mfaAppID, e.mfaAppSecret, inForm); got == http.StatusTooManyRequests {
			t.Errorf("client login in the form %v: a different app named the visitor", inForm)
		}
	}
	if got := refresh(quiet, e.appID, e.appSecret, false); got != http.StatusOK {
		t.Errorf("another visitor's refresh: %d", got)
	}
}

// TestPortalSignInRoutesCountVisitors checks the two general limits in front of the sign-in
// API: with both headers they count the visitor, with only the address they cannot.
func TestPortalSignInRoutesCountVisitors(t *testing.T) {
	e := setupOIDC(t)
	limiter := ratelimit.New()
	t.Cleanup(limiter.Close)
	app := oidcApp(t, e, limiter)
	var portalID string
	if err := e.db.Pool.QueryRow(e.ctx, `SELECT id FROM oidc_clients WHERE name = 'Portal' AND id LIKE 'portal-%' ORDER BY created_at DESC LIMIT 1`).Scan(&portalID); err != nil {
		t.Fatal(err)
	}
	call := func(route, visitor string, both bool) int {
		t.Helper()
		method, body := http.MethodGet, ""
		if strings.HasPrefix(route, "/v1/oidc/login/") {
			method, body = http.MethodPost, `{"auth_request_id":"`+uuid.NewString()+`"}`
		}
		req := httptest.NewRequest(method, route, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.SetBasicAuth(portalID, e.portalSecret)
		req.Header.Set(clientip.HeaderVisitor, visitor)
		if both {
			req.Header.Set(clientip.HeaderApp, appAuth(portalID, e.portalSecret))
		}
		resp, err := app.Test(req, 10000)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	busy := clientip.Client{}.Vouch(portalID, "203.0.113.1")
	// app.Test connects from 0.0.0.0
	address := clientip.Client{Addr: netip.IPv4Unspecified()}
	limited := func(client clientip.Client, policy ratelimit.Policy, send func() int) bool {
		for range 20 {
			for spent := true; spent; {
				_, spent = limiter.Check(client, "", policy)
			}
			if send() == http.StatusTooManyRequests {
				return true
			}
		}
		return false
	}
	routes := []string{"/v1/oidc/login/password", "/v1/oidc/login/2fa", "/v1/oidc/auth-requests/" + uuid.NewString()}
	for _, policy := range []ratelimit.Policy{ratelimit.Overall, ratelimit.Backchannel} {
		for _, route := range routes {
			if !limited(busy, policy, func() int { return call(route, "203.0.113.1", true) }) {
				t.Errorf("%s: %s does not count the visitor", route, policy.Name)
			}
			if got := call(route, "203.0.113.2", true); got == http.StatusTooManyRequests {
				t.Errorf("%s: one visitor's %s stopped another", route, policy.Name)
			}
			if !limited(address, policy, func() int { return call(route, "203.0.113.3", false) }) {
				t.Errorf("%s: %s counted a visitor named without %s", route, policy.Name, clientip.HeaderApp)
			}
			if got := call(route, "203.0.113.4", true); got == http.StatusTooManyRequests {
				t.Errorf("%s: %s of the address stopped a named visitor", route, policy.Name)
			}
		}
	}
}

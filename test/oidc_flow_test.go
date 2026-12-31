package test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/google/uuid"
	"github.com/irvanmalik48/realm-api/internal/auth"
	"github.com/irvanmalik48/realm-api/internal/config"
	"github.com/irvanmalik48/realm-api/internal/database"
	internalGRPC "github.com/irvanmalik48/realm-api/internal/grpc"
	"github.com/irvanmalik48/realm-api/internal/oidc"
	"github.com/irvanmalik48/realm-api/internal/repository"
	"github.com/irvanmalik48/realm-api/internal/router"
	"github.com/irvanmalik48/realm-api/internal/service"
	realmv1 "github.com/irvanmalik48/realm-api/pkg/pb/realm/v1"
	"github.com/pquerna/otp/totp"
	"golang.org/x/crypto/bcrypt"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	status2 "google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
)

const testOIDCSecret = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"

type oidcEnv struct {
	t            *testing.T
	ctx          context.Context
	db           *database.DB
	srv          *oidc.Server
	issuer       string
	portalSecret string
	appSecret    string
	appID        string
	mfaAppID     string
	mfaAppSecret string
	redirectURI  string
}

func newBrowser() *http.Client {
	jar, _ := cookiejar.New(nil)
	return &http.Client{
		Jar:           jar,
		Timeout:       10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func setupOIDC(t *testing.T) *oidcEnv {
	dsn := os.Getenv("REALM_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("REALM_TEST_DATABASE_URL not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	t.Cleanup(cancel)
	db, err := database.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Close)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	issuer := "http://" + ln.Addr().String()

	users := repository.NewUserRepository(db)
	paseto, err := auth.NewPasetoService("707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f")
	if err != nil {
		t.Fatal(err)
	}
	suffix := uuid.NewString()[:8]
	env := &oidcEnv{t: t, ctx: ctx, db: db, issuer: issuer, redirectURI: "http://127.0.0.1/cb",
		appID: "test-app-" + suffix, mfaAppID: "test-mfa-" + suffix}
	portalID := "portal-" + suffix

	srv, err := oidc.New(ctx, &oidc.Options{
		Issuer: issuer, Secret: testOIDCSecret, PortalURL: "http://portal.test", PortalClientID: portalID, UpstreamProviders: []string{"google", "github"},
	}, db, users, service.NewAuthService(users, paseto))
	if err != nil {
		t.Fatal(err)
	}
	env.srv = srv
	httpSrv := &http.Server{Handler: srv.Handler(), ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = httpSrv.Serve(ln) }()
	t.Cleanup(func() { _ = httpSrv.Close() })

	mk := func(in *oidc.ClientInput) string {
		secret, err := oidc.CreateClient(ctx, db, in)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = db.Pool.Exec(context.Background(), `DELETE FROM oidc_clients WHERE id = $1`, in.ID) })
		return secret
	}
	env.portalSecret = mk(&oidc.ClientInput{ID: portalID, Name: "Portal", RedirectURIs: []string{"http://portal.test/cb"}, FirstParty: true, DevMode: true})
	env.appSecret = mk(&oidc.ClientInput{ID: env.appID, Name: "Test App", RedirectURIs: []string{env.redirectURI},
		PostLogoutRedirectURIs: []string{"http://127.0.0.1/bye"}, FirstParty: true, AllowRefresh: true, DevMode: true})
	env.mfaAppSecret = mk(&oidc.ClientInput{ID: env.mfaAppID, Name: "MFA App", RedirectURIs: []string{env.redirectURI},
		FirstParty: true, RequireMFA: true, DevMode: true})
	return env
}

func (e *oidcEnv) newUser(name, password, totpSecret string) uuid.UUID {
	e.t.Helper()
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.MinCost)
	if err != nil {
		e.t.Fatal(err)
	}
	suffix := uuid.NewString()[:8]
	var id uuid.UUID
	err = e.db.Pool.QueryRow(e.ctx, `
		INSERT INTO users (email, username, full_name, password_hash, two_factor_enabled, two_factor_secret)
		VALUES ($1, $2, $3, $4, $5, NULLIF($6, '')) RETURNING id`,
		name+"-"+suffix+"@example.test", name+"_"+suffix, name, string(hash), totpSecret != "", totpSecret).Scan(&id)
	if err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(func() { _, _ = e.db.Pool.Exec(context.Background(), `DELETE FROM users WHERE id = $1`, id) })
	return id
}

func (e *oidcEnv) username(id uuid.UUID) string {
	var u string
	if err := e.db.Pool.QueryRow(e.ctx, `SELECT username FROM users WHERE id = $1`, id).Scan(&u); err != nil {
		e.t.Fatal(err)
	}
	return u
}

func pkce() (verifier, challenge string) {
	verifier = base64.RawURLEncoding.EncodeToString([]byte(uuid.NewString() + uuid.NewString()))
	sum := sha256.Sum256([]byte(verifier))
	return verifier, base64.RawURLEncoding.EncodeToString(sum[:])
}

func mustGet(t *testing.T, c *http.Client, u string) *http.Response {
	t.Helper()
	resp, err := c.Get(u)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	return resp
}

func location(t *testing.T, resp *http.Response) *url.URL {
	t.Helper()
	if resp.StatusCode != http.StatusFound && resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("expected redirect, got %d for %s", resp.StatusCode, resp.Request.URL)
	}
	u, err := resp.Location()
	if err != nil {
		t.Fatal(err)
	}
	return u
}

// authorize starts a flow and returns the URL the provider sent the browser to after /oidc/login.
func (e *oidcEnv) authorize(browser *http.Client, clientID string, extra url.Values) (verifier string, next *url.URL) {
	e.t.Helper()
	verifier, challenge := pkce()
	q := url.Values{
		"client_id": {clientID}, "redirect_uri": {e.redirectURI}, "response_type": {"code"},
		"scope": {"openid profile email offline_access"}, "state": {"st-1"}, "nonce": {"n-1"},
		"code_challenge": {challenge}, "code_challenge_method": {"S256"},
	}
	for k, v := range extra {
		q[k] = v
	}
	loginEntry := location(e.t, mustGet(e.t, browser, e.issuer+"/oauth2/authorize?"+q.Encode()))
	if loginEntry.Path != "/oidc/login" {
		return verifier, loginEntry
	}
	return verifier, location(e.t, mustGet(e.t, browser, loginEntry.String()))
}

func (e *oidcEnv) portalPost(path string, body any) (int, map[string]any) {
	e.t.Helper()
	raw, _ := json.Marshal(body)
	req, _ := http.NewRequestWithContext(e.ctx, http.MethodPost, e.issuer+path, strings.NewReader(string(raw)))
	req.Header.Set("Content-Type", "application/json")
	var portalID string
	if err := e.db.Pool.QueryRow(e.ctx, `SELECT id FROM oidc_clients WHERE name = 'Portal' AND id LIKE 'portal-%' ORDER BY created_at DESC LIMIT 1`).Scan(&portalID); err != nil {
		e.t.Fatal(err)
	}
	req.SetBasicAuth(portalID, e.portalSecret)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	out := map[string]any{}
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

// finish follows a completion URL in the browser and returns the authorization code.
func (e *oidcEnv) finish(browser *http.Client, completionURL string) string {
	e.t.Helper()
	callback := location(e.t, mustGet(e.t, browser, completionURL))
	return e.codeFrom(browser, callback.String())
}

func (e *oidcEnv) codeFrom(browser *http.Client, callbackURL string) string {
	e.t.Helper()
	final := location(e.t, mustGet(e.t, browser, callbackURL))
	if final.Query().Get("state") != "st-1" || final.Query().Get("code") == "" {
		e.t.Fatalf("unexpected client redirect %s", final)
	}
	return final.Query().Get("code")
}

type tokenResponse struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	IDToken      string `json:"id_token"`
	Error        string `json:"error"`
}

func (e *oidcEnv) token(clientID, secret string, form url.Values) (int, tokenResponse) {
	e.t.Helper()
	req, _ := http.NewRequestWithContext(e.ctx, http.MethodPost, e.issuer+"/oauth2/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(url.QueryEscape(clientID), url.QueryEscape(secret))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	var out tokenResponse
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func (e *oidcEnv) exchange(clientID, secret, code, verifier string) (int, tokenResponse) {
	return e.token(clientID, secret, url.Values{"grant_type": {"authorization_code"}, "code": {code},
		"redirect_uri": {e.redirectURI}, "code_verifier": {verifier}})
}

func (e *oidcEnv) idClaims(idToken string) map[string]any {
	e.t.Helper()
	resp, err := http.Get(e.issuer + "/oauth2/keys")
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	var jwks jose.JSONWebKeySet
	if err := json.NewDecoder(resp.Body).Decode(&jwks); err != nil {
		e.t.Fatal(err)
	}
	sig, err := jose.ParseSignedCompact(idToken, []jose.SignatureAlgorithm{jose.EdDSA})
	if err != nil {
		e.t.Fatal(err)
	}
	keys := jwks.Key(sig.Signatures[0].Header.KeyID)
	if len(keys) != 1 {
		e.t.Fatalf("signing key %q not in JWKS", sig.Signatures[0].Header.KeyID)
	}
	payload, err := sig.Verify(keys[0].Key)
	if err != nil {
		e.t.Fatalf("ID token signature invalid: %v", err)
	}
	claims := map[string]any{}
	if err := json.Unmarshal(payload, &claims); err != nil {
		e.t.Fatal(err)
	}
	return claims
}

func TestOIDCAuthorizationCodeFlow(t *testing.T) {
	e := setupOIDC(t)
	alice := e.newUser("alice", "CorrectHorse123!", "")

	// Discovery advertises EdDSA and S256 only.
	resp, err := http.Get(e.issuer + "/.well-known/openid-configuration")
	if err != nil {
		t.Fatal(err)
	}
	disco, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if !strings.Contains(string(disco), `"EdDSA"`) || !strings.Contains(string(disco), `"S256"`) {
		t.Fatalf("unexpected discovery document: %s", disco)
	}

	browser := newBrowser()
	_, portal := e.authorize(browser, e.appID, nil)
	if portal.Host != "portal.test" || portal.Path != "/login" {
		t.Fatalf("expected portal login, got %s", portal)
	}
	reqID := portal.Query().Get("authRequestID")

	// Only the portal client may use the login API.
	badReq, _ := http.NewRequestWithContext(e.ctx, http.MethodGet, e.issuer+"/v1/oidc/auth-requests/"+reqID, nil)
	badReq.SetBasicAuth(e.appID, e.appSecret)
	if r, err := http.DefaultClient.Do(badReq); err != nil || r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("non-portal client reached the login API: %v %v", r, err)
	}

	if code, _ := e.portalPost("/v1/oidc/login/password", map[string]string{"auth_request_id": reqID, "identifier": e.username(alice), "password": "wrong"}); code != http.StatusUnauthorized {
		t.Fatalf("wrong password: got %d", code)
	}
	code, body := e.portalPost("/v1/oidc/login/password", map[string]string{"auth_request_id": reqID, "identifier": e.username(alice), "password": "CorrectHorse123!"})
	if code != http.StatusOK || body["status"] != "complete" {
		t.Fatalf("password login: %d %v", code, body)
	}
	completion, _ := body["redirect_url"].(string)

	// The completion URL is useless in any other browser (login CSRF).
	if r := mustGet(t, newBrowser(), completion); r.StatusCode != http.StatusBadRequest {
		t.Fatalf("completion redeemed in a foreign browser: %d", r.StatusCode)
	}

	authCode := e.finish(browser, completion)
	if status, _ := e.exchange(e.appID, e.appSecret, authCode, "wrong-verifier-wrong-verifier-wrong-verifier"); status == http.StatusOK {
		t.Fatal("token issued with a wrong PKCE verifier")
	}

	// A wrong verifier consumed the code; run the flow again in the same browser (SSO: no portal).
	verifier, callback := e.authorize(browser, e.appID, nil)
	if callback.Path != "/oauth2/authorize/callback" {
		t.Fatalf("SSO session should skip the portal, went to %s", callback)
	}
	authCode = e.codeFrom(browser, callback.String())
	status, tokens := e.exchange(e.appID, e.appSecret, authCode, verifier)
	if status != http.StatusOK || tokens.AccessToken == "" || tokens.RefreshToken == "" || tokens.IDToken == "" {
		t.Fatalf("code exchange: %d %+v", status, tokens)
	}
	if status, _ := e.exchange(e.appID, e.appSecret, authCode, verifier); status == http.StatusOK {
		t.Fatal("authorization code was accepted twice")
	}

	claims := e.idClaims(tokens.IDToken)
	if claims["sub"] != alice.String() || claims["nonce"] != "n-1" || claims["iss"] != e.issuer || claims["acr"] != "pwd" {
		t.Fatalf("unexpected ID token claims: %v", claims)
	}

	// Userinfo and gRPC-side verification.
	uiReq, _ := http.NewRequestWithContext(e.ctx, http.MethodGet, e.issuer+"/oauth2/userinfo", nil)
	uiReq.Header.Set("Authorization", "Bearer "+tokens.AccessToken)
	uiResp, err := http.DefaultClient.Do(uiReq)
	if err != nil {
		t.Fatal(err)
	}
	var userinfo map[string]any
	_ = json.NewDecoder(uiResp.Body).Decode(&userinfo)
	_ = uiResp.Body.Close()
	if userinfo["sub"] != alice.String() || userinfo["preferred_username"] != e.username(alice) || userinfo["email"] == nil {
		t.Fatalf("unexpected userinfo: %v", userinfo)
	}
	info, err := e.srv.VerifyAccessToken(e.ctx, tokens.AccessToken)
	if err != nil || info.UserID != alice || info.ClientID != e.appID {
		t.Fatalf("VerifyAccessToken: %+v %v", info, err)
	}
	if _, err := e.srv.VerifyAccessToken(e.ctx, "garbage"); !errors.Is(err, oidc.ErrInvalidAccessToken) {
		t.Fatalf("garbage token: %v", err)
	}

	// Refresh rotation and reuse detection.
	status, rotated := e.token(e.appID, e.appSecret, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tokens.RefreshToken}})
	if status != http.StatusOK || rotated.RefreshToken == "" || rotated.RefreshToken == tokens.RefreshToken {
		t.Fatalf("refresh: %d %+v", status, rotated)
	}
	// A second refresh right away (parallel requests from one browser) still works.
	status, parallel := e.token(e.appID, e.appSecret, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tokens.RefreshToken}})
	if status != http.StatusOK || parallel.RefreshToken == "" || parallel.RefreshToken == rotated.RefreshToken {
		t.Fatalf("refresh within the reuse grace: %d %+v", status, parallel)
	}
	// Once the grace has passed, reusing it is theft.
	if _, err := e.db.Pool.Exec(e.ctx,
		`UPDATE oidc_refresh_tokens SET used_at = NOW() - INTERVAL '1 minute' WHERE used_at IS NOT NULL`); err != nil {
		t.Fatal(err)
	}
	if status, _ := e.token(e.appID, e.appSecret, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tokens.RefreshToken}}); status == http.StatusOK {
		t.Fatal("a used refresh token was accepted again")
	}
	if status, _ := e.token(e.appID, e.appSecret, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rotated.RefreshToken}}); status == http.StatusOK {
		t.Fatal("reuse did not revoke the rest of the token family")
	}
	if _, err := e.srv.VerifyAccessToken(e.ctx, rotated.AccessToken); err == nil {
		t.Fatal("access token survived revocation of its family")
	}

	// prompt=none in a browser without a session returns login_required to the client.
	_, back := e.authorize(newBrowser(), e.appID, url.Values{"prompt": {"none"}})
	if back.Query().Get("error") != "login_required" {
		t.Fatalf("prompt=none: %s", back)
	}

	// PKCE is mandatory.
	noPKCE := url.Values{"client_id": {e.appID}, "redirect_uri": {e.redirectURI}, "response_type": {"code"}, "scope": {"openid"}, "state": {"s"}}
	r := mustGet(t, newBrowser(), e.issuer+"/oauth2/authorize?"+noPKCE.Encode())
	if loc, _ := r.Location(); loc == nil || loc.Query().Get("error") != "invalid_request" {
		t.Fatalf("authorize without PKCE was not rejected: %d %v", r.StatusCode, loc)
	}

	// An MFA-only client refuses a password-only user, even with a live SSO session.
	_, mfaPortal := e.authorize(browser, e.mfaAppID, nil)
	if mfaPortal.Host != "portal.test" {
		t.Fatalf("password-only session satisfied an MFA client: %s", mfaPortal)
	}
	if code, _ := e.portalPost("/v1/oidc/login/password", map[string]string{"auth_request_id": mfaPortal.Query().Get("authRequestID"),
		"identifier": e.username(alice), "password": "CorrectHorse123!"}); code != http.StatusForbidden {
		t.Fatalf("MFA client accepted a password-only login: %d", code)
	}

	// Logout ends the browser's SSO session and the tokens issued under it.
	logout := url.Values{"client_id": {e.appID}, "post_logout_redirect_uri": {"http://127.0.0.1/bye"}, "id_token_hint": {tokens.IDToken}}
	bye := location(t, mustGet(t, browser, e.issuer+"/oauth2/end_session?"+logout.Encode()))
	if bye.Host != "127.0.0.1" || bye.Path != "/bye" {
		t.Fatalf("unexpected logout redirect %s", bye)
	}
	if _, after := e.authorize(browser, e.appID, nil); after.Host != "portal.test" {
		t.Fatalf("SSO session survived logout: %s", after)
	}
}

func TestOIDCSecondFactor(t *testing.T) {
	e := setupOIDC(t)
	key, err := totp.Generate(totp.GenerateOpts{Issuer: "realm-test", AccountName: "bob"})
	if err != nil {
		t.Fatal(err)
	}
	bob := e.newUser("bob", "CorrectHorse123!", key.Secret())

	browser := newBrowser()
	verifier, portal := e.authorize(browser, e.mfaAppID, nil)
	reqID := portal.Query().Get("authRequestID")

	// The second factor cannot be submitted before the password.
	if code, _ := e.portalPost("/v1/oidc/login/2fa", map[string]string{"auth_request_id": reqID, "code": "000000"}); code != http.StatusBadRequest {
		t.Fatalf("2FA before password: %d", code)
	}
	code, body := e.portalPost("/v1/oidc/login/password", map[string]string{"auth_request_id": reqID, "identifier": e.username(bob), "password": "CorrectHorse123!"})
	if code != http.StatusOK || body["status"] != "2fa_required" {
		t.Fatalf("password step: %d %v", code, body)
	}
	if code, _ := e.portalPost("/v1/oidc/login/2fa", map[string]string{"auth_request_id": reqID, "code": "000000"}); code != http.StatusUnauthorized {
		t.Fatalf("wrong 2FA code: %d", code)
	}
	otp, err := totp.GenerateCode(key.Secret(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	code, body = e.portalPost("/v1/oidc/login/2fa", map[string]string{"auth_request_id": reqID, "code": otp})
	if code != http.StatusOK || body["status"] != "complete" {
		t.Fatalf("2FA step: %d %v", code, body)
	}
	completion, _ := body["redirect_url"].(string)
	authCode := e.finish(browser, completion)
	status, tokens := e.exchange(e.mfaAppID, e.mfaAppSecret, authCode, verifier)
	if status != http.StatusOK {
		t.Fatalf("exchange: %d %+v", status, tokens)
	}
	claims := e.idClaims(tokens.IDToken)
	amr, _ := claims["amr"].([]any)
	if claims["acr"] != "mfa" || !slices.Contains(amr, any("otp")) || !slices.Contains(amr, any("mfa")) {
		t.Fatalf("expected MFA claims, got %v", claims)
	}
}

// TestOIDCMountedServices checks the provider through the real Fiber router and that its
// access tokens authenticate gRPC calls.
func TestOIDCMountedServices(t *testing.T) {
	e := setupOIDC(t)
	carol := e.newUser("carol", "CorrectHorse123!", "")

	cfg := config.Load()
	cfg.StorageDir = t.TempDir()
	app := router.New(cfg, e.db, &router.ServerDeps{OIDC: e.srv})
	resp, err := app.Test(httptest.NewRequest(http.MethodGet, "/.well-known/openid-configuration", nil), 5000)
	if err != nil {
		t.Fatal(err)
	}
	disco, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(disco), e.issuer+"/oauth2/token") {
		t.Fatalf("discovery through Fiber: %d %s", resp.StatusCode, disco)
	}

	browser := newBrowser()
	verifier, portal := e.authorize(browser, e.appID, nil)
	_, body := e.portalPost("/v1/oidc/login/password", map[string]string{"auth_request_id": portal.Query().Get("authRequestID"),
		"identifier": e.username(carol), "password": "CorrectHorse123!"})
	completion, _ := body["redirect_url"].(string)
	status, tokens := e.exchange(e.appID, e.appSecret, e.finish(browser, completion), verifier)
	if status != http.StatusOK {
		t.Fatalf("exchange: %d", status)
	}

	grpcSrv := internalGRPC.NewServer(cfg, e.db, &internalGRPC.ServerDeps{OIDC: e.srv})
	lis := bufconn.Listen(bufSize)
	go func() { _ = grpcSrv.Serve(lis) }()
	t.Cleanup(grpcSrv.Stop)
	conn, err := grpc.NewClient("passthrough://bufnet",
		grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) { return lis.Dial() }),
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	ctx := metadata.AppendToOutgoingContext(e.ctx, "authorization", "Bearer "+tokens.AccessToken)
	profile, err := realmv1.NewAuthServiceClient(conn).GetProfile(ctx, &realmv1.GetProfileRequest{})
	if err != nil {
		t.Fatalf("GetProfile with an OIDC access token: %v", err)
	}
	if profile.GetUser().GetId() != carol.String() {
		t.Fatalf("GetProfile returned %q, want %q", profile.GetUser().GetId(), carol)
	}

	bad := metadata.AppendToOutgoingContext(e.ctx, "authorization", "Bearer not-a-token")
	if _, err := realmv1.NewAuthServiceClient(conn).GetProfile(bad, &realmv1.GetProfileRequest{}); status2.Code(err) != codes.Unauthenticated {
		t.Fatalf("invalid token: got %v, want Unauthenticated", err)
	}
}

// TestOIDCTokensOnRESTAndAbilityPermissions checks that PASETO-protected REST routes accept
// provider access tokens (including derived upload tokens) and that admin routes are
// decided by the caller's CASL rules, deny overrides included.
func TestOIDCTokensOnRESTAndAbilityPermissions(t *testing.T) {
	e := setupOIDC(t)
	dave := e.newUser("dave", "CorrectHorse123!", "")

	users := repository.NewUserRepository(e.db)
	inner, err := auth.NewPasetoService("707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f")
	if err != nil {
		t.Fatal(err)
	}
	bridged := e.srv.WrapPaseto(inner, users)

	cfg := config.Load()
	cfg.StorageDir = t.TempDir()
	app := router.New(cfg, e.db, &router.ServerDeps{OIDC: e.srv, Paseto: bridged})

	browser := newBrowser()
	verifier, portal := e.authorize(browser, e.appID, nil)
	_, body := e.portalPost("/v1/oidc/login/password", map[string]string{"auth_request_id": portal.Query().Get("authRequestID"),
		"identifier": e.username(dave), "password": "CorrectHorse123!"})
	completion, _ := body["redirect_url"].(string)
	status, tokens := e.exchange(e.appID, e.appSecret, e.finish(browser, completion), verifier)
	if status != http.StatusOK {
		t.Fatalf("exchange: %d", status)
	}

	call := func(method, path string) int {
		req := httptest.NewRequest(method, path, nil)
		req.Header.Set("Authorization", "Bearer "+tokens.AccessToken)
		req.Header.Set("X-Realm-Request", "1")
		resp, err := app.Test(req, 10000)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}

	if got := call(http.MethodGet, "/v1/auth/me"); got != http.StatusOK {
		t.Fatalf("/v1/auth/me with an OIDC token: %d", got)
	}

	// Apps of others may know who signed in, but not act as that user.
	setFirstParty := func(own bool) {
		if _, err := e.db.Pool.Exec(e.ctx, `UPDATE oidc_clients SET first_party = $2 WHERE id = $1`, e.appID, own); err != nil {
			t.Fatal(err)
		}
	}
	setFirstParty(false)
	for _, path := range []string{"/v1/auth/me", "/v1/notes", "/v1/authz/apps"} {
		if got := call(http.MethodGet, path); got != http.StatusUnauthorized {
			t.Errorf("%s with the token of a third-party app: %d", path, got)
		}
	}
	userinfo, _ := http.NewRequestWithContext(e.ctx, http.MethodGet, e.issuer+"/oauth2/userinfo", nil)
	userinfo.Header.Set("Authorization", "Bearer "+tokens.AccessToken)
	if got, err := http.DefaultClient.Do(userinfo); err != nil || got.StatusCode != http.StatusOK {
		t.Errorf("userinfo for a third-party app: %v %v", got, err)
	} else {
		_ = got.Body.Close()
	}
	setFirstParty(true)

	// Upload tokens derived from an OIDC call live as long as its SSO session.
	req := httptest.NewRequest(http.MethodPost, "/v1/auth/upload-token", nil)
	req.Header.Set("Authorization", "Bearer "+tokens.AccessToken)
	req.Header.Set("X-Realm-Request", "1")
	resp, err := app.Test(req, 10000)
	if err != nil {
		t.Fatal(err)
	}
	var upload map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&upload)
	_ = resp.Body.Close()
	uploadToken, _ := upload["token"].(string)
	if resp.StatusCode != http.StatusOK || uploadToken == "" {
		t.Fatalf("upload token: %d %v", resp.StatusCode, upload)
	}
	if _, err := bridged.VerifySession(e.ctx, uploadToken, auth.PurposeUpload); err != nil {
		t.Fatalf("derived upload token rejected: %v", err)
	}

	// Admin routes follow CASL: nothing, then a role, then a deny override.
	if got := call(http.MethodGet, "/v1/users"); got != http.StatusForbidden {
		t.Fatalf("users:read without rules: %d", got)
	}
	var roleID uuid.UUID
	if err := e.db.Pool.QueryRow(e.ctx, `INSERT INTO authz_roles (key, name, rules) VALUES ($1, 'Directory', '[{"action":"read","subject":"api:users"}]') RETURNING id`,
		"directory-"+uuid.NewString()[:8]).Scan(&roleID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = e.db.Pool.Exec(context.Background(), `DELETE FROM authz_roles WHERE id = $1`, roleID) })
	if _, err := e.db.Pool.Exec(e.ctx, `INSERT INTO authz_role_assignments (user_id, role_id, created_by) VALUES ($1, $2, $1)`, dave, roleID); err != nil {
		t.Fatal(err)
	}
	if got := call(http.MethodGet, "/v1/users"); got != http.StatusOK {
		t.Fatalf("users:read through a role: %d", got)
	}
	if got := call(http.MethodPatch, "/v1/users/"+dave.String()); got != http.StatusForbidden {
		t.Fatalf("users:manage must still be refused: %d", got)
	}
	if _, err := e.db.Pool.Exec(e.ctx, `INSERT INTO authz_user_overrides (user_id, effect, rule) VALUES ($1, 'deny', '{"action":"read","subject":"api:users"}')`, dave); err != nil {
		t.Fatal(err)
	}
	if got := call(http.MethodGet, "/v1/users"); got != http.StatusForbidden {
		t.Fatalf("deny override ignored: %d", got)
	}

	// Ending the SSO session stops the access token and every token derived from it.
	logout := url.Values{"client_id": {e.appID}, "post_logout_redirect_uri": {"http://127.0.0.1/bye"}, "id_token_hint": {tokens.IDToken}}
	mustGet(t, browser, e.issuer+"/oauth2/end_session?"+logout.Encode())
	if got := call(http.MethodGet, "/v1/auth/me"); got != http.StatusUnauthorized {
		t.Fatalf("access token survived logout: %d", got)
	}
	// Session checks are cached for up to 15 seconds, as for PASETO sessions.
	bridged.ForgetAllSessions()
	if _, err := bridged.VerifySession(e.ctx, uploadToken, auth.PurposeUpload); err == nil {
		t.Fatal("upload token survived logout")
	}
}

// TestOIDCUpstreamProviders covers Google/GitHub logins handed over to a sign-in request:
// they finish without a password, still owe the account's second factor, and only work
// in the browser that started the request.
func TestOIDCUpstreamProviders(t *testing.T) {
	e := setupOIDC(t)
	users := repository.NewUserRepository(e.db)
	key, err := totp.Generate(totp.GenerateOpts{Issuer: "realm-test", AccountName: "frank"})
	if err != nil {
		t.Fatal(err)
	}
	erin := e.newUser("erin", "CorrectHorse123!", "")
	frank := e.newUser("frank", "CorrectHorse123!", key.Secret())

	browser := newBrowser()
	verifier, portal := e.authorize(browser, e.appID, nil)
	reqID := portal.Query().Get("authRequestID")
	erinUser, err := users.GetByID(e.ctx, erin)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.srv.UpstreamLoginRedirect(e.ctx, reqID, erinUser, "myspace"); err == nil {
		t.Fatal("an unknown provider was accepted")
	}
	next, err := e.srv.UpstreamLoginRedirect(e.ctx, reqID, erinUser, "google")
	if err != nil || !strings.Contains(next, "/oidc/login/complete?") {
		t.Fatalf("google login without 2FA: %q %v", next, err)
	}
	if r := mustGet(t, newBrowser(), next); r.StatusCode != http.StatusBadRequest {
		t.Fatalf("provider completion redeemed in a foreign browser: %d", r.StatusCode)
	}
	status, tokens := e.exchange(e.appID, e.appSecret, e.finish(browser, next), verifier)
	if status != http.StatusOK {
		t.Fatalf("exchange: %d", status)
	}
	amr, _ := e.idClaims(tokens.IDToken)["amr"].([]any)
	if !slices.Contains(amr, any("google")) || slices.Contains(amr, any("pwd")) {
		t.Fatalf("unexpected amr for a Google login: %v", amr)
	}

	// An account with 2FA continues at the portal's code step.
	browser = newBrowser()
	verifier, portal = e.authorize(browser, e.appID, nil)
	reqID = portal.Query().Get("authRequestID")
	frankUser, err := users.GetByID(e.ctx, frank)
	if err != nil {
		t.Fatal(err)
	}
	next, err = e.srv.UpstreamLoginRedirect(e.ctx, reqID, frankUser, "github")
	if err != nil {
		t.Fatal(err)
	}
	step, _ := url.Parse(next)
	if step.Host != "portal.test" || step.Query().Get("step") != "2fa" {
		t.Fatalf("2FA account was not sent to the code step: %s", next)
	}
	otp, err := totp.GenerateCode(key.Secret(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	code, body := e.portalPost("/v1/oidc/login/2fa", map[string]string{"auth_request_id": reqID, "code": otp})
	if code != http.StatusOK || body["status"] != "complete" {
		t.Fatalf("2FA after GitHub: %d %v", code, body)
	}
	completion, _ := body["redirect_url"].(string)
	status, tokens = e.exchange(e.appID, e.appSecret, e.finish(browser, completion), verifier)
	if status != http.StatusOK {
		t.Fatalf("exchange: %d", status)
	}
	claims := e.idClaims(tokens.IDToken)
	amr, _ = claims["amr"].([]any)
	if claims["acr"] != "mfa" || !slices.Contains(amr, any("github")) || !slices.Contains(amr, any("otp")) {
		t.Fatalf("expected GitHub plus OTP, got %v", claims)
	}
}

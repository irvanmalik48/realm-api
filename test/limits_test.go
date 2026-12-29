package test

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/irvanmalik48/realm-api/internal/auth"
	"github.com/irvanmalik48/realm-api/internal/clientip"
	"github.com/irvanmalik48/realm-api/internal/config"
	internalGRPC "github.com/irvanmalik48/realm-api/internal/grpc"
	"github.com/irvanmalik48/realm-api/internal/grpc/interceptors"
	"github.com/irvanmalik48/realm-api/internal/model"
	"github.com/irvanmalik48/realm-api/internal/ratelimit"
	"github.com/irvanmalik48/realm-api/internal/repository"
	"github.com/irvanmalik48/realm-api/internal/router"
	"github.com/irvanmalik48/realm-api/internal/service"
	realmv1 "github.com/irvanmalik48/realm-api/pkg/pb/realm/v1"
	"github.com/pquerna/otp/totp"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

type knownApp struct{ id, secret string }

func (a knownApp) VerifyApp(_ context.Context, id, secret string) bool {
	return id == a.id && secret == a.secret
}

func appAuth(id, secret string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(id+":"+secret))
}

type limitEnv struct {
	t       *testing.T
	conn    *grpc.ClientConn
	limiter *ratelimit.Limiter
	base    string
}

// setupLimits serves REST and gRPC on real sockets with one shared limiter.
func setupLimits(t *testing.T) *limitEnv {
	t.Helper()
	t.Setenv("PASETO_SYMMETRIC_KEY", "707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f")
	cfg := config.Load()
	cfg.StorageDir = t.TempDir()
	cfg.StorageBackend = "local"
	limiter := ratelimit.New()
	t.Cleanup(limiter.Close)
	clients := clientip.NewResolver(clientip.PrivateNetworks, knownApp{"realm-site", "s3cret"})

	app := router.New(cfg, nil, &router.ServerDeps{Limiter: limiter, Clients: clients})
	rest, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = app.Listener(rest) }()
	t.Cleanup(func() { _ = app.ShutdownWithTimeout(time.Second) })

	server := internalGRPC.NewServer(cfg, nil, &internalGRPC.ServerDeps{
		TokenRepo: newMockTokenRepo(), PasteRepo: newMockPasteRepository(), Limiter: limiter, Clients: clients,
	})
	rpc, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = server.Serve(rpc) }()
	t.Cleanup(server.Stop)
	conn, err := grpc.NewClient(rpc.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return &limitEnv{t: t, base: "http://" + rest.Addr().String(), conn: conn, limiter: limiter}
}

func (e *limitEnv) do(method, path, body string, headers map[string]string) *http.Response {
	e.t.Helper()
	req, err := http.NewRequest(method, e.base+path, strings.NewReader(body))
	if err != nil {
		e.t.Fatal(err)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	return resp
}

// TestVisitorAddressNeedsProof checks that naming a visitor only works for realm's own apps:
// anyone else could otherwise get a fresh limit with every request.
func TestVisitorAddressNeedsProof(t *testing.T) {
	const path = "/v1/auth/check?username=someone"
	named := func(auth string, n int) map[string]string {
		h := map[string]string{clientip.HeaderVisitor: fmt.Sprintf("203.0.113.%d", n)}
		if auth != "" {
			h[clientip.HeaderApp] = auth
		}
		return h
	}
	for name, credentials := range map[string]string{
		"no credentials":       "",
		"wrong secret":         appAuth("realm-site", "wrong"),
		"not one of our apps":  appAuth("someone-else", "s3cret"),
		"malformed credential": "Basic !!!",
	} {
		t.Run(name, func(t *testing.T) {
			e := setupLimits(t)
			limited := false
			for n := range ratelimit.Availability.Rule.Burst + 1 {
				limited = e.do(http.MethodGet, path, "", named(credentials, n)).StatusCode == http.StatusTooManyRequests
			}
			if !limited {
				t.Error("changing the visitor address escaped the limit")
			}
		})
	}
	t.Run("own app", func(t *testing.T) {
		e := setupLimits(t)
		good := appAuth("realm-site", "s3cret")
		for n := range ratelimit.Availability.Rule.Burst {
			if got := e.do(http.MethodGet, path, "", named(good, 1)).StatusCode; got == http.StatusTooManyRequests {
				t.Fatalf("limited after %d requests", n)
			}
		}
		resp := e.do(http.MethodGet, path, "", named(good, 1))
		wait, err := strconv.Atoi(resp.Header.Get("Retry-After"))
		if resp.StatusCode != http.StatusTooManyRequests || err != nil || wait < 1 {
			t.Fatalf("got %d with Retry-After %q", resp.StatusCode, resp.Header.Get("Retry-After"))
		}
		if got := e.do(http.MethodGet, path, "", named(good, 2)).StatusCode; got == http.StatusTooManyRequests {
			t.Error("one visitor's limit stopped another")
		}
	})
}

// TestPublicReadsAreNotBlocked covers images and health checks, which the blog's host asks
// for on behalf of every visitor from a few addresses.
func TestPublicReadsAreNotBlocked(t *testing.T) {
	e := setupLimits(t)
	image := "/v1/storage/" + uuid.NewString()
	for n := range ratelimit.Overall.Rule.Burst + 100 {
		path := "/v1/health"
		if n%2 == 0 {
			path = image
		}
		if got := e.do(http.MethodGet, path, "", nil).StatusCode; got == http.StatusTooManyRequests {
			t.Fatalf("%s limited after %d requests", path, n)
		}
	}
	if got := e.do(http.MethodGet, "/v1/posts", "", nil).StatusCode; got == http.StatusTooManyRequests {
		t.Error("public reads used up the limit for everything else")
	}
}

func TestRequestBodyLimits(t *testing.T) {
	e := setupLimits(t)
	big := `{"message":"` + strings.Repeat("a", 2<<20) + `"}`
	req, _ := http.NewRequest(http.MethodPost, e.base+"/v1/auth/login", strings.NewReader(big))
	req.Header.Set("Content-Type", "application/json")
	// The server may close the connection while the body is still being sent
	if resp, err := http.DefaultClient.Do(req); err == nil {
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusRequestEntityTooLarge {
			t.Errorf("2 MB sign-in body: %d", resp.StatusCode)
		}
	}

	var packed bytes.Buffer
	zw := gzip.NewWriter(&packed)
	_, _ = zw.Write([]byte(big))
	_ = zw.Close()
	if got := e.do(http.MethodPost, "/v1/auth/login", packed.String(), map[string]string{"Content-Encoding": "gzip"}).StatusCode; got != http.StatusUnsupportedMediaType {
		t.Errorf("compressed body: %d", got)
	}
}

// TestMethodLimitCoverage fails when a gRPC method has no entry in MethodLimits.
func TestMethodLimitCoverage(t *testing.T) {
	cfg := config.Load()
	cfg.StorageDir = t.TempDir()
	server := internalGRPC.NewServer(cfg, nil, &internalGRPC.ServerDeps{TokenRepo: newMockTokenRepo()})
	defer server.Stop()
	exposed := map[string]bool{}
	for svc, info := range server.GetServiceInfo() {
		for _, m := range info.Methods {
			name := "/" + svc + "/" + m.Name
			exposed[name] = true
			if _, ok := interceptors.MethodLimits[name]; !ok {
				t.Errorf("method %s has no entry in interceptors.MethodLimits", name)
			}
		}
	}
	for name := range interceptors.MethodLimits {
		if !exposed[name] && name != "/grpc.health.v1.Health/List" {
			t.Errorf("limit for %s names a method the server does not expose", name)
		}
	}
}

// TestPasteLimitIsShared checks that REST and gRPC count together.
func TestPasteLimitIsShared(t *testing.T) {
	e := setupLimits(t)
	client := realmv1.NewPasteServiceClient(e.conn)
	for range ratelimit.PasteCreate.Shared.Burst / 2 {
		e.do(http.MethodPost, "/v1/pastes", `{"content":"hello"}`, nil)
		if _, err := client.CreatePaste(context.Background(), &realmv1.CreatePasteRequest{Content: "hello"}); status.Code(err) == codes.ResourceExhausted {
			t.Fatal("limited too early")
		}
	}
	var trailer metadata.MD
	_, err := client.CreatePaste(context.Background(), &realmv1.CreatePasteRequest{Content: "hello"}, grpc.Trailer(&trailer))
	if status.Code(err) != codes.ResourceExhausted || len(trailer.Get("retry-after")) != 1 {
		t.Errorf("gRPC: %v, retry-after %v", err, trailer.Get("retry-after"))
	}
	if got := e.do(http.MethodPost, "/v1/pastes", `{"content":"hello"}`, nil).StatusCode; got != http.StatusTooManyRequests {
		t.Errorf("REST: %d", got)
	}
}

func visitor(addr string) context.Context {
	return clientip.NewContext(context.Background(), clientip.Client{Addr: clientip.ParsePeer(addr + ":1"), App: "realm-pbin", Vouched: true})
}

// TestNamedVisitorsGetTheStrictPasteLimit checks the numbers for apps that name the visitor.
func TestNamedVisitorsGetTheStrictPasteLimit(t *testing.T) {
	e := setupLimits(t)
	post := func(ip string) int {
		return e.do(http.MethodPost, "/v1/pastes", `{"content":"hello"}`, map[string]string{
			clientip.HeaderVisitor: ip, clientip.HeaderApp: appAuth("realm-site", "s3cret")}).StatusCode
	}
	for n := range ratelimit.PasteCreate.Rule.Burst {
		if post("203.0.113.1") == http.StatusTooManyRequests {
			t.Fatalf("limited after %d pastes", n)
		}
	}
	if got := post("203.0.113.1"); got != http.StatusTooManyRequests {
		t.Errorf("over the limit: %d", got)
	}
	if post("203.0.113.2") == http.StatusTooManyRequests {
		t.Error("one visitor stopped another")
	}
}

// TestPasteStorageIsBounded checks the cap on stored bytes. Small pastes work again as soon
// as a little of it has refilled, so a flood of large ones does not block the address for long.
func TestPasteStorageIsBounded(t *testing.T) {
	limiter := ratelimit.New()
	t.Cleanup(limiter.Close)
	svc := service.NewPasteService(newMockPasteRepository(), limiter)
	large := &model.CreatePasteRequest{Content: strings.Repeat("a", 10<<20)}
	for _, c := range []struct {
		ctx   context.Context
		name  string
		bytes int
	}{
		{from("203.0.113.1"), "shared address", ratelimit.PasteBytes.Shared.Burst},
		{visitor("203.0.113.1"), "named visitor", ratelimit.PasteBytes.Rule.Burst},
	} {
		// One more fits once: each address refills a little while the test runs
		stored := 0
		var err error
		for err == nil && stored <= c.bytes {
			if _, err = svc.CreatePaste(c.ctx, large, nil); err == nil {
				stored += len(large.Content)
			}
		}
		var exceeded *ratelimit.Exceeded
		if !errors.As(err, &exceeded) || !errors.Is(err, service.ErrPasteQuota) || stored != c.bytes {
			t.Errorf("%s: stored %d of %d bytes, then %v", c.name, stored, c.bytes, err)
			continue
		}
		if exceeded.Wait <= 0 || exceeded.Wait > 3*time.Hour {
			t.Errorf("%s: wait %v", c.name, exceeded.Wait)
		}
	}
	if _, err := svc.CreatePaste(from("203.0.113.2"), large, nil); err != nil {
		t.Errorf("another address: %v", err)
	}
}

// TestContactIgnoresClaimedAddress checks that the address in the message grants no new limit.
func TestContactIgnoresClaimedAddress(t *testing.T) {
	e := setupLimits(t)
	client := realmv1.NewContactServiceClient(e.conn)
	var err error
	for n := range ratelimit.ContactRelay.Burst + 1 {
		_, err = client.SendMessage(context.Background(), &realmv1.SendMessageRequest{
			Name: "Someone", Email: "a@example.test", Subject: "Hello there", Message: "A message that is long enough", IpAddress: fmt.Sprintf("198.51.100.%d", n)})
	}
	if status.Code(err) != codes.ResourceExhausted {
		t.Errorf("got %v, want ResourceExhausted", err)
	}
}

// frozenLimiter never refills, so slow password hashing does not change what a test counts.
func frozenLimiter() *ratelimit.Limiter {
	start := time.Now()
	return ratelimit.NewWithClock(func() time.Time { return start })
}

func from(addr string) context.Context {
	return clientip.NewContext(context.Background(), clientip.Client{Addr: clientip.ParsePeer(addr + ":1")})
}

// TestPastePasswordGuesses checks that guessing is limited for each caller alone, so nobody
// can lock others out, and that wrong guesses do not use up a burn-after-read paste.
func TestPastePasswordGuesses(t *testing.T) {
	limiter := frozenLimiter()
	t.Cleanup(limiter.Close)
	svc := service.NewPasteService(newMockPasteRepository(), limiter)
	password, burn := "open sesame", true
	paste := createTestPaste(t, svc, &model.CreatePasteRequest{Content: "secret text", Password: password, BurnAfterRead: &burn}, nil)

	attacker, reader := from("203.0.113.1"), from("203.0.113.2")
	var err error
	for range ratelimit.PasteShared.Burst {
		if _, err = svc.GetPasteBySlug(attacker, paste.Slug, "wrong"); errors.Is(err, service.ErrTooManyGuesses) {
			t.Fatal("limited too early")
		}
	}
	if _, err = svc.GetPasteBySlug(attacker, paste.Slug, password); !errors.Is(err, service.ErrTooManyGuesses) {
		t.Errorf("attacker after too many guesses: %v", err)
	}
	got, err := svc.GetPasteBySlug(reader, paste.Slug, password)
	if err != nil || got.Content != "secret text" {
		t.Fatalf("another reader: %v", err)
	}
}

// TestPasswordGuessesDoNotLockOthersOut checks the sign-in limit and that a success is free.
func TestPasswordGuessesDoNotLockOthersOut(t *testing.T) {
	limiter := frozenLimiter()
	t.Cleanup(limiter.Close)
	paseto, _ := auth.NewPasetoService("707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f")
	svc := service.NewAuthService(newMockUserRepo(), paseto, service.NewLoginGuard(limiter))
	const password = "CorrectHorse123!"
	if _, err := svc.Register(context.Background(), model.RegisterInput{Email: "victim@example.test", Username: "victim", FullName: "Victim", Password: password}); err != nil {
		t.Fatal(err)
	}
	attacker, victim := from("203.0.113.1"), from("203.0.113.2")
	for range ratelimit.PasswordPerClient.Burst {
		if _, err := svc.AuthenticatePassword(attacker, "victim", "wrong"); errors.Is(err, service.ErrTooManyAttempts) {
			t.Fatal("limited too early")
		}
	}
	if _, err := svc.AuthenticatePassword(attacker, "VICTIM ", password); !errors.Is(err, service.ErrTooManyAttempts) {
		t.Errorf("attacker after too many guesses: %v", err)
	}
	for range 2 * ratelimit.PasswordPerClient.Burst {
		if _, err := svc.AuthenticatePassword(victim, "victim", password); err != nil {
			t.Fatalf("the owner cannot sign in: %v", err)
		}
	}
}

// TestSignInCodeWorksOnce checks that a two-factor code seen by someone else is useless.
func TestSignInCodeWorksOnce(t *testing.T) {
	limiter := ratelimit.New()
	t.Cleanup(limiter.Close)
	repo := newMockUserRepo()
	paseto, _ := auth.NewPasetoService("707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f")
	svc := service.NewAuthService(repo, paseto, service.NewLoginGuard(limiter))
	secret := "JBSWY3DPEHPK3PXP"
	user := &model.User{ID: uuid.New(), Email: "code@example.test", Username: "code", IsActive: true, TwoFactorEnabled: true, TwoFactorSecret: &secret}
	if err := repo.Create(context.Background(), user); err != nil {
		t.Fatal(err)
	}
	code, err := totp.GenerateCode(secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.VerifySecondFactor(from("203.0.113.1"), user.ID, code); err != nil {
		t.Fatalf("first use: %v", err)
	}
	if _, err := svc.VerifySecondFactor(from("203.0.113.1"), user.ID, code); err == nil {
		t.Error("the same code was accepted twice")
	}
}

// TestSensitiveChangesNeedRecentSignIn covers accounts with no password or second factor,
// where a stolen session would otherwise be enough to delete or take over the account.
func TestSensitiveChangesNeedRecentSignIn(t *testing.T) {
	e := setupOIDC(t)
	inner, err := auth.NewPasetoService("707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f")
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Load()
	cfg.StorageDir = t.TempDir()
	cfg.StorageBackend = "local"
	app := router.New(cfg, e.db, &router.ServerDeps{OIDC: e.srv, Paseto: e.srv.WrapPaseto(inner, repository.NewUserRepository(e.db))})

	const password = "CorrectHorse123!"
	ivy := e.newUser("ivy", password, "")
	browser := newBrowser()
	verifier, portal := e.authorize(browser, e.appID, nil)
	_, body := e.portalPost("/v1/oidc/login/password", map[string]string{"auth_request_id": portal.Query().Get("authRequestID"), "identifier": e.username(ivy), "password": password})
	completion, _ := body["redirect_url"].(string)
	code, tokens := e.exchange(e.appID, e.appSecret, e.finish(browser, completion), verifier)
	if code != http.StatusOK {
		t.Fatalf("exchange: %d", code)
	}
	exec := func(sql string) {
		t.Helper()
		if _, err := e.db.Pool.Exec(e.ctx, sql, ivy); err != nil {
			t.Fatal(err)
		}
	}
	send := func(method, path string, in map[string]string) (int, map[string]any) {
		t.Helper()
		raw, _ := json.Marshal(in)
		req := httptest.NewRequest(method, path, bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+tokens.AccessToken)
		resp, err := app.Test(req, 10000)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		out := map[string]any{}
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}

	exec(`UPDATE users SET password_hash = NULL WHERE id = $1`)
	exec(`UPDATE oidc_sessions SET auth_time = NOW() - INTERVAL '20 minutes' WHERE user_id = $1`)
	remove := map[string]string{"username": e.username(ivy)}
	for _, c := range []struct {
		body         map[string]string
		method, path string
	}{
		{remove, http.MethodPost, "/v1/auth/delete-account"},
		{map[string]string{"new_password": "AnotherHorse123!"}, http.MethodPost, "/v1/auth/password"},
		{nil, http.MethodPost, "/v1/auth/2fa/setup"},
		{map[string]string{"provider": "github"}, http.MethodPost, "/v1/auth/oauth/link-ticket"},
		{nil, http.MethodDelete, "/v1/auth/oauth/github"},
	} {
		if status, out := send(c.method, c.path, c.body); status != http.StatusForbidden || out["code"] != "reauth_required" {
			t.Errorf("%s %s on an old sign-in: %d %v", c.method, c.path, status, out)
		}
	}

	exec(`UPDATE oidc_sessions SET auth_time = NOW() WHERE user_id = $1`)
	if status, out := send(http.MethodPost, "/v1/auth/delete-account", remove); status != http.StatusOK {
		t.Errorf("delete right after signing in: %d %v", status, out)
	}
}

// TestPortalNamesTheVisitor checks that sign-in attempts through the portal count for the
// visitor it names, not for the portal's own address.
func TestPortalNamesTheVisitor(t *testing.T) {
	e := setupOIDC(t)
	var portalID string
	if err := e.db.Pool.QueryRow(e.ctx, `SELECT id FROM oidc_clients WHERE name = 'Portal' AND id LIKE 'portal-%' ORDER BY created_at DESC LIMIT 1`).Scan(&portalID); err != nil {
		t.Fatal(err)
	}
	post := func(visitor string) *http.Response {
		t.Helper()
		body := `{"auth_request_id":"` + uuid.NewString() + `","identifier":"nobody","password":"wrong"}`
		req, _ := http.NewRequestWithContext(e.ctx, http.MethodPost, e.issuer+"/v1/oidc/login/password", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(clientip.HeaderVisitor, visitor)
		req.SetBasicAuth(portalID, e.portalSecret)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		return resp
	}
	for range ratelimit.Auth.Rule.Burst {
		if post("203.0.113.1").StatusCode == http.StatusTooManyRequests {
			t.Fatal("limited too early")
		}
	}
	if resp := post("203.0.113.1"); resp.StatusCode != http.StatusTooManyRequests || resp.Header.Get("Retry-After") == "" {
		t.Errorf("got %d, Retry-After %q", resp.StatusCode, resp.Header.Get("Retry-After"))
	}
	if post("203.0.113.2").StatusCode == http.StatusTooManyRequests {
		t.Error("one visitor's attempts stopped another")
	}
}

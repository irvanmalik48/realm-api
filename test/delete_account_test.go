package test

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/irvanmalik48/realm-api/internal/auth"
	"github.com/irvanmalik48/realm-api/internal/config"
	"github.com/irvanmalik48/realm-api/internal/repository"
	"github.com/irvanmalik48/realm-api/internal/router"
	"github.com/pquerna/otp/totp"
)

// TestDeleteAccount covers people deleting their own account: what proves it is them, what
// goes with the account, and what belongs to others and must stay.
func TestDeleteAccount(t *testing.T) {
	e := setupOIDC(t)
	const password = "CorrectHorse123!"

	inner, err := auth.NewPasetoService("707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f")
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Load()
	cfg.StorageDir = t.TempDir()
	cfg.StorageBackend = "local"
	app := router.New(cfg, e.db, &router.ServerDeps{OIDC: e.srv, Paseto: e.srv.WrapPaseto(inner, repository.NewUserRepository(e.db))})

	signIn := func(user uuid.UUID) string {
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
		return tokens.AccessToken
	}
	send := func(req *http.Request) (int, map[string]any) {
		t.Helper()
		resp, err := app.Test(req, 10000)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		raw, _ := io.ReadAll(resp.Body)
		var out map[string]any
		_ = json.Unmarshal(raw, &out)
		return resp.StatusCode, out
	}
	remove := func(token string, body map[string]string) int {
		t.Helper()
		raw, _ := json.Marshal(body)
		req := httptest.NewRequest(http.MethodPost, "/v1/auth/delete-account", strings.NewReader(string(raw)))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+token)
		status, _ := send(req)
		return status
	}
	upload := func(token string) (url string) {
		t.Helper()
		status, body := send(avatarRequest(t, token, pngOf(t, 8, 8)))
		user, _ := body["user"].(map[string]any)
		url, _ = user["avatar_url"].(string)
		if status != http.StatusOK || url == "" {
			t.Fatalf("upload: %d %v", status, body)
		}
		return url
	}
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := e.db.Pool.Exec(e.ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	count := func(sql string, args ...any) (n int) {
		t.Helper()
		if err := e.db.Pool.QueryRow(e.ctx, sql, args...).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	fileExists := func(url string) bool {
		return count(`SELECT count(*) FROM files WHERE id = $1`, uuidIn(t, url)) == 1
	}

	t.Run("wipes the account and nothing else", func(t *testing.T) {
		gina := e.newUser("gina", password, "")
		hugo := e.newUser("hugo", password, "")
		ginaToken, hugoToken := signIn(gina), signIn(hugo)
		ginaPicture, hugoPicture := upload(ginaToken), upload(hugoToken)
		slug := "post-" + uuid.NewString()[:8]
		for _, u := range []uuid.UUID{gina, hugo} {
			exec(`INSERT INTO post_comments (post_slug, user_id, content) VALUES ($1, $2, 'hi')`, slug, u)
			exec(`INSERT INTO post_reactions (post_slug, reaction_type, user_id) VALUES ($1, 'like', $2)`, slug, u)
			exec(`INSERT INTO pastes (slug, content, user_id) VALUES ($1, $2, $3)`, uuid.NewString()[:12], slug, u)
		}

		name := e.username(gina)
		for label, body := range map[string]map[string]string{
			"no password":    {"username": name},
			"wrong password": {"username": name, "password": "not-it-at-all"},
			"wrong username": {"username": e.username(hugo), "password": password},
		} {
			if got := remove(ginaToken, body); got != http.StatusBadRequest {
				t.Errorf("%s: %d", label, got)
			}
		}
		if count(`SELECT count(*) FROM users WHERE id = $1`, gina) != 1 {
			t.Fatal("a refused request deleted the account")
		}
		if got := remove("", map[string]string{"username": name, "password": password}); got != http.StatusUnauthorized {
			t.Errorf("signed out: %d", got)
		}

		if got := remove(ginaToken, map[string]string{"username": strings.ToUpper(name), "password": password}); got != http.StatusOK {
			t.Fatalf("delete: %d", got)
		}
		if count(`SELECT count(*) FROM users WHERE id = $1`, gina) != 0 {
			t.Error("user row is still there")
		}
		for _, table := range []string{"post_comments", "post_reactions", "pastes", "oidc_sessions", "oidc_access_tokens", "oidc_refresh_tokens"} {
			if n := count(`SELECT count(*) FROM `+table+` WHERE user_id = $1`, gina); n != 0 {
				t.Errorf("%s: %d rows left", table, n)
			}
			if n := count(`SELECT count(*) FROM `+table+` WHERE user_id = $1`, hugo); n == 0 {
				t.Errorf("%s: another user's rows are gone", table)
			}
		}
		if n := count(`SELECT count(*) FROM pastes WHERE user_id IS NULL AND content = $1`, slug); n != 0 {
			t.Errorf("%d pastes left without an owner", n)
		}
		if fileExists(ginaPicture) {
			t.Error("uploaded picture is still stored")
		}
		if !fileExists(hugoPicture) {
			t.Error("another user's picture is gone")
		}
		if got := remove(ginaToken, map[string]string{"username": name, "password": password}); got != http.StatusUnauthorized {
			t.Errorf("token of the deleted account: %d", got)
		}
	})

	t.Run("keeps files the picture address only points at", func(t *testing.T) {
		ivy := e.newUser("ivy", password, "")
		jack := e.newUser("jack", password, "")
		jackPicture := upload(signIn(jack))
		var article string
		if err := e.db.Pool.QueryRow(e.ctx, `INSERT INTO files (filename, content_type, original_size, compressed_size, sha256)
			VALUES ('cover.png', 'image/png', 1, 1, 'x') RETURNING id::text`).Scan(&article); err != nil {
			t.Fatal(err)
		}
		exec(`UPDATE users SET avatar_url = $2 WHERE id = $1`, ivy, jackPicture)
		if got := remove(signIn(ivy), map[string]string{"username": e.username(ivy), "password": password}); got != http.StatusOK {
			t.Fatalf("delete: %d", got)
		}
		if !fileExists(jackPicture) {
			t.Error("a picture another account uses was removed")
		}
		kim := e.newUser("kim", password, "")
		exec(`UPDATE users SET avatar_url = '/v1/storage/' || $2::text WHERE id = $1`, kim, article)
		if got := remove(signIn(kim), map[string]string{"username": e.username(kim), "password": password}); got != http.StatusOK {
			t.Fatalf("delete: %d", got)
		}
		if !fileExists(article) {
			t.Error("a file that is not a profile picture was removed")
		}
	})

	t.Run("without a password", func(t *testing.T) {
		lou := e.newUser("lou", password, "")
		token := signIn(lou)
		const secret = "JBSWY3DPEHPK3PXP"
		exec(`UPDATE users SET password_hash = NULL, two_factor_enabled = true, two_factor_secret = $2 WHERE id = $1`, lou, secret)
		if got := remove(token, map[string]string{"username": e.username(lou), "code": "000000"}); got != http.StatusBadRequest {
			t.Errorf("wrong code: %d", got)
		}
		code, err := totp.GenerateCode(secret, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		if got := remove(token, map[string]string{"username": e.username(lou), "code": code}); got != http.StatusOK {
			t.Errorf("right code: %d", got)
		}

		max := e.newUser("max", password, "")
		token = signIn(max)
		exec(`UPDATE users SET password_hash = NULL WHERE id = $1`, max)
		if got := remove(token, map[string]string{"username": e.username(max)}); got != http.StatusOK {
			t.Errorf("username only: %d", got)
		}
	})

	t.Run("refuses superadmins", func(t *testing.T) {
		nora := e.newUser("nora", password, "")
		otto := e.newUser("otto", password, "")
		exec(`INSERT INTO admin_users (user_id, is_superadmin) VALUES ($1, true)`, nora)
		exec(`INSERT INTO authz_role_assignments (user_id, role_id) SELECT $1, id FROM authz_roles WHERE key = 'superadmin'`, otto)
		for _, u := range []uuid.UUID{nora, otto} {
			if got := remove(signIn(u), map[string]string{"username": e.username(u), "password": password}); got != http.StatusForbidden {
				t.Errorf("superadmin: %d", got)
			}
		}
	})
}

func uuidIn(t *testing.T, s string) uuid.UUID {
	t.Helper()
	id, err := uuid.Parse(s[len(s)-36:])
	if err != nil {
		t.Fatal(err)
	}
	return id
}

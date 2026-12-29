package oidc

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"time"

	"github.com/google/uuid"
	"github.com/irvanmalik48/realm-api/internal/clientip"
	"github.com/irvanmalik48/realm-api/internal/ratelimit"
	"github.com/irvanmalik48/realm-api/internal/service"
	"github.com/jackc/pgx/v5"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"
)

// The sign-in flow, end to end:
//
//  1. A client sends the browser to /oauth2/authorize. The provider stores the request
//     and redirects to /oidc/login on this API.
//  2. /oidc/login binds the request to this browser with a cookie. A live SSO session
//     that satisfies prompt, max_age and the client's MFA needs completes it at once;
//     otherwise the browser goes to the portal's sign-in page.
//  3. The portal's server posts the password (then, if enabled, the 2FA code) to
//     /v1/oidc/login/*, authenticated as the portal client. On success it receives a
//     one-time completion URL.
//  4. The browser follows that URL to /oidc/login/complete, which checks the binding
//     cookie and ticket, opens the SSO session and hands over to the provider callback.
//
// Every login path ends in completeRequest, so a second factor can never be skipped,
// and a request finished in one browser cannot be redeemed in another.

const (
	ssoSessionTTL    = 30 * 24 * time.Hour
	bindCookiePrefix = "realm_oidc_ar_"
	ssoCookieName    = "realm_sso"

	amrPassword = "pwd"
	amrOTP      = "otp"
	amrMFA      = "mfa"
)

var (
	errLoginRequiresMFA = errors.New("this app requires two-factor authentication; turn it on in your account settings first")
	errRequestUnusable  = errors.New("sign-in request expired or already used; start again from the app")
	errPortalBusy       = errors.New("too many requests; please try again in a moment")
)

func (s *Server) cookieName(name string) string {
	if s.secureCookies {
		return "__Host-" + name
	}
	return name
}

func (s *Server) setCookie(w http.ResponseWriter, name, value string, maxAge time.Duration) {
	// Secure is on whenever the issuer is https; only a local http issuer turns it off.
	// nosemgrep: go.lang.security.audit.net.cookie-missing-secure.cookie-missing-secure
	http.SetCookie(w, &http.Cookie{ //nolint:gosec // G124: Secure follows the issuer scheme
		Name:     s.cookieName(name),
		Value:    value,
		Path:     "/",
		MaxAge:   int(maxAge.Seconds()),
		HttpOnly: true,
		Secure:   s.secureCookies,
		SameSite: http.SameSiteLaxMode,
	})
}

func (s *Server) clearCookie(w http.ResponseWriter, name string) {
	// nosemgrep: go.lang.security.audit.net.cookie-missing-secure.cookie-missing-secure
	http.SetCookie(w, &http.Cookie{ //nolint:gosec // G124: Secure follows the issuer scheme
		Name: s.cookieName(name), Value: "", Path: "/", MaxAge: -1,
		HttpOnly: true, Secure: s.secureCookies, SameSite: http.SameSiteLaxMode,
	})
}

func (s *Server) cookieValue(r *http.Request, name string) string {
	c, err := r.Cookie(s.cookieName(name))
	if err != nil {
		return ""
	}
	return c.Value
}

// browserBound reports whether r carries the binding cookie for the auth request.
func (s *Server) browserBound(ctx context.Context, r *http.Request, id uuid.UUID) bool {
	value := s.cookieValue(r, bindCookiePrefix+id.String())
	if value == "" {
		return false
	}
	var stored *string
	if err := s.storage.db.Pool.QueryRow(ctx, `SELECT binding_hash FROM oidc_auth_requests WHERE id = $1`, id).Scan(&stored); err != nil || stored == nil {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(*stored), []byte(s.storage.hash(value))) == 1
}

func (s *Server) callbackURL(id uuid.UUID) string {
	return s.issuer + "/oauth2/authorize/callback?id=" + url.QueryEscape(id.String())
}

// handleLoginEntry is the client's LoginURL.
func (s *Server) handleLoginEntry(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	req, err := s.storage.authRequestByID(ctx, r.URL.Query().Get("authRequestID"))
	if err != nil || req.IsDone {
		http.Error(w, errRequestUnusable.Error(), http.StatusBadRequest)
		return
	}

	// Bind the request to this browser the first time it arrives here.
	cookie := bindCookiePrefix + req.ID.String()
	if s.cookieValue(r, cookie) == "" || !s.browserBound(ctx, r, req.ID) {
		value, err := randomToken()
		if err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		tag, err := s.storage.db.Pool.Exec(ctx,
			`UPDATE oidc_auth_requests SET binding_hash = $2 WHERE id = $1 AND binding_hash IS NULL`, req.ID, s.storage.hash(value))
		if err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		if tag.RowsAffected() != 1 {
			// Already bound to another browser: refuse rather than share it.
			http.Error(w, errRequestUnusable.Error(), http.StatusBadRequest)
			return
		}
		s.setCookie(w, cookie, value, authRequestTTL)
	}

	client, _, err := s.storage.loadClient(ctx, req.ClientID)
	if err != nil {
		op.AuthRequestError(w, r, req, oidc.ErrAccessDenied().WithDescription("client is no longer available"), s.provider)
		return
	}

	if sess, err := s.currentSession(ctx, r); err == nil && sess != nil && s.sessionSatisfies(req, client, sess) {
		if err := s.completeRequest(ctx, req.ID, sess.userID, sess.id, sess.authTime, sess.amr); err != nil {
			slog.Error("oidc: completing request from SSO session failed", "error", err)
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		// The host comes from configuration; only the escaped request id varies.
		// nosemgrep: go.lang.security.injection.open-redirect.open-redirect
		http.Redirect(w, r, s.callbackURL(req.ID), http.StatusFound)
		return
	}

	if slices.Contains(req.Prompt, oidc.PromptNone) {
		op.AuthRequestError(w, r, req, oidc.ErrLoginRequired(), s.provider)
		return
	}

	target := s.portalURL + "/login?authRequestID=" + url.QueryEscape(req.ID.String())
	// The host comes from configuration; only the escaped request id varies.
	// nosemgrep: go.lang.security.injection.open-redirect.open-redirect
	http.Redirect(w, r, target, http.StatusFound)
}

type ssoSession struct {
	authTime time.Time
	acr      string
	amr      []string
	id       uuid.UUID
	userID   uuid.UUID
}

func (s *Server) currentSession(ctx context.Context, r *http.Request) (*ssoSession, error) {
	value := s.cookieValue(r, ssoCookieName)
	if value == "" {
		return nil, nil
	}
	sess := &ssoSession{}
	err := s.storage.db.Pool.QueryRow(ctx, `
		SELECT os.id, os.user_id, os.amr, os.acr, os.auth_time
		FROM oidc_sessions os JOIN users u ON u.id = os.user_id AND u.is_active
		WHERE os.token_hash = $1 AND os.revoked_at IS NULL AND os.expires_at > NOW()`, s.storage.hash(value),
	).Scan(&sess.id, &sess.userID, &sess.amr, &sess.acr, &sess.authTime)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	_, _ = s.storage.db.Pool.Exec(ctx, `UPDATE oidc_sessions SET last_seen_at = NOW() WHERE id = $1`, sess.id)
	return sess, nil
}

func (s *Server) sessionSatisfies(req *AuthRequest, client *Client, sess *ssoSession) bool {
	if slices.Contains(req.Prompt, oidc.PromptLogin) || slices.Contains(req.Prompt, oidc.PromptSelectAccount) {
		return false
	}
	if req.MaxAge != nil && time.Since(sess.authTime) > time.Duration(*req.MaxAge)*time.Second {
		return false
	}
	if (req.wantsMFA() || client.requireMFA) && sess.acr != acrMFA {
		return false
	}
	return true
}

func acrFor(amr []string) string {
	if slices.Contains(amr, amrMFA) {
		return acrMFA
	}
	return acrPassword
}

// completeRequest marks the request as authenticated. It is the only place that does.
func (s *Server) completeRequest(ctx context.Context, id, userID, sessionID uuid.UUID, authTime time.Time, amr []string) error {
	tag, err := s.storage.db.Pool.Exec(ctx, `
		UPDATE oidc_auth_requests
		SET done = true, user_id = $2, session_id = $3, auth_time = $4, amr = $5, acr = $6,
		    pending_user_id = NULL, pending_amr = '{}', completion_hash = NULL
		WHERE id = $1 AND NOT done AND expires_at > NOW()`,
		id, userID, sessionID, authTime, amr, acrFor(amr))
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return errRequestUnusable
	}
	return nil
}

// ---- Portal API ----

type loginRequestInfo struct {
	ClientID    string   `json:"client_id"`
	ClientName  string   `json:"client_name"`
	LoginHint   string   `json:"login_hint,omitempty"`
	Scopes      []string `json:"scopes"`
	Providers   []string `json:"providers"`
	RequiresMFA bool     `json:"requires_mfa"`
	FirstParty  bool     `json:"first_party"`
	// SecondFactorPending is true when a first factor succeeded and a 2FA code is owed.
	SecondFactorPending bool `json:"second_factor_pending"`
}

type loginResult struct {
	Status      string `json:"status"`
	RedirectURL string `json:"redirect_url,omitempty"`
	Error       string `json:"error,omitempty"`
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// requirePortal authenticates the caller as the portal's own OIDC client, so only the
// portal's server can drive logins through this API. The returned request carries the
// visitor the portal named, and the given limits have been taken for that visitor. The
// general limits run earlier and only count per visitor when HeaderApp is sent as well.
func (s *Server) requirePortal(w http.ResponseWriter, r *http.Request, policies ...ratelimit.Policy) (*http.Request, bool) {
	id, secret, ok := r.BasicAuth()
	if !ok || id != s.portalClientID || s.storage.AuthorizeClientIDSecret(r.Context(), id, secret) != nil {
		writeJSON(w, http.StatusUnauthorized, loginResult{Status: "error", Error: "portal client authentication required"})
		return r, false
	}
	client, _ := clientip.FromContext(r.Context())
	client = client.Vouch(id, r.Header.Get(clientip.HeaderVisitor))
	if wait, ok := s.limiter.Check(client, "", policies...); !ok {
		writeLimited(w, errPortalBusy, wait)
		return r, false
	}
	return r.WithContext(clientip.NewContext(r.Context(), client)), true
}

func writeLimited(w http.ResponseWriter, reason error, wait time.Duration) {
	w.Header().Set("Retry-After", strconv.Itoa(ratelimit.RetryAfter(wait)))
	writeJSON(w, http.StatusTooManyRequests, loginResult{Status: "error", Error: reason.Error()})
}

func (s *Server) handleRequestInfo(w http.ResponseWriter, r *http.Request) {
	r, ok := s.requirePortal(w, r, ratelimit.Browser)
	if !ok {
		return
	}
	req, err := s.storage.authRequestByID(r.Context(), r.PathValue("id"))
	if err != nil || req.IsDone {
		writeJSON(w, http.StatusNotFound, loginResult{Status: "error", Error: errRequestUnusable.Error()})
		return
	}
	client, _, err := s.storage.loadClient(r.Context(), req.ClientID)
	if err != nil {
		writeJSON(w, http.StatusNotFound, loginResult{Status: "error", Error: errRequestUnusable.Error()})
		return
	}
	writeJSON(w, http.StatusOK, loginRequestInfo{
		ClientID: client.id, ClientName: client.name, LoginHint: req.LoginHint, Scopes: req.Scopes,
		Providers:           nonNil(s.upstreamProviders),
		RequiresMFA:         req.wantsMFA() || client.requireMFA,
		FirstParty:          client.firstParty,
		SecondFactorPending: req.PendingUserID != nil && firstFactor(req.PendingAMR) != "",
	})
}

type passwordLogin struct {
	AuthRequestID string `json:"auth_request_id"`
	Identifier    string `json:"identifier"`
	Password      string `json:"password"`
}

type secondFactorLogin struct {
	AuthRequestID string `json:"auth_request_id"`
	Code          string `json:"code"`
}

// attempt takes one try within a sign-in request, or answers 429 when none is left.
func (s *Server) attempt(w http.ResponseWriter, reason error, key string) bool {
	wait, ok := s.limiter.Take(key, ratelimit.LoginRequest)
	if !ok {
		writeLimited(w, reason, wait)
	}
	return ok
}

func (s *Server) handlePasswordLogin(w http.ResponseWriter, r *http.Request) {
	r, ok := s.requirePortal(w, r, ratelimit.Auth)
	if !ok {
		return
	}
	var in passwordLogin
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&in); err != nil {
		writeJSON(w, http.StatusBadRequest, loginResult{Status: "error", Error: "invalid request body"})
		return
	}
	ctx := r.Context()
	req, err := s.storage.authRequestByID(ctx, in.AuthRequestID)
	if err != nil || req.IsDone {
		writeJSON(w, http.StatusBadRequest, loginResult{Status: "error", Error: errRequestUnusable.Error()})
		return
	}
	if !s.attempt(w, service.ErrTooManyAttempts, "oidc-login-req|"+req.ID.String()) {
		return
	}

	user, err := s.auth.AuthenticatePassword(ctx, in.Identifier, in.Password)
	if err != nil {
		var exceeded *ratelimit.Exceeded
		if errors.As(err, &exceeded) {
			writeLimited(w, exceeded.Reason, exceeded.Wait)
			return
		}
		status, msg := http.StatusUnauthorized, service.ErrInvalidCredentials.Error()
		if errors.Is(err, service.ErrAccountDeactivated) {
			status, msg = http.StatusForbidden, err.Error()
		} else if !errors.Is(err, service.ErrInvalidCredentials) {
			slog.Error("oidc: password login failed", "error", err)
			status, msg = http.StatusInternalServerError, "sign-in is temporarily unavailable"
		}
		writeJSON(w, status, loginResult{Status: "error", Error: msg})
		return
	}

	if user.TwoFactorEnabled {
		if _, err := s.storage.db.Pool.Exec(ctx, `
			UPDATE oidc_auth_requests SET pending_user_id = $2, pending_amr = $3, completion_hash = NULL
			WHERE id = $1 AND NOT done`, req.ID, user.ID, []string{amrPassword}); err != nil {
			writeJSON(w, http.StatusInternalServerError, loginResult{Status: "error", Error: "sign-in is temporarily unavailable"})
			return
		}
		writeJSON(w, http.StatusOK, loginResult{Status: "2fa_required"})
		return
	}

	client, _, err := s.storage.loadClient(ctx, req.ClientID)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, loginResult{Status: "error", Error: errRequestUnusable.Error()})
		return
	}
	if req.wantsMFA() || client.requireMFA {
		writeJSON(w, http.StatusForbidden, loginResult{Status: "error", Error: errLoginRequiresMFA.Error()})
		return
	}
	s.issueCompletion(w, r, req.ID, user.ID, []string{amrPassword})
}

func (s *Server) handleSecondFactor(w http.ResponseWriter, r *http.Request) {
	r, ok := s.requirePortal(w, r, ratelimit.Auth)
	if !ok {
		return
	}
	var in secondFactorLogin
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&in); err != nil {
		writeJSON(w, http.StatusBadRequest, loginResult{Status: "error", Error: "invalid request body"})
		return
	}
	ctx := r.Context()
	req, err := s.storage.authRequestByID(ctx, in.AuthRequestID)
	first := ""
	if err == nil {
		first = firstFactor(req.PendingAMR)
	}
	if err != nil || req.IsDone || req.PendingUserID == nil || first == "" {
		writeJSON(w, http.StatusBadRequest, loginResult{Status: "error", Error: errRequestUnusable.Error()})
		return
	}
	if !s.attempt(w, service.Err2FATooManyAttempts, "oidc-2fa-req|"+req.ID.String()) {
		return
	}
	user, err := s.auth.VerifySecondFactor(ctx, *req.PendingUserID, in.Code)
	if err != nil {
		var exceeded *ratelimit.Exceeded
		if errors.As(err, &exceeded) {
			writeLimited(w, exceeded.Reason, exceeded.Wait)
			return
		}
		status := http.StatusUnauthorized
		switch {
		case errors.Is(err, service.ErrAccountDeactivated):
			status = http.StatusForbidden
		case !errors.Is(err, service.Err2FAInvalidCode) && !errors.Is(err, service.Err2FANotActive):
			slog.Error("oidc: second factor check failed", "error", err)
			writeJSON(w, http.StatusInternalServerError, loginResult{Status: "error", Error: "sign-in is temporarily unavailable"})
			return
		}
		writeJSON(w, status, loginResult{Status: "error", Error: err.Error()})
		return
	}
	s.issueCompletion(w, r, req.ID, user.ID, []string{first, amrOTP, amrMFA})
}

// firstFactor returns the first factor recorded for a request that still owes a second
// one: "pwd", or an upstream provider. It returns "" once a second factor is recorded.
func firstFactor(amr []string) string {
	if slices.Contains(amr, amrOTP) || len(amr) == 0 {
		return ""
	}
	return amr[0]
}

// issueCompletion stores a one-time ticket for an authenticated user and returns the
// URL the browser must open to finish signing in.
func (s *Server) issueCompletion(w http.ResponseWriter, r *http.Request, id, userID uuid.UUID, amr []string) {
	target, err := s.completionURL(r.Context(), id, userID, amr)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, loginResult{Status: "error", Error: errRequestUnusable.Error()})
		return
	}
	writeJSON(w, http.StatusOK, loginResult{Status: "complete", RedirectURL: target})
}

// handleLoginComplete redeems a completion ticket in the browser that started the request.
func (s *Server) handleLoginComplete(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	req, err := s.storage.authRequestByID(ctx, r.URL.Query().Get("authRequestID"))
	if err != nil || req.IsDone || req.PendingUserID == nil || !s.browserBound(ctx, r, req.ID) {
		http.Error(w, errRequestUnusable.Error(), http.StatusBadRequest)
		return
	}
	var userID uuid.UUID
	var amr []string
	err = s.storage.db.Pool.QueryRow(ctx, `
		UPDATE oidc_auth_requests SET completion_hash = NULL
		WHERE id = $1 AND completion_hash = $2 AND NOT done AND expires_at > NOW()
		RETURNING pending_user_id, pending_amr`, req.ID, s.storage.hash(r.URL.Query().Get("ticket"))).Scan(&userID, &amr)
	if err != nil {
		http.Error(w, errRequestUnusable.Error(), http.StatusBadRequest)
		return
	}

	// A fresh login always opens a fresh SSO session; the old one, if any, is ended.
	if old := s.cookieValue(r, ssoCookieName); old != "" {
		_, _ = s.storage.db.Pool.Exec(ctx, `UPDATE oidc_sessions SET revoked_at = NOW() WHERE token_hash = $1 AND revoked_at IS NULL`, s.storage.hash(old))
	}
	value, err := randomToken()
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	now := time.Now()
	var sessionID uuid.UUID
	if err := s.storage.db.Pool.QueryRow(ctx, `
		INSERT INTO oidc_sessions (token_hash, user_id, amr, acr, auth_time, expires_at)
		VALUES ($1, $2, $3, $4, $5, $6) RETURNING id`,
		s.storage.hash(value), userID, amr, acrFor(amr), now, now.Add(ssoSessionTTL)).Scan(&sessionID); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	if err := s.completeRequest(ctx, req.ID, userID, sessionID, now, amr); err != nil {
		http.Error(w, errRequestUnusable.Error(), http.StatusBadRequest)
		return
	}
	s.setCookie(w, ssoCookieName, value, ssoSessionTTL)
	// The host comes from configuration; only the escaped request id varies.
	// nosemgrep: go.lang.security.injection.open-redirect.open-redirect
	http.Redirect(w, r, s.callbackURL(req.ID), http.StatusFound)
}

// guardCallback lets the provider issue a code only to the browser bound to the request.
func (s *Server) guardCallback(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, err := uuid.Parse(r.URL.Query().Get("id"))
		if err != nil || !s.browserBound(r.Context(), r, id) {
			http.Error(w, errRequestUnusable.Error(), http.StatusBadRequest)
			return
		}
		s.clearCookie(w, bindCookiePrefix+id.String())
		next.ServeHTTP(w, r)
	})
}

// guardEndSession ends this browser's SSO session before the provider handles logout.
func (s *Server) guardEndSession(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if value := s.cookieValue(r, ssoCookieName); value != "" {
			_, _ = s.storage.db.Pool.Exec(r.Context(), `
				WITH sess AS (UPDATE oidc_sessions SET revoked_at = NOW() WHERE token_hash = $1 AND revoked_at IS NULL RETURNING id),
				     rt AS (UPDATE oidc_refresh_tokens SET revoked_at = NOW() WHERE session_id IN (SELECT id FROM sess) AND revoked_at IS NULL)
				UPDATE oidc_access_tokens SET revoked_at = NOW() WHERE session_id IN (SELECT id FROM sess) AND revoked_at IS NULL`,
				s.storage.hash(value))
			s.clearCookie(w, ssoCookieName)
		}
		next.ServeHTTP(w, r)
	})
}

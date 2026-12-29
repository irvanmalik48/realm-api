package oidc

import (
	"context"
	"errors"
	"net/url"
	"slices"

	"github.com/google/uuid"
	"github.com/irvanmalik48/realm-api/internal/model"
	"github.com/zitadel/oidc/v3/pkg/oidc"
)

// Upstream identity providers (Google, GitHub) reuse realm-api's existing OAuth callbacks.
// When an OAuth flow was started for a sign-in request, the callback resolves the user as
// usual and then hands over here instead of issuing a legacy session. A provider login is
// only a first factor: accounts with 2FA continue at the portal's code step, and the same
// browser binding and completion ticket as a password login apply.

// ErrUpstreamRequestUnusable reports a sign-in request that is unknown, finished or expired.
var ErrUpstreamRequestUnusable = errRequestUnusable

// PortalLoginURL is where the browser goes to continue (or retry) a sign-in at the portal.
// step is "" or "2fa"; errCode is "" or a short code the portal turns into a message.
func (s *Server) PortalLoginURL(authRequestID, step, errCode string) string {
	q := url.Values{"authRequestID": {authRequestID}}
	if step != "" {
		q.Set("step", step)
	}
	if errCode != "" {
		q.Set("error", errCode)
	}
	return s.portalURL + "/login?" + q.Encode()
}

// UpstreamProviders lists the providers the portal may offer.
func (s *Server) UpstreamProviders() []string {
	return s.upstreamProviders
}

// WantsFreshSignIn reports whether the app asked for a new sign-in with prompt or max_age.
func (s *Server) WantsFreshSignIn(ctx context.Context, authRequestID string) bool {
	req, err := s.storage.authRequestByID(ctx, authRequestID)
	if err != nil || req == nil {
		return false
	}
	return req.MaxAge != nil || slices.Contains(req.Prompt, oidc.PromptLogin) ||
		slices.Contains(req.Prompt, oidc.PromptSelectAccount)
}

// UpstreamLoginRedirect records a provider login for an open sign-in request and returns
// the URL the browser must open next: the completion step when no second factor is owed,
// or the portal's 2FA step. It refuses clients that demand MFA from accounts without 2FA.
func (s *Server) UpstreamLoginRedirect(ctx context.Context, authRequestID string, user *model.User, provider string) (string, error) {
	if !slices.Contains(s.upstreamProviders, provider) {
		return "", errors.New("unknown identity provider")
	}
	req, err := s.storage.authRequestByID(ctx, authRequestID)
	if err != nil || req.IsDone {
		return "", ErrUpstreamRequestUnusable
	}
	if !user.IsActive {
		return s.PortalLoginURL(authRequestID, "", "account_deactivated"), nil
	}

	if user.TwoFactorEnabled {
		tag, err := s.storage.db.Pool.Exec(ctx, `
			UPDATE oidc_auth_requests SET pending_user_id = $2, pending_amr = $3, completion_hash = NULL
			WHERE id = $1 AND NOT done AND expires_at > NOW()`, req.ID, user.ID, []string{provider})
		if err != nil {
			return "", err
		}
		if tag.RowsAffected() != 1 {
			return "", ErrUpstreamRequestUnusable
		}
		return s.PortalLoginURL(authRequestID, "2fa", ""), nil
	}

	client, _, err := s.storage.loadClient(ctx, req.ClientID)
	if err != nil {
		return "", ErrUpstreamRequestUnusable
	}
	if req.wantsMFA() || client.requireMFA {
		return s.PortalLoginURL(authRequestID, "", "mfa_required"), nil
	}
	return s.completionURL(ctx, req.ID, user.ID, []string{provider})
}

// completionURL stores a one-time completion ticket and returns the browser URL that
// redeems it (see handleLoginComplete).
func (s *Server) completionURL(ctx context.Context, id, userID uuid.UUID, amr []string) (string, error) {
	ticket, err := randomToken()
	if err != nil {
		return "", err
	}
	tag, err := s.storage.db.Pool.Exec(ctx, `
		UPDATE oidc_auth_requests
		SET pending_user_id = $2, pending_amr = $3, completion_hash = $4,
		    expires_at = LEAST(expires_at, NOW() + make_interval(secs => $5))
		WHERE id = $1 AND NOT done AND expires_at > NOW()`,
		id, userID, amr, s.storage.hash(ticket), completionTicketTTL.Seconds())
	if err != nil {
		return "", err
	}
	if tag.RowsAffected() != 1 {
		return "", ErrUpstreamRequestUnusable
	}
	return s.issuer + "/oidc/login/complete?authRequestID=" + url.QueryEscape(id.String()) + "&ticket=" + url.QueryEscape(ticket), nil
}

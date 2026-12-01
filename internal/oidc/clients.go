package oidc

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/irvanmalik48/realm-api/internal/database"
)

var clientIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,98}[a-z0-9]$`)

// ClientInput registers a relying party.
type ClientInput struct {
	ID                     string
	Name                   string
	RedirectURIs           []string
	PostLogoutRedirectURIs []string
	AllowedScopes          []string
	FirstParty             bool
	AllowRefresh           bool
	RequireMFA             bool
	DevMode                bool
}

// ClientSummary describes a registered client without its secret.
type ClientSummary struct {
	CreatedAt    time.Time
	DisabledAt   *time.Time
	ID           string
	Name         string
	RedirectURIs []string
	FirstParty   bool
	RequireMFA   bool
}

func validateRedirect(raw string, devMode bool) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.Fragment != "" || u.User != nil {
		return fmt.Errorf("redirect URI %q must be an absolute URL without fragment or credentials", raw)
	}
	switch {
	case u.Scheme == "https":
		return nil
	case u.Scheme == "http" && devMode:
		return nil
	default:
		return fmt.Errorf("redirect URI %q must use https (http is allowed only for dev-mode clients)", raw)
	}
}

// CreateClient registers a client and returns its secret, which is shown only once.
func CreateClient(ctx context.Context, db *database.DB, in *ClientInput) (string, error) {
	if !clientIDPattern.MatchString(in.ID) {
		return "", errors.New("client id must be 3-100 lowercase letters, digits or dashes")
	}
	if strings.TrimSpace(in.Name) == "" {
		return "", errors.New("client name is required")
	}
	if len(in.RedirectURIs) == 0 {
		return "", errors.New("at least one redirect URI is required")
	}
	for _, uri := range append(append([]string{}, in.RedirectURIs...), in.PostLogoutRedirectURIs...) {
		if err := validateRedirect(uri, in.DevMode); err != nil {
			return "", err
		}
	}
	secret, err := randomToken()
	if err != nil {
		return "", err
	}
	_, err = db.Pool.Exec(ctx, `
		INSERT INTO oidc_clients (id, name, secret_hash, redirect_uris, post_logout_redirect_uris, allowed_scopes,
			first_party, allow_refresh, require_mfa, dev_mode)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
		in.ID, strings.TrimSpace(in.Name), HashClientSecret(secret), in.RedirectURIs, nonNil(in.PostLogoutRedirectURIs),
		nonNil(in.AllowedScopes), in.FirstParty, in.AllowRefresh, in.RequireMFA, in.DevMode)
	if err != nil {
		return "", fmt.Errorf("failed to create client: %w", err)
	}
	return secret, nil
}

// RotateClientSecret replaces a client's secret and returns the new one.
func RotateClientSecret(ctx context.Context, db *database.DB, id string) (string, error) {
	secret, err := randomToken()
	if err != nil {
		return "", err
	}
	tag, err := db.Pool.Exec(ctx, `UPDATE oidc_clients SET secret_hash = $2, updated_at = NOW() WHERE id = $1`, id, HashClientSecret(secret))
	if err != nil {
		return "", err
	}
	if tag.RowsAffected() != 1 {
		return "", fmt.Errorf("client %q not found", id)
	}
	return secret, nil
}

// DisableClient stops a client from signing anyone in and revokes its tokens.
func DisableClient(ctx context.Context, db *database.DB, id string) error {
	_, err := db.Pool.Exec(ctx, `
		WITH c AS (UPDATE oidc_clients SET disabled_at = NOW(), updated_at = NOW() WHERE id = $1 AND disabled_at IS NULL RETURNING id),
		     r AS (UPDATE oidc_refresh_tokens SET revoked_at = NOW() WHERE client_id IN (SELECT id FROM c) AND revoked_at IS NULL)
		UPDATE oidc_access_tokens SET revoked_at = NOW() WHERE client_id IN (SELECT id FROM c) AND revoked_at IS NULL`, id)
	return err
}

// ListClients returns every registered client.
func ListClients(ctx context.Context, db *database.DB) ([]ClientSummary, error) {
	rows, err := db.Pool.Query(ctx, `
		SELECT id, name, redirect_uris, first_party, require_mfa, created_at, disabled_at
		FROM oidc_clients ORDER BY created_at`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ClientSummary
	for rows.Next() {
		var c ClientSummary
		if err := rows.Scan(&c.ID, &c.Name, &c.RedirectURIs, &c.FirstParty, &c.RequireMFA, &c.CreatedAt, &c.DisabledAt); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// RotateSigningKey rotates the ID token signing key without starting the provider.
func RotateSigningKey(ctx context.Context, db *database.DB, secretHex string) (string, error) {
	s, err := deriveSecrets(secretHex)
	if err != nil {
		return "", err
	}
	return newKeyStore(db, s).Rotate(ctx)
}

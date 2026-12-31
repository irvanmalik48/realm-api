// Package oidc makes realm-api an OpenID Connect provider for every realm app.
//
// It builds on zitadel/oidc's op package for the protocol endpoints and keeps all state
// (clients, requests, SSO sessions, tokens and signing keys) in Postgres. Only the
// authorization code flow with S256 PKCE is accepted; access tokens are opaque and
// revocable, refresh tokens rotate on every use, and ID tokens are signed with Ed25519.
package oidc

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/google/uuid"
	"github.com/irvanmalik48/realm-api/internal/database"
	"github.com/irvanmalik48/realm-api/internal/ratelimit"
	"github.com/irvanmalik48/realm-api/internal/repository"
	"github.com/irvanmalik48/realm-api/internal/service"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"
	"golang.org/x/text/language"
)

// Options configures the provider.
type Options struct {
	Limiter        *ratelimit.Limiter
	Issuer         string
	Secret         string
	PortalURL      string
	PortalClientID string
	// UpstreamProviders lists the identity providers (google, github) offered at sign-in.
	UpstreamProviders []string
}

// Server is the OpenID Connect provider plus the login endpoints the portal drives.
type Server struct {
	provider          *op.Provider
	storage           *Storage
	keys              *keyStore
	auth              service.AuthService
	limiter           *ratelimit.Limiter
	issuer            string
	portalURL         string
	portalClientID    string
	upstreamProviders []string
	secureCookies     bool
}

// ErrInvalidAccessToken reports an access token that is malformed, unknown, expired or revoked.
var ErrInvalidAccessToken = errors.New("invalid access token")

// New builds the provider and makes sure a signing key exists.
func New(ctx context.Context, opts *Options, db *database.DB, users repository.UserRepository, authSvc service.AuthService) (*Server, error) {
	if db == nil || users == nil || authSvc == nil {
		return nil, errors.New("oidc: database, user repository and auth service are required")
	}
	issuerURL, err := url.Parse(opts.Issuer)
	if err != nil || issuerURL.Host == "" || (issuerURL.Path != "" && issuerURL.Path != "/") {
		return nil, fmt.Errorf("oidc: issuer %q must be an absolute URL without a path", opts.Issuer)
	}
	if opts.PortalClientID == "" || opts.PortalURL == "" {
		return nil, errors.New("oidc: portal URL and portal client id are required")
	}
	secrets, err := deriveSecrets(opts.Secret)
	if err != nil {
		return nil, err
	}
	limiter := opts.Limiter
	if limiter == nil {
		limiter = ratelimit.New()
	}

	s := &Server{
		auth:              authSvc,
		limiter:           limiter,
		issuer:            strings.TrimRight(opts.Issuer, "/"),
		portalURL:         strings.TrimRight(opts.PortalURL, "/"),
		portalClientID:    opts.PortalClientID,
		upstreamProviders: opts.UpstreamProviders,
		secureCookies:     issuerURL.Scheme == "https",
	}
	s.keys = newKeyStore(db, secrets)
	s.storage = newStorage(db, users, s.keys, secrets, func(id string) string {
		return s.issuer + "/oidc/login?authRequestID=" + url.QueryEscape(id)
	})
	if err := s.keys.EnsureActive(ctx); err != nil {
		return nil, fmt.Errorf("oidc: preparing signing key: %w", err)
	}

	config := &op.Config{
		CryptoKey:                secrets.token,
		CryptoKeyId:              "realm-oidc-token-1",
		DefaultLogoutRedirectURI: s.portalURL + "/signed-out",
		CodeMethodS256:           true,
		GrantTypeRefreshToken:    true,
		SupportedUILocales:       []language.Tag{language.English},
		SupportedScopes:          []string{oidc.ScopeOpenID, oidc.ScopeProfile, oidc.ScopeEmail, oidc.ScopeOfflineAccess},
	}
	providerOpts := []op.Option{
		op.WithCustomAuthEndpoint(op.NewEndpoint("/oauth2/authorize")),
		op.WithCustomTokenEndpoint(op.NewEndpoint("/oauth2/token")),
		op.WithCustomIntrospectionEndpoint(op.NewEndpoint("/oauth2/introspect")),
		op.WithCustomUserinfoEndpoint(op.NewEndpoint("/oauth2/userinfo")),
		op.WithCustomRevocationEndpoint(op.NewEndpoint("/oauth2/revoke")),
		op.WithCustomEndSessionEndpoint(op.NewEndpoint("/oauth2/end_session")),
		op.WithCustomKeysEndpoint(op.NewEndpoint("/oauth2/keys")),
		op.WithIDTokenHintVerifierOpts(op.WithSupportedIDTokenHintSigningAlgorithms(string(jose.EdDSA))),
	}
	if issuerURL.Scheme == "http" {
		providerOpts = append(providerOpts, op.WithAllowInsecure())
	}
	provider, err := op.NewProvider(config, s.storage, op.StaticIssuer(s.issuer), providerOpts...)
	if err != nil {
		return nil, fmt.Errorf("oidc: creating provider: %w", err)
	}
	s.provider = provider
	return s, nil
}

// Handler serves the discovery document, the protocol endpoints under /oauth2, the
// browser login steps under /oidc and the portal API under /v1/oidc.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /oidc/login", s.handleLoginEntry)
	mux.HandleFunc("GET /oidc/login/complete", s.handleLoginComplete)
	mux.HandleFunc("GET /v1/oidc/auth-requests/{id}", s.handleRequestInfo)
	mux.HandleFunc("POST /v1/oidc/login/password", s.handlePasswordLogin)
	mux.HandleFunc("POST /v1/oidc/login/2fa", s.handleSecondFactor)
	mux.Handle("/oauth2/authorize/callback", s.guardCallback(s.provider))
	mux.Handle("/oauth2/end_session", s.guardEndSession(s.provider))
	mux.Handle("/", s.provider)
	return mux
}

// RotateSigningKey starts signing with a new key; old keys stay published for a grace period.
func (s *Server) RotateSigningKey(ctx context.Context) (string, error) {
	return s.keys.Rotate(ctx)
}

// AccessTokenInfo is what a verified access token grants.
type AccessTokenInfo struct {
	ExpiresAt time.Time
	// SessionID is the SSO session the token was issued in, when there is one.
	SessionID *uuid.UUID
	ClientID  string
	Scopes    []string
	UserID    uuid.UUID
}

// VerifyAccessToken checks an opaque access token issued by this provider against the
// database, so revocation and logout take effect immediately. Whoever holds the token acts
// as the user on the whole API, so only realm's own apps may use theirs. Others learn who
// signed in from the userinfo endpoint.
func (s *Server) VerifyAccessToken(ctx context.Context, raw string) (*AccessTokenInfo, error) {
	plain, err := s.provider.Crypto().Decrypt(raw)
	if err != nil {
		return nil, ErrInvalidAccessToken
	}
	tokenID, subject, ok := strings.Cut(plain, ":")
	if !ok {
		return nil, ErrInvalidAccessToken
	}
	t, err := s.storage.liveAccessToken(ctx, tokenID, subject)
	if err != nil {
		if errors.Is(err, errNotFound) {
			return nil, ErrInvalidAccessToken
		}
		return nil, err
	}
	if !t.firstParty {
		return nil, ErrInvalidAccessToken
	}
	return &AccessTokenInfo{UserID: t.userID, ClientID: t.clientID, Scopes: t.scopes, SessionID: t.sessionID, ExpiresAt: t.expiresAt}, nil
}

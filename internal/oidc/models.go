package oidc

import (
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"
)

const (
	idTokenLifetime     = 5 * time.Minute
	accessTokenLifetime = 10 * time.Minute
	refreshTokenTTL     = 30 * 24 * time.Hour
	// refreshReuseGrace lets a refresh token be used again shortly after it rotated. A
	// browser often sends several requests at once when its access token expires, and each
	// refreshes with the same token; only reuse after this window counts as theft.
	refreshReuseGrace = 30 * time.Second
	authRequestTTL      = 15 * time.Minute
	completionTicketTTL = 2 * time.Minute

	// ACR values this provider asserts.
	acrPassword = "pwd"
	acrMFA      = "mfa"
)

// Client is a registered relying party.
type Client struct {
	loginURL       func(string) string
	id             string
	name           string
	redirectURIs   []string
	postLogoutURIs []string
	allowedScopes  []string
	firstParty     bool
	allowRefresh   bool
	requireMFA     bool
	devMode        bool
}

var _ op.Client = (*Client)(nil)

func (c *Client) GetID() string                       { return c.id }
func (c *Client) RedirectURIs() []string              { return c.redirectURIs }
func (c *Client) PostLogoutRedirectURIs() []string    { return c.postLogoutURIs }
func (c *Client) ApplicationType() op.ApplicationType { return op.ApplicationTypeWeb }
func (c *Client) AuthMethod() oidc.AuthMethod         { return oidc.AuthMethodBasic }
func (c *Client) ResponseTypes() []oidc.ResponseType {
	return []oidc.ResponseType{oidc.ResponseTypeCode}
}
func (c *Client) LoginURL(id string) string            { return c.loginURL(id) }
func (c *Client) AccessTokenType() op.AccessTokenType  { return op.AccessTokenTypeBearer }
func (c *Client) IDTokenLifetime() time.Duration       { return idTokenLifetime }
func (c *Client) DevMode() bool                        { return c.devMode }
func (c *Client) IDTokenUserinfoClaimsAssertion() bool { return false }
func (c *Client) ClockSkew() time.Duration             { return 0 }
func (c *Client) IsScopeAllowed(scope string) bool     { return slices.Contains(c.allowedScopes, scope) }
func (c *Client) RestrictAdditionalIdTokenScopes() func([]string) []string {
	return func(scopes []string) []string { return scopes }
}

func (c *Client) RestrictAdditionalAccessTokenScopes() func([]string) []string {
	return func(scopes []string) []string { return scopes }
}

func (c *Client) GrantTypes() []oidc.GrantType {
	if c.allowRefresh {
		return []oidc.GrantType{oidc.GrantTypeCode, oidc.GrantTypeRefreshToken}
	}
	return []oidc.GrantType{oidc.GrantTypeCode}
}

// AuthRequest is a stored /authorize request.
type AuthRequest struct {
	AuthTime            time.Time
	MaxAge              *int
	UserID              *uuid.UUID
	SessionID           *uuid.UUID
	PendingUserID       *uuid.UUID
	ClientID            string
	RedirectURI         string
	State               string
	Nonce               string
	ResponseType        string
	ResponseMode        string
	CodeChallenge       string
	CodeChallengeMethod string
	LoginHint           string
	ACR                 string
	Scopes              []string
	Prompt              []string
	ACRValues           []string
	AMR                 []string
	PendingAMR          []string
	ID                  uuid.UUID
	IsDone              bool
}

var _ op.AuthRequest = (*AuthRequest)(nil)

func (a *AuthRequest) GetID() string          { return a.ID.String() }
func (a *AuthRequest) GetACR() string         { return a.ACR }
func (a *AuthRequest) GetAMR() []string       { return a.AMR }
func (a *AuthRequest) GetAudience() []string  { return []string{a.ClientID} }
func (a *AuthRequest) GetAuthTime() time.Time { return a.AuthTime }
func (a *AuthRequest) GetClientID() string    { return a.ClientID }
func (a *AuthRequest) GetNonce() string       { return a.Nonce }
func (a *AuthRequest) GetRedirectURI() string { return a.RedirectURI }
func (a *AuthRequest) GetScopes() []string    { return a.Scopes }
func (a *AuthRequest) GetState() string       { return a.State }
func (a *AuthRequest) Done() bool             { return a.IsDone }
func (a *AuthRequest) GetResponseType() oidc.ResponseType {
	return oidc.ResponseType(a.ResponseType)
}

func (a *AuthRequest) GetResponseMode() oidc.ResponseMode {
	return oidc.ResponseMode(a.ResponseMode)
}

func (a *AuthRequest) GetCodeChallenge() *oidc.CodeChallenge {
	return &oidc.CodeChallenge{Challenge: a.CodeChallenge, Method: oidc.CodeChallengeMethod(a.CodeChallengeMethod)}
}

func (a *AuthRequest) GetSubject() string {
	if a.UserID == nil {
		return ""
	}
	return a.UserID.String()
}

// wantsMFA reports whether the client asked for a second factor via acr_values.
func (a *AuthRequest) wantsMFA() bool {
	return slices.Contains(a.ACRValues, acrMFA)
}

// RefreshTokenRequest is the grant a refresh token stands for.
type RefreshTokenRequest struct {
	AuthTime  time.Time
	SessionID *uuid.UUID
	ClientID  string
	Scopes    []string
	Audience  []string
	AMR       []string
	ID        uuid.UUID
	FamilyID  uuid.UUID
	UserID    uuid.UUID
}

var _ op.RefreshTokenRequest = (*RefreshTokenRequest)(nil)

func (r *RefreshTokenRequest) GetAMR() []string            { return r.AMR }
func (r *RefreshTokenRequest) GetAudience() []string       { return r.Audience }
func (r *RefreshTokenRequest) GetAuthTime() time.Time      { return r.AuthTime }
func (r *RefreshTokenRequest) GetClientID() string         { return r.ClientID }
func (r *RefreshTokenRequest) GetScopes() []string         { return r.Scopes }
func (r *RefreshTokenRequest) GetSubject() string          { return r.UserID.String() }
func (r *RefreshTokenRequest) SetCurrentScopes(s []string) { r.Scopes = s }

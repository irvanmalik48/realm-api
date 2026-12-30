package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/irvanmalik48/realm-api/internal/config"
	"github.com/irvanmalik48/realm-api/internal/security"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/github"
	"golang.org/x/oauth2/google"
)

var (
	ErrOAuthExchangeFailed = errors.New("failed to exchange authorization code with provider")
	ErrOAuthUserInfoFailed = errors.New("failed to fetch user information from provider")
	ErrOAuthEmailNotFound  = errors.New("no verified email found in provider account")
)

const maxOAuthBody = 1 << 20

type OAuthUserInfo struct {
	Provider      string
	ProviderID    string
	Email         string
	Username      string
	FullName      string
	AvatarURL     string
	EmailVerified bool
}

type OAuthService interface {
	// With pickAccount the provider asks which account to use, even when only one is signed in.
	GetGoogleAuthURL(state string, pickAccount bool) string
	GetGitHubAuthURL(state string, pickAccount bool) string
	HandleGoogleCallback(ctx context.Context, code string) (*OAuthUserInfo, error)
	HandleGitHubCallback(ctx context.Context, code string) (*OAuthUserInfo, error)
}

type oauthService struct {
	cfg          *config.Config
	googleConfig *oauth2.Config
	githubConfig *oauth2.Config
	httpClient   *http.Client
}

func NewOAuthService(cfg *config.Config) OAuthService {
	var gConfig *oauth2.Config
	if cfg.GoogleClientID != "" && cfg.GoogleClientSecret != "" {
		gConfig = &oauth2.Config{
			ClientID:     cfg.GoogleClientID,
			ClientSecret: cfg.GoogleClientSecret,
			RedirectURL:  cfg.GoogleRedirectURL,
			Scopes: []string{
				"openid",
				"https://www.googleapis.com/auth/userinfo.profile",
				"https://www.googleapis.com/auth/userinfo.email",
			},
			Endpoint: google.Endpoint,
		}
	}

	var ghConfig *oauth2.Config
	if cfg.GitHubClientID != "" && cfg.GitHubClientSecret != "" {
		ghConfig = &oauth2.Config{
			ClientID:     cfg.GitHubClientID,
			ClientSecret: cfg.GitHubClientSecret,
			RedirectURL:  cfg.GitHubRedirectURL,
			Scopes: []string{
				"read:user",
				"user:email",
			},
			Endpoint: github.Endpoint,
		}
	}

	return &oauthService{
		cfg:          cfg,
		googleConfig: gConfig,
		githubConfig: ghConfig,
		httpClient:   &http.Client{Timeout: 10 * time.Second},
	}
}

func accountOptions(pickAccount bool, options ...oauth2.AuthCodeOption) []oauth2.AuthCodeOption {
	if pickAccount {
		options = append(options, oauth2.SetAuthURLParam("prompt", "select_account"))
	}
	return options
}

func (s *oauthService) GetGoogleAuthURL(state string, pickAccount bool) string {
	if s.googleConfig == nil {
		return ""
	}
	return s.googleConfig.AuthCodeURL(state, accountOptions(pickAccount, oauth2.AccessTypeOffline)...)
}

func (s *oauthService) GetGitHubAuthURL(state string, pickAccount bool) string {
	if s.githubConfig == nil {
		return ""
	}
	return s.githubConfig.AuthCodeURL(state, accountOptions(pickAccount)...)
}

// oauthCause makes a provider error safe to log. The original can hold the provider's whole
// answer, which may repeat the code or client secret, or an address with a token in it.
func oauthCause(err error) error {
	var answer *oauth2.RetrieveError
	if !errors.As(err, &answer) {
		return security.WithoutURL(err)
	}
	status := 0
	if answer.Response != nil {
		status = answer.Response.StatusCode
	}
	return fmt.Errorf("provider answered with status %d and error %q", status, answer.ErrorCode)
}

func (s *oauthService) HandleGoogleCallback(ctx context.Context, code string) (*OAuthUserInfo, error) {
	if s.googleConfig == nil {
		return nil, errors.New("google oauth not configured")
	}

	ctx = context.WithValue(ctx, oauth2.HTTPClient, s.httpClient)
	token, err := s.googleConfig.Exchange(ctx, code)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrOAuthExchangeFailed, oauthCause(err))
	}

	client := s.googleConfig.Client(ctx, token)
	client.Timeout = s.httpClient.Timeout // not taken over from the client in ctx
	resp, err := client.Get("https://www.googleapis.com/oauth2/v3/userinfo")
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrOAuthUserInfoFailed, oauthCause(err))
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%w: status %d", ErrOAuthUserInfoFailed, resp.StatusCode)
	}

	var gUser struct {
		Sub           string `json:"sub"`
		Email         string `json:"email"`
		Name          string `json:"name"`
		Picture       string `json:"picture"`
		EmailVerified bool   `json:"email_verified"`
	}

	if err := json.NewDecoder(io.LimitReader(resp.Body, maxOAuthBody)).Decode(&gUser); err != nil {
		return nil, fmt.Errorf("failed to decode google user info: %w", err)
	}

	if gUser.Sub == "" {
		return nil, ErrOAuthUserInfoFailed
	}
	if gUser.Email == "" {
		return nil, ErrOAuthEmailNotFound
	}
	if !gUser.EmailVerified {
		return nil, errors.New("google account email is not verified")
	}

	// Derive default username from email prefix
	username := strings.Split(gUser.Email, "@")[0]
	username = strings.ToLower(username)
	if len(username) < 3 {
		username = "user_" + gUser.Sub[:min(6, len(gUser.Sub))]
	}

	fullName := gUser.Name
	if fullName == "" {
		fullName = username
	}

	return &OAuthUserInfo{
		Provider:      "google",
		ProviderID:    gUser.Sub,
		Email:         gUser.Email,
		EmailVerified: true,
		Username:      username,
		FullName:      fullName,
		AvatarURL:     gUser.Picture,
	}, nil
}

func (s *oauthService) HandleGitHubCallback(ctx context.Context, code string) (*OAuthUserInfo, error) {
	if s.githubConfig == nil {
		return nil, errors.New("github oauth not configured")
	}

	ctx = context.WithValue(ctx, oauth2.HTTPClient, s.httpClient)
	token, err := s.githubConfig.Exchange(ctx, code)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrOAuthExchangeFailed, oauthCause(err))
	}

	client := s.githubConfig.Client(ctx, token)
	client.Timeout = s.httpClient.Timeout // not taken over from the client in ctx
	resp, err := client.Get("https://api.github.com/user")
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrOAuthUserInfoFailed, oauthCause(err))
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%w: status %d", ErrOAuthUserInfoFailed, resp.StatusCode)
	}

	var ghUser struct {
		Login     string `json:"login"`
		Name      string `json:"name"`
		Email     string `json:"email"`
		AvatarURL string `json:"avatar_url"`
		ID        int64  `json:"id"`
	}

	if err := json.NewDecoder(io.LimitReader(resp.Body, maxOAuthBody)).Decode(&ghUser); err != nil {
		return nil, fmt.Errorf("failed to decode github user: %w", err)
	}

	email := ghUser.Email
	emailVerified := false

	// Fetch verified email from /user/emails
	emailsResp, err := client.Get("https://api.github.com/user/emails")
	if err == nil {
		// Close on every status, not just 200, so the connection is released.
		defer emailsResp.Body.Close()
	}
	if err == nil && emailsResp.StatusCode == http.StatusOK {
		var emails []struct {
			Email    string `json:"email"`
			Primary  bool   `json:"primary"`
			Verified bool   `json:"verified"`
		}
		bodyBytes, _ := io.ReadAll(io.LimitReader(emailsResp.Body, maxOAuthBody))
		if err := json.Unmarshal(bodyBytes, &emails); err == nil {
			for _, e := range emails {
				if e.Verified {
					if e.Primary {
						email = e.Email
						emailVerified = true
						break
					} else if email == "" || !emailVerified {
						email = e.Email
						emailVerified = true
					}
				}
			}
		}
	}

	if email == "" || !emailVerified {
		return nil, ErrOAuthEmailNotFound
	}

	if ghUser.ID == 0 {
		return nil, ErrOAuthUserInfoFailed
	}

	fullName := ghUser.Name
	if fullName == "" {
		fullName = ghUser.Login
	}

	return &OAuthUserInfo{
		Provider:      "github",
		ProviderID:    strconv.FormatInt(ghUser.ID, 10),
		Email:         email,
		EmailVerified: true,
		Username:      ghUser.Login,
		FullName:      fullName,
		AvatarURL:     ghUser.AvatarURL,
	}, nil
}

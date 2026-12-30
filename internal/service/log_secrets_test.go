package service

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/irvanmalik48/realm-api/internal/config"
	"github.com/irvanmalik48/realm-api/internal/model"
)

type roundTripper func(*http.Request) (*http.Response, error)

func (f roundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type lockedBuffer struct {
	buf bytes.Buffer
	mu  sync.Mutex
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestContactSecretsStayOutOfLogs(t *testing.T) {
	out := &lockedBuffer{}
	previous := log.Writer()
	log.SetOutput(out)
	t.Cleanup(func() { log.SetOutput(previous) })

	svc := NewContactService(&config.Config{
		DiscordWebhookURL: "https://discord.com/api/webhooks/123456789012345678/hidden-webhook",
		TelegramBotToken:  "123456789:hidden-bot-token-hidden-bot-token-x",
		TelegramChatID:    "1",
	}, nil).(*contactService)
	svc.httpClient = &http.Client{Transport: roundTripper(func(*http.Request) (*http.Response, error) {
		return nil, context.DeadlineExceeded
	})}
	if _, err := svc.SendMessage(context.Background(), &model.ContactRequest{Name: "n", Email: "e@example.test", Subject: "s", Message: "m"}, "", ""); err != nil {
		t.Fatal(err)
	}

	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(out.String(), "Failed to send Discord") || !strings.Contains(out.String(), "Failed to send Telegram") {
		if time.Now().After(deadline) {
			t.Fatalf("expected both failures in the log:\n%s", out)
		}
		time.Sleep(5 * time.Millisecond)
	}
	if strings.Contains(out.String(), "hidden-") {
		t.Errorf("a secret is in the log:\n%s", out)
	}
}

// The handler logs these errors as they are.
func TestOAuthErrorsCarryNoSecrets(t *testing.T) {
	answer := func(r *http.Request, code int, body string) (*http.Response, error) {
		return &http.Response{StatusCode: code, Status: http.StatusText(code), Header: http.Header{"Content-Type": {"application/json"}},
			Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
	}
	isToken := func(r *http.Request) bool { return strings.Contains(r.URL.Path, "token") }
	cases := map[string]struct {
		transport roundTripper
		is        error
		shows     string
	}{
		"token endpoint repeats the request": {func(r *http.Request) (*http.Response, error) {
			sent, _ := io.ReadAll(r.Body)
			return answer(r, http.StatusBadGateway, string(sent))
		}, ErrOAuthExchangeFailed, "502"},
		"token endpoint describes the error": {func(r *http.Request) (*http.Response, error) {
			return answer(r, http.StatusBadRequest, `{"error":"invalid_grant","error_description":"hidden-code expired"}`)
		}, ErrOAuthExchangeFailed, "invalid_grant"},
		"token endpoint is unreachable": {func(*http.Request) (*http.Response, error) {
			return nil, context.DeadlineExceeded
		}, ErrOAuthExchangeFailed, "deadline"},
		"profile redirects in circles": {func(r *http.Request) (*http.Response, error) {
			if isToken(r) {
				return answer(r, http.StatusOK, `{"access_token":"hidden-access","token_type":"Bearer"}`)
			}
			resp, err := answer(r, http.StatusFound, "")
			resp.Header.Set("Location", r.URL.Scheme+"://"+r.URL.Host+r.URL.Path+"?access_token=hidden-access")
			return resp, err
		}, ErrOAuthUserInfoFailed, "redirects"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			svc := NewOAuthService(&config.Config{GoogleClientID: "g", GoogleClientSecret: "hidden-google",
				GitHubClientID: "h", GitHubClientSecret: "hidden-github"}).(*oauthService)
			svc.httpClient.Transport = tc.transport
			for provider, callback := range map[string]func(context.Context, string) (*OAuthUserInfo, error){
				"google": svc.HandleGoogleCallback, "github": svc.HandleGitHubCallback,
			} {
				_, err := callback(context.Background(), "hidden-code")
				if !errors.Is(err, tc.is) || !strings.Contains(err.Error(), tc.shows) {
					t.Errorf("%s: unexpected error %v", provider, err)
				} else if strings.Contains(err.Error(), "hidden-") {
					t.Errorf("%s: a secret is in the error: %v", provider, err)
				}
			}
		})
	}
}

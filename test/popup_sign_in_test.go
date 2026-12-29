package test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/gofiber/fiber/v2"
	"github.com/irvanmalik48/realm-api/internal/config"
	"github.com/irvanmalik48/realm-api/internal/handler"
	"github.com/irvanmalik48/realm-api/internal/model"
	"github.com/irvanmalik48/realm-api/internal/service"
)

// stubSSO answers like the OIDC provider for a login without a second factor.
type stubSSO struct{}

func (stubSSO) UpstreamLoginRedirect(_ context.Context, id string, _ *model.User, _ string) (string, error) {
	return "https://api.example/oidc/login/complete?authRequestID=" + id + "&ticket=one-time", nil
}

func (stubSSO) WantsFreshSignIn(context.Context, string) bool { return false }

func (stubSSO) PortalLoginURL(id, _, errCode string) string {
	return "https://accounts.example/login?authRequestID=" + id + "&error=" + errCode
}

// TestPopupSignIn covers where a provider login ends: the next step itself, or the
// portal's popup page with the same parameters when it was started in a popup.
func TestPopupSignIn(t *testing.T) {
	const id = "0191d3a0-7c2e-7b10-9f40-5be0c1d2e3f4"
	env := newSecurityEnv(t)
	env.oauth.info = &service.OAuthUserInfo{
		Provider: "github", ProviderID: "77", Email: "popup@example.com", FullName: "Pop Up", EmailVerified: true,
	}
	hdlr := handler.NewAuthHandler(&config.Config{PortalURL: "https://accounts.example/"}, env.svc, env.oauth, env.paseto)
	hdlr.SetSSO(stubSSO{})
	app := fiber.New()
	app.Get("/github", hdlr.GitHubLogin)
	app.Get("/callback", hdlr.GitHubCallback)

	for name, tc := range map[string]struct{ start, state, want string }{
		"same window":    {"?oidc=" + id, "", "https://api.example/oidc/login/complete?authRequestID=" + id + "&ticket=one-time"},
		"popup":          {"?display=popup&oidc=" + id, "", "https://accounts.example/login/popup#authRequestID=" + id + "&ticket=one-time"},
		"popup error":    {"?display=popup&oidc=" + id, "forged", "https://accounts.example/login/popup#authRequestID=" + id + "&error=oauth_state"},
		"unknown values": {"?display=other&oidc=" + id, "forged", "https://accounts.example/login?authRequestID=" + id + "&error=oauth_state"},
	} {
		t.Run(name, func(t *testing.T) {
			start, err := app.Test(httptest.NewRequest(http.MethodGet, "/github"+tc.start, nil), -1)
			if err != nil {
				t.Fatal(err)
			}
			provider, err := url.Parse(start.Header.Get("Location"))
			if err != nil {
				t.Fatal(err)
			}
			state := tc.state
			if state == "" {
				state = provider.Query().Get("state")
			}
			callback := httptest.NewRequest(http.MethodGet, "/callback?code=abc&state="+url.QueryEscape(state), nil)
			for _, cookie := range start.Cookies() {
				if cookie.Value != "" {
					callback.AddCookie(cookie)
				}
			}
			end, err := app.Test(callback, -1)
			if err != nil {
				t.Fatal(err)
			}
			if got := end.Header.Get("Location"); got != tc.want {
				t.Fatalf("ended at %q, want %q", got, tc.want)
			}
		})
	}
}

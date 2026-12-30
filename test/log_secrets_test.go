package test

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/irvanmalik48/realm-api/internal/clientip"
	"github.com/irvanmalik48/realm-api/internal/config"
	"github.com/irvanmalik48/realm-api/internal/database"
	"github.com/irvanmalik48/realm-api/internal/grpc/server"
	"github.com/irvanmalik48/realm-api/internal/oidc"
	"github.com/irvanmalik48/realm-api/internal/router"
	"github.com/irvanmalik48/realm-api/internal/service"
	realmv1 "github.com/irvanmalik48/realm-api/pkg/pb/realm/v1"
)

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

// captureLogs collects everything written through log and slog during the test.
func captureLogs(t *testing.T) *lockedBuffer {
	t.Helper()
	out := &lockedBuffer{}
	previous, flags, writer := slog.Default(), log.Flags(), log.Writer()
	slog.SetDefault(slog.New(slog.NewJSONHandler(out, nil)))
	t.Cleanup(func() {
		slog.SetDefault(previous)
		log.SetOutput(writer)
		log.SetFlags(flags)
	})
	return out
}

type roundTripper func(*http.Request) (*http.Response, error)

func (f roundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestLastFMKeyStaysOutOfLogs(t *testing.T) {
	const key = "0123456789abcdef0123456789abcdef"
	answer := func(r *http.Request, code int, location, body string) *http.Response {
		return &http.Response{StatusCode: code, Header: http.Header{"Location": {location}},
			Body: io.NopCloser(strings.NewReader(body)), Request: r}
	}
	failures := map[string]roundTripper{
		"timeout": func(*http.Request) (*http.Response, error) { return nil, context.DeadlineExceeded },
		"dns":     func(*http.Request) (*http.Response, error) { return nil, &net.DNSError{Err: "no such host", Name: "x"} },
		"tls":     func(*http.Request) (*http.Response, error) { return nil, x509.UnknownAuthorityError{} },
		"redirect loop": func(r *http.Request) (*http.Response, error) {
			return answer(r, http.StatusFound, r.URL.String(), ""), nil
		},
		"broken redirect": func(r *http.Request) (*http.Response, error) {
			return answer(r, http.StatusFound, "http://[::1/?"+r.URL.RawQuery, ""), nil
		},
		"error page naming the address": func(r *http.Request) (*http.Response, error) {
			return answer(r, http.StatusBadGateway, "", "no route to "+r.URL.String()), nil
		},
		"unreadable body": func(r *http.Request) (*http.Response, error) {
			return answer(r, http.StatusOK, "", "<html>"+r.URL.String()), nil
		},
	}

	for name, fail := range failures {
		t.Run(name, func(t *testing.T) {
			previous := http.DefaultTransport
			http.DefaultTransport = fail
			t.Cleanup(func() { http.DefaultTransport = previous })
			out := captureLogs(t)

			cfg := &config.Config{LastFMAPIKey: key}
			svc := service.NewLastFMService(key, "")
			app := setupLastFMTestApp(cfg, svc)
			for _, path := range []string{"/v1/lastfm/track?username=rj", "/v1/lastfm/user?username=rj"} {
				resp, err := app.Test(httptest.NewRequest(http.MethodGet, path, http.NoBody))
				if err != nil {
					t.Fatal(err)
				}
				body, _ := io.ReadAll(resp.Body)
				if resp.StatusCode < 400 || strings.Contains(string(body), key) {
					t.Errorf("%s answered %d: %s", path, resp.StatusCode, body)
				}
			}
			rpc := server.NewLastFMServer(cfg, svc)
			_, tracksErr := rpc.GetRecentTracks(context.Background(), &realmv1.GetRecentTracksRequest{Username: "rj"})
			_, userErr := rpc.GetUserInfo(context.Background(), &realmv1.GetUserInfoRequest{Username: "rj"})
			if err := errors.Join(tracksErr, userErr); err == nil || strings.Contains(err.Error(), key) {
				t.Errorf("gRPC errors: %v", err)
			}

			if n := strings.Count(out.String(), "Failed to fetch LastFM"); n != 2 {
				t.Fatalf("expected both gRPC failures in the log, got %d:\n%s", n, out)
			}
			if strings.Contains(out.String(), key) {
				t.Errorf("the key is in the log:\n%s", out)
			}
		})
	}
}

func TestRequestSecretsStayOutOfLogs(t *testing.T) {
	out := captureLogs(t)
	stdout, err := os.Create(filepath.Join(t.TempDir(), "stdout"))
	if err != nil {
		t.Fatal(err)
	}
	previous := os.Stdout
	os.Stdout = stdout // the access log goes here
	t.Cleanup(func() {
		os.Stdout = previous
		_ = stdout.Close()
	})

	app := router.New(&config.Config{}, nil)
	for _, path := range []string{"/v1/auth/google/callback", "/v1/health", "/nope"} {
		req := httptest.NewRequest(http.MethodGet, path+"?code=hidden-code&state=hidden-state&token=hidden-token", http.NoBody)
		req.Header.Set("Authorization", "Bearer hidden-bearer")
		req.Header.Set("Cookie", "session=hidden-cookie")
		req.Header.Set(clientip.HeaderApp, appHeader("app", "hidden-app"))
		resp, err := app.Test(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
	}
	access, err := os.ReadFile(stdout.Name())
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(access), " GET /"); n != 3 {
		t.Errorf("expected 3 access log lines, got %d", n)
	}
	if s := out.String() + string(access); strings.Contains(s, "hidden-") || strings.Contains(s, appHeader("app", "hidden-app")) {
		t.Errorf("a secret is in the log:\n%s", s)
	}
}

func appHeader(id, secret string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(id+":"+secret))
}

func TestRefusedAppCredentialsAreLogged(t *testing.T) {
	dsn := os.Getenv("REALM_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("REALM_TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	db, err := database.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Close)
	t.Cleanup(func() {
		if _, err := db.Pool.Exec(ctx, `DELETE FROM oidc_clients WHERE id LIKE $1`, "log-%"); err != nil {
			t.Error(err)
		}
	})
	secrets := map[string]string{}
	for _, app := range []struct {
		id         string
		firstParty bool
	}{{"log-good", true}, {"log-third", false}, {"log-off", true}} {
		secret, err := oidc.CreateClient(ctx, db, &oidc.ClientInput{ID: app.id, Name: app.id,
			RedirectURIs: []string{"https://app.example.test/callback"}, FirstParty: app.firstParty})
		if err != nil {
			t.Fatal(err)
		}
		secrets[app.id] = secret
	}
	if err := oidc.DisableClient(ctx, db, "log-off"); err != nil {
		t.Fatal(err)
	}

	out := captureLogs(t)
	clients := clientip.NewResolver(nil, oidc.NewApps(db))
	resolve := func(header string) clientip.Client {
		return clients.Resolve(ctx, netip.MustParseAddr("203.0.113.9"), func(name string) string {
			if name == clientip.HeaderApp {
				return header
			}
			return ""
		})
	}

	if c := resolve(appHeader("log-good", secrets["log-good"])); c.App != "log-good" {
		t.Fatalf("right credentials gave %+v", c)
	}
	resolve("")
	if out.String() != "" {
		t.Fatalf("nothing was refused, but the log has:\n%s", out)
	}

	refused := []string{
		appHeader("log-good", "hidden-wrong"), appHeader("log-good", ""),
		appHeader("log-third", secrets["log-third"]), appHeader("log-off", secrets["log-off"]),
		appHeader("made-up-1", "hidden-x"), appHeader("made-up-2\nforged", "hidden-y"), "Basic hidden-broken", "Bearer hidden-z",
	}
	for range 3 {
		for _, header := range refused {
			if c := resolve(header); c.App != "" {
				t.Errorf("%q was accepted as %q", header, c.App)
			}
		}
	}

	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 4 {
		t.Errorf("expected one line per app and one for all others, got %d:\n%s", len(lines), out)
	}
	for _, want := range []string{
		`"client_id":"log-good","reason":"wrong secret"`,
		`"client_id":"log-third","reason":"not first-party"`,
		`"client_id":"log-off","reason":"disabled"`,
		`"reason":"unknown client or malformed header"`,
	} {
		if strings.Count(out.String(), want) != 1 {
			t.Errorf("expected exactly one %s in:\n%s", want, out)
		}
	}
	for _, secret := range []string{"hidden-", "made-up", "forged", secrets["log-good"], secrets["log-third"], secrets["log-off"]} {
		if strings.Contains(out.String(), secret) {
			t.Errorf("the log contains %q:\n%s", secret, out)
		}
	}
}

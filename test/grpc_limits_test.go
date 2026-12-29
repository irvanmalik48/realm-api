package test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"testing"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
	"github.com/irvanmalik48/realm-api/internal/auth"
	"github.com/irvanmalik48/realm-api/internal/clientip"
	"github.com/irvanmalik48/realm-api/internal/grpc/interceptors"
	"github.com/irvanmalik48/realm-api/internal/middleware"
	"github.com/irvanmalik48/realm-api/internal/model"
	"github.com/irvanmalik48/realm-api/internal/ratelimit"
	"github.com/irvanmalik48/realm-api/internal/service"
	realmv1 "github.com/irvanmalik48/realm-api/pkg/pb/realm/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"
)

// refusedWithWait reports whether a call was refused by a limit that says when to try again.
// The client library turns a plain HTTP 429 into Unavailable, so the code proves the answer
// came as a gRPC status.
func refusedWithWait(err error, trailer metadata.MD) bool {
	values := trailer.Get("retry-after")
	if status.Code(err) != codes.ResourceExhausted || len(values) != 1 {
		return false
	}
	wait, convErr := strconv.Atoi(values[0])
	return convErr == nil && wait >= 1
}

// call sends an empty message to any method, streaming or not.
func (e *limitEnv) call(method, bearer string) (metadata.MD, error) {
	e.t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if bearer != "" {
		ctx = metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+bearer)
	}
	stream, err := e.conn.NewStream(ctx, &grpc.StreamDesc{ServerStreams: true, ClientStreams: true}, method)
	if err != nil {
		e.t.Fatal(err)
	}
	_ = stream.SendMsg(&emptypb.Empty{})
	_ = stream.CloseSend()
	if err = stream.RecvMsg(&emptypb.Empty{}); err == nil {
		return nil, nil
	}
	return stream.Trailer(), err
}

// TestGRPCLimitsSayWhenToRetry uses up every limit in MethodLimits and the general one.
func TestGRPCLimitsSayWhenToRetry(t *testing.T) {
	e := setupLimits(t)
	paseto, err := auth.NewPasetoService("707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f")
	if err != nil {
		t.Fatal(err)
	}
	user := &model.User{ID: uuid.New(), Email: "mia@example.test", Username: "mia", FullName: "Mia"}
	session, err := paseto.GenerateToken(user, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	client := clientip.Client{Addr: netip.MustParseAddr("127.0.0.1")}
	// limited retries, because some limits refill while the call is on its way.
	limited := func(method string, policy ratelimit.Policy) (ok bool, err error) {
		var trailer metadata.MD
		for range 20 {
			for spent := true; spent; {
				_, spent = e.limiter.Check(client, user.ID.String(), policy)
			}
			if trailer, err = e.call(method, session); refusedWithWait(err, trailer) {
				return true, nil
			}
		}
		return false, err
	}
	tested := 0
	for method, policies := range interceptors.MethodLimits {
		for _, policy := range policies {
			if ok, err := limited(method, policy); !ok {
				t.Errorf("%s over %s: %v", method, policy.Name, err)
			}
			tested++
		}
	}
	if tested < 30 {
		t.Errorf("only %d limits were tested", tested)
	}
	if ok, err := limited("/grpc.health.v1.Health/Check", ratelimit.Overall); !ok {
		t.Errorf("general limit: %v", err)
	}

	// A flood is still refused as a gRPC status, before its messages are read
	refused := false
	for range 20 {
		for _, policy := range []ratelimit.Policy{ratelimit.Overall, ratelimit.Refused} {
			for spent := true; spent; {
				_, spent = e.limiter.Check(client, "", policy)
			}
		}
		if trailer, err := e.call("/grpc.health.v1.Health/Check", ""); status.Code(err) == codes.ResourceExhausted && len(trailer.Get("retry-after")) == 0 {
			refused = true
			break
		}
	}
	if !refused {
		t.Error("a flood was not refused early")
	}
}

// TestGRPCGuessLimitsSayWhenToRetry covers the limits that depend on what is in the message.
func TestGRPCGuessLimitsSayWhenToRetry(t *testing.T) {
	e := setupLimits(t)
	ctx := context.Background()
	pastes := realmv1.NewPasteServiceClient(e.conn)
	password := "open sesame"
	paste, err := pastes.CreatePaste(ctx, &realmv1.CreatePasteRequest{Content: "secret text", Password: &password})
	if err != nil {
		t.Fatal(err)
	}
	wrong := "wrong"
	for name, c := range map[string]struct {
		send  func(opt grpc.CallOption) error
		burst int
	}{
		"paste password": {func(opt grpc.CallOption) error {
			_, err := pastes.GetPaste(ctx, &realmv1.GetPasteRequest{Slug: paste.GetSlug(), Password: &wrong}, opt)
			return err
		}, ratelimit.PasteShared.Burst},
		"raw paste password": {func(opt grpc.CallOption) error {
			_, err := pastes.GetRawPaste(ctx, &realmv1.GetRawPasteRequest{Slug: paste.GetSlug(), Password: &wrong}, opt)
			return err
		}, ratelimit.PasteShared.Burst},
		"contact form": {func(opt grpc.CallOption) error {
			_, err := realmv1.NewContactServiceClient(e.conn).SendMessage(ctx, &realmv1.SendMessageRequest{
				Name: "Someone", Email: "a@example.test", Subject: "Hello there", Message: "A message that is long enough"}, opt)
			return err
		}, ratelimit.ContactRelay.Burst},
	} {
		var trailer metadata.MD
		var err error
		for range 2 * c.burst {
			if err = c.send(grpc.Trailer(&trailer)); status.Code(err) == codes.ResourceExhausted {
				break
			}
		}
		if !refusedWithWait(err, trailer) {
			t.Errorf("%s: %v, retry-after %v", name, err, trailer.Get("retry-after"))
		}
	}
}

// TestAPITokenLimitSaysWhenToRetry covers the requests per minute set on an API token.
func TestAPITokenLimitSaysWhenToRetry(t *testing.T) {
	conn, cleanup, admin := setupGRPCTestServer(t)
	defer cleanup()
	client := realmv1.NewTokenServiceClient(conn)
	as := func(token string) context.Context {
		return metadata.AppendToOutgoingContext(context.Background(), "authorization", "Bearer "+token)
	}
	created, err := client.CreateToken(as(admin), &realmv1.CreateTokenRequest{Name: "slow", Scopes: []string{"*"}, RateLimitRpm: 2})
	if err != nil {
		t.Fatal(err)
	}
	var trailer metadata.MD
	for range 5 {
		if _, err = client.ListTokens(as(created.GetRawToken()), &realmv1.ListTokensRequest{}, grpc.Trailer(&trailer)); err != nil {
			break
		}
	}
	if !refusedWithWait(err, trailer) {
		t.Errorf("gRPC: %v, retry-after %v", err, trailer.Get("retry-after"))
	}

	tokens := service.NewTokenService(newMockTokenRepo(), nil, nil)
	made, err := tokens.Create(context.Background(), model.TokenCreateInput{Name: "slow", RateLimitRPM: 2})
	if err != nil {
		t.Fatal(err)
	}
	app := fiber.New()
	app.Get("/", middleware.RequireToken(tokens, auth.NewTokenRateLimiter()), func(c *fiber.Ctx) error { return c.SendStatus(http.StatusOK) })
	limited := false
	for range 5 {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.Header.Set("Authorization", "Bearer "+made.Raw)
		resp, err := app.Test(req, 5000)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusTooManyRequests {
			limited = resp.Header.Get("Retry-After") != ""
			break
		}
	}
	if !limited {
		t.Error("REST: no 429 with Retry-After")
	}
}

package test

import (
	"context"
	"sort"
	"testing"
	"time"

	"github.com/irvanmalik48/realm-api/internal/config"
	internalGRPC "github.com/irvanmalik48/realm-api/internal/grpc"
	"github.com/irvanmalik48/realm-api/internal/grpc/interceptors"
	realmv1 "github.com/irvanmalik48/realm-api/pkg/pb/realm/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

// TestMethodPolicyCoverage fails when the server exposes a method without an access
// policy, or when a policy names a method that no longer exists.
func TestMethodPolicyCoverage(t *testing.T) {
	t.Setenv("STORAGE_DIR", t.TempDir())
	t.Setenv("PASETO_SYMMETRIC_KEY", "707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f")
	cfg := config.Load()
	cfg.StorageDir = t.TempDir()
	cfg.Environment = "development"

	server := internalGRPC.NewServer(cfg, nil, &internalGRPC.ServerDeps{TokenRepo: newMockTokenRepo()})
	defer server.Stop()

	exposed := map[string]bool{}
	for svc, info := range server.GetServiceInfo() {
		for _, m := range info.Methods {
			exposed["/"+svc+"/"+m.Name] = true
		}
	}

	var missing []string
	for method := range exposed {
		if _, ok := interceptors.MethodPolicies[method]; !ok {
			missing = append(missing, method)
		}
	}
	sort.Strings(missing)
	for _, m := range missing {
		t.Errorf("method %s has no access policy in interceptors.MethodPolicies", m)
	}

	for method := range interceptors.MethodPolicies {
		if !exposed[method] && method != "/grpc.health.v1.Health/List" {
			t.Errorf("policy for %s names a method the server does not expose", method)
		}
	}
}

func TestPolicyInterceptorRejectsAnonymousCallers(t *testing.T) {
	conn, cleanup, apiToken := setupGRPCTestServer(t)
	defer cleanup()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	_, err := realmv1.NewAuthServiceClient(conn).GetProfile(ctx, &realmv1.GetProfileRequest{})
	if status.Code(err) != codes.Unauthenticated {
		t.Fatalf("anonymous GetProfile: got %v, want Unauthenticated", err)
	}

	_, err = realmv1.NewTokenServiceClient(conn).ListTokens(ctx, &realmv1.ListTokensRequest{})
	if status.Code(err) != codes.Unauthenticated {
		t.Fatalf("anonymous ListTokens: got %v, want Unauthenticated", err)
	}

	authed := metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+apiToken)
	if _, err := realmv1.NewTokenServiceClient(conn).ListTokens(authed, &realmv1.ListTokensRequest{}); status.Code(err) == codes.Unauthenticated {
		t.Fatalf("API token should pass the Admin policy, got %v", err)
	}

	if _, err := realmv1.NewHealthServiceClient(conn).GetHealth(ctx, &realmv1.HealthRequest{}); err != nil {
		t.Fatalf("public GetHealth failed: %v", err)
	}
}

func TestPolicyInterceptorDeniesUnlistedMethods(t *testing.T) {
	policies := map[string]interceptors.Access{"/realm.v1.HealthService/GetHealth": interceptors.Public}
	interceptor := interceptors.PolicyUnaryInterceptor(policies)
	handler := func(context.Context, any) (any, error) { return "ok", nil }

	_, err := interceptor(context.Background(), nil, &grpc.UnaryServerInfo{FullMethod: "/realm.v1.NewService/Secret"}, handler)
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("unlisted method: got %v, want PermissionDenied", err)
	}

	got, err := interceptor(context.Background(), nil, &grpc.UnaryServerInfo{FullMethod: "/realm.v1.HealthService/GetHealth"}, handler)
	if err != nil || got != "ok" {
		t.Fatalf("listed public method: got %v, %v", got, err)
	}
}

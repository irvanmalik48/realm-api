package interceptors

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/irvanmalik48/realm-api/internal/auth"
	"github.com/irvanmalik48/realm-api/internal/model"
	"github.com/irvanmalik48/realm-api/internal/service"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

// OIDCVerifier checks an access token issued by the OIDC provider and returns its user and
// the id of the sign-in session it belongs to.
// It returns ErrTokenRejected for tokens that are not valid provider tokens.
type OIDCVerifier func(ctx context.Context, raw string) (userID uuid.UUID, sessionID string, err error)

// ErrTokenRejected marks a credential that is simply invalid, as opposed to a failure
// to check it.
var ErrTokenRejected = errors.New("token rejected")

type contextKey string

const (
	userIDKey    contextKey = "user_id"
	userEmailKey contextKey = "user_email"
	usernameKey  contextKey = "username"
	apiTokenKey  contextKey = "api_token"
)

// GetUserID retrieves the authenticated user's UUID from the context, if present.
func GetUserID(ctx context.Context) (uuid.UUID, bool) {
	val := ctx.Value(userIDKey)
	if id, ok := val.(uuid.UUID); ok && id != uuid.Nil {
		return id, true
	}
	return uuid.Nil, false
}

// GetAPIToken retrieves the authenticated API token from the context, if present.
func GetAPIToken(ctx context.Context) (*model.APIToken, bool) {
	val := ctx.Value(apiTokenKey)
	if tok, ok := val.(*model.APIToken); ok && tok != nil {
		return tok, true
	}
	return nil, false
}

// RequireUserID returns the authenticated user's UUID or returns an Unauthenticated error.
func RequireUserID(ctx context.Context) (uuid.UUID, error) {
	id, ok := GetUserID(ctx)
	if !ok {
		return uuid.Nil, status.Error(codes.Unauthenticated, "Authentication required")
	}
	return id, nil
}

// authenticate parses credentials (PASETO session or API token) from gRPC metadata and returns an
// enriched context. Missing or invalid credentials leave the context anonymous; handlers decide whether
// authentication is required. Failures to check session state fail closed with Unavailable.
func authenticate(ctx context.Context, pasetoSvc auth.PasetoService, tokenSvc service.TokenService, tokenLimiter *auth.TokenRateLimiter, verifyOIDC OIDCVerifier) (context.Context, error) {
	md, ok := metadata.FromIncomingContext(ctx)
	if !ok {
		return ctx, nil
	}

	var rawToken string
	if vals := md.Get("authorization"); len(vals) > 0 {
		authHeader := vals[0]
		if strings.HasPrefix(authHeader, "Bearer ") {
			rawToken = strings.TrimPrefix(authHeader, "Bearer ")
		} else {
			rawToken = authHeader
		}
	} else if vals := md.Get("x-api-token"); len(vals) > 0 {
		rawToken = vals[0]
	}

	rawToken = strings.TrimSpace(rawToken)
	if rawToken == "" {
		return ctx, nil
	}

	// Check if it's an API token (starts with realm_tok_)
	if strings.HasPrefix(rawToken, "realm_tok_") {
		if tokenSvc != nil {
			tokenRecord, err := tokenSvc.Verify(ctx, rawToken)
			if err == nil && tokenRecord != nil {
				if tokenLimiter != nil {
					if allowed, _, reset := tokenLimiter.Allow(tokenRecord.ID.String(), tokenRecord.RateLimitRPM); !allowed {
						return ctx, TooManyRequests(ctx, "Rate limit exceeded for API token", time.Until(time.Unix(reset, 0)))
					}
				}
				ctx = context.WithValue(ctx, apiTokenKey, tokenRecord)
			}
		}
		return ctx, nil
	}

	// Access token from the OIDC provider (opaque, checked against the database). PASETO
	// tokens start with their version header, so anything else is tried here first.
	if verifyOIDC != nil && !strings.HasPrefix(rawToken, "v2.") {
		uid, sessionID, err := verifyOIDC(ctx, rawToken)
		switch {
		case err == nil:
			return auth.WithSessionID(context.WithValue(ctx, userIDKey, uid), sessionID), nil
		case errors.Is(err, ErrTokenRejected):
			return ctx, nil
		default:
			return ctx, status.Error(codes.Unavailable, "Authentication service temporarily unavailable")
		}
	}

	// PASETO user session token: must be an "auth" token whose server-side session is still live
	if pasetoSvc != nil {
		claims, err := pasetoSvc.VerifySession(ctx, rawToken, auth.PurposeAuth)
		if err != nil {
			if errors.Is(err, auth.ErrSessionUnavailable) {
				return ctx, status.Error(codes.Unavailable, "Authentication service temporarily unavailable")
			}
			return ctx, nil
		}
		if uid, parseErr := uuid.Parse(claims.ID); parseErr == nil {
			ctx = context.WithValue(ctx, userIDKey, uid)
			ctx = context.WithValue(ctx, userEmailKey, claims.Email)
			ctx = context.WithValue(ctx, usernameKey, claims.Username)
			ctx = auth.WithSessionID(ctx, claims.Session())
		}
	}

	return ctx, nil
}

// AuthUnaryInterceptor parses authorization credentials (PASETO or API Token) from gRPC metadata.
func AuthUnaryInterceptor(pasetoSvc auth.PasetoService, tokenSvc service.TokenService, tokenLimiter *auth.TokenRateLimiter, verifyOIDC OIDCVerifier) grpc.UnaryServerInterceptor {
	return func(
		ctx context.Context,
		req interface{},
		info *grpc.UnaryServerInfo,
		handler grpc.UnaryHandler,
	) (interface{}, error) {
		authCtx, err := authenticate(ctx, pasetoSvc, tokenSvc, tokenLimiter, verifyOIDC)
		if err != nil {
			return nil, err
		}
		return handler(authCtx, req)
	}
}

type authenticatedStream struct {
	grpc.ServerStream
	ctx context.Context
}

func (s *authenticatedStream) Context() context.Context {
	return s.ctx
}

// AuthStreamInterceptor applies the same credential parsing to streaming RPCs.
func AuthStreamInterceptor(pasetoSvc auth.PasetoService, tokenSvc service.TokenService, tokenLimiter *auth.TokenRateLimiter, verifyOIDC OIDCVerifier) grpc.StreamServerInterceptor {
	return func(
		srv interface{},
		ss grpc.ServerStream,
		info *grpc.StreamServerInfo,
		handler grpc.StreamHandler,
	) error {
		authCtx, err := authenticate(ss.Context(), pasetoSvc, tokenSvc, tokenLimiter, verifyOIDC)
		if err != nil {
			return err
		}
		return handler(srv, &authenticatedStream{ServerStream: ss, ctx: authCtx})
	}
}

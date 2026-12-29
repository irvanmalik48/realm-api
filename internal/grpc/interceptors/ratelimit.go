package interceptors

import (
	"context"
	"net/netip"
	"strconv"
	"time"

	"github.com/irvanmalik48/realm-api/internal/clientip"
	"github.com/irvanmalik48/realm-api/internal/ratelimit"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/tap"
)

// MethodLimits lists what each method may use on top of ratelimit.Overall. Every method in
// MethodPolicies needs an entry; TestMethodLimitCoverage fails without one.
var MethodLimits = map[string][]ratelimit.Policy{
	"/realm.v1.AdminRBACService/ListAdmins":             {ratelimit.AdminRead},
	"/realm.v1.AdminRBACService/AddAdmin":               {ratelimit.AdminWrite},
	"/realm.v1.AdminRBACService/UpdateAdminPermissions": {ratelimit.AdminWrite},
	"/realm.v1.AdminRBACService/RemoveAdmin":            {ratelimit.AdminWrite},

	"/realm.v1.AuthService/Register":          {ratelimit.Auth, ratelimit.Register},
	"/realm.v1.AuthService/Login":             {ratelimit.Auth},
	"/realm.v1.AuthService/CheckAvailability": {ratelimit.Availability},
	"/realm.v1.AuthService/GetProfile":        {},
	"/realm.v1.AuthService/UpdateProfile":     {ratelimit.Profile},
	"/realm.v1.AuthService/SetPassword":       {ratelimit.AccountChange},
	"/realm.v1.AuthService/UnlinkOAuth":       {ratelimit.AccountChange},

	"/realm.v1.CommentService/GetComments":        {},
	"/realm.v1.CommentService/CreateComment":      {ratelimit.Comment},
	"/realm.v1.CommentService/UpdateComment":      {ratelimit.Profile},
	"/realm.v1.CommentService/DeleteComment":      {ratelimit.Profile},
	"/realm.v1.CommentService/ListAllComments":    {ratelimit.AdminRead},
	"/realm.v1.CommentService/AdminDeleteComment": {ratelimit.AdminWrite},
	"/realm.v1.CommentService/AdminUpdateComment": {ratelimit.AdminWrite},

	// SendMessage takes ratelimit.Contact itself, for the visitor the site names.
	"/realm.v1.ContactService/SendMessage":      {},
	"/realm.v1.ContactService/ListSubmissions":  {ratelimit.AdminRead},
	"/realm.v1.ContactService/DeleteSubmission": {ratelimit.AdminWrite},

	"/realm.v1.HealthService/GetHealth":            {},
	"/realm.v1.HealthService/GetDetailedTelemetry": {ratelimit.AdminRead},
	"/realm.v1.HealthService/StreamTelemetry":      {ratelimit.Stream},

	"/realm.v1.LastFMService/GetRecentTracks": {ratelimit.LastFM},
	"/realm.v1.LastFMService/GetUserInfo":     {ratelimit.LastFM},

	"/realm.v1.LogService/GetLogs":    {ratelimit.AdminRead},
	"/realm.v1.LogService/DeleteLogs": {ratelimit.AdminWrite},
	"/realm.v1.LogService/StreamLogs": {ratelimit.Stream},

	"/realm.v1.PasteService/CreatePaste": {ratelimit.PasteCreate, ratelimit.PasteTotal},
	"/realm.v1.PasteService/GetPaste":    {},
	"/realm.v1.PasteService/GetRawPaste": {},
	"/realm.v1.PasteService/ListPastes":  {ratelimit.Listing},
	"/realm.v1.PasteService/DeletePaste": {ratelimit.AdminWrite},

	"/realm.v1.ReactionService/GetReactions":        {},
	"/realm.v1.ReactionService/ToggleReaction":      {ratelimit.Reaction},
	"/realm.v1.ReactionService/GetReactionsSummary": {ratelimit.AdminRead},
	"/realm.v1.ReactionService/DeleteReaction":      {ratelimit.AdminWrite},

	"/realm.v1.StorageService/GetFileInfo":          {},
	"/realm.v1.StorageService/GetFile":              {},
	"/realm.v1.StorageService/UploadFile":           {ratelimit.Upload},
	"/realm.v1.StorageService/DeleteFile":           {ratelimit.AdminWrite},
	"/realm.v1.StorageService/ListFiles":            {ratelimit.AdminRead},
	"/realm.v1.StorageService/GetStorageStats":      {ratelimit.AdminRead},
	"/realm.v1.StorageService/GeneratePresignedUrl": {ratelimit.AdminRead},

	"/realm.v1.TokenService/ListTokens":  {ratelimit.AdminRead},
	"/realm.v1.TokenService/CreateToken": {ratelimit.AdminWrite},
	"/realm.v1.TokenService/RevokeToken": {ratelimit.AdminWrite},

	"/grpc.health.v1.Health/Check": {},
	"/grpc.health.v1.Health/Watch": {ratelimit.Stream},
	"/grpc.health.v1.Health/List":  {},

	"/grpc.reflection.v1.ServerReflection/ServerReflectionInfo":      {},
	"/grpc.reflection.v1alpha.ServerReflection/ServerReflectionInfo": {},
}

type refusalKey struct{}

// ClientTap resolves the client and takes ratelimit.Overall before the message is read.
// RefuseUnaryInterceptor and RefuseStreamInterceptor answer the calls it lets through late.
func ClientTap(resolver *clientip.Resolver, limiter *ratelimit.Limiter) tap.ServerInHandle {
	return func(ctx context.Context, info *tap.Info) (context.Context, error) {
		var addr netip.Addr
		if p, ok := peer.FromContext(ctx); ok && p.Addr != nil {
			addr = clientip.ParsePeer(p.Addr.String())
		}
		client := resolver.Resolve(ctx, addr, func(name string) string { return first(info.Header, name) })
		if wait, ok := limiter.Check(client, "", ratelimit.Overall); !ok {
			if _, ok := limiter.Check(client, "", ratelimit.Refused); !ok {
				return nil, status.Error(codes.ResourceExhausted, tooManyRequests)
			}
			ctx = context.WithValue(ctx, refusalKey{}, wait)
		}
		return clientip.NewContext(ctx, client), nil
	}
}

const tooManyRequests = "Too many requests. Please slow down."

func refusal(ctx context.Context) error {
	if wait, ok := ctx.Value(refusalKey{}).(time.Duration); ok {
		return TooManyRequests(ctx, tooManyRequests, wait)
	}
	return nil
}

// RefuseUnaryInterceptor ends calls that ClientTap found over the limit. It must run first.
func RefuseUnaryInterceptor() grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req any, _ *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		if err := refusal(ctx); err != nil {
			return nil, err
		}
		return handler(ctx, req)
	}
}

// RefuseStreamInterceptor does the same for streaming calls.
func RefuseStreamInterceptor() grpc.StreamServerInterceptor {
	return func(srv any, ss grpc.ServerStream, _ *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
		if err := refusal(ss.Context()); err != nil {
			return err
		}
		return handler(srv, ss)
	}
}

func first(md metadata.MD, name string) string {
	if vals := md.Get(name); len(vals) > 0 {
		return vals[len(vals)-1]
	}
	return ""
}

// checkLimits runs after authentication so account limits know the caller.
func checkLimits(ctx context.Context, limiter *ratelimit.Limiter, method string) error {
	client, _ := clientip.FromContext(ctx)
	account := ""
	if id, ok := GetUserID(ctx); ok {
		account = id.String()
	} else if token, ok := GetAPIToken(ctx); ok {
		account = token.ID.String()
	}
	if wait, ok := limiter.Check(client, account, MethodLimits[method]...); !ok {
		return TooManyRequests(ctx, tooManyRequests, wait)
	}
	return nil
}

// TooManyRequests is a ResourceExhausted status; the trailer says when to try again.
func TooManyRequests(ctx context.Context, message string, wait time.Duration) error {
	_ = grpc.SetTrailer(ctx, metadata.Pairs("retry-after", strconv.Itoa(ratelimit.RetryAfter(wait))))
	return status.Error(codes.ResourceExhausted, message)
}

// LimitUnaryInterceptor applies MethodLimits. It must run after the policy interceptor.
func LimitUnaryInterceptor(limiter *ratelimit.Limiter) grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		if err := checkLimits(ctx, limiter, info.FullMethod); err != nil {
			return nil, err
		}
		return handler(ctx, req)
	}
}

// LimitStreamInterceptor applies MethodLimits to streaming calls.
func LimitStreamInterceptor(limiter *ratelimit.Limiter) grpc.StreamServerInterceptor {
	return func(srv any, ss grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
		if err := checkLimits(ss.Context(), limiter, info.FullMethod); err != nil {
			return err
		}
		return handler(srv, ss)
	}
}

// TimeoutUnaryInterceptor bounds how long a call may hold its resources.
func TimeoutUnaryInterceptor(limit time.Duration) grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req any, _ *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		ctx, cancel := context.WithTimeout(ctx, limit)
		defer cancel()
		return handler(ctx, req)
	}
}

// TimeoutStreamInterceptor ends streams after limit; clients that still care reconnect.
func TimeoutStreamInterceptor(limit time.Duration) grpc.StreamServerInterceptor {
	return func(srv any, ss grpc.ServerStream, _ *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
		ctx, cancel := context.WithTimeout(ss.Context(), limit)
		defer cancel()
		return handler(srv, &authenticatedStream{ServerStream: ss, ctx: ctx})
	}
}

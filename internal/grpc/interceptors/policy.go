package interceptors

import (
	"context"
	"log"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Access is the minimum caller a gRPC method accepts, checked before the handler runs.
type Access int

const (
	// Public methods accept anonymous callers; the handler may still use an identity.
	Public Access = iota + 1
	// User methods need a signed-in user session.
	User
	// Admin methods need a user session or an API token; the handler then checks the
	// specific permission with server.Authorize.
	Admin
)

// MethodPolicies lists every gRPC method the server exposes. The policy interceptor
// rejects any method missing from it, so a new RPC stays closed until someone decides
// who may call it. TestMethodPolicyCoverage fails when an RPC has no entry.
var MethodPolicies = map[string]Access{
	"/realm.v1.AdminRBACService/ListAdmins":             Admin,
	"/realm.v1.AdminRBACService/AddAdmin":               Admin,
	"/realm.v1.AdminRBACService/UpdateAdminPermissions": Admin,
	"/realm.v1.AdminRBACService/RemoveAdmin":            Admin,

	"/realm.v1.AuthService/Register":          Public,
	"/realm.v1.AuthService/Login":             Public,
	"/realm.v1.AuthService/CheckAvailability": Public,
	"/realm.v1.AuthService/GetProfile":        User,
	"/realm.v1.AuthService/UpdateProfile":     User,
	"/realm.v1.AuthService/SetPassword":       User,
	"/realm.v1.AuthService/UnlinkOAuth":       User,

	"/realm.v1.CommentService/GetComments":        Public,
	"/realm.v1.CommentService/CreateComment":      User,
	"/realm.v1.CommentService/UpdateComment":      User,
	"/realm.v1.CommentService/DeleteComment":      User,
	"/realm.v1.CommentService/ListAllComments":    Admin,
	"/realm.v1.CommentService/AdminDeleteComment": Admin,
	"/realm.v1.CommentService/AdminUpdateComment": Admin,

	"/realm.v1.ContactService/SendMessage":      Public,
	"/realm.v1.ContactService/ListSubmissions":  Admin,
	"/realm.v1.ContactService/DeleteSubmission": Admin,

	"/realm.v1.HealthService/GetHealth":            Public,
	"/realm.v1.HealthService/GetDetailedTelemetry": Admin,
	"/realm.v1.HealthService/StreamTelemetry":      Admin,

	"/realm.v1.LastFMService/GetRecentTracks": Public,
	"/realm.v1.LastFMService/GetUserInfo":     Public,

	"/realm.v1.LogService/GetLogs":    Admin,
	"/realm.v1.LogService/DeleteLogs": Admin,
	"/realm.v1.LogService/StreamLogs": Admin,

	"/realm.v1.PasteService/CreatePaste": Public,
	"/realm.v1.PasteService/GetPaste":    Public,
	"/realm.v1.PasteService/GetRawPaste": Public,
	"/realm.v1.PasteService/ListPastes":  Public,
	"/realm.v1.PasteService/DeletePaste": Admin,

	"/realm.v1.ReactionService/GetReactions":        Public,
	"/realm.v1.ReactionService/ToggleReaction":      User,
	"/realm.v1.ReactionService/GetReactionsSummary": Admin,
	"/realm.v1.ReactionService/DeleteReaction":      Admin,

	"/realm.v1.StorageService/GetFileInfo":          Public,
	"/realm.v1.StorageService/GetFile":              Public,
	"/realm.v1.StorageService/UploadFile":           Admin,
	"/realm.v1.StorageService/DeleteFile":           Admin,
	"/realm.v1.StorageService/ListFiles":            Admin,
	"/realm.v1.StorageService/GetStorageStats":      Admin,
	"/realm.v1.StorageService/GeneratePresignedUrl": Admin,

	"/realm.v1.TokenService/ListTokens":  Admin,
	"/realm.v1.TokenService/CreateToken": Admin,
	"/realm.v1.TokenService/RevokeToken": Admin,

	"/grpc.health.v1.Health/Check": Public,
	"/grpc.health.v1.Health/Watch": Public,
	"/grpc.health.v1.Health/List":  Public,

	// Reflection is only registered outside production.
	"/grpc.reflection.v1.ServerReflection/ServerReflectionInfo":      Public,
	"/grpc.reflection.v1alpha.ServerReflection/ServerReflectionInfo": Public,
}

// checkPolicy enforces the method's access level on an already-authenticated context.
func checkPolicy(ctx context.Context, policies map[string]Access, method string) error {
	access, ok := policies[method]
	if !ok {
		log.Printf("[gRPC] denied %s: method has no access policy", method)
		return status.Error(codes.PermissionDenied, "Method is not available")
	}
	switch access {
	case Public:
		return nil
	case User:
		if _, ok := GetUserID(ctx); ok {
			return nil
		}
	case Admin:
		if _, ok := GetUserID(ctx); ok {
			return nil
		}
		if _, ok := GetAPIToken(ctx); ok {
			return nil
		}
	default:
		log.Printf("[gRPC] denied %s: unknown access level %d", method, access)
		return status.Error(codes.PermissionDenied, "Method is not available")
	}
	return status.Error(codes.Unauthenticated, "Authentication credentials required")
}

// PolicyUnaryInterceptor denies unary calls whose method has no policy or whose caller
// does not meet it. It must run after AuthUnaryInterceptor.
func PolicyUnaryInterceptor(policies map[string]Access) grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		if err := checkPolicy(ctx, policies, info.FullMethod); err != nil {
			return nil, err
		}
		return handler(ctx, req)
	}
}

// PolicyStreamInterceptor applies the same check to streaming calls. It must run after
// AuthStreamInterceptor.
func PolicyStreamInterceptor(policies map[string]Access) grpc.StreamServerInterceptor {
	return func(srv any, ss grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
		if err := checkPolicy(ss.Context(), policies, info.FullMethod); err != nil {
			return err
		}
		return handler(srv, ss)
	}
}

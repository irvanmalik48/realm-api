package server

import (
	"context"
	"log"
	"strings"

	"github.com/irvanmalik48/realm-api/internal/grpc/interceptors"
	"github.com/irvanmalik48/realm-api/internal/repository"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Authorize verifies that the gRPC caller has a valid API token or Admin User session
// satisfying at least one of the required permission scopes.
func Authorize(ctx context.Context, adminRepo repository.AdminRepository, requiredScopes ...string) error {
	// 1. API Token Check
	if tok, ok := interceptors.GetAPIToken(ctx); ok && tok != nil {
		if len(requiredScopes) == 0 {
			return nil
		}
		for _, reqScope := range requiredScopes {
			for _, s := range tok.Scopes {
				if s == "*" || s == "all" || s == "admin" || s == reqScope ||
					(strings.HasSuffix(s, ":*") && strings.HasPrefix(reqScope, strings.TrimSuffix(s, ":*")+":")) {
					return nil
				}
			}
		}
		return status.Errorf(codes.PermissionDenied, "API token lacks required scope %v", requiredScopes)
	}

	// 2. User Authentication Check
	userID, ok := interceptors.GetUserID(ctx)
	if !ok {
		return status.Error(codes.Unauthenticated, "Authentication credentials required")
	}

	if adminRepo == nil {
		return status.Error(codes.Unavailable, "Admin repository unavailable")
	}

	admin, err := adminRepo.GetByUserID(ctx, userID)
	if err != nil || admin == nil {
		return status.Error(codes.PermissionDenied, "Administrator privileges required")
	}

	if admin.IsSuperadmin {
		return nil
	}

	if len(requiredScopes) == 0 {
		return nil
	}

	for _, reqScope := range requiredScopes {
		for _, p := range admin.Permissions {
			if p == "*" || p == reqScope ||
				(strings.HasSuffix(p, ":*") && strings.HasPrefix(reqScope, strings.TrimSuffix(p, ":*")+":")) {
				return nil
			}
		}
	}

	return status.Errorf(codes.PermissionDenied, "Administrator lacks required permission %v", requiredScopes)
}

// internalStatus logs the real cause and returns a generic Internal status so database or
// driver details never reach the client.
func internalStatus(msg string, err error) error {
	log.Printf("[gRPC] %s: %v", msg, err)
	return status.Error(codes.Internal, msg)
}

// callerGrants returns the permissions the caller holds, so it can only delegate what it already has.
func callerGrants(ctx context.Context, adminRepo repository.AdminRepository) (perms []string, superadmin bool, err error) {
	if tok, ok := interceptors.GetAPIToken(ctx); ok && tok != nil {
		for _, s := range tok.Scopes {
			if s == "*" {
				return nil, true, nil
			}
		}
		return tok.Scopes, false, nil
	}
	userID, ok := interceptors.GetUserID(ctx)
	if !ok {
		return nil, false, status.Error(codes.Unauthenticated, "Authentication credentials required")
	}
	if adminRepo == nil {
		return nil, false, status.Error(codes.Unavailable, "Admin repository unavailable")
	}
	admin, err := adminRepo.GetByUserID(ctx, userID)
	if err != nil || admin == nil {
		return nil, false, status.Error(codes.PermissionDenied, "Administrator privileges required")
	}
	if admin.IsSuperadmin {
		return nil, true, nil
	}
	return admin.Permissions, false, nil
}

func grantCovers(held []string, requested string) bool {
	for _, p := range held {
		if p == "*" || p == requested ||
			(strings.HasSuffix(p, ":*") && strings.HasPrefix(requested, strings.TrimSuffix(p, ":*")+":")) {
			return true
		}
	}
	return false
}

// ensureDelegable rejects attempts to grant permissions or scopes the caller does not hold itself.
// Wildcard and legacy catch-all scopes can only be granted by a superadmin.
func ensureDelegable(ctx context.Context, adminRepo repository.AdminRepository, requested []string) error {
	held, superadmin, err := callerGrants(ctx, adminRepo)
	if err != nil {
		return err
	}
	if superadmin {
		return nil
	}
	for _, r := range requested {
		r = strings.TrimSpace(r)
		if r == "*" || r == "all" || r == "admin" || strings.HasSuffix(r, ":*") {
			return status.Errorf(codes.PermissionDenied, "Only a superadmin can grant %q", r)
		}
		if !grantCovers(held, r) {
			return status.Errorf(codes.PermissionDenied, "You cannot grant %q because you do not hold it", r)
		}
	}
	return nil
}

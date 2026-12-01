package repository

import (
	"context"
	"errors"
	"log"
	"strings"

	"github.com/google/uuid"
	"github.com/irvanmalik48/realm-api/internal/authz"
)

// PermissionChecker answers whether a user holds any of the given legacy scopes
// ("resource:action", "resource:*" or "*"). An AdminRepository may implement it to replace
// the admin_users lookup.
type PermissionChecker interface {
	HasAnyPermission(ctx context.Context, userID uuid.UUID, scopes []string) (bool, error)
}

// UserHasAnyPermission is how REST and gRPC handlers authorize users. It uses the
// repository's PermissionChecker when there is one and admin_users otherwise.
func UserHasAnyPermission(ctx context.Context, repo AdminRepository, userID uuid.UUID, scopes []string) (bool, error) {
	if checker, ok := repo.(PermissionChecker); ok {
		return checker.HasAnyPermission(ctx, userID, scopes)
	}
	admin, err := repo.GetByUserID(ctx, userID)
	if err != nil {
		if errors.Is(err, ErrAdminNotFound) {
			return false, nil
		}
		return false, err
	}
	if admin == nil {
		return false, nil
	}
	if admin.IsSuperadmin {
		return true, nil
	}
	for _, required := range scopes {
		for _, p := range admin.Permissions {
			if p == "*" || p == required || (strings.HasSuffix(p, ":*") && strings.HasPrefix(required, strings.TrimSuffix(p, ":*")+":")) {
				return true, nil
			}
		}
	}
	return false, nil
}

// AbilityFunc compiles a user's realm-wide CASL ability.
type AbilityFunc func(ctx context.Context, userID uuid.UUID) (*authz.Ability, error)

type abilityAdminRepository struct {
	AdminRepository
	ability AbilityFunc
}

// NewAbilityAdminRepository wraps base so permission checks use the user's compiled CASL
// rules instead of admin_users. Legacy scopes map to API subjects: "posts:write" is the
// action "write" on "api:posts", "posts:*" is "manage" on "api:posts" and "*" is "manage"
// on "all". admin_users stays mirrored into roles, so legacy admins keep their access,
// while roles, scopes and deny overrides from the portal now apply too.
func NewAbilityAdminRepository(base AdminRepository, ability AbilityFunc) AdminRepository {
	return &abilityAdminRepository{AdminRepository: base, ability: ability}
}

// ScopeToRule maps a legacy scope to the CASL action and subject that grant it.
func ScopeToRule(scope string) (action, subject string) {
	if scope == "*" {
		return authz.AnyAction, authz.AnySubject
	}
	resource, act, _ := strings.Cut(scope, ":")
	if act == "" || act == "*" {
		return authz.AnyAction, "api:" + resource
	}
	return act, "api:" + resource
}

func (r *abilityAdminRepository) HasAnyPermission(ctx context.Context, userID uuid.UUID, scopes []string) (bool, error) {
	ability, err := r.ability(ctx, userID)
	if err != nil {
		log.Printf("[authz] compiling ability for %s: %v", userID, err)
		return false, err
	}
	for _, scope := range scopes {
		action, subject := ScopeToRule(scope)
		if ability.Can(action, authz.Type(subject), "") {
			return true, nil
		}
	}
	return false, nil
}

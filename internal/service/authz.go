package service

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/irvanmalik48/realm-api/internal/authz"
	"github.com/irvanmalik48/realm-api/internal/repository"
)

// ErrAuthzUnavailable reports that permissions cannot be evaluated (no database).
var ErrAuthzUnavailable = errors.New("authorization service unavailable")

// AuthzService compiles a user's layered rules into an ability.
type AuthzService interface {
	// Ability returns the ability and the compiled rules (what a CASL client receives)
	// for userID in clientID. An empty clientID yields realm-wide grants only.
	Ability(ctx context.Context, userID uuid.UUID, clientID string) (*authz.Ability, []authz.Rule, error)
	// ValidateRules checks rules the way Ability will compile them, including ${...}
	// variables, so an admin cannot store a rule set that would fail later.
	ValidateRules(rules []authz.Rule) error
}

type authzService struct {
	repo repository.AuthzRepository
}

// NewAuthzService returns an AuthzService backed by repo.
func NewAuthzService(repo repository.AuthzRepository) AuthzService {
	return &authzService{repo: repo}
}

func ruleVars(userID uuid.UUID) map[string]any {
	return map[string]any{"user": map[string]any{"id": userID.String()}}
}

func (s *authzService) Ability(ctx context.Context, userID uuid.UUID, clientID string) (*authz.Ability, []authz.Rule, error) {
	if s.repo == nil {
		return nil, nil, ErrAuthzUnavailable
	}
	layers, err := s.repo.LoadLayers(ctx, userID, clientID)
	if err != nil {
		return nil, nil, err
	}
	return authz.Compile(layers, ruleVars(userID))
}

func (s *authzService) ValidateRules(rules []authz.Rule) error {
	interpolated, err := authz.Interpolate(rules, ruleVars(uuid.Nil))
	if err != nil {
		return err
	}
	_, err = authz.NewAbility(interpolated)
	return err
}

// AbilityBackedAdminRepository returns base with permission checks answered by each
// user's realm-wide CASL rules (see repository.NewAbilityAdminRepository).
func AbilityBackedAdminRepository(base repository.AdminRepository, svc AuthzService) repository.AdminRepository {
	return repository.NewAbilityAdminRepository(base, func(ctx context.Context, userID uuid.UUID) (*authz.Ability, error) {
		ability, _, err := svc.Ability(ctx, userID, "")
		return ability, err
	})
}

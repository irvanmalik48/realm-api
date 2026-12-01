package repository

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/google/uuid"
	"github.com/irvanmalik48/realm-api/internal/authz"
	"github.com/irvanmalik48/realm-api/internal/database"
)

// SuperadminRoleKey is the system role that passes the superadmin guardrail.
const SuperadminRoleKey = "superadmin"

// AuthzRepository loads the rule layers that make up a user's ability.
type AuthzRepository interface {
	// LoadLayers returns the unexpired roles and overrides that apply to userID for
	// clientID. An empty clientID loads realm-wide grants only.
	LoadLayers(ctx context.Context, userID uuid.UUID, clientID string) (*authz.Layers, error)
}

type authzRepository struct {
	db *database.DB
}

// NewAuthzRepository returns a Postgres-backed AuthzRepository.
func NewAuthzRepository(db *database.DB) AuthzRepository {
	return &authzRepository{db: db}
}

func (r *authzRepository) LoadLayers(ctx context.Context, userID uuid.UUID, clientID string) (*authz.Layers, error) {
	layers := &authz.Layers{}
	if err := r.loadGrants(ctx, layers, userID, clientID); err != nil {
		return nil, err
	}
	if err := r.loadOverrides(ctx, layers, userID, clientID); err != nil {
		return nil, err
	}
	return layers, nil
}

func (r *authzRepository) loadGrants(ctx context.Context, layers *authz.Layers, userID uuid.UUID, clientID string) error {
	// Assignment order is stable (oldest first) so the compiled rule order, and with it
	// which rule wins, does not change between requests.
	query := `
		SELECT r.key, r.client_id IS NOT NULL, r.rules, ra.scope
		FROM authz_role_assignments ra
		JOIN authz_roles r ON r.id = ra.role_id
		WHERE ra.user_id = $1
		  AND (ra.expires_at IS NULL OR ra.expires_at > NOW())
		  AND (r.client_id IS NULL OR r.client_id = $2)
		ORDER BY ra.created_at ASC, ra.id ASC
	`
	rows, err := r.db.Pool.Query(ctx, query, userID, clientID)
	if err != nil {
		return fmt.Errorf("failed to query role assignments: %w", err)
	}
	defer rows.Close()

	for rows.Next() {
		var (
			key       string
			appScoped bool
			rulesJSON []byte
			scopeJSON []byte
		)
		if err := rows.Scan(&key, &appScoped, &rulesJSON, &scopeJSON); err != nil {
			return fmt.Errorf("failed to scan role assignment: %w", err)
		}
		grant := authz.Grant{Role: key}
		if err := json.Unmarshal(rulesJSON, &grant.Rules); err != nil {
			return fmt.Errorf("role %q has malformed rules: %w", key, err)
		}
		if len(scopeJSON) > 0 {
			if err := json.Unmarshal(scopeJSON, &grant.Scope); err != nil {
				return fmt.Errorf("assignment of role %q has a malformed scope: %w", key, err)
			}
		}
		if key == SuperadminRoleKey {
			layers.Superadmin = true
		}
		switch {
		case len(grant.Scope) > 0:
			layers.Scoped = append(layers.Scoped, grant)
		case appScoped:
			layers.App = append(layers.App, grant)
		default:
			layers.Global = append(layers.Global, grant)
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("failed to read role assignments: %w", err)
	}
	return nil
}

func (r *authzRepository) loadOverrides(ctx context.Context, layers *authz.Layers, userID uuid.UUID, clientID string) error {
	query := `
		SELECT effect, rule
		FROM authz_user_overrides
		WHERE user_id = $1
		  AND (expires_at IS NULL OR expires_at > NOW())
		  AND (client_id IS NULL OR client_id = $2)
		ORDER BY created_at ASC, id ASC
	`
	rows, err := r.db.Pool.Query(ctx, query, userID, clientID)
	if err != nil {
		return fmt.Errorf("failed to query user overrides: %w", err)
	}
	defer rows.Close()

	for rows.Next() {
		var (
			effect   string
			ruleJSON []byte
			rule     authz.Rule
		)
		if err := rows.Scan(&effect, &ruleJSON); err != nil {
			return fmt.Errorf("failed to scan user override: %w", err)
		}
		if err := json.Unmarshal(ruleJSON, &rule); err != nil {
			return fmt.Errorf("user override has a malformed rule: %w", err)
		}
		switch effect {
		case "allow":
			layers.Allow = append(layers.Allow, rule)
		case "deny":
			layers.Deny = append(layers.Deny, rule)
		default:
			return fmt.Errorf("user override has unknown effect %q", effect)
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("failed to read user overrides: %w", err)
	}
	return nil
}

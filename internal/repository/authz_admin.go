package repository

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/irvanmalik48/realm-api/internal/database"
	"github.com/irvanmalik48/realm-api/internal/model"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

var (
	ErrAuthzNotFound  = errors.New("not found")
	ErrAuthzConflict  = errors.New("already exists")
	ErrAuthzSystemRow = errors.New("system roles are managed by realm-api and cannot be changed here")
)

// AuthzAdminRepository manages roles, assignments and overrides. Every change is written
// to authz_audit in the same transaction, attributed to actorID.
type AuthzAdminRepository interface {
	ListRoles(ctx context.Context) ([]model.AuthzRole, error)
	GetRole(ctx context.Context, id uuid.UUID) (*model.AuthzRole, error)
	CreateRole(ctx context.Context, actorID uuid.UUID, in *model.AuthzRoleInput) (*model.AuthzRole, error)
	UpdateRole(ctx context.Context, actorID, id uuid.UUID, in *model.AuthzRoleInput) (*model.AuthzRole, error)
	DeleteRole(ctx context.Context, actorID, id uuid.UUID) error

	ListAssignments(ctx context.Context, userID uuid.UUID) ([]model.AuthzAssignment, error)
	GetAssignment(ctx context.Context, id uuid.UUID) (*model.AuthzAssignment, error)
	CreateAssignment(ctx context.Context, actorID uuid.UUID, in *model.AuthzAssignmentInput) (*model.AuthzAssignment, error)
	DeleteAssignment(ctx context.Context, actorID, id uuid.UUID) error

	ListOverrides(ctx context.Context, userID uuid.UUID) ([]model.AuthzOverride, error)
	GetOverride(ctx context.Context, id uuid.UUID) (*model.AuthzOverride, error)
	CreateOverride(ctx context.Context, actorID uuid.UUID, in *model.AuthzOverrideInput) (*model.AuthzOverride, error)
	DeleteOverride(ctx context.Context, actorID, id uuid.UUID) error

	ListAudit(ctx context.Context, limit int) ([]model.AuthzAuditEntry, error)
}

type authzAdminRepository struct {
	db *database.DB
}

// NewAuthzAdminRepository returns a Postgres-backed AuthzAdminRepository.
func NewAuthzAdminRepository(db *database.DB) AuthzAdminRepository {
	return &authzAdminRepository{db: db}
}

func mapWriteErr(err error) error {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code {
		case "23505":
			return ErrAuthzConflict
		case "23503":
			return ErrAuthzNotFound
		}
	}
	return err
}

func audit(ctx context.Context, tx pgx.Tx, actorID uuid.UUID, action, targetType, targetID string, details any) error {
	raw, err := json.Marshal(details)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO authz_audit (actor_id, action, target_type, target_id, details) VALUES ($1, $2, $3, $4, $5)`,
		actorID, action, targetType, targetID, raw)
	return err
}

// withTx runs fn in a transaction and commits it.
func (r *authzAdminRepository) withTx(ctx context.Context, fn func(pgx.Tx) error) error {
	tx, err := r.db.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// ---- Roles ----

const roleColumns = `id, key, client_id, name, description, rules, is_system, created_at, updated_at`

func scanRole(row pgx.Row) (*model.AuthzRole, error) {
	var role model.AuthzRole
	var rules []byte
	err := row.Scan(&role.ID, &role.Key, &role.ClientID, &role.Name, &role.Description, &rules, &role.IsSystem, &role.CreatedAt, &role.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrAuthzNotFound
	}
	if err != nil {
		return nil, err
	}
	role.Rules = rules
	return &role, nil
}

func (r *authzAdminRepository) ListRoles(ctx context.Context) ([]model.AuthzRole, error) {
	rows, err := r.db.Pool.Query(ctx, `SELECT `+roleColumns+` FROM authz_roles ORDER BY client_id NULLS FIRST, key`)
	if err != nil {
		return nil, fmt.Errorf("failed to list roles: %w", err)
	}
	defer rows.Close()
	roles := []model.AuthzRole{}
	for rows.Next() {
		role, err := scanRole(rows)
		if err != nil {
			return nil, err
		}
		roles = append(roles, *role)
	}
	return roles, rows.Err()
}

func (r *authzAdminRepository) GetRole(ctx context.Context, id uuid.UUID) (*model.AuthzRole, error) {
	return scanRole(r.db.Pool.QueryRow(ctx, `SELECT `+roleColumns+` FROM authz_roles WHERE id = $1`, id))
}

func (r *authzAdminRepository) CreateRole(ctx context.Context, actorID uuid.UUID, in *model.AuthzRoleInput) (*model.AuthzRole, error) {
	var role *model.AuthzRole
	err := r.withTx(ctx, func(tx pgx.Tx) error {
		var err error
		role, err = scanRole(tx.QueryRow(ctx, `
			INSERT INTO authz_roles (key, client_id, name, description, rules)
			VALUES ($1, $2, $3, $4, $5) RETURNING `+roleColumns,
			in.Key, in.ClientID, in.Name, in.Description, []byte(in.Rules)))
		if err != nil {
			return mapWriteErr(err)
		}
		return audit(ctx, tx, actorID, "role.create", "role", role.ID.String(), in)
	})
	return role, err
}

func (r *authzAdminRepository) UpdateRole(ctx context.Context, actorID, id uuid.UUID, in *model.AuthzRoleInput) (*model.AuthzRole, error) {
	var role *model.AuthzRole
	err := r.withTx(ctx, func(tx pgx.Tx) error {
		var err error
		role, err = scanRole(tx.QueryRow(ctx, `
			UPDATE authz_roles SET name = $2, description = $3, rules = $4, updated_at = NOW()
			WHERE id = $1 AND NOT is_system RETURNING `+roleColumns,
			id, in.Name, in.Description, []byte(in.Rules)))
		if errors.Is(err, ErrAuthzNotFound) {
			if existing, getErr := scanRole(tx.QueryRow(ctx, `SELECT `+roleColumns+` FROM authz_roles WHERE id = $1`, id)); getErr == nil && existing.IsSystem {
				return ErrAuthzSystemRow
			}
			return ErrAuthzNotFound
		}
		if err != nil {
			return mapWriteErr(err)
		}
		return audit(ctx, tx, actorID, "role.update", "role", id.String(), in)
	})
	return role, err
}

func (r *authzAdminRepository) DeleteRole(ctx context.Context, actorID, id uuid.UUID) error {
	return r.withTx(ctx, func(tx pgx.Tx) error {
		role, err := scanRole(tx.QueryRow(ctx, `SELECT `+roleColumns+` FROM authz_roles WHERE id = $1 FOR UPDATE`, id))
		if err != nil {
			return err
		}
		if role.IsSystem {
			return ErrAuthzSystemRow
		}
		if _, err := tx.Exec(ctx, `DELETE FROM authz_roles WHERE id = $1`, id); err != nil {
			return err
		}
		return audit(ctx, tx, actorID, "role.delete", "role", id.String(), map[string]any{"key": role.Key, "client_id": role.ClientID})
	})
}

// ---- Assignments ----

const assignmentSelect = `
	SELECT ra.id, ra.user_id, ra.role_id, r.key, r.name, r.client_id, r.is_system, ra.scope, ra.expires_at, ra.created_by, ra.created_at
	FROM authz_role_assignments ra JOIN authz_roles r ON r.id = ra.role_id`

func scanAssignment(row pgx.Row) (*model.AuthzAssignment, error) {
	var a model.AuthzAssignment
	var scope []byte
	err := row.Scan(&a.ID, &a.UserID, &a.RoleID, &a.RoleKey, &a.RoleName, &a.RoleClientID, &a.RoleIsSystem, &scope, &a.ExpiresAt, &a.CreatedBy, &a.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrAuthzNotFound
	}
	if err != nil {
		return nil, err
	}
	if len(scope) > 0 {
		a.Scope = scope
	}
	return &a, nil
}

func (r *authzAdminRepository) ListAssignments(ctx context.Context, userID uuid.UUID) ([]model.AuthzAssignment, error) {
	rows, err := r.db.Pool.Query(ctx, assignmentSelect+` WHERE ra.user_id = $1 ORDER BY ra.created_at, ra.id`, userID)
	if err != nil {
		return nil, fmt.Errorf("failed to list assignments: %w", err)
	}
	defer rows.Close()
	out := []model.AuthzAssignment{}
	for rows.Next() {
		a, err := scanAssignment(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *a)
	}
	return out, rows.Err()
}

func (r *authzAdminRepository) GetAssignment(ctx context.Context, id uuid.UUID) (*model.AuthzAssignment, error) {
	return scanAssignment(r.db.Pool.QueryRow(ctx, assignmentSelect+` WHERE ra.id = $1`, id))
}

func (r *authzAdminRepository) CreateAssignment(ctx context.Context, actorID uuid.UUID, in *model.AuthzAssignmentInput) (*model.AuthzAssignment, error) {
	var out *model.AuthzAssignment
	err := r.withTx(ctx, func(tx pgx.Tx) error {
		var scope []byte
		if len(in.Scope) > 0 && string(in.Scope) != "null" {
			scope = in.Scope
		}
		var id uuid.UUID
		if err := tx.QueryRow(ctx, `
			INSERT INTO authz_role_assignments (user_id, role_id, scope, expires_at, created_by)
			VALUES ($1, $2, $3, $4, $5) RETURNING id`,
			in.UserID, in.RoleID, scope, in.ExpiresAt, actorID).Scan(&id); err != nil {
			return mapWriteErr(err)
		}
		var err error
		if out, err = scanAssignment(tx.QueryRow(ctx, assignmentSelect+` WHERE ra.id = $1`, id)); err != nil {
			return err
		}
		return audit(ctx, tx, actorID, "assignment.create", "user", in.UserID.String(), map[string]any{
			"assignment_id": id, "role_key": out.RoleKey, "scope": in.Scope, "expires_at": in.ExpiresAt,
		})
	})
	return out, err
}

func (r *authzAdminRepository) DeleteAssignment(ctx context.Context, actorID, id uuid.UUID) error {
	return r.withTx(ctx, func(tx pgx.Tx) error {
		a, err := scanAssignment(tx.QueryRow(ctx, assignmentSelect+` WHERE ra.id = $1`, id))
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM authz_role_assignments WHERE id = $1`, id); err != nil {
			return err
		}
		return audit(ctx, tx, actorID, "assignment.delete", "user", a.UserID.String(), map[string]any{
			"assignment_id": id, "role_key": a.RoleKey,
		})
	})
}

// ---- Overrides ----

const overrideColumns = `id, user_id, client_id, effect, rule, reason, expires_at, created_by, created_at`

func scanOverride(row pgx.Row) (*model.AuthzOverride, error) {
	var o model.AuthzOverride
	var rule []byte
	err := row.Scan(&o.ID, &o.UserID, &o.ClientID, &o.Effect, &rule, &o.Reason, &o.ExpiresAt, &o.CreatedBy, &o.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrAuthzNotFound
	}
	if err != nil {
		return nil, err
	}
	o.Rule = rule
	return &o, nil
}

func (r *authzAdminRepository) ListOverrides(ctx context.Context, userID uuid.UUID) ([]model.AuthzOverride, error) {
	rows, err := r.db.Pool.Query(ctx, `SELECT `+overrideColumns+` FROM authz_user_overrides WHERE user_id = $1 ORDER BY created_at, id`, userID)
	if err != nil {
		return nil, fmt.Errorf("failed to list overrides: %w", err)
	}
	defer rows.Close()
	out := []model.AuthzOverride{}
	for rows.Next() {
		o, err := scanOverride(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *o)
	}
	return out, rows.Err()
}

func (r *authzAdminRepository) GetOverride(ctx context.Context, id uuid.UUID) (*model.AuthzOverride, error) {
	return scanOverride(r.db.Pool.QueryRow(ctx, `SELECT `+overrideColumns+` FROM authz_user_overrides WHERE id = $1`, id))
}

func (r *authzAdminRepository) CreateOverride(ctx context.Context, actorID uuid.UUID, in *model.AuthzOverrideInput) (*model.AuthzOverride, error) {
	var out *model.AuthzOverride
	err := r.withTx(ctx, func(tx pgx.Tx) error {
		var err error
		out, err = scanOverride(tx.QueryRow(ctx, `
			INSERT INTO authz_user_overrides (user_id, client_id, effect, rule, reason, expires_at, created_by)
			VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING `+overrideColumns,
			in.UserID, in.ClientID, in.Effect, []byte(in.Rule), in.Reason, in.ExpiresAt, actorID))
		if err != nil {
			return mapWriteErr(err)
		}
		return audit(ctx, tx, actorID, "override.create", "user", in.UserID.String(), map[string]any{
			"override_id": out.ID, "effect": in.Effect, "client_id": in.ClientID, "rule": in.Rule, "reason": in.Reason,
		})
	})
	return out, err
}

func (r *authzAdminRepository) DeleteOverride(ctx context.Context, actorID, id uuid.UUID) error {
	return r.withTx(ctx, func(tx pgx.Tx) error {
		o, err := scanOverride(tx.QueryRow(ctx, `SELECT `+overrideColumns+` FROM authz_user_overrides WHERE id = $1`, id))
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM authz_user_overrides WHERE id = $1`, id); err != nil {
			return err
		}
		return audit(ctx, tx, actorID, "override.delete", "user", o.UserID.String(), map[string]any{
			"override_id": id, "effect": o.Effect, "rule": o.Rule,
		})
	})
}

// ---- Audit ----

func (r *authzAdminRepository) ListAudit(ctx context.Context, limit int) ([]model.AuthzAuditEntry, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := r.db.Pool.Query(ctx, `
		SELECT a.id, a.actor_id, u.username, a.action, a.target_type, a.target_id, a.details, a.created_at
		FROM authz_audit a LEFT JOIN users u ON u.id = a.actor_id
		ORDER BY a.created_at DESC LIMIT $1`, limit)
	if err != nil {
		return nil, fmt.Errorf("failed to list audit entries: %w", err)
	}
	defer rows.Close()
	out := []model.AuthzAuditEntry{}
	for rows.Next() {
		var e model.AuthzAuditEntry
		var details []byte
		if err := rows.Scan(&e.ID, &e.ActorID, &e.ActorName, &e.Action, &e.TargetType, &e.TargetID, &details, &e.CreatedAt); err != nil {
			return nil, err
		}
		e.Details = details
		out = append(out, e)
	}
	return out, rows.Err()
}

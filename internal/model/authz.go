package model

import (
	"encoding/json"
	"time"

	"github.com/google/uuid"
)

// AuthzRole is a named set of ordered CASL rules, realm-wide when ClientID is nil.
type AuthzRole struct {
	CreatedAt   time.Time       `json:"created_at"`
	UpdatedAt   time.Time       `json:"updated_at"`
	ClientID    *string         `json:"client_id"`
	Key         string          `json:"key"`
	Name        string          `json:"name"`
	Description string          `json:"description"`
	Rules       json.RawMessage `json:"rules"`
	ID          uuid.UUID       `json:"id"`
	IsSystem    bool            `json:"is_system"`
}

// AuthzRoleInput creates or updates a role.
type AuthzRoleInput struct {
	ClientID    *string         `json:"client_id"`
	Key         string          `json:"key"`
	Name        string          `json:"name"`
	Description string          `json:"description"`
	Rules       json.RawMessage `json:"rules"`
}

// AuthzAssignment is a role held by a user.
type AuthzAssignment struct {
	CreatedAt    time.Time       `json:"created_at"`
	ExpiresAt    *time.Time      `json:"expires_at"`
	CreatedBy    *uuid.UUID      `json:"created_by"`
	RoleClientID *string         `json:"role_client_id"`
	RoleKey      string          `json:"role_key"`
	RoleName     string          `json:"role_name"`
	Scope        json.RawMessage `json:"scope"`
	ID           uuid.UUID       `json:"id"`
	UserID       uuid.UUID       `json:"user_id"`
	RoleID       uuid.UUID       `json:"role_id"`
	RoleIsSystem bool            `json:"role_is_system"`
}

// AuthzAssignmentInput grants a role.
type AuthzAssignmentInput struct {
	ExpiresAt *time.Time      `json:"expires_at"`
	Scope     json.RawMessage `json:"scope"`
	UserID    uuid.UUID       `json:"user_id"`
	RoleID    uuid.UUID       `json:"role_id"`
}

// AuthzOverride is a rule granted to or revoked from one user directly.
type AuthzOverride struct {
	CreatedAt time.Time       `json:"created_at"`
	ExpiresAt *time.Time      `json:"expires_at"`
	CreatedBy *uuid.UUID      `json:"created_by"`
	ClientID  *string         `json:"client_id"`
	Effect    string          `json:"effect"`
	Reason    string          `json:"reason"`
	Rule      json.RawMessage `json:"rule"`
	ID        uuid.UUID       `json:"id"`
	UserID    uuid.UUID       `json:"user_id"`
}

// AuthzOverrideInput creates an override.
type AuthzOverrideInput struct {
	ExpiresAt *time.Time      `json:"expires_at"`
	ClientID  *string         `json:"client_id"`
	Effect    string          `json:"effect"`
	Reason    string          `json:"reason"`
	Rule      json.RawMessage `json:"rule"`
	UserID    uuid.UUID       `json:"user_id"`
}

// AuthzAuditEntry records one change.
type AuthzAuditEntry struct {
	CreatedAt  time.Time       `json:"created_at"`
	ActorID    *uuid.UUID      `json:"actor_id"`
	ActorName  *string         `json:"actor_name"`
	Action     string          `json:"action"`
	TargetType string          `json:"target_type"`
	TargetID   string          `json:"target_id"`
	Details    json.RawMessage `json:"details"`
	ID         uuid.UUID       `json:"id"`
}

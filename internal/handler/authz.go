package handler

import (
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
	"github.com/irvanmalik48/realm-api/internal/authz"
	"github.com/irvanmalik48/realm-api/internal/model"
	"github.com/irvanmalik48/realm-api/internal/repository"
	"github.com/irvanmalik48/realm-api/internal/service"
)

// Subjects the admin console is gated by. Rules for them live in roles whose client is
// the portal (or realm-wide roles such as superadmin).
const (
	subjectRole       = "portal:Role"
	subjectAssignment = "portal:RoleAssignment"
	subjectOverride   = "portal:UserOverride"
	subjectUser       = "portal:User"
	subjectAudit      = "portal:AuditLog"
)

const (
	callerKey  = "authz_caller_id"
	abilityKey = "authz_actor_ability"
)

var roleKeyPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9:_-]{1,98}[a-z0-9]$`)

// SetBearerUserID records the authenticated user for the authz routes.
func SetBearerUserID(c *fiber.Ctx, id uuid.UUID) { c.Locals(callerKey, id) }

// BearerUserID returns the user set by middleware.RequireBearerUser.
func BearerUserID(c *fiber.Ctx) (uuid.UUID, bool) {
	id, ok := c.Locals(callerKey).(uuid.UUID)
	return id, ok && id != uuid.Nil
}

// AuthzHandler serves the permission admin API used by realm-portal. Every endpoint is
// authorized with the caller's own CASL ability for the portal client, compiled from the
// same tables it manages, so guardrails apply here too.
type AuthzHandler struct {
	admin          repository.AuthzAdminRepository
	users          repository.UserRepository
	svc            service.AuthzService
	portalClientID string
}

// NewAuthzHandler builds the handler.
func NewAuthzHandler(admin repository.AuthzAdminRepository, users repository.UserRepository, svc service.AuthzService, portalClientID string) *AuthzHandler {
	return &AuthzHandler{admin: admin, users: users, svc: svc, portalClientID: portalClientID}
}

// Register mounts the routes on r (expected at /v1/authz, behind RequireBearerUser).
func (h *AuthzHandler) Register(r fiber.Router) {
	r.Get("/ability", h.Ability)
	r.Post("/simulate", h.Simulate)
	r.Get("/roles", h.ListRoles)
	r.Post("/roles", h.CreateRole)
	r.Put("/roles/:id", h.UpdateRole)
	r.Delete("/roles/:id", h.DeleteRole)
	r.Get("/users", h.ListUsers)
	r.Get("/users/:id", h.GetUserAccess)
	r.Post("/assignments", h.CreateAssignment)
	r.Delete("/assignments/:id", h.DeleteAssignment)
	r.Post("/overrides", h.CreateOverride)
	r.Delete("/overrides/:id", h.DeleteOverride)
	r.Get("/audit", h.ListAudit)
}

func (h *AuthzHandler) actor(c *fiber.Ctx) (uuid.UUID, *authz.Ability, error) {
	userID, ok := BearerUserID(c)
	if !ok {
		return uuid.Nil, nil, ErrorResponse(c, "Authentication required", http.StatusUnauthorized)
	}
	if cached, ok := c.Locals(abilityKey).(*authz.Ability); ok && cached != nil {
		return userID, cached, nil
	}
	ability, _, err := h.svc.Ability(c.UserContext(), userID, h.portalClientID)
	if err != nil {
		log.Printf("[authz] compiling ability for %s: %v", userID, err)
		return uuid.Nil, nil, ErrorResponse(c, "Permissions are temporarily unavailable", http.StatusServiceUnavailable)
	}
	c.Locals(abilityKey, ability)
	return userID, ability, nil
}

// authorize writes a 403 (and returns its error) unless the caller may do action on subject.
func (h *AuthzHandler) authorize(c *fiber.Ctx, action string, subject authz.Subject) (uuid.UUID, bool, error) {
	userID, ability, err := h.actor(c)
	if ability == nil {
		return uuid.Nil, false, err
	}
	if rule := ability.RelevantRule(action, subject, ""); rule == nil || rule.Inverted {
		msg := "You do not have permission to do this"
		if rule != nil && rule.Reason != "" {
			msg = rule.Reason
		}
		return uuid.Nil, false, ErrorResponse(c, msg, http.StatusForbidden)
	}
	return userID, true, nil
}

func repoError(c *fiber.Ctx, err error) error {
	switch {
	case errors.Is(err, repository.ErrAuthzNotFound):
		return ErrorResponse(c, "Not found", http.StatusNotFound)
	case errors.Is(err, repository.ErrAuthzConflict):
		return ErrorResponse(c, "That already exists", http.StatusConflict)
	case errors.Is(err, repository.ErrAuthzSystemRow):
		return ErrorResponse(c, err.Error(), http.StatusConflict)
	default:
		log.Printf("[authz] %s %s: %v", c.Method(), c.Path(), err)
		return ErrorResponse(c, "An internal server error occurred", http.StatusInternalServerError)
	}
}

func parseID(c *fiber.Ctx, name string) (uuid.UUID, bool) {
	id, err := uuid.Parse(c.Params(name))
	return id, err == nil
}

// validateRuleSet parses raw CASL rules and checks them like the compiler will.
func (h *AuthzHandler) validateRuleSet(raw json.RawMessage) ([]authz.Rule, error) {
	var rules []authz.Rule
	if err := json.Unmarshal(raw, &rules); err != nil {
		return nil, errors.New("rules must be a JSON array of CASL rules")
	}
	if rules == nil {
		rules = []authz.Rule{}
	}
	if err := h.svc.ValidateRules(rules); err != nil {
		return nil, err
	}
	return rules, nil
}

func normalizeClientID(id *string) *string {
	if id == nil {
		return nil
	}
	trimmed := strings.TrimSpace(*id)
	if trimmed == "" {
		return nil
	}
	return &trimmed
}

func clientAttr(id *string) any {
	if id == nil {
		return nil
	}
	return *id
}

// ---- Ability ----

// Ability returns the caller's own compiled rules for ?client_id=, for UI gating.
func (h *AuthzHandler) Ability(c *fiber.Ctx) error {
	userID, ok := BearerUserID(c)
	if !ok {
		return ErrorResponse(c, "Authentication required", http.StatusUnauthorized)
	}
	_, rules, err := h.svc.Ability(c.UserContext(), userID, c.Query("client_id"))
	if err != nil {
		log.Printf("[authz] ability for %s: %v", userID, err)
		return ErrorResponse(c, "Permissions are temporarily unavailable", http.StatusServiceUnavailable)
	}
	c.Set(fiber.HeaderCacheControl, "no-store")
	return c.JSON(fiber.Map{"status": "success", "rules": rules})
}

type simulateInput struct {
	Object   map[string]any `json:"object"`
	ClientID string         `json:"client_id"`
	Action   string         `json:"action"`
	Subject  string         `json:"subject"`
	Field    string         `json:"field"`
	UserID   uuid.UUID      `json:"user_id"`
}

// Simulate answers "can this user do X?" and names the deciding rule.
func (h *AuthzHandler) Simulate(c *fiber.Ctx) error {
	var in simulateInput
	if err := c.BodyParser(&in); err != nil || in.UserID == uuid.Nil || in.Action == "" || in.Subject == "" {
		return ErrorResponse(c, "user_id, action and subject are required", http.StatusBadRequest)
	}
	if _, ok, err := h.authorize(c, "simulate", authz.Object(subjectUser, map[string]any{"id": in.UserID.String()})); !ok {
		return err
	}
	ability, rules, err := h.svc.Ability(c.UserContext(), in.UserID, in.ClientID)
	if err != nil {
		return repoError(c, err)
	}
	target := authz.Type(in.Subject)
	if in.Object != nil {
		target = authz.Object(in.Subject, in.Object)
	}
	rule := ability.RelevantRule(in.Action, target, in.Field)
	return c.JSON(fiber.Map{
		"status":     "success",
		"allowed":    rule != nil && !rule.Inverted,
		"rule":       rule,
		"rule_count": len(rules),
	})
}

// ---- Roles ----

func roleSubject(role *model.AuthzRole) authz.Subject {
	return authz.Object(subjectRole, map[string]any{
		"id": role.ID.String(), "key": role.Key, "clientId": clientAttr(role.ClientID), "isSystem": role.IsSystem,
	})
}

func (h *AuthzHandler) ListRoles(c *fiber.Ctx) error {
	if _, ok, err := h.authorize(c, "read", authz.Type(subjectRole)); !ok {
		return err
	}
	roles, err := h.admin.ListRoles(c.UserContext())
	if err != nil {
		return repoError(c, err)
	}
	return c.JSON(fiber.Map{"status": "success", "roles": roles})
}

func (h *AuthzHandler) parseRoleInput(c *fiber.Ctx) (*model.AuthzRoleInput, error) {
	var in model.AuthzRoleInput
	if err := c.BodyParser(&in); err != nil {
		return nil, errors.New("invalid request body")
	}
	in.Key = strings.TrimSpace(in.Key)
	in.Name = strings.TrimSpace(in.Name)
	in.ClientID = normalizeClientID(in.ClientID)
	if in.Name == "" || len(in.Name) > 100 {
		return nil, errors.New("name must be 1-100 characters")
	}
	if len(in.Rules) == 0 {
		in.Rules = json.RawMessage("[]")
	}
	rules, err := h.validateRuleSet(in.Rules)
	if err != nil {
		return nil, err
	}
	canonical, err := json.Marshal(rules)
	if err != nil {
		return nil, err
	}
	in.Rules = canonical
	return &in, nil
}

func (h *AuthzHandler) CreateRole(c *fiber.Ctx) error {
	in, err := h.parseRoleInput(c)
	if err != nil {
		return ErrorResponse(c, err.Error(), http.StatusBadRequest)
	}
	if !roleKeyPattern.MatchString(in.Key) || in.Key == repository.SuperadminRoleKey || strings.HasPrefix(in.Key, "legacy:") {
		return ErrorResponse(c, "key must be 3-100 lowercase letters, digits, ':', '_' or '-', and not a reserved name", http.StatusBadRequest)
	}
	actorID, ok, err := h.authorize(c, "create", authz.Object(subjectRole, map[string]any{"key": in.Key, "clientId": clientAttr(in.ClientID)}))
	if !ok {
		return err
	}
	role, err := h.admin.CreateRole(c.UserContext(), actorID, in)
	if err != nil {
		return repoError(c, err)
	}
	return c.Status(http.StatusCreated).JSON(fiber.Map{"status": "success", "role": role})
}

func (h *AuthzHandler) UpdateRole(c *fiber.Ctx) error {
	id, ok := parseID(c, "id")
	if !ok {
		return ErrorResponse(c, "Invalid role id", http.StatusBadRequest)
	}
	in, err := h.parseRoleInput(c)
	if err != nil {
		return ErrorResponse(c, err.Error(), http.StatusBadRequest)
	}
	existing, err := h.admin.GetRole(c.UserContext(), id)
	if err != nil {
		return repoError(c, err)
	}
	actorID, ok, err := h.authorize(c, "update", roleSubject(existing))
	if !ok {
		return err
	}
	role, err := h.admin.UpdateRole(c.UserContext(), actorID, id, in)
	if err != nil {
		return repoError(c, err)
	}
	return c.JSON(fiber.Map{"status": "success", "role": role})
}

func (h *AuthzHandler) DeleteRole(c *fiber.Ctx) error {
	id, ok := parseID(c, "id")
	if !ok {
		return ErrorResponse(c, "Invalid role id", http.StatusBadRequest)
	}
	existing, err := h.admin.GetRole(c.UserContext(), id)
	if err != nil {
		return repoError(c, err)
	}
	actorID, ok, err := h.authorize(c, "delete", roleSubject(existing))
	if !ok {
		return err
	}
	if err := h.admin.DeleteRole(c.UserContext(), actorID, id); err != nil {
		return repoError(c, err)
	}
	return c.JSON(fiber.Map{"status": "success"})
}

// ---- Users, assignments, overrides ----

func (h *AuthzHandler) ListUsers(c *fiber.Ctx) error {
	if _, ok, err := h.authorize(c, "read", authz.Type(subjectUser)); !ok {
		return err
	}
	users, total, err := h.users.ListUsers(c.UserContext(), c.Query("search"), "", c.QueryInt("limit", 20), c.QueryInt("offset", 0))
	if err != nil {
		return repoError(c, err)
	}
	return c.JSON(fiber.Map{"status": "success", "users": users, "total": total})
}

// GetUserAccess returns a user's profile with their assignments and overrides.
func (h *AuthzHandler) GetUserAccess(c *fiber.Ctx) error {
	id, ok := parseID(c, "id")
	if !ok {
		return ErrorResponse(c, "Invalid user id", http.StatusBadRequest)
	}
	if _, ok, err := h.authorize(c, "read", authz.Object(subjectUser, map[string]any{"id": id.String()})); !ok {
		return err
	}
	user, err := h.users.GetByID(c.UserContext(), id)
	if err != nil {
		if errors.Is(err, repository.ErrUserNotFound) {
			return ErrorResponse(c, "Not found", http.StatusNotFound)
		}
		return repoError(c, err)
	}
	ctx := c.UserContext()
	assignments, err := h.admin.ListAssignments(ctx, id)
	if err != nil {
		return repoError(c, err)
	}
	overrides, err := h.admin.ListOverrides(ctx, id)
	if err != nil {
		return repoError(c, err)
	}
	return c.JSON(fiber.Map{"status": "success", "user": user.ToDTO(), "assignments": assignments, "overrides": overrides})
}

func assignmentSubject(userID uuid.UUID, role *model.AuthzRole) authz.Subject {
	return authz.Object(subjectAssignment, map[string]any{
		"userId": userID.String(), "roleKey": role.Key, "roleClientId": clientAttr(role.ClientID), "roleIsSystem": role.IsSystem,
	})
}

func (h *AuthzHandler) CreateAssignment(c *fiber.Ctx) error {
	var in model.AuthzAssignmentInput
	if err := c.BodyParser(&in); err != nil || in.UserID == uuid.Nil || in.RoleID == uuid.Nil {
		return ErrorResponse(c, "user_id and role_id are required", http.StatusBadRequest)
	}
	if in.ExpiresAt != nil && !in.ExpiresAt.After(time.Now()) {
		return ErrorResponse(c, "expires_at must be in the future", http.StatusBadRequest)
	}
	if len(in.Scope) > 0 && string(in.Scope) != "null" {
		var scope map[string]any
		if err := json.Unmarshal(in.Scope, &scope); err != nil || len(scope) == 0 {
			return ErrorResponse(c, "scope must be a non-empty JSON object of CASL conditions", http.StatusBadRequest)
		}
		probe := []authz.Rule{{Action: authz.StringList{"read"}, Conditions: scope}}
		if err := h.svc.ValidateRules(probe); err != nil {
			return ErrorResponse(c, "scope: "+err.Error(), http.StatusBadRequest)
		}
	}
	role, err := h.admin.GetRole(c.UserContext(), in.RoleID)
	if err != nil {
		return repoError(c, err)
	}
	if strings.HasPrefix(role.Key, "legacy:") {
		return ErrorResponse(c, "legacy roles mirror admin_users and are assigned there", http.StatusConflict)
	}
	actorID, ok, err := h.authorize(c, "create", assignmentSubject(in.UserID, role))
	if !ok {
		return err
	}
	assignment, err := h.admin.CreateAssignment(c.UserContext(), actorID, &in)
	if err != nil {
		return repoError(c, err)
	}
	return c.Status(http.StatusCreated).JSON(fiber.Map{"status": "success", "assignment": assignment})
}

func (h *AuthzHandler) DeleteAssignment(c *fiber.Ctx) error {
	id, ok := parseID(c, "id")
	if !ok {
		return ErrorResponse(c, "Invalid assignment id", http.StatusBadRequest)
	}
	a, err := h.admin.GetAssignment(c.UserContext(), id)
	if err != nil {
		return repoError(c, err)
	}
	if a.CreatedBy == nil && a.RoleIsSystem {
		return ErrorResponse(c, "This assignment mirrors admin_users; change it there", http.StatusConflict)
	}
	role := &model.AuthzRole{Key: a.RoleKey, ClientID: a.RoleClientID, IsSystem: a.RoleIsSystem}
	actorID, ok, err := h.authorize(c, "delete", assignmentSubject(a.UserID, role))
	if !ok {
		return err
	}
	if err := h.admin.DeleteAssignment(c.UserContext(), actorID, id); err != nil {
		return repoError(c, err)
	}
	return c.JSON(fiber.Map{"status": "success"})
}

func overrideSubject(userID uuid.UUID, effect string, clientID *string) authz.Subject {
	return authz.Object(subjectOverride, map[string]any{"userId": userID.String(), "effect": effect, "clientId": clientAttr(clientID)})
}

func (h *AuthzHandler) CreateOverride(c *fiber.Ctx) error {
	var in model.AuthzOverrideInput
	if err := c.BodyParser(&in); err != nil || in.UserID == uuid.Nil {
		return ErrorResponse(c, "user_id is required", http.StatusBadRequest)
	}
	if in.Effect != "allow" && in.Effect != "deny" {
		return ErrorResponse(c, "effect must be allow or deny", http.StatusBadRequest)
	}
	if in.ExpiresAt != nil && !in.ExpiresAt.After(time.Now()) {
		return ErrorResponse(c, "expires_at must be in the future", http.StatusBadRequest)
	}
	in.ClientID = normalizeClientID(in.ClientID)
	in.Reason = strings.TrimSpace(in.Reason)
	var rule authz.Rule
	if err := json.Unmarshal(in.Rule, &rule); err != nil {
		return ErrorResponse(c, "rule must be a CASL rule object", http.StatusBadRequest)
	}
	if err := h.svc.ValidateRules([]authz.Rule{rule}); err != nil {
		return ErrorResponse(c, err.Error(), http.StatusBadRequest)
	}
	actorID, ok, err := h.authorize(c, "create", overrideSubject(in.UserID, in.Effect, in.ClientID))
	if !ok {
		return err
	}
	override, err := h.admin.CreateOverride(c.UserContext(), actorID, &in)
	if err != nil {
		return repoError(c, err)
	}
	return c.Status(http.StatusCreated).JSON(fiber.Map{"status": "success", "override": override})
}

func (h *AuthzHandler) DeleteOverride(c *fiber.Ctx) error {
	id, ok := parseID(c, "id")
	if !ok {
		return ErrorResponse(c, "Invalid override id", http.StatusBadRequest)
	}
	o, err := h.admin.GetOverride(c.UserContext(), id)
	if err != nil {
		return repoError(c, err)
	}
	actorID, ok, err := h.authorize(c, "delete", overrideSubject(o.UserID, o.Effect, o.ClientID))
	if !ok {
		return err
	}
	if err := h.admin.DeleteOverride(c.UserContext(), actorID, id); err != nil {
		return repoError(c, err)
	}
	return c.JSON(fiber.Map{"status": "success"})
}

// ---- Audit ----

func (h *AuthzHandler) ListAudit(c *fiber.Ctx) error {
	if _, ok, err := h.authorize(c, "read", authz.Type(subjectAudit)); !ok {
		return err
	}
	entries, err := h.admin.ListAudit(c.UserContext(), c.QueryInt("limit", 100))
	if err != nil {
		return repoError(c, err)
	}
	return c.JSON(fiber.Map{"status": "success", "entries": entries})
}

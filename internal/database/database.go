package database

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/exaring/otelpgx"
	"github.com/jackc/pgx/v5/pgxpool"
)

type DB struct {
	Pool *pgxpool.Pool
}

func Connect(ctx context.Context, databaseURL string) (*DB, error) {
	config, err := pgxpool.ParseConfig(databaseURL)
	if err != nil {
		return nil, fmt.Errorf("unable to parse database config: %w", err)
	}

	config.ConnConfig.Tracer = otelpgx.NewTracer()
	config.MaxConns = 25
	config.MinConns = 2
	config.MaxConnLifetime = 1 * time.Hour
	config.MaxConnIdleTime = 30 * time.Minute

	// A query that runs away must not hold a connection for ever; values in the URL win
	for name, value := range map[string]string{
		"statement_timeout":                   "30s",
		"idle_in_transaction_session_timeout": "60s",
	} {
		if _, set := config.ConnConfig.RuntimeParams[name]; !set {
			config.ConnConfig.RuntimeParams[name] = value
		}
	}

	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		return nil, fmt.Errorf("unable to connect to database: %w", err)
	}

	// Verify connection with ping
	pingCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := pool.Ping(pingCtx); err != nil {
		return nil, fmt.Errorf("database ping failed: %w", err)
	}

	db := &DB{Pool: pool}

	// Initialize tables
	if err := db.migrate(ctx); err != nil {
		return nil, fmt.Errorf("failed to run database migration: %w", err)
	}

	slog.Info("Database connection pool established successfully")
	return db, nil
}

func (db *DB) Close() {
	if db.Pool != nil {
		db.Pool.Close()
	}
}

func (db *DB) Ping(ctx context.Context) error {
	if db.Pool == nil {
		return errors.New("database pool is nil")
	}
	return db.Pool.Ping(ctx)
}

func (db *DB) migrate(ctx context.Context) error {
	query := `
	CREATE TABLE IF NOT EXISTS contact_submissions (
		id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
		name VARCHAR(100) NOT NULL,
		email VARCHAR(255) NOT NULL,
		subject VARCHAR(200) NOT NULL,
		message TEXT NOT NULL,
		ip_address VARCHAR(45),
		user_agent TEXT,
		created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
	);
	CREATE INDEX IF NOT EXISTS idx_contact_submissions_created_at ON contact_submissions(created_at DESC);

	CREATE TABLE IF NOT EXISTS files (
		id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
		filename VARCHAR(255) NOT NULL,
		content_type VARCHAR(100) NOT NULL,
		original_size BIGINT NOT NULL,
		compressed_size BIGINT NOT NULL,
		compression_algorithm VARCHAR(20) NOT NULL DEFAULT 'zstd',
		sha256 VARCHAR(64) NOT NULL,
		blurhash VARCHAR(100),
		width INT,
		height INT,
		is_public BOOLEAN NOT NULL DEFAULT true,
		created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
	);
	CREATE INDEX IF NOT EXISTS idx_files_created_at ON files(created_at DESC);
	CREATE INDEX IF NOT EXISTS idx_files_sha256 ON files(sha256);

	CREATE TABLE IF NOT EXISTS api_tokens (
		id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
		name VARCHAR(100) NOT NULL,
		token_prefix VARCHAR(50) NOT NULL,
		token_hash VARCHAR(64) NOT NULL UNIQUE,
		scopes TEXT[] NOT NULL DEFAULT '{"*"}',
		rate_limit_rpm INT NOT NULL DEFAULT 60,
		last_used_at TIMESTAMP WITH TIME ZONE,
		expires_at TIMESTAMP WITH TIME ZONE,
		is_revoked BOOLEAN NOT NULL DEFAULT false,
		created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
	);
	ALTER TABLE api_tokens ALTER COLUMN token_prefix TYPE VARCHAR(50);
	CREATE INDEX IF NOT EXISTS idx_api_tokens_token_hash ON api_tokens(token_hash);
	CREATE INDEX IF NOT EXISTS idx_api_tokens_is_revoked ON api_tokens(is_revoked);

	CREATE TABLE IF NOT EXISTS users (
		id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
		email VARCHAR(255) NOT NULL UNIQUE,
		username VARCHAR(50) NOT NULL UNIQUE,
		full_name VARCHAR(100) NOT NULL,
		password_hash VARCHAR(255),
		avatar_url TEXT,
		provider VARCHAR(30) NOT NULL DEFAULT 'local',
		provider_id VARCHAR(255),
		created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
		updated_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
	);
	ALTER TABLE users ADD COLUMN IF NOT EXISTS two_factor_enabled BOOLEAN NOT NULL DEFAULT false;
	ALTER TABLE users ADD COLUMN IF NOT EXISTS two_factor_secret TEXT;
	ALTER TABLE users ADD COLUMN IF NOT EXISTS two_factor_recovery_codes TEXT[] DEFAULT '{}';
	ALTER TABLE users ADD COLUMN IF NOT EXISTS is_active BOOLEAN NOT NULL DEFAULT true;
	CREATE INDEX IF NOT EXISTS idx_users_email ON users(email);
	CREATE INDEX IF NOT EXISTS idx_users_username ON users(username);
	CREATE INDEX IF NOT EXISTS idx_users_provider ON users(provider, provider_id);
	CREATE INDEX IF NOT EXISTS idx_users_is_active ON users(is_active);

	-- Server-side login sessions so PASETO tokens can be revoked (logout, password change, deactivation)
	CREATE TABLE IF NOT EXISTS user_sessions (
		id TEXT PRIMARY KEY,
		user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
		expires_at TIMESTAMP WITH TIME ZONE NOT NULL,
		revoked_at TIMESTAMP WITH TIME ZONE
	);
	CREATE INDEX IF NOT EXISTS idx_user_sessions_user_id ON user_sessions(user_id);
	CREATE INDEX IF NOT EXISTS idx_user_sessions_expires_at ON user_sessions(expires_at);

	CREATE TABLE IF NOT EXISTS user_oauth_accounts (
		id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
		user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		provider VARCHAR(30) NOT NULL,
		provider_id VARCHAR(255) NOT NULL,
		email VARCHAR(255),
		avatar_url TEXT,
		created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
		UNIQUE(provider, provider_id),
		UNIQUE(user_id, provider)
	);
	ALTER TABLE user_oauth_accounts ADD COLUMN IF NOT EXISTS avatar_url TEXT;
	CREATE INDEX IF NOT EXISTS idx_user_oauth_accounts_user_id ON user_oauth_accounts(user_id);
	CREATE INDEX IF NOT EXISTS idx_user_oauth_accounts_provider ON user_oauth_accounts(provider, provider_id);

	CREATE TABLE IF NOT EXISTS post_reactions (
		id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
		post_slug VARCHAR(200) NOT NULL,
		reaction_type VARCHAR(50) NOT NULL,
		user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
	);
	ALTER TABLE post_reactions DROP COLUMN IF EXISTS client_identifier;
	DELETE FROM post_reactions WHERE user_id IS NULL;
	ALTER TABLE post_reactions ALTER COLUMN user_id SET NOT NULL;
	DELETE FROM post_reactions a USING post_reactions b 
	WHERE a.created_at < b.created_at AND a.post_slug = b.post_slug AND a.user_id = b.user_id;
	ALTER TABLE post_reactions DROP CONSTRAINT IF EXISTS post_reactions_post_slug_reaction_type_client_identifier_key;
	CREATE UNIQUE INDEX IF NOT EXISTS idx_post_reactions_post_slug_user_id ON post_reactions(post_slug, user_id);
	CREATE INDEX IF NOT EXISTS idx_post_reactions_slug ON post_reactions(post_slug);
	CREATE INDEX IF NOT EXISTS idx_post_reactions_user ON post_reactions(post_slug, user_id);

	CREATE TABLE IF NOT EXISTS post_comments (
		id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
		post_slug VARCHAR(200) NOT NULL,
		user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		parent_id UUID REFERENCES post_comments(id) ON DELETE CASCADE,
		content TEXT NOT NULL,
		is_edited BOOLEAN NOT NULL DEFAULT false,
		created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
		updated_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
	);
	CREATE INDEX IF NOT EXISTS idx_post_comments_slug ON post_comments(post_slug, created_at ASC);
	CREATE INDEX IF NOT EXISTS idx_post_comments_parent ON post_comments(parent_id);
	CREATE INDEX IF NOT EXISTS idx_post_comments_user ON post_comments(user_id);

	-- Posts Table (Articles managed by HQ, served by realm-reference)
	CREATE TABLE IF NOT EXISTS posts (
		id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
		slug VARCHAR(200) UNIQUE NOT NULL,
		title VARCHAR(255) NOT NULL,
		description TEXT NOT NULL DEFAULT '',
		content TEXT NOT NULL DEFAULT '',
		tags TEXT[] NOT NULL DEFAULT '{}',
		cover_image TEXT,
		reading_time VARCHAR(50) DEFAULT '1 min read',
		is_published BOOLEAN NOT NULL DEFAULT true,
		published_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
		created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
		updated_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
	);
	CREATE INDEX IF NOT EXISTS idx_posts_slug ON posts(slug);
	CREATE INDEX IF NOT EXISTS idx_posts_published ON posts(is_published, published_at DESC);

	-- Admin RBAC Table
	CREATE TABLE IF NOT EXISTS admin_users (
		id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
		user_id UUID NOT NULL UNIQUE REFERENCES users(id) ON DELETE CASCADE,
		is_superadmin BOOLEAN NOT NULL DEFAULT false,
		permissions TEXT[] NOT NULL DEFAULT '{}',
		created_by UUID REFERENCES users(id),
		created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
		updated_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
	);
	CREATE INDEX IF NOT EXISTS idx_admin_users_user_id ON admin_users(user_id);
	CREATE INDEX IF NOT EXISTS idx_admin_users_is_superadmin ON admin_users(is_superadmin);

	-- Dedicated Structured Logs Table
	CREATE TABLE IF NOT EXISTS system_logs (
		id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
		timestamp TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
		level VARCHAR(10) NOT NULL,
		message TEXT NOT NULL,
		component VARCHAR(50),
		trace_id VARCHAR(64),
		span_id VARCHAR(32),
		attributes JSONB DEFAULT '{}'::jsonb
	);
	CREATE INDEX IF NOT EXISTS idx_system_logs_timestamp ON system_logs(timestamp DESC);
	CREATE INDEX IF NOT EXISTS idx_system_logs_level ON system_logs(level);
	CREATE INDEX IF NOT EXISTS idx_system_logs_trace_id ON system_logs(trace_id);
	CREATE INDEX IF NOT EXISTS idx_system_logs_component ON system_logs(component);

	-- S3 Storage Columns on files Table
	ALTER TABLE files ADD COLUMN IF NOT EXISTS storage_backend VARCHAR(20) DEFAULT 'local';
	ALTER TABLE files ADD COLUMN IF NOT EXISTS s3_bucket VARCHAR(100);
	ALTER TABLE files ADD COLUMN IF NOT EXISTS s3_key VARCHAR(500);
	ALTER TABLE files ADD COLUMN IF NOT EXISTS s3_etag VARCHAR(100);

	-- Analytics / Page Views Table
	CREATE TABLE IF NOT EXISTS page_views (
		id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
		site VARCHAR(100) NOT NULL DEFAULT '',
		country_code VARCHAR(10),
		country VARCHAR(100),
		path VARCHAR(512) NOT NULL,
		post_slug VARCHAR(255),
		referrer VARCHAR(1024),
		user_agent VARCHAR(1024),
		browser VARCHAR(100),
		os VARCHAR(100),
		device_type VARCHAR(50),
		session_id VARCHAR(100),
		screen_resolution VARCHAR(50),
		ip_hash VARCHAR(64),
		created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
	);
	ALTER TABLE page_views ADD COLUMN IF NOT EXISTS site VARCHAR(100) DEFAULT '';
	ALTER TABLE page_views ADD COLUMN IF NOT EXISTS country_code VARCHAR(10);
	ALTER TABLE page_views ADD COLUMN IF NOT EXISTS country VARCHAR(100);
	CREATE INDEX IF NOT EXISTS idx_page_views_created_at ON page_views (created_at DESC);
	CREATE INDEX IF NOT EXISTS idx_page_views_path ON page_views (path);
	CREATE INDEX IF NOT EXISTS idx_page_views_post_slug ON page_views (post_slug) WHERE post_slug IS NOT NULL;
	CREATE INDEX IF NOT EXISTS idx_page_views_session ON page_views (session_id);
	CREATE INDEX IF NOT EXISTS idx_page_views_site ON page_views (site);
	CREATE INDEX IF NOT EXISTS idx_page_views_country_code ON page_views (country_code);

	-- Dedicated Pastebin Service Table
	CREATE TABLE IF NOT EXISTS pastes (
		id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
		slug VARCHAR(20) UNIQUE NOT NULL,
		title VARCHAR(255) NOT NULL DEFAULT '',
		content TEXT NOT NULL,
		syntax VARCHAR(50) NOT NULL DEFAULT 'plaintext',
		user_id UUID REFERENCES users(id) ON DELETE SET NULL,
		is_public BOOLEAN NOT NULL DEFAULT true,
		is_encrypted BOOLEAN NOT NULL DEFAULT false,
		burn_after_read BOOLEAN NOT NULL DEFAULT false,
		views INT NOT NULL DEFAULT 0,
		expires_at TIMESTAMP WITH TIME ZONE,
		created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
		updated_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
	);
	ALTER TABLE pastes ADD COLUMN IF NOT EXISTS is_encrypted BOOLEAN NOT NULL DEFAULT false;
	ALTER TABLE pastes ADD COLUMN IF NOT EXISTS burn_after_read BOOLEAN NOT NULL DEFAULT false;
	CREATE UNIQUE INDEX IF NOT EXISTS idx_pastes_slug ON pastes(slug);
	CREATE INDEX IF NOT EXISTS idx_pastes_created_at ON pastes(created_at DESC);
	CREATE INDEX IF NOT EXISTS idx_pastes_user_id ON pastes(user_id);
	CREATE INDEX IF NOT EXISTS idx_pastes_expires_at ON pastes(expires_at) WHERE expires_at IS NOT NULL;

	-- Private Markdown notes; deleted_at marks a note in the trash
	CREATE TABLE IF NOT EXISTS notes (
		id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
		user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		title VARCHAR(200) NOT NULL DEFAULT '',
		content TEXT NOT NULL DEFAULT '',
		tags TEXT[] NOT NULL DEFAULT '{}',
		is_pinned BOOLEAN NOT NULL DEFAULT false,
		version INT NOT NULL DEFAULT 1,
		created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
		updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
		deleted_at TIMESTAMP WITH TIME ZONE
	);
	CREATE INDEX IF NOT EXISTS idx_notes_user_id ON notes(user_id, is_pinned DESC, updated_at DESC);
	CREATE INDEX IF NOT EXISTS idx_notes_deleted_at ON notes(deleted_at) WHERE deleted_at IS NOT NULL;

	-- Who owns a picture used in notes; its file is stored with is_public = false. The row
	-- outlives a deleted account, so that the purge job finds the file
	CREATE TABLE IF NOT EXISTS note_images (
		file_id UUID PRIMARY KEY REFERENCES files(id) ON DELETE CASCADE,
		user_id UUID REFERENCES users(id) ON DELETE SET NULL,
		unused_since TIMESTAMP WITH TIME ZONE
	);
	CREATE INDEX IF NOT EXISTS idx_note_images_user_id ON note_images(user_id);

	-- Layered RBAC: roles hold ordered CASL raw rules; client_id NULL means a realm-wide role
	CREATE TABLE IF NOT EXISTS authz_roles (
		id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
		key VARCHAR(100) NOT NULL UNIQUE,
		client_id VARCHAR(100),
		name VARCHAR(100) NOT NULL,
		description TEXT NOT NULL DEFAULT '',
		rules JSONB NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(rules) = 'array'),
		is_system BOOLEAN NOT NULL DEFAULT false,
		created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
		updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW()
	);
	CREATE INDEX IF NOT EXISTS idx_authz_roles_client_id ON authz_roles(client_id);

	-- A role held by a user, optionally narrowed to a resource scope (CASL conditions)
	CREATE TABLE IF NOT EXISTS authz_role_assignments (
		id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
		user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		role_id UUID NOT NULL REFERENCES authz_roles(id) ON DELETE CASCADE,
		scope JSONB CHECK (scope IS NULL OR jsonb_typeof(scope) = 'object'),
		expires_at TIMESTAMP WITH TIME ZONE,
		created_by UUID REFERENCES users(id) ON DELETE SET NULL,
		created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW()
	);
	CREATE UNIQUE INDEX IF NOT EXISTS idx_authz_role_assignments_unique
		ON authz_role_assignments(user_id, role_id, (COALESCE(scope, 'null'::jsonb)));
	CREATE INDEX IF NOT EXISTS idx_authz_role_assignments_user_id ON authz_role_assignments(user_id);

	-- Rules granted to or revoked from one user directly; deny always wins over allow
	CREATE TABLE IF NOT EXISTS authz_user_overrides (
		id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
		user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		client_id VARCHAR(100),
		effect VARCHAR(5) NOT NULL CHECK (effect IN ('allow', 'deny')),
		rule JSONB NOT NULL CHECK (jsonb_typeof(rule) = 'object'),
		reason TEXT NOT NULL DEFAULT '',
		expires_at TIMESTAMP WITH TIME ZONE,
		created_by UUID REFERENCES users(id) ON DELETE SET NULL,
		created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW()
	);
	CREATE INDEX IF NOT EXISTS idx_authz_user_overrides_user_id ON authz_user_overrides(user_id);

	INSERT INTO authz_roles (key, name, description, rules, is_system)
	VALUES ('superadmin', 'Superadmin', 'Full access to every app', '[{"action":"manage","subject":"all"}]'::jsonb, true)
	ON CONFLICT (key) DO NOTHING;

	-- Append-only record of every change to roles, assignments and overrides
	CREATE TABLE IF NOT EXISTS authz_audit (
		id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
		actor_id UUID REFERENCES users(id) ON DELETE SET NULL,
		action VARCHAR(50) NOT NULL,
		target_type VARCHAR(50) NOT NULL,
		target_id TEXT NOT NULL,
		details JSONB NOT NULL DEFAULT '{}'::jsonb,
		created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW()
	);
	CREATE INDEX IF NOT EXISTS idx_authz_audit_created_at ON authz_audit(created_at DESC);

	-- OpenID Connect provider: registered client apps (secrets stored as SHA-256 of a random value)
	CREATE TABLE IF NOT EXISTS oidc_clients (
		id VARCHAR(100) PRIMARY KEY,
		name VARCHAR(100) NOT NULL,
		secret_hash VARCHAR(64) NOT NULL,
		redirect_uris TEXT[] NOT NULL,
		post_logout_redirect_uris TEXT[] NOT NULL DEFAULT '{}',
		allowed_scopes TEXT[] NOT NULL DEFAULT '{}',
		first_party BOOLEAN NOT NULL DEFAULT false,
		allow_refresh BOOLEAN NOT NULL DEFAULT true,
		require_mfa BOOLEAN NOT NULL DEFAULT false,
		dev_mode BOOLEAN NOT NULL DEFAULT false,
		disabled_at TIMESTAMP WITH TIME ZONE,
		created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
		updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW()
	);

	-- Single sign-on sessions at the provider; the browser cookie holds a random value whose hash is stored
	CREATE TABLE IF NOT EXISTS oidc_sessions (
		id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
		token_hash VARCHAR(64) NOT NULL UNIQUE,
		user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		amr TEXT[] NOT NULL DEFAULT '{}',
		acr VARCHAR(20) NOT NULL DEFAULT '',
		auth_time TIMESTAMP WITH TIME ZONE NOT NULL,
		created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
		last_seen_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
		expires_at TIMESTAMP WITH TIME ZONE NOT NULL,
		revoked_at TIMESTAMP WITH TIME ZONE
	);
	CREATE INDEX IF NOT EXISTS idx_oidc_sessions_user_id ON oidc_sessions(user_id);

	-- Pending and completed /authorize requests; binding_hash ties a request to the browser that started it
	CREATE TABLE IF NOT EXISTS oidc_auth_requests (
		id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
		client_id VARCHAR(100) NOT NULL REFERENCES oidc_clients(id) ON DELETE CASCADE,
		redirect_uri TEXT NOT NULL,
		scopes TEXT[] NOT NULL DEFAULT '{}',
		state TEXT NOT NULL DEFAULT '',
		nonce TEXT NOT NULL DEFAULT '',
		response_type VARCHAR(40) NOT NULL,
		response_mode VARCHAR(40) NOT NULL DEFAULT '',
		code_challenge VARCHAR(128) NOT NULL,
		code_challenge_method VARCHAR(10) NOT NULL,
		prompt TEXT[] NOT NULL DEFAULT '{}',
		max_age INT,
		login_hint TEXT NOT NULL DEFAULT '',
		acr_values TEXT[] NOT NULL DEFAULT '{}',
		binding_hash VARCHAR(64),
		user_id UUID REFERENCES users(id) ON DELETE CASCADE,
		session_id UUID REFERENCES oidc_sessions(id) ON DELETE CASCADE,
		auth_time TIMESTAMP WITH TIME ZONE,
		amr TEXT[] NOT NULL DEFAULT '{}',
		acr VARCHAR(20) NOT NULL DEFAULT '',
		pending_user_id UUID REFERENCES users(id) ON DELETE CASCADE,
		pending_amr TEXT[] NOT NULL DEFAULT '{}',
		completion_hash VARCHAR(64) UNIQUE,
		done BOOLEAN NOT NULL DEFAULT false,
		code_hash VARCHAR(64) UNIQUE,
		created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
		expires_at TIMESTAMP WITH TIME ZONE NOT NULL
	);
	CREATE INDEX IF NOT EXISTS idx_oidc_auth_requests_expires_at ON oidc_auth_requests(expires_at);

	CREATE TABLE IF NOT EXISTS oidc_refresh_tokens (
		id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
		token_hash VARCHAR(64) NOT NULL UNIQUE,
		family_id UUID NOT NULL,
		client_id VARCHAR(100) NOT NULL REFERENCES oidc_clients(id) ON DELETE CASCADE,
		user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		session_id UUID REFERENCES oidc_sessions(id) ON DELETE SET NULL,
		scopes TEXT[] NOT NULL DEFAULT '{}',
		audience TEXT[] NOT NULL DEFAULT '{}',
		amr TEXT[] NOT NULL DEFAULT '{}',
		auth_time TIMESTAMP WITH TIME ZONE NOT NULL,
		created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
		expires_at TIMESTAMP WITH TIME ZONE NOT NULL,
		used_at TIMESTAMP WITH TIME ZONE,
		revoked_at TIMESTAMP WITH TIME ZONE
	);
	CREATE INDEX IF NOT EXISTS idx_oidc_refresh_tokens_family_id ON oidc_refresh_tokens(family_id);
	CREATE INDEX IF NOT EXISTS idx_oidc_refresh_tokens_user_client ON oidc_refresh_tokens(user_id, client_id);

	CREATE TABLE IF NOT EXISTS oidc_access_tokens (
		id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
		client_id VARCHAR(100) NOT NULL REFERENCES oidc_clients(id) ON DELETE CASCADE,
		user_id UUID REFERENCES users(id) ON DELETE CASCADE,
		session_id UUID REFERENCES oidc_sessions(id) ON DELETE SET NULL,
		refresh_family_id UUID,
		scopes TEXT[] NOT NULL DEFAULT '{}',
		audience TEXT[] NOT NULL DEFAULT '{}',
		created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
		expires_at TIMESTAMP WITH TIME ZONE NOT NULL,
		revoked_at TIMESTAMP WITH TIME ZONE
	);
	CREATE INDEX IF NOT EXISTS idx_oidc_access_tokens_user_client ON oidc_access_tokens(user_id, client_id);
	CREATE INDEX IF NOT EXISTS idx_oidc_access_tokens_expires_at ON oidc_access_tokens(expires_at);

	-- ID token signing keys; private keys are sealed with a key derived from OIDC_SECRET
	CREATE TABLE IF NOT EXISTS oidc_signing_keys (
		id VARCHAR(64) PRIMARY KEY,
		algorithm VARCHAR(20) NOT NULL,
		public_key BYTEA NOT NULL,
		private_key_sealed BYTEA NOT NULL,
		created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
		retired_at TIMESTAMP WITH TIME ZONE
	);
	`

	_, err := db.Pool.Exec(ctx, query)
	return err
}

// BootstrapSuperadmins ensures that all users matching the configured superadmin emails
// are granted superadmin status in admin_users with all permissions.
func (db *DB) BootstrapSuperadmins(ctx context.Context, superadminEmails []string) error {
	if len(superadminEmails) == 0 {
		return nil
	}

	for _, email := range superadminEmails {
		trimmed := strings.ToLower(strings.TrimSpace(email))
		if trimmed == "" {
			continue
		}

		// Only promote accounts whose ownership of the email is proven by a verified OAuth
		// identity with the same address. Local registration never verifies email, so an
		// attacker could otherwise pre-register a superadmin address and be promoted.
		query := `
		INSERT INTO admin_users (user_id, is_superadmin, permissions)
		SELECT u.id, true, ARRAY['*']
		FROM users u
		WHERE LOWER(u.email) = $1
		  AND EXISTS (
			SELECT 1 FROM user_oauth_accounts o
			WHERE o.user_id = u.id AND LOWER(o.email) = $1
		  )
		ON CONFLICT (user_id) DO UPDATE
		SET is_superadmin = true, permissions = ARRAY['*'], updated_at = NOW();
		`
		res, err := db.Pool.Exec(ctx, query, trimmed)
		if err != nil {
			slog.Error("Failed to bootstrap superadmin", "email", trimmed, "error", err)
			continue
		}
		if res.RowsAffected() > 0 {
			slog.Info("Superadmin bootstrapped successfully", "email", trimmed)
		}
	}
	return nil
}

// SyncLegacyAdminRoles mirrors admin_users into the layered RBAC tables while handlers
// still authorize with legacy scopes. Each legacy scope "resource:action" becomes a
// system role "legacy:resource:action" holding the CASL rule
// {action, subject: "api:resource"} ("*" maps to manage, a bare "*" to manage all), and
// every admin is assigned exactly the roles matching their scopes. Assignments this sync
// made (created_by is NULL) that admin_users no longer backs are removed, so the mirror
// stays exact; assignments an admin made in the portal are left alone.
func (db *DB) SyncLegacyAdminRoles(ctx context.Context) error {
	query := `
	INSERT INTO authz_roles (key, name, description, rules, is_system)
	SELECT 'legacy:' || p, 'Legacy ' || p, 'Mirrors the legacy admin scope ' || p,
		CASE
			WHEN p = '*' THEN '[{"action":"manage","subject":"all"}]'::jsonb
			ELSE jsonb_build_array(jsonb_build_object(
				'action', CASE WHEN split_part(p, ':', 2) IN ('', '*') THEN 'manage' ELSE split_part(p, ':', 2) END,
				'subject', 'api:' || split_part(p, ':', 1)))
		END,
		true
	FROM (SELECT DISTINCT unnest(permissions) AS p FROM admin_users) scopes
	WHERE p <> ''
	ON CONFLICT (key) DO NOTHING;

	DELETE FROM authz_role_assignments ra
	USING authz_roles r
	WHERE ra.role_id = r.id
	  AND r.is_system
	  AND ra.created_by IS NULL
	  AND (r.key LIKE 'legacy:%' OR r.key = 'superadmin')
	  AND NOT EXISTS (
		SELECT 1 FROM admin_users a
		WHERE a.user_id = ra.user_id
		  AND ((r.key = 'superadmin' AND a.is_superadmin)
		    OR (r.key LIKE 'legacy:%' AND NOT a.is_superadmin AND substr(r.key, 8) = ANY(a.permissions)))
	  );

	INSERT INTO authz_role_assignments (user_id, role_id)
	SELECT a.user_id, r.id
	FROM admin_users a
	JOIN authz_roles r ON r.key = 'superadmin'
	WHERE a.is_superadmin
	ON CONFLICT DO NOTHING;

	INSERT INTO authz_role_assignments (user_id, role_id)
	SELECT a.user_id, r.id
	FROM admin_users a
	CROSS JOIN LATERAL unnest(a.permissions) AS p
	JOIN authz_roles r ON r.key = 'legacy:' || p
	WHERE NOT a.is_superadmin
	ON CONFLICT DO NOTHING;
	`
	tx, err := db.Pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("failed to begin legacy role sync: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, query); err != nil {
		return fmt.Errorf("failed to sync legacy admin roles: %w", err)
	}
	return tx.Commit(ctx)
}

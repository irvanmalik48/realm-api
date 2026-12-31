# Realm API

The core backend service for the Realm platform. It handles user authentication, dual-engine file storage, article publishing, comments and reactions, encrypted pastes, telemetry, analytics, and contact notifications. Built with Go, PostgreSQL, and gRPC alongside a high-performance HTTP REST gateway.

---

## Features

- User Authentication & 2FA: Email and password accounts, Google and GitHub OAuth social login, PASETO v2 symmetric session tokens, and RFC 6238 TOTP two-factor authentication with backup recovery codes.
- Dual-Engine File Storage: Transparent Zstandard compression on local disk or AWS S3-compatible cloud storage, direct binary streaming and multipart uploads (up to 50 MB), image dimensions extraction, Blurhash computation, and on-the-fly WebP conversion.
- Posts & Publishing: Full CRUD publishing pipeline with markdown/MDX content, slug-based routing, tag filtering, reading time estimation, and revalidation hooks.
- Comments & Reactions: Threaded comments, reaction types, administrator moderation, and comment pinning.
- Encrypted Pastes: Password-protected paste storage with XChaCha20-Poly1305 encryption and Argon2id key derivation.
- Private Notes: Markdown notes with tags, search, a trash and images that only their owner can open.
- Analytics & Telemetry: Privacy-focused page view tracking with site filtering, country code resolution via geo headers, and real-time hardware telemetry (CPU load, core clock frequencies, memory, and database connection pool health).
- Contact Notifications: Contact form processing with honeypot bot defense and optional notification dispatches to Discord, Telegram, or SMTP email.
- Single Sign-On: OpenID Connect provider for every Realm app (authorization code + PKCE, Ed25519-signed ID tokens, rotating refresh tokens, SSO sessions), with password, Google and GitHub sign-in and 2FA enforced on every path. realm-portal renders the sign-in screens.
- Layered Permissions (CASL): Roles, scoped and expiring grants, and per-user overrides compiled into CASL rules that gate every REST and gRPC admin route, administered through an audited API.
- Programmatic API Tokens: Built-in command-line tool (`cmd/token`) to generate, inspect, and revoke access tokens with custom scopes and per-token rate limits.
- Interactive API Documentation: Interactive documentation available in the browser at `/docs`, with OpenAPI schemas in YAML and JSON formats.

---

## Requirements

- Go 1.24 or later
- PostgreSQL 16 or later
- Protobuf compiler (`protoc`) and `buf` (optional, for regenerating protobuf stubs)
- Docker and Docker Compose (optional, for containerized deployment)

---

## Getting Started

### 1. Clone the repository

```bash
git clone https://github.com/irvanmalik48/realm-api.git
cd realm-api
```

### 2. Configure environment variables

Copy the example environment file and update the settings to match your local setup:

```bash
cp .env.example .env
```

Key settings to review:

- `DATABASE_URL`: PostgreSQL connection string (for example, `postgres://postgres:postgres@localhost:5432/realm?sslmode=disable`).
- `PASETO_SYMMETRIC_KEY`: 32-byte hex string used to encrypt user session tokens.
- `STORAGE_DIR`: Directory on disk where uploaded files are stored (default `./data/storage`).
- `MAX_UPLOAD_SIZE_MB`: Maximum file upload size in megabytes (default `50`).
- `PORT` and `GRPC_PORT`: Network ports for the HTTP gateway (default `8080`) and gRPC server (default `50051`).

### 3. Run the server

```bash
# Using Make
make dev

# Or directly with Go
go run ./cmd/server
```

The HTTP service will listen on `http://localhost:8080` and the gRPC service on `localhost:50051`.

---

## Environment Variables

| Variable | Default | Description |
|---|---|---|
| `PORT` | `8080` | Port for the HTTP REST gateway |
| `GRPC_PORT` | `50051` | Port for the gRPC service |
| `ENVIRONMENT` | `development` | Runtime environment (`development`, `production`, `test`) |
| `ALLOWED_ORIGINS` | `https://irvanma.eu.org,https://hq.irvanma.eu.org` | Allowed origins for browser CORS requests |
| `TRUSTED_PROXIES` | loopback and private networks | Networks (CIDR, comma-separated) of reverse proxies whose `X-Forwarded-For` counts |
| `PASTE_SHARED_PER_MINUTE` | `60` | New pastes per minute from an address without a verified visitor |
| `PASTE_SHARED_PER_HOUR` | `600` | The same per hour |
| `PASTE_SHARED_MB_PER_HOUR` | `30` | Megabytes of new pastes per hour from such an address |
| `DATABASE_URL` | `""` | PostgreSQL connection string |
| `STORAGE_BACKEND` | `local` | Storage engine (`local` for disk, `s3` for AWS S3 / R2 / MinIO) |
| `STORAGE_DIR` | `./data/storage` | Local folder path where compressed files are stored |
| `MAX_UPLOAD_SIZE_MB` | `50` | Maximum file upload size in megabytes |
| `S3_BUCKET` | `""` | AWS S3 bucket name (when `STORAGE_BACKEND=s3`) |
| `S3_REGION` | `us-east-1` | AWS S3 region |
| `S3_ENDPOINT` | `""` | Custom S3 endpoint URL (for MinIO or Cloudflare R2) |
| `S3_ACCESS_KEY_ID` | `""` | AWS S3 access key ID |
| `S3_SECRET_ACCESS_KEY` | `""` | AWS S3 secret access key |
| `PASETO_SYMMETRIC_KEY` | `""` | 32-byte hexadecimal key for PASETO session tokens |
| `FRONTEND_URL` | `http://localhost:3000` | Web application URL for OAuth redirects |
| `GOOGLE_CLIENT_ID` | `""` | Google OAuth client ID |
| `GOOGLE_CLIENT_SECRET` | `""` | Google OAuth client secret |
| `GOOGLE_REDIRECT_URL` | `http://localhost:8080/v1/auth/google/callback` | Google OAuth callback address |
| `GITHUB_CLIENT_ID` | `""` | GitHub OAuth client ID |
| `GITHUB_CLIENT_SECRET` | `""` | GitHub OAuth client secret |
| `GITHUB_REDIRECT_URL` | `http://localhost:8080/v1/auth/github/callback` | GitHub OAuth callback address |
| `LASTFM_API_KEY` | `""` | Last.fm API key |
| `LASTFM_API_SECRET` | `""` | Last.fm API secret |
| `CACHE_REVALIDATE_SECONDS` | `900` | Cache duration in seconds for upstream responses |
| `LOG_LEVEL` | `info` | Logging detail level (`debug`, `info`, `warn`, `error`) |
| `LOG_FORMAT` | `json` | Log format output (`json` or `text`) |
| `DISCORD_WEBHOOK_URL` | `""` | Discord webhook URL for contact notifications |
| `TELEGRAM_BOT_TOKEN` | `""` | Telegram bot token for contact notifications |
| `TELEGRAM_CHAT_ID` | `""` | Telegram chat ID for contact notifications |
| `CONTACT_RECEIVER_EMAIL` | `""` | Recipient email address for contact notifications |
| `SMTP_HOST` | `""` | Outgoing SMTP mail server host |
| `SMTP_PORT` | `587` | Outgoing SMTP mail server port |
| `SMTP_USER` | `""` | SMTP username |
| `SMTP_PASS` | `""` | SMTP password |
| `OIDC_ISSUER` | `""` | Public base URL of this API; setting it turns on the OpenID Connect provider |
| `OIDC_SECRET` | `""` | 32-byte hexadecimal key that seals signing keys and access tokens (required with `OIDC_ISSUER` in production) |
| `PORTAL_URL` | `http://localhost:3002` | realm-portal base URL, where the provider sends users to sign in and where linking Google or GitHub returns to |
| `PORTAL_CLIENT_ID` | `realm-portal` | OIDC client id the portal authenticates as when calling the login API |

---

## API Endpoints

### Health and Monitoring

- `GET /`: Basic service identification.
- `GET /health`: System health status, uptime, and database connectivity.
- `GET /v1/telemetry`: Real-time CPU usage, clock frequencies, memory, and database connection pool gauges.
- gRPC `grpc.health.v1`: Standard gRPC health checking on port `50051`.

### User Authentication & Two-Factor Authentication

- `POST /v1/auth/register`: Create a new user account.
- `POST /v1/auth/login`: Sign in with email or username and password.
- `GET /v1/auth/me`: Get profile details for the authenticated user.
- `PATCH /v1/auth/profile`: Update user profile (name, avatar, username).
- `POST /v1/auth/avatar`: Upload a profile picture.
- `POST /v1/auth/delete-account`: Permanently delete the caller's account.
- `GET /v1/auth/google`: Initiate Google OAuth flow.
- `GET /v1/auth/github`: Initiate GitHub OAuth flow.
- `POST /v1/auth/2fa/setup`: Generate a new TOTP 2FA secret and QR code.
- `POST /v1/auth/2fa/verify`: Confirm 2FA setup with a 6-digit passcode and receive backup recovery codes.
- `POST /v1/auth/2fa/disable`: Disable 2FA with current password or recovery code.

### Single Sign-On (OpenID Connect)

Enabled when `OIDC_ISSUER` is set. Only the authorization code flow with S256 PKCE is accepted. ID tokens are signed with Ed25519 (`EdDSA`), access tokens are opaque and revocable, and refresh tokens rotate on every use (reusing one revokes the whole chain).

- `GET /.well-known/openid-configuration`: Discovery document.
- `GET /oauth2/authorize`, `POST /oauth2/token`, `GET /oauth2/userinfo`, `POST /oauth2/introspect`, `POST /oauth2/revoke`, `GET /oauth2/end_session`, `GET /oauth2/keys`: Standard protocol endpoints.
- `GET /oidc/login`, `GET /oidc/login/complete`: Browser steps that bind a sign-in to the browser that started it and open the SSO session.
- `GET /v1/oidc/auth-requests/{id}`, `POST /v1/oidc/login/password`, `POST /v1/oidc/login/2fa`: Login API for realm-portal's server, authenticated with the portal's client credentials.

Google and GitHub sign-in (when their credentials are configured) is offered on the portal's sign-in page through `GET /v1/auth/{google,github}?oidc=<request id>`, reusing the existing callback URLs (add `&display=popup` when it runs in a popup window); accounts with 2FA still enter their code afterwards.

Access tokens from the provider are also accepted as `Authorization: Bearer` credentials on gRPC and on every REST route that accepts a PASETO session.

### Permissions (CASL)

Permissions are CASL raw rules held in roles (`authz_roles`), granted through assignments (optionally scoped and expiring) and per-user allow/deny overrides, then compiled in that order with guardrails last. REST and gRPC admin routes check these rules: a legacy scope such as `posts:write` means the action `write` on `api:posts`, and the legacy `admin_users` list is mirrored into `legacy:*` roles. The admin API below needs an OIDC access token and checks every call against the caller's own rules for the portal client (`portal:Role`, `portal:User`, `portal:RoleAssignment`, `portal:UserOverride`, `portal:AuditLog`). Every change is recorded in `authz_audit`.

- `GET /v1/authz/ability?client_id=`: The caller's compiled rules for an app, for UI gating.
- `POST /v1/authz/simulate`: Whether a user may perform an action, with the deciding rule.
- `GET|POST /v1/authz/roles`, `PUT|DELETE /v1/authz/roles/{id}`: Manage roles (system roles are read-only).
- `GET /v1/authz/users`, `GET /v1/authz/users/{id}`: Find users and view their assignments and overrides.
- `POST /v1/authz/assignments`, `DELETE /v1/authz/assignments/{id}`: Grant or revoke a role.
- `POST /v1/authz/overrides`, `DELETE /v1/authz/overrides/{id}`: Add or remove a per-user rule.
- `GET /v1/authz/audit`: Recent permission changes.

### Storage Service

- `POST /v1/storage/upload`: Upload a file via raw binary body or `multipart/form-data` (up to 50 MB). JSON payloads are strictly rejected.
- `GET /v1/storage/{id}`: Stream a stored file with on-the-fly Zstandard decompression.
- `GET /v1/storage/{id}?format=webp`: Stream an image converted to WebP format.
- `GET /v1/storage/{id}/info`: Retrieve file metadata (size, savings, Blurhash, dimensions, sha256).
- `DELETE /v1/storage/{id}`: Delete a stored file and its associated cache.
- `POST /v1/storage/image-metadata`: Compute image dimensions, Blurhash, and blurDataURL with SSRF protection.

### Posts and Articles

- `GET /v1/posts`: List published articles with optional tag filters and pagination.
- `GET /v1/posts/{slug}`: Fetch an article by slug.
- `POST /v1/posts`: Create a new article (requires `posts:manage` permission).
- `PUT /v1/posts/{id}`: Update an article by ID.
- `DELETE /v1/posts/{id}`: Delete an article.

### Comments and Reactions

- `GET /v1/comments?post_slug={slug}`: Fetch comments for an article.
- `POST /v1/comments`: Submit a comment (authenticated user or verified guest).
- `PATCH /v1/comments/{id}`: Update or pin a comment.
- `DELETE /v1/comments/{id}`: Remove a comment.
- `GET /v1/reactions?post_slug={slug}`: Get reaction counts for an article.
- `POST /v1/reactions`: Toggle an emoji reaction on an article.

### Pastes

- `GET /v1/pastes`: List public pastes (staff and authors also see unlisted ones).
- `POST /v1/pastes`: Create a new paste (plaintext or encrypted envelope).
- `GET /v1/pastes/{slug}`: Fetch paste content and expiration metadata.
- `GET /v1/pastes/{slug}/raw`: Fetch raw paste plaintext.
- `DELETE /v1/pastes/{slug}`: Delete a paste.

### Notes

Every route needs a signed-in user and only reaches that user's own notes.

- `GET|POST /v1/notes`: List (with `q`, `tag` and `trash` filters) or create notes.
- `GET|PATCH|DELETE /v1/notes/{id}`: Read, change or trash a note (`?permanent=true` deletes a trashed one).
- `POST /v1/notes/{id}/restore`: Take a note out of the trash.
- `GET /v1/notes/tags`: Tags in use.
- `POST /v1/notes/images`, `GET /v1/notes/images/{id}`: Upload and open private images.

### Analytics

- `POST /v1/analytics/pageview`: Record a page view with site tagging, referrer, and geo country code.
- `GET /v1/analytics/stats`: Aggregated page view analytics and country distribution.

### Contact and Music

- `POST /v1/contact`: Submit a message through the contact form with honeypot defense.
- `GET /v1/lastfm/track?username={username}&limit={limit}`: Fetch recent music scrobbles.
- `GET /v1/lastfm/user?username={username}`: Get Last.fm user profile info.

### Documentation

- `GET /docs`: Interactive API documentation interface.
- `GET /openapi.yaml`: OpenAPI 3.0 specification in YAML format.
- `GET /openapi.json`: OpenAPI 3.0 specification in JSON format.

---

## Managing API Tokens (`cmd/token`)

You can create and manage API tokens using the built-in CLI tool:

```bash
# Create a new token with specific permissions
go run ./cmd/token create -name "my-app" -scopes "storage:write,contact:read" -rpm 120 -expires 365d

# List all active tokens
go run ./cmd/token list

# Inspect a token secret
go run ./cmd/token inspect -token realm_tok_...

# Revoke a token
go run ./cmd/token revoke -id <token-uuid>
```

## Managing OIDC Clients (`cmd/token`)

```bash
# Register the portal itself (its client id must match PORTAL_CLIENT_ID); the secret is printed once
go run ./cmd/token oidc-client-create -id realm-portal -name "Realm Accounts" -redirect https://accounts.irvanma.eu.org/auth/callback -post-logout-redirect https://accounts.irvanma.eu.org/signed-out -first-party

# Register the apps
go run ./cmd/token oidc-client-create -id realm-hq -name "Realm HQ" -redirect https://hq.irvanma.eu.org/auth/callback -post-logout-redirect https://hq.irvanma.eu.org/auth/signed-out -first-party
go run ./cmd/token oidc-client-create -id realm-personal-site -name "Realm" -redirect https://irvanma.eu.org/auth/callback -post-logout-redirect https://irvanma.eu.org/ -first-party
go run ./cmd/token oidc-client-create -id realm-notes -name "Realm Notes" -redirect https://notes.irvanma.eu.org/auth/callback -post-logout-redirect https://notes.irvanma.eu.org/signed-out -first-party

# List, rotate a secret, disable
go run ./cmd/token oidc-client-list
go run ./cmd/token oidc-client-rotate-secret -id realm-hq
go run ./cmd/token oidc-client-disable -id realm-hq

# Start signing ID tokens with a new key (old keys stay published for 24 hours)
go run ./cmd/token oidc-rotate-key
```

Add `-require-mfa` to a client that should only accept users who completed 2FA, and `-dev` to allow `http://` redirect URIs for local development.

---

## Running with Docker Compose

Start both the API service and PostgreSQL using Docker Compose:

```bash
# Start containers in the background
docker compose up -d

# View live container logs
docker compose logs -f

# Stop containers
docker compose down
```

Settings come from the `.env` file next to `docker-compose.yml`; the `api` service loads it, so `OIDC_ISSUER`, `OIDC_SECRET`, `PORTAL_URL` and `PORTAL_CLIENT_ID` only need adding there. After changing it or pulling new code, run `docker compose up -d --build api`.

The image also contains the token CLI, which reaches the database from inside the container:

```bash
docker compose exec api /app/token oidc-client-list
docker compose exec api /app/token oidc-client-create -id realm-hq -name "Realm HQ" \
  -redirect https://hq.irvanma.eu.org/auth/callback -post-logout-redirect https://hq.irvanma.eu.org/auth/signed-out -first-party
```

---

## Testing and Verification

```bash
# Run unit and integration tests
go test ./...

# Include the Postgres-backed RBAC and OIDC tests (point it at a throwaway database)
REALM_TEST_DATABASE_URL=postgres://postgres:test@localhost:55432/realm?sslmode=disable go test ./...

# Run static analysis
go vet ./...

# Check for known vulnerabilities
govulncheck ./...
```

---

## License

Licensed under the [Realm Collectives Community License (RCCL) Version 1.0](https://github.com/irvanmalik48/realm-api/blob/main/LICENSE).

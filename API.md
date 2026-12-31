# Realm API Specification

OpenAPI 3.2.0 compliant specification and route documentation for Realm API.

---

## Table of Contents

- [Overview](#overview)
- [Base URLs](#base-urls)
- [Authentication & Token Management](#authentication--token-management)
- [User Authentication & OIDC (PASETO)](#user-authentication--oidc-paseto)
- [Single Sign-On (OpenID Connect Provider)](#single-sign-on-openid-connect-provider)
- [Permissions (CASL)](#permissions-casl)
- [Error Format](#error-format)
- [Endpoints](#endpoints)
  - [Health & Status](#health--status)
  - [Authentication & Users](#authentication--users)
  - [LastFM](#lastfm)
  - [Contact](#contact)
  - [Storage](#storage)
  - [Pastebin](#pastebin)
  - [Notes](#notes)
- [Live OpenAPI 3.2.0 Specification & Documentation](#live-openapi-320-specification--documentation)

---

## Overview

Realm API is a RESTful backend service built with Go and Fiber v2. It provides endpoints for User Authentication (traditional and Google/GitHub OIDC with PASETO tokens), LastFM profile and scrobble data, contact form submission with PostgreSQL persistence and notifications, and Zstandard-compressed file storage with automatic Blurhash calculation and on-the-fly WebP conversion.

---

## Base URLs

- **Production**: `https://api.irvanma.eu.org`
- **Development**: `http://localhost:8080`

---

## Authentication & Token Management

### 1. Administrative API Tokens
Realm API supports cryptographically secure administrative API tokens (`realm_tok_...`) generated exclusively via the administrative CLI tool (`cmd/token`) for programmatic access and machine-to-machine integrations.

#### Administrative Authentication Headers

| Scheme | Header | Description |
|---|---|---|
| **Bearer Token** | `Authorization: Bearer realm_tok_<secret>` | Standard Bearer token authentication |
| **API Token** | `X-API-Token: realm_tok_<secret>` | Alternative token header |
| **API Key Header** | `X-API-Key: realm_tok_<secret>` | Alternative token header |

---

## User Authentication & OIDC (PASETO)

User sessions utilize **PASETO v2.local** (Platform-Agnostic Security Tokens with ChaCha20-Poly1305 symmetric encryption). Tokens are issued upon successful registration, login, or OAuth callback, and are valid for 7 days.

### User Authentication Headers

| Scheme | Header | Description |
|---|---|---|
| **Bearer Token** | `Authorization: Bearer v2.local.<payload>` | Standard PASETO bearer token |
| **Auth Header** | `X-Auth-Token: v2.local.<payload>` | Custom auth header |
| **Cookie** | `Cookie: realm_auth_token=v2.local...` | Secure httpOnly cookie |

When the OpenID Connect provider is enabled, every route that accepts a PASETO session also accepts an access token issued by `/oauth2/token`, in the same `Authorization: Bearer` header. Upload and link tokens derived from such a call live as long as the caller's single sign-on session.

### Token Claims Structure

```json
{
  "id": "uuid-v4",
  "email": "user@example.com",
  "username": "johndoe",
  "full_name": "John Doe",
  "avatar_url": "https://...",
  "provider": "local",
  "iss": "realm-api",
  "sub": "uuid-v4",
  "aud": "realm-frontend",
  "iat": "2026-08-21T12:00:00Z",
  "exp": "2026-08-28T12:00:00Z"
}
```

### Generating & Managing Tokens (CLI)

Tokens can only be created with direct database access via the CLI tool:

```bash
# Generate a new token with specific scopes and rate limit
go run ./cmd/token create -name "my-app" -scopes "storage:write,contact:read" -rpm 120 -expires 365d

# List all active tokens
go run ./cmd/token list

# Inspect a raw token string
go run ./cmd/token inspect -token realm_tok_...

# Revoke a token by ID
go run ./cmd/token revoke -id <token-uuid>
```

### Rate Limiting & Dynamic Headers

Authenticated requests receive per-token rate limiting according to their configured RPM (requests per minute). The server includes standard rate limit headers on every response:

| Header | Description |
|---|---|
| `X-RateLimit-Limit` | Maximum allowed requests per 1-minute window |
| `X-RateLimit-Remaining` | Remaining requests allowed in the current window |
| `X-RateLimit-Reset` | Unix timestamp (seconds) when the rate limit window resets |


---

## Error Format

All error responses follow a standard JSON structure:

```json
{
  "error": "Detailed error message",
  "status": "error"
}
```

| HTTP Status | Meaning |
|---|---|
| `400 Bad Request` | Invalid parameters, validation failure, or malformed JSON payload |
| `401 Unauthorized` | Missing or invalid API key on protected endpoints |
| `403 Forbidden` | CSRF origin validation mismatch |
| `404 Not Found` | Requested route or file resource not found |
| `413 Payload Too Large` | Upload size exceeds configured `MAX_UPLOAD_SIZE_MB` limit |
| `429 Too Many Requests` | Rate limit exceeded (e.g. 5 requests per 10 minutes on `/v1/contact`) |
| `500 Internal Server Error` | Unexpected backend or database error |
| `502 Bad Gateway` | Upstream service (e.g. LastFM API) unreachable or erroring |

---

## Endpoints

### Health & Status

#### `GET /`
Root greeting endpoint.

- **Request**: No parameters or headers required.
- **Response (`200 OK`)**:
  ```json
  {
    "message": "Nothing to see here",
    "status": "success"
  }
  ```

#### `GET /health` / `GET /v1/health`
Detailed service health, uptime, and database connectivity check.

- **Request**: No parameters or headers required.
- **Response (`200 OK`)**:
  ```json
  {
    "status": "healthy",
    "service": "realm-api",
    "version": "1.0.0",
    "uptime_seconds": 86400,
    "timestamp": "2026-08-20T13:18:31Z",
    "database": "connected"
  }
  ```

#### `GET /telemetry` / `GET /v1/telemetry`
Realtime system observability metrics including CPU utilization, per-core utilization, clock frequencies, load averages, memory allocation, and database connection pool statistics.

- **Request**: No parameters or headers required.
- **Response (`200 OK`)**:
  ```json
  {
    "status": "healthy",
    "service": "realm-api",
    "version": "1.0.0",
    "uptime_seconds": 86400,
    "timestamp": "2026-08-20T13:18:31Z",
    "database": "connected",
    "db_pool": {
      "acquired_conns": 3,
      "idle_conns": 7,
      "total_conns": 10,
      "max_conns": 25
    },
    "runtime": {
      "goroutines": 42,
      "alloc_bytes": 18454912,
      "total_alloc_bytes": 128459200,
      "sys_bytes": 45088768,
      "gc_cycles": 15
    },
    "cpu": {
      "usage_percent": 12.5,
      "core_usage_percent": [14.2, 10.8, 15.0, 10.0],
      "avg_frequency_mhz": 3200.5,
      "core_frequency_mhz": [3200.0, 3198.5, 3205.0, 3199.0],
      "min_frequency_mhz": 800.0,
      "max_frequency_mhz": 4500.0,
      "load_1m": 0.85,
      "load_5m": 0.62,
      "load_15m": 0.45,
      "model_name": "AMD Ryzen 9 7950X 16-Core Processor",
      "core_count": 32
    }
  }
  ```

---

### Authentication & Users

#### `GET /v1/auth/check`
Checks if a username or email address is available for registration or already in use.

- **Query Parameters**:
  - `username` (string, optional): Desired username to check.
  - `email` (string, optional): Desired email address to check.
- **Response (`200 OK`)**:
  ```json
  {
    "username_available": true,
    "email_available": false,
    "email_reason": "Email is already registered"
  }
  ```

---

#### `POST /v1/auth/register`
Registers a new user account with traditional email, username, and password credentials, and issues a 7-day PASETO v2 token.

- **Request Body**:
  ```json
  {
    "email": "jane@example.com",
    "username": "janedoe",
    "password": "SecurePassword123!",
    "full_name": "Jane Doe",
    "avatar_url": "https://example.com/avatar.png"
  }
  ```
- **Validation Rules**:
  - `email`: string, required, valid email format, unique.
  - `username`: string, required, 3–30 alphanumeric/underscore characters, unique.
  - `password`: string, required, minimum 8 characters (hashed via bcrypt).
  - `full_name`: string, required, 2–100 characters.
  - `avatar_url`: string, optional URL.
- **Response (`201 Created`)**:
  ```json
  {
    "status": "success",
    "message": "Registration successful",
    "token": "v2.local.k7x...",
    "user": {
      "id": "7fa84e72-d7b1-4bb2-b6be-4b95d0ef923b",
      "email": "jane@example.com",
      "username": "janedoe",
      "full_name": "Jane Doe",
      "avatar_url": "https://example.com/avatar.png",
      "provider": "local",
      "created_at": "2026-08-21T12:00:00Z"
    }
  }
  ```

---

#### `POST /v1/auth/login`
Authenticates a user with their username or email address and password.

- **Request Body**:
  ```json
  {
    "identifier": "janedoe",
    "password": "SecurePassword123!"
  }
  ```
- **Response (`200 OK`)**:
  ```json
  {
    "status": "success",
    "message": "Login successful",
    "token": "v2.local.k7x...",
    "user": {
      "id": "7fa84e72-d7b1-4bb2-b6be-4b95d0ef923b",
      "email": "jane@example.com",
      "username": "janedoe",
      "full_name": "Jane Doe",
      "avatar_url": "https://example.com/avatar.png",
      "provider": "local",
      "created_at": "2026-08-21T12:00:00Z"
    }
  }
  ```

---

#### `GET /v1/auth/me`
Retrieves the profile of the currently authenticated user.

- **Authentication**: Required (`Authorization: Bearer <paseto-token>` or `X-Auth-Token` or `realm_auth_token` cookie).
- **Response (`200 OK`)**:
  ```json
  {
    "status": "success",
    "user": {
      "id": "7fa84e72-d7b1-4bb2-b6be-4b95d0ef923b",
      "email": "jane@example.com",
      "username": "janedoe",
      "full_name": "Jane Doe",
      "avatar_url": "https://example.com/avatar.png",
      "provider": "local",
      "created_at": "2026-08-21T12:00:00Z"
    }
  }
  ```

---

#### `PATCH /v1/auth/profile`
Updates profile information (Full Name and/or Avatar URL) for the currently authenticated user.

- **Authentication**: Required.
- **Request Body**:
  ```json
  {
    "full_name": "Jane Smith",
    "avatar_url": "https://example.com/new-avatar.png"
  }
  ```
- **Response (`200 OK`)**:
  ```json
  {
    "status": "success",
    "message": "Profile updated successfully",
    "user": {
      "id": "7fa84e72-d7b1-4bb2-b6be-4b95d0ef923b",
      "email": "jane@example.com",
      "username": "janedoe",
      "full_name": "Jane Smith",
      "avatar_url": "https://example.com/new-avatar.png",
      "provider": "local",
      "has_password": true,
      "connected_providers": ["google", "github"],
      "created_at": "2026-08-21T12:00:00Z"
    }
  }
  ```

---

#### `POST /v1/auth/avatar`
Stores an image and sets it as the caller's profile picture. Unlike `POST /v1/storage/upload`, it needs no permission.

- **Authentication**: Required.
- **Request Body**: `multipart/form-data` with a `file` field: PNG, JPEG, GIF or WebP, at most 2 MB and 4096x4096 pixels.
- **Rate limit**: 10 uploads per 10 minutes for each account.
- **Response (`200 OK`)**: Same shape as `PATCH /v1/auth/profile`.

---

#### `POST /v1/auth/delete-account`
Permanently deletes the caller's account: profile, uploaded picture, connected accounts, sessions, roles, reactions, pastes, notes, and comments together with the replies to them. This cannot be undone. Superadmins are refused.

- **Authentication**: Required.
- **Request Body**: `username` must repeat the account's username. `password` is required when the account has one; otherwise `code` (a 6-digit authenticator code) is required when 2FA is on.
  ```json
  {
    "username": "mara",
    "password": "OldPassword123!"
  }
  ```
- **Response (`200 OK`)**: `{ "status": "success", "message": "Your account has been deleted" }`
- **Errors**: `400` wrong username, password or code; `403` superadmin account; `429` too many attempts.

---

#### `POST /v1/auth/password`
Sets an initial password for OAuth-registered users or changes an existing password. Every other login of the user ends, including single sign-on sessions and their tokens; the calling session stays signed in. Turning 2FA on or off does the same.

- **Authentication**: Required (`Authorization: Bearer <paseto-token>`).
- **Request Body**:
  ```json
  {
    "current_password": "OldPassword123!",
    "new_password": "NewSecurePassword123!"
  }
  ```
  *(Note: `current_password` is omitted or optional if the user has no password set yet).*
- **Response (`200 OK`)**:
  ```json
  {
    "status": "success",
    "message": "Password updated successfully"
  }
  ```

---

#### `DELETE /v1/auth/oauth/:provider`
Disconnects a connected OAuth social account (e.g. `google` or `github`).

- **Authentication**: Required (`Authorization: Bearer <paseto-token>`).
- **Response (`200 OK`)**:
  ```json
  {
    "status": "success",
    "message": "google account unlinked successfully"
  }
  ```

---

#### `GET /v1/auth/google` & `GET /v1/auth/google/callback`
Initiates Google OIDC flow and handles authorization callback, automatically finding or provisioning user accounts and returning a PASETO session token to the frontend.

---

#### `GET /v1/auth/github` & `GET /v1/auth/github/callback`
Initiates GitHub OAuth2 flow and handles authorization callback, automatically finding or provisioning user accounts and returning a PASETO session token to the frontend.

Query parameters accepted by both start endpoints:

| Parameter | Description |
|---|---|
| `oidc` | Id of a single sign-on request. The callback then finishes that request instead of issuing a PASETO session; accounts with 2FA continue at realm-portal's code step. realm-portal builds these links. |
| `display` | `popup` when a login with `oidc` runs in a popup. It then ends on `PORTAL_URL/login/popup`, which passes the result to the sign-in page that opened it. |
| `link` | Ticket from `POST /v1/auth/oauth/link-ticket`, to connect the provider to the signed-in account. The callback then returns to `PORTAL_URL/account` with `linked=<provider>` or `error=<code>`. |
| `nonce` | Browser-held value that binds the legacy exchange code to the browser that started the flow. |

The callback URLs are the same in every mode, so the redirect URIs registered with Google and GitHub do not change.

---

### LastFM

#### `GET /v1/lastfm/track`
Retrieves recent scrobbles for a LastFM user.

- **Query Parameters**:
  - `username` (string, **required**): LastFM user identifier.
  - `limit` (integer, optional, default: `1`, range: `1`–`200`): Number of recent tracks to return.
- **Response Headers**:
  - `Cache-Control`: `public, s-maxage=900, stale-while-revalidate=1800`
  - `Content-Type`: `application/json`
- **Response (`200 OK`)**:
  ```json
  {
    "recenttracks": {
      "track": [
        {
          "name": "Song Title",
          "artist": {
            "mbid": "",
            "#text": "Artist Name"
          },
          "album": {
            "mbid": "",
            "#text": "Album Name"
          },
          "url": "https://www.last.fm/music/...",
          "image": [
            { "size": "small", "#text": "https://..." },
            { "size": "medium", "#text": "https://..." },
            { "size": "large", "#text": "https://..." },
            { "size": "extralarge", "#text": "https://..." }
          ],
          "date": {
            "uts": "1700000000",
            "#text": "20 Nov 2023, 12:00"
          },
          "@attr": {
            "nowplaying": "true"
          }
        }
      ]
    }
  }
  ```

---

#### `GET /v1/lastfm/user`
Retrieves profile details and listening statistics for a LastFM user.

- **Query Parameters**:
  - `username` (string, **required**): LastFM user identifier.
- **Response Headers**:
  - `Cache-Control`: `public, s-maxage=900, stale-while-revalidate=1800`
  - `Content-Type`: `application/json`
- **Response (`200 OK`)**:
  ```json
  {
    "user": {
      "name": "username",
      "realname": "Display Name",
      "playcount": "12345",
      "artist_count": "560",
      "track_count": "2300",
      "album_count": "450",
      "image": [
        { "size": "small", "#text": "https://..." },
        { "size": "medium", "#text": "https://..." },
        { "size": "large", "#text": "https://..." },
        { "size": "extralarge", "#text": "https://..." }
      ],
      "url": "https://www.last.fm/user/username"
    }
  }
  ```

---

### Contact

#### `POST /v1/contact`
Submits a contact form message, persists it to PostgreSQL, and triggers configured webhook notifications.

- **Rate Limit**: 5 requests per 10 minutes per IP.
- **Required Headers**:
  - `Content-Type`: `application/json`
  - `X-Realm-Request: 1` or `X-Requested-With: XMLHttpRequest` (CSRF defense)
- **Request Body**:
  ```json
  {
    "name": "Jane Doe",
    "email": "jane@example.com",
    "subject": "Project Inquiry",
    "message": "Hello, I would like to discuss a project collaboration.",
    "_gotcha": ""
  }
  ```
- **Validation Rules**:
  - `name`: string, required, length 2–100 characters.
  - `email`: string, required, valid email format, max 254 characters.
  - `subject`: string, required, length 3–200 characters.
  - `message`: string, required, length 10–5000 characters.
  - `_gotcha`: string, optional (honeypot field; if populated, message is dropped silently).
- **Response (`200 OK`)**:
  ```json
  {
    "message": "Your message has been sent successfully.",
    "status": "success"
  }
  ```

---

### Storage

#### `POST /v1/storage/upload`
Uploads a binary file, compresses it with Zstandard on disk, and computes Blurhash and dimensions if the file is an image.

- **Authentication**: Required if `STORAGE_API_KEY` is configured (`X-API-Key` or `Authorization: Bearer <key>`).
- **Headers**:
  - `Content-Type`: `multipart/form-data`, `application/octet-stream`, or specific media MIME type
  - `Content-Disposition`: Optional attachment header for raw binary uploads (`attachment; filename="example.png"`)
  - `X-Filename`: Optional header for raw binary uploads (`example.png`)
- **Body**:
  - Binary file payload or multipart form data (`file` field). Requests must be binary; JSON payloads are not accepted.
- **Response (`201 Created`)**:
  ```json
  {
    "status": "success",
    "message": "File uploaded and compressed successfully",
    "file": {
      "id": "7fa84e72-d7b1-4bb2-b6be-4b95d0ef923b",
      "filename": "cover.png",
      "content_type": "image/png",
      "original_size": 2450000,
      "compressed_size": 1120000,
      "savings_percent": 54.28,
      "sha256": "5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8",
      "blurhash": "LEHV6nWB2yk8pyo0adR*.7kCMdnj",
      "width": 1920,
      "height": 1080,
      "url": "/v1/storage/7fa84e72-d7b1-4bb2-b6be-4b95d0ef923b",
      "webp_url": "/v1/storage/7fa84e72-d7b1-4bb2-b6be-4b95d0ef923b?format=webp",
      "created_at": "2026-08-20T12:00:00Z"
    }
  }
  ```

---

#### `GET /v1/storage/{id}`
Streams the stored file decompressed on-the-fly. Converts supported images to WebP on endpoint level when requested.

- **Path Parameters**:
  - `id` (UUID string, **required**): File identifier.
- **Query Parameters**:
  - `format` (string, optional): Set to `webp` to trigger on-the-fly WebP conversion.
  - `download` (boolean, optional): Set to `1` or `true` to serve with `Content-Disposition: attachment`.
- **Request Headers**:
  - `Accept`: `image/webp` (alternative to `?format=webp`)
  - `If-None-Match`: `"<etag>"` (enables HTTP 304 caching)
- **Response Headers**:
  - `Content-Type`: MIME type (`image/webp` if converted, otherwise original MIME)
  - `Content-Disposition`: `inline; filename="..."` (or `attachment` if `download=true`)
  - `ETag`: `"sha256_hash"` or `"webp-sha256_hash"`
  - `Cache-Control`: `public, max-age=31536000, immutable`
  - `X-Blurhash`: Blurhash string (images only)
  - `X-Image-Width`: Image width in pixels (images only)
  - `X-Image-Height`: Image height in pixels (images only)
- **Response (`200 OK`)**: Binary data stream.
- **Response (`304 Not Modified`)**: Returned when ETag matches `If-None-Match`.

---

#### `GET /v1/storage/{id}/info`
Retrieves metadata, compression metrics, and Blurhash for a stored file.

- **Path Parameters**:
  - `id` (UUID string, **required**): File identifier.
- **Response (`200 OK`)**:
  ```json
  {
    "status": "success",
    "file": {
      "id": "7fa84e72-d7b1-4bb2-b6be-4b95d0ef923b",
      "filename": "cover.png",
      "content_type": "image/png",
      "original_size": 2450000,
      "compressed_size": 1120000,
      "savings_percent": 54.28,
      "sha256": "5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8",
      "blurhash": "LEHV6nWB2yk8pyo0adR*.7kCMdnj",
      "width": 1920,
      "height": 1080,
      "url": "/v1/storage/7fa84e72-d7b1-4bb2-b6be-4b95d0ef923b",
      "webp_url": "/v1/storage/7fa84e72-d7b1-4bb2-b6be-4b95d0ef923b?format=webp",
      "created_at": "2026-08-20T12:00:00Z"
    }
  }
  ```

---

#### `DELETE /v1/storage/{id}`
Deletes the compressed file from disk and its metadata from PostgreSQL.

- **Authentication**: Required if `STORAGE_API_KEY` is configured.
- **Path Parameters**:
  - `id` (UUID string, **required**): File identifier.
- **Response (`200 OK`)**:
  ```json
  {
    "message": "File deleted successfully",
    "status": "success"
  }
  ```

---

#### `POST /v1/storage/image-metadata` (or `GET /v1/storage/image-metadata?url=...`)
Fetches an image from a URL, validates it against SSRF attacks, computes image dimensions, generates a Blurhash string, and produces a low-resolution base64 WebP `blurDataURL` for `next/image` standardization.

- **Aliases**: `POST /v1/media/image-metadata`, `GET /v1/media/image-metadata`
- **Request Body (`POST`)**:
  ```json
  {
    "url": "https://images.unsplash.com/photo-1543163521-1bf539c55dd2"
  }
  ```
- **Query Parameter (`GET`)**: `?url=https://...`
- **Response (`200 OK`)**:
  ```json
  {
    "status": "success",
    "src": "https://images.unsplash.com/photo-1543163521-1bf539c55dd2",
    "width": 1200,
    "height": 800,
    "aspectRatio": 1.5,
    "format": "jpeg",
    "size": 104230,
    "blurhash": "LEHV6nWB2yk8pyo0adR*.7kCMdnj",
    "blurDataURL": "data:image/webp;base64,UklGRmYAAABXRUJQVlA4...",
    "blurWidth": 16,
    "blurHeight": 11,
    "data": {
      "src": "https://images.unsplash.com/photo-1543163521-1bf539c55dd2",
      "width": 1200,
      "height": 800,
      "aspectRatio": 1.5,
      "format": "jpeg",
      "size": 104230,
      "blurhash": "LEHV6nWB2yk8pyo0adR*.7kCMdnj",
      "blurDataURL": "data:image/webp;base64,UklGRmYAAABXRUJQVlA4...",
      "blurWidth": 16,
      "blurHeight": 11
    }
  }
  ```

---

## Pastebin

Dedicated pastebin service featuring 7-letter alphanumeric slugs, optional expiration, and modern password protection powered by **Argon2id (RFC 9106)** key derivation and **XChaCha20-Poly1305** authenticated encryption with associated data (AEAD).

### `GET /v1/pastes`
Lists public paste snippets with optional filtering. Unlisted pastes are only included for their author (`?user_id=<own id>`) and for callers with `pastes:read` or `pastes:delete`.

- **Query Parameters**:
  - `search` (string): Search filter matching title or slug.
  - `syntax` (string): Filter by language (e.g. `javascript`, `go`, `markdown`).
  - `public` (boolean): Filter by public indexation.
  - `user_id` (uuid): Filter by creator user UUID.
  - `limit` (integer, default `50`): Max results (max `200`).
  - `offset` (integer, default `0`): Pagination offset.
- **Response (`200 OK`)**:
  ```json
  {
    "total": 1,
    "pastes": [
      {
        "id": "7b35f62e-3d84-4b53-a5c3-2d2745cfd39c",
        "slug": "K9xQm2v",
        "title": "Nginx Config",
        "syntax": "nginx",
        "is_public": true,
        "is_encrypted": false,
        "views": 18,
        "size": 1024,
        "created_at": "2026-10-13T12:00:00Z",
        "updated_at": "2026-10-13T12:00:00Z"
      }
    ]
  }
  ```

### `POST /v1/pastes`
Creates a new paste snippet. If `password` is provided, the plaintext is encrypted with Argon2id + XChaCha20-Poly1305 before persisting to PostgreSQL.

- **Request Body**:
  ```json
  {
    "title": "Secret Config",
    "content": "API_KEY=xyz123...",
    "syntax": "env",
    "password": "mySecurePassphrase!",
    "is_public": false,
    "ttl": "7d"
  }
  ```
- **Response (`201 Created`)**:
  ```json
  {
    "id": "7b35f62e-3d84-4b53-a5c3-2d2745cfd39c",
    "slug": "K9xQm2v",
    "title": "Secret Config",
    "content": "API_KEY=xyz123...",
    "syntax": "env",
    "is_public": false,
    "is_encrypted": true,
    "views": 0,
    "created_at": "2026-10-13T12:00:00Z",
    "updated_at": "2026-10-13T12:00:00Z"
  }
  ```

### `GET /v1/pastes/:slug`
Fetches paste metadata and content.
- If the paste is encrypted and no password is provided, returns metadata with `content: ""` and `is_encrypted: true`.
- Supply password via header `X-Paste-Password: <passphrase>` or query `?password=<passphrase>`.
- Returns `401 Unauthorized` if an incorrect password is provided.
- Returns `410 Gone` if the paste has expired. Expired pastes are deleted after a week and then return `404`.
- Burn-after-read pastes are deleted once their content is returned. `HEAD` requests, locked views and wrong passwords leave them in place, and `?hold_burn=true` returns them without `content` so a page can ask first.

### `GET /v1/pastes/:slug/raw`
Returns raw plaintext with `Content-Type: text/plain; charset=utf-8` and `X-Content-Type-Options: nosniff`.
- For encrypted pastes, header `X-Paste-Password` or query `?password=` is required.

### `DELETE /v1/pastes/:slug`
Deletes a paste by slug. Requires `PasetoAuth` or `ApiTokenAuth` / `ApiTokenHeader` with `pastes:delete` scope.

---

## Notes

Private Markdown notes for realm-notes. Every route needs a signed-in user (PASETO session or OIDC access token) and only reaches that user's own notes; anybody else's answer `404`, like ones that do not exist. No admin permission opens them.

| Endpoint | Description |
|---|---|
| `GET /v1/notes?q=&tag=&trash=&limit=&offset=` | List notes, pinned ones first, with the start of their text |
| `POST /v1/notes` | Create a note (`title`, `content`, `tags`, `is_pinned`, all optional) |
| `GET /v1/notes/tags` | Tags with how many notes carry them |
| `GET /v1/notes/{id}` | Read a note |
| `PATCH /v1/notes/{id}` | Change a note |
| `DELETE /v1/notes/{id}` | Move it to the trash; with `?permanent=true`, delete a trashed note for good |
| `POST /v1/notes/{id}/restore` | Take it out of the trash |
| `POST /v1/notes/images` | Upload an image (`file` form field) |
| `GET /v1/notes/images/{id}` | Open one of your own images |

- **Versions:** changing the title, content or tags needs the `version` the change is based on. If the note has changed since, the answer is `409` with the code `note_conflict`.
- **Limits:** 5000 notes and 50 MB of text per account, 200,000 characters per note, 200 per title, 10 tags of 40 characters. Images are PNG, JPEG, GIF or WebP, up to 4 MB and 4096x4096 pixels each and 2000 files or 500 MB per account. Searches (`q`) are limited to 120 a minute. `507` means an account limit is reached.
- **Cleanup:** a job empties the trash after 30 days, and removes images a week after no note of their owner contains their id any more.
- **Images** are private files: `/v1/storage`, the file list and presigned links leave them out.

---

## Single Sign-On (OpenID Connect Provider)

Enabled when `OIDC_ISSUER` is set (with `OIDC_SECRET`, `PORTAL_URL` and `PORTAL_CLIENT_ID`). realm-api is the provider; realm-portal renders the sign-in screens; every Realm app is a client registered with `cmd/token oidc-client-create`.

- **Flow:** authorization code only, `code_challenge_method=S256` required. Pass `acr_values=mfa` (or register the client with `-require-mfa`) to demand a second factor.
- **Tokens:** ID tokens are JWTs signed with Ed25519 (`EdDSA`). Access tokens are opaque and checked against the database, so revocation is immediate. Refresh tokens rotate on every use; reusing one revokes the whole chain.
- **Sessions:** a sign-in opens an SSO session at realm-api, so other apps sign in without asking again. `end_session` ends this browser's session and every token issued in it. Changing the password or 2FA ends all of the user's other sessions, and deactivation or an email change by an administrator ends all of them.
- **Safety:** each sign-in request is bound to the browser that started it, Google/GitHub logins still require the account's second factor, and the login API only accepts the portal's own client credentials.

| Endpoint | Description |
|---|---|
| `GET /.well-known/openid-configuration` | Discovery document |
| `GET /oauth2/authorize` | Start a sign-in |
| `POST /oauth2/token` | Exchange a code or refresh token (client Basic auth) |
| `GET /oauth2/userinfo` | Claims for the access token's scopes |
| `POST /oauth2/introspect` | Token introspection (RFC 7662) |
| `POST /oauth2/revoke` | Token revocation (RFC 7009) |
| `GET /oauth2/end_session` | Sign out (RP-initiated logout) |
| `GET /oauth2/keys` | JWKS for verifying ID tokens |
| `GET /oidc/login`, `GET /oidc/login/complete` | Browser steps that bind and finish a sign-in |
| `GET /v1/oidc/auth-requests/{id}` | Sign-in request details for the portal (portal client only) |
| `POST /v1/oidc/login/password` | Password step (portal client only) |
| `POST /v1/oidc/login/2fa` | Second-factor step after any first factor (portal client only) |

Manage clients and keys from the server (`/app/token` in the Docker image):

```bash
token oidc-client-create -id realm-hq -name "Realm HQ" -redirect https://hq.irvanma.eu.org/auth/callback \
  -post-logout-redirect https://hq.irvanma.eu.org/auth/signed-out -first-party
token oidc-client-list
token oidc-client-rotate-secret -id realm-hq
token oidc-client-disable -id realm-hq
token oidc-rotate-key
```

The API accepts access tokens only of clients created with `-first-party`, because they act as the user everywhere. Other clients can read `/oauth2/userinfo` and nothing else.

---

## Permissions (CASL)

Permissions are [CASL](https://casl.js.org) raw rules (`action`, `subject`, `fields`, `conditions`, `inverted`). They are compiled per user and app in this order, later entries winning: realm-wide roles, app roles, scoped role grants, per-user allow overrides, per-user deny overrides, then fixed guardrails (nobody changes their own access; only superadmins grant superadmin). Supported condition operators are `$eq $ne $in $nin $all $gt $gte $lt $lte $exists $size $elemMatch`, and `${user.id}` is replaced with the user's id.

REST and gRPC admin checks use these rules. Legacy scopes map to API subjects: `posts:write` is `write` on `api:posts`, `posts:*` is `manage` on `api:posts`, and `*` is `manage` on `all`. The legacy `admin_users` list is mirrored into `legacy:*` roles, so existing admins keep their access. API tokens keep their scopes.

The admin API needs an OIDC access token and checks each call against the caller's own rules for the portal client (`portal:Role`, `portal:User`, `portal:RoleAssignment`, `portal:UserOverride`, `portal:AuditLog`). Every change is written to the audit log.

| Endpoint | Description |
|---|---|
| `GET /v1/authz/ability?client_id=` | The caller's compiled rules for an app (UI gating) |
| `POST /v1/authz/simulate` | Whether a user may do something, with the deciding rule |
| `GET`/`POST /v1/authz/roles`, `PUT`/`DELETE /v1/authz/roles/{id}` | Manage roles (system roles are read-only) |
| `GET /v1/authz/users`, `GET /v1/authz/users/{id}` | Find users; view their roles and overrides |
| `POST /v1/authz/assignments`, `DELETE /v1/authz/assignments/{id}` | Grant (optionally scoped and expiring) or revoke a role |
| `POST /v1/authz/overrides`, `DELETE /v1/authz/overrides/{id}` | Allow or deny one rule for one user |
| `GET /v1/authz/audit` | Recent permission changes |

---

## Live OpenAPI 3.2.0 Specification & Documentation

The OpenAPI 3.2.0 specification is embedded and served directly by the API server:

| Format / View | Endpoint | Content-Type | Description |
|---|---|---|---|
| **Interactive Docs** | `GET /docs` | `text/html` | Modern interactive API documentation powered by Scalar |
| **OpenAPI YAML** | `GET /openapi.yaml` | `application/yaml` | Complete OpenAPI 3.2.0 specification in YAML format |
| **OpenAPI JSON** | `GET /openapi.json` | `application/json` | Complete OpenAPI 3.2.0 specification in JSON format |

The raw specification file is also tracked in the repository at [`openapi.yaml`](./openapi.yaml).


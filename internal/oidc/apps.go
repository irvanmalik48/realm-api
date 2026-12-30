package oidc

import (
	"context"
	"crypto/subtle"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/irvanmalik48/realm-api/internal/database"
)

// appsRefresh is how long a disabled client or replaced secret may stay accepted here.
const appsRefresh = time.Minute

// refusalInterval is how often refused credentials are logged for each client.
const refusalInterval = time.Minute

// Apps recognises realm's own first-party clients by their credentials. It keeps the
// registered clients in memory, so requests with made-up credentials cost no database query.
type Apps struct {
	loadedAt time.Time
	db       *database.DB
	clients  map[string]appClient
	reported map[string]time.Time
	mu       sync.Mutex
}

type appClient struct {
	hash       string
	firstParty bool
	disabled   bool
}

// NewApps returns an Apps that reads the registered clients on first use.
func NewApps(db *database.DB) *Apps {
	return &Apps{db: db, reported: make(map[string]time.Time)}
}

// VerifyApp reports whether secret belongs to the enabled first-party client id.
func (a *Apps) VerifyApp(ctx context.Context, id, secret string) bool {
	clients := a.snapshot(ctx)
	if clients == nil {
		return false // the failed load has been logged
	}
	client, known := clients[id]
	matches := client.hash != "" && subtle.ConstantTimeCompare([]byte(HashClientSecret(secret)), []byte(client.hash)) == 1
	switch {
	case !known:
		a.refused("", "unknown client or malformed header", time.Now())
	case client.disabled:
		a.refused(id, "disabled", time.Now())
	case !client.firstParty:
		a.refused(id, "not first-party", time.Now())
	case !matches:
		a.refused(id, "wrong secret", time.Now())
	default:
		return true
	}
	return false
}

// refused logs a refusal. id must be a registered client or empty: all other callers share
// one entry, so they can neither flood the log nor write to it.
func (a *Apps) refused(id, reason string, now time.Time) {
	a.mu.Lock()
	last, seen := a.reported[id]
	due := !seen || now.Sub(last) >= refusalInterval
	if due {
		a.reported[id] = now
	}
	a.mu.Unlock()
	if due {
		slog.Warn("oidc: refused app credentials", "client_id", id, "reason", reason)
	}
}

func (a *Apps) snapshot(ctx context.Context) map[string]appClient {
	a.mu.Lock()
	defer a.mu.Unlock()
	if time.Since(a.loadedAt) < appsRefresh {
		return a.clients
	}
	// A failed load is also remembered for a while instead of being retried by every request
	a.loadedAt = time.Now()
	clients, err := a.load(ctx)
	if err != nil {
		slog.Warn("oidc: could not read clients", "error", err)
		a.clients = nil
		return nil
	}
	a.clients = clients
	return clients
}

func (a *Apps) load(ctx context.Context) (map[string]appClient, error) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer cancel()
	rows, err := a.db.Pool.Query(ctx, `SELECT id, secret_hash, first_party, disabled_at IS NOT NULL FROM oidc_clients`)
	if err != nil {
		return nil, fmt.Errorf("failed to query clients: %w", err)
	}
	defer rows.Close()
	clients := make(map[string]appClient)
	for rows.Next() {
		var id string
		var client appClient
		if err := rows.Scan(&id, &client.hash, &client.firstParty, &client.disabled); err != nil {
			return nil, fmt.Errorf("failed to scan client: %w", err)
		}
		clients[id] = client
	}
	return clients, rows.Err()
}

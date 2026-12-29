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

// Apps recognises realm's own first-party clients by their credentials. It keeps their
// secret hashes in memory, so requests with made-up credentials cost no database query.
type Apps struct {
	loadedAt time.Time
	db       *database.DB
	hashes   map[string]string
	mu       sync.Mutex
}

// NewApps returns an Apps that reads the registered clients on first use.
func NewApps(db *database.DB) *Apps {
	return &Apps{db: db}
}

// VerifyApp reports whether secret belongs to the enabled first-party client id.
func (a *Apps) VerifyApp(ctx context.Context, id, secret string) bool {
	hash, ok := a.snapshot(ctx)[id]
	return ok && hash != "" && subtle.ConstantTimeCompare([]byte(HashClientSecret(secret)), []byte(hash)) == 1
}

func (a *Apps) snapshot(ctx context.Context) map[string]string {
	a.mu.Lock()
	defer a.mu.Unlock()
	if time.Since(a.loadedAt) < appsRefresh {
		return a.hashes
	}
	// A failed load is also remembered for a while instead of being retried by every request
	a.loadedAt = time.Now()
	hashes, err := a.load(ctx)
	if err != nil {
		slog.Warn("oidc: could not read first-party clients", "error", err)
		a.hashes = nil
		return nil
	}
	a.hashes = hashes
	return hashes
}

func (a *Apps) load(ctx context.Context) (map[string]string, error) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer cancel()
	rows, err := a.db.Pool.Query(ctx, `SELECT id, secret_hash FROM oidc_clients WHERE first_party AND disabled_at IS NULL`)
	if err != nil {
		return nil, fmt.Errorf("failed to query clients: %w", err)
	}
	defer rows.Close()
	hashes := make(map[string]string)
	for rows.Next() {
		var id, hash string
		if err := rows.Scan(&id, &hash); err != nil {
			return nil, fmt.Errorf("failed to scan client: %w", err)
		}
		hashes[id] = hash
	}
	return hashes, rows.Err()
}

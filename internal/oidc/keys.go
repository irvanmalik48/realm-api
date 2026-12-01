package oidc

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/irvanmalik48/realm-api/internal/database"
	"github.com/jackc/pgx/v5"
	"github.com/zitadel/oidc/v3/pkg/op"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
)

const (
	keyCacheTTL = time.Minute
	// KeyRetirementGrace keeps a rotated-out key in the JWKS long enough for every ID token
	// it signed to expire and for clients to refresh their cached key set.
	KeyRetirementGrace = 24 * time.Hour
)

// ErrInvalidSecret reports an OIDC_SECRET that is not 32 bytes of hex.
var ErrInvalidSecret = errors.New("OIDC_SECRET must be 64 hex characters")

// secrets holds the keys derived from OIDC_SECRET, one per purpose.
type secrets struct {
	seal  [32]byte // seals signing keys at rest
	token [32]byte // encrypts opaque access tokens
	hmac  [32]byte // signs browser binding cookies and hashes one-time values
}

func deriveSecrets(secretHex string) (*secrets, error) {
	raw, err := hex.DecodeString(secretHex)
	if err != nil || len(raw) != 32 {
		return nil, ErrInvalidSecret
	}
	s := &secrets{}
	for info, dst := range map[string]*[32]byte{
		"realm-oidc/seal":  &s.seal,
		"realm-oidc/token": &s.token,
		"realm-oidc/hmac":  &s.hmac,
	} {
		if _, err := io.ReadFull(hkdf.New(sha256.New, raw, nil, []byte(info)), dst[:]); err != nil {
			return nil, err
		}
	}
	return s, nil
}

type signingKey struct {
	id  string
	key ed25519.PrivateKey
}

func (k *signingKey) SignatureAlgorithm() jose.SignatureAlgorithm { return jose.EdDSA }
func (k *signingKey) Key() any                                    { return k.key }
func (k *signingKey) ID() string                                  { return k.id }

type publicKey struct {
	id  string
	key ed25519.PublicKey
}

func (k *publicKey) ID() string                         { return k.id }
func (k *publicKey) Algorithm() jose.SignatureAlgorithm { return jose.EdDSA }
func (k *publicKey) Use() string                        { return "sig" }
func (k *publicKey) Key() any                           { return k.key }

// keyStore keeps Ed25519 ID token signing keys in Postgres, sealed with
// XChaCha20-Poly1305 under a key derived from OIDC_SECRET.
type keyStore struct {
	cachedAt time.Time
	db       *database.DB
	active   *signingKey
	seal     [32]byte
	mu       sync.Mutex
}

func newKeyStore(db *database.DB, s *secrets) *keyStore {
	return &keyStore{db: db, seal: s.seal}
}

func (ks *keyStore) sealKey(kid string, priv ed25519.PrivateKey) ([]byte, error) {
	aead, err := chacha20poly1305.NewX(ks.seal[:])
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return aead.Seal(nonce, nonce, priv.Seed(), []byte(kid)), nil
}

func (ks *keyStore) openKey(kid string, sealed []byte) (ed25519.PrivateKey, error) {
	aead, err := chacha20poly1305.NewX(ks.seal[:])
	if err != nil {
		return nil, err
	}
	if len(sealed) < aead.NonceSize() {
		return nil, errors.New("sealed signing key is truncated")
	}
	seed, err := aead.Open(nil, sealed[:aead.NonceSize()], sealed[aead.NonceSize():], []byte(kid))
	if err != nil {
		return nil, fmt.Errorf("signing key %s cannot be unsealed; was OIDC_SECRET changed? %w", kid, err)
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

// Rotate creates a new signing key and schedules the previous ones for retirement.
func (ks *keyStore) Rotate(ctx context.Context) (string, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", err
	}
	kidBytes := make([]byte, 16)
	if _, err := rand.Read(kidBytes); err != nil {
		return "", err
	}
	kid := hex.EncodeToString(kidBytes)
	sealed, err := ks.sealKey(kid, priv)
	if err != nil {
		return "", err
	}

	tx, err := ks.db.Pool.Begin(ctx)
	if err != nil {
		return "", err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx,
		`UPDATE oidc_signing_keys SET retired_at = NOW() + make_interval(secs => $1) WHERE retired_at IS NULL`,
		KeyRetirementGrace.Seconds()); err != nil {
		return "", err
	}
	if _, err := tx.Exec(ctx,
		`INSERT INTO oidc_signing_keys (id, algorithm, public_key, private_key_sealed) VALUES ($1, $2, $3, $4)`,
		kid, string(jose.EdDSA), []byte(pub), sealed); err != nil {
		return "", err
	}
	if err := tx.Commit(ctx); err != nil {
		return "", err
	}

	ks.mu.Lock()
	ks.active = nil
	ks.mu.Unlock()
	return kid, nil
}

// EnsureActive creates the first signing key when none is active.
func (ks *keyStore) EnsureActive(ctx context.Context) error {
	if _, err := ks.SigningKey(ctx); err == nil {
		return nil
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	_, err := ks.Rotate(ctx)
	return err
}

// SigningKey returns the newest active key, cached for a minute.
func (ks *keyStore) SigningKey(ctx context.Context) (op.SigningKey, error) {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	if ks.active != nil && time.Since(ks.cachedAt) < keyCacheTTL {
		return ks.active, nil
	}
	var kid string
	var sealed []byte
	err := ks.db.Pool.QueryRow(ctx,
		`SELECT id, private_key_sealed FROM oidc_signing_keys WHERE retired_at IS NULL ORDER BY created_at DESC LIMIT 1`,
	).Scan(&kid, &sealed)
	if err != nil {
		return nil, err
	}
	priv, err := ks.openKey(kid, sealed)
	if err != nil {
		return nil, err
	}
	ks.active = &signingKey{id: kid, key: priv}
	ks.cachedAt = time.Now()
	return ks.active, nil
}

// KeySet returns every key that may still verify a live ID token.
func (ks *keyStore) KeySet(ctx context.Context) ([]op.Key, error) {
	rows, err := ks.db.Pool.Query(ctx,
		`SELECT id, public_key FROM oidc_signing_keys WHERE retired_at IS NULL OR retired_at > NOW() ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var keys []op.Key
	for rows.Next() {
		var kid string
		var pub []byte
		if err := rows.Scan(&kid, &pub); err != nil {
			return nil, err
		}
		if len(pub) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("signing key %s has a malformed public key", kid)
		}
		keys = append(keys, &publicKey{id: kid, key: ed25519.PublicKey(pub)})
	}
	return keys, rows.Err()
}

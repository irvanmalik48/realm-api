package config

import (
	"encoding/hex"
	"fmt"
	"log"
	"os"
	"strconv"
	"strings"

	"github.com/joho/godotenv"
)

type Config struct {
	// TrustedProxies is a CIDR list; empty means loopback and private networks
	TrustedProxies string

	GitHubClientID         string
	GitHubClientSecret     string
	Environment            string
	AllowedOrigins         string
	LastFMAPIKey           string
	LastFMAPISecret        string
	SMTPPass               string
	DatabaseURL            string
	SMTPUser               string
	StorageBackend         string
	StorageDir             string
	SMTPHost               string
	S3Endpoint             string
	S3Region               string
	S3Bucket               string
	S3AccessKeyID          string
	GRPCPort               string
	ContactReceiverEmail   string
	S3PublicDomain         string
	PASETOSymmetricKey     string
	FrontendURL            string
	GoogleClientID         string
	GoogleClientSecret     string
	GoogleRedirectURL      string
	Port                   string
	S3SecretAccessKey      string
	GitHubRedirectURL      string
	DiscordWebhookURL      string
	TelegramBotToken       string
	TelegramChatID         string
	OIDCIssuer             string
	OIDCSecret             string
	PortalURL              string
	PortalClientID         string
	SuperadminEmails       []string
	MaxUploadSizeMB        int
	SMTPPort               int
	CacheRevalidateSeconds int
	S3UsePathStyle         bool

	// Paste limits for addresses without a verified visitor; 0 keeps the built-in number
	PasteSharedPerMinute int
	PasteSharedPerHour   int
	PasteSharedMBPerHour int
}

func Load() *Config {
	// Attempt to load .env file if present, ignoring error if not found
	_ = godotenv.Load()

	port := getEnv("PORT", "8080")
	grpcPort := getEnv("GRPC_PORT", "50051")
	env := getEnv("ENVIRONMENT", "development")
	allowedOrigins := getEnv("ALLOWED_ORIGINS", "https://irvanma.eu.org")
	lastfmKey := getEnv("LASTFM_API_KEY", "")
	lastfmSecret := getEnv("LASTFM_API_SECRET", "")

	cacheRevalidateStr := getEnv("CACHE_REVALIDATE_SECONDS", "900")
	cacheRevalidate, err := strconv.Atoi(cacheRevalidateStr)
	if err != nil || cacheRevalidate <= 0 {
		cacheRevalidate = 900
	}

	databaseURL := getEnv("DATABASE_URL", "")
	if databaseURL == "" {
		dbHost := getEnv("DB_HOST", "localhost")
		dbPort := getEnv("DB_PORT", "5432")
		dbUser := getEnv("DB_USER", "postgres")
		dbPass := getEnv("DB_PASSWORD", "postgres")
		dbName := getEnv("DB_NAME", "realm")
		dbSSL := getEnv("DB_SSLMODE", "disable")
		databaseURL = fmt.Sprintf("postgres://%s:%s@%s:%s/%s?sslmode=%s", dbUser, dbPass, dbHost, dbPort, dbName, dbSSL)
	}

	storageDir := getEnv("STORAGE_DIR", "./data/storage")
	maxUploadMBStr := getEnv("MAX_UPLOAD_SIZE_MB", "50")
	maxUploadMB, err := strconv.Atoi(maxUploadMBStr)
	if err != nil || maxUploadMB <= 0 {
		maxUploadMB = 50
	}

	smtpPortStr := getEnv("SMTP_PORT", "587")
	smtpPort, err := strconv.Atoi(smtpPortStr)
	if err != nil {
		smtpPort = 587
	}

	const DefaultDevPASETOKey = "707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f"

	pasetoKey := getEnv("PASETO_SYMMETRIC_KEY", "")
	if env == "production" {
		if pasetoKey == "" || pasetoKey == DefaultDevPASETOKey {
			panic("FATAL: PASETO_SYMMETRIC_KEY must be explicitly set to a secure 32-byte hex secret in production environment")
		}
		// Reject anything but 64 hex chars; the dev fallbacks (raw bytes or SHA-256 of a passphrase)
		// silently accept weak, low-entropy secrets.
		if decoded, err := hex.DecodeString(pasetoKey); err != nil || len(decoded) != 32 {
			panic("FATAL: PASETO_SYMMETRIC_KEY must be exactly 64 hex characters (32 random bytes) in production environment")
		}
	} else if pasetoKey == "" {
		pasetoKey = DefaultDevPASETOKey
	}

	oidcSecret := getEnv("OIDC_SECRET", "")
	if env == "production" && getEnv("OIDC_ISSUER", "") != "" {
		if decoded, err := hex.DecodeString(oidcSecret); err != nil || len(decoded) != 32 {
			panic("FATAL: OIDC_SECRET must be exactly 64 hex characters (32 random bytes) when OIDC_ISSUER is set in production")
		}
	}

	var superadminEmails []string
	if rawEmails := getEnv("SUPERADMIN_EMAILS", ""); rawEmails != "" {
		for _, e := range strings.Split(rawEmails, ",") {
			if trimmed := strings.ToLower(strings.TrimSpace(e)); trimmed != "" {
				superadminEmails = append(superadminEmails, trimmed)
			}
		}
	}

	storageBackend := getEnv("STORAGE_BACKEND", "local")
	s3UsePathStyleVal := getEnv("S3_USE_PATH_STYLE", "")
	var s3UsePathStyle bool
	if s3UsePathStyleVal != "" {
		s3UsePathStyle = s3UsePathStyleVal == "true"
	} else {
		// Custom S3 endpoints (SeaweedFS, MinIO, LocalStack, Garage) require path-style by default
		s3UsePathStyle = getEnv("S3_ENDPOINT", "") != ""
	}

	return &Config{
		Port:                   port,
		GRPCPort:               grpcPort,
		Environment:            env,
		AllowedOrigins:         allowedOrigins,
		LastFMAPIKey:           lastfmKey,
		LastFMAPISecret:        lastfmSecret,
		CacheRevalidateSeconds: cacheRevalidate,

		DatabaseURL: databaseURL,

		SuperadminEmails:  superadminEmails,
		StorageBackend:    storageBackend,
		StorageDir:        storageDir,
		MaxUploadSizeMB:   maxUploadMB,
		S3Endpoint:        getEnv("S3_ENDPOINT", ""),
		S3Region:          getEnv("S3_REGION", "auto"),
		S3Bucket:          getEnv("S3_BUCKET", ""),
		S3AccessKeyID:     getEnv("S3_ACCESS_KEY_ID", ""),
		S3SecretAccessKey: getEnv("S3_SECRET_ACCESS_KEY", ""),
		S3UsePathStyle:    s3UsePathStyle,
		S3PublicDomain:    getEnv("S3_PUBLIC_DOMAIN", ""),

		PASETOSymmetricKey: pasetoKey,

		OIDCIssuer:     strings.TrimRight(getEnv("OIDC_ISSUER", ""), "/"),
		OIDCSecret:     oidcSecret,
		PortalURL:      strings.TrimRight(getEnv("PORTAL_URL", "http://localhost:3002"), "/"),
		PortalClientID: getEnv("PORTAL_CLIENT_ID", "realm-portal"),
		FrontendURL:    getEnv("FRONTEND_URL", "http://localhost:3000"),

		GoogleClientID:     getEnv("GOOGLE_CLIENT_ID", ""),
		GoogleClientSecret: getEnv("GOOGLE_CLIENT_SECRET", ""),
		GoogleRedirectURL:  getEnv("GOOGLE_REDIRECT_URL", "http://localhost:8080/v1/auth/google/callback"),

		GitHubClientID:     getEnv("GITHUB_CLIENT_ID", ""),
		GitHubClientSecret: getEnv("GITHUB_CLIENT_SECRET", ""),
		GitHubRedirectURL:  getEnv("GITHUB_REDIRECT_URL", "http://localhost:8080/v1/auth/github/callback"),

		DiscordWebhookURL:    getEnv("DISCORD_WEBHOOK_URL", ""),
		TelegramBotToken:     getEnv("TELEGRAM_BOT_TOKEN", ""),
		TelegramChatID:       getEnv("TELEGRAM_CHAT_ID", ""),
		ContactReceiverEmail: getEnv("CONTACT_RECEIVER_EMAIL", ""),
		SMTPHost:             getEnv("SMTP_HOST", ""),
		SMTPPort:             smtpPort,
		SMTPUser:             getEnv("SMTP_USER", ""),
		SMTPPass:             getEnv("SMTP_PASS", ""),

		TrustedProxies: getEnv("TRUSTED_PROXIES", ""),

		PasteSharedPerMinute: getPositiveInt("PASTE_SHARED_PER_MINUTE", 100_000),
		PasteSharedPerHour:   getPositiveInt("PASTE_SHARED_PER_HOUR", 1_000_000),
		PasteSharedMBPerHour: getPositiveInt("PASTE_SHARED_MB_PER_HOUR", 2_000),
	}
}

// getPositiveInt returns 0, which means "use the default", for anything out of range.
func getPositiveInt(key string, limit int) int {
	raw := getEnv(key, "")
	if raw == "" {
		return 0
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 1 || n > limit {
		log.Printf("[Config] %s must be a number from 1 to %d; using the default", key, limit)
		return 0
	}
	return n
}

func getEnv(key, fallback string) string {
	if val, ok := os.LookupEnv(key); ok && val != "" {
		return val
	}
	return fallback
}

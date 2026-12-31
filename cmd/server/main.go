package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/irvanmalik48/realm-api/internal/auth"
	"github.com/irvanmalik48/realm-api/internal/clientip"
	"github.com/irvanmalik48/realm-api/internal/config"
	"github.com/irvanmalik48/realm-api/internal/database"
	internalGRPC "github.com/irvanmalik48/realm-api/internal/grpc"
	"github.com/irvanmalik48/realm-api/internal/handler"
	"github.com/irvanmalik48/realm-api/internal/oidc"
	"github.com/irvanmalik48/realm-api/internal/queue"
	"github.com/irvanmalik48/realm-api/internal/ratelimit"
	"github.com/irvanmalik48/realm-api/internal/repository"
	"github.com/irvanmalik48/realm-api/internal/router"
	"github.com/irvanmalik48/realm-api/internal/security"
	"github.com/irvanmalik48/realm-api/internal/service"
	"github.com/irvanmalik48/realm-api/internal/storage"
	"github.com/irvanmalik48/realm-api/internal/telemetry"
)

func main() {
	if err := run(); err != nil {
		slog.Error("Fatal server error", "error", err)
		os.Exit(1)
	}
}

func run() error {
	cfg := config.Load()

	// Initialize structured logging with OpenTelemetry trace correlation
	logger := telemetry.InitLogger(cfg.Environment)
	logger.Info("Realm API bootstrapping", "env", cfg.Environment)

	// Initialize OpenTelemetry tracing and metrics
	ctx := context.Background()
	otelShutdown, err := telemetry.InitTracer(ctx, "realm-api", cfg.Environment)
	if err != nil {
		slog.Warn("Failed to initialize OpenTelemetry subsystem", "error", err)
	} else if otelShutdown != nil {
		defer func() {
			shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = otelShutdown(shutdownCtx)
		}()
	}

	// Initialize Pyroscope continuous profiling (if configured)
	profiler, err := telemetry.InitProfiler("realm-api", cfg.Environment)
	if err != nil {
		slog.Warn("Failed to initialize Pyroscope continuous profiler", "error", err)
	} else if profiler != nil {
		defer profiler.Stop() // #nosec G104
		slog.Info("Pyroscope continuous profiler active")
	}

	// Initialize Database connection if configured
	var db *database.DB
	if cfg.DatabaseURL != "" {
		dbCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()

		var err error
		db, err = database.Connect(dbCtx, cfg.DatabaseURL)
		if err != nil {
			slog.Warn("Failed to connect to database", "error", err)
		} else {
			defer db.Close()
			// Re-initialize logger with asynchronous DB log sink
			telemetry.InitLogger(cfg.Environment, db)

			// Bootstrap Superadmins from env configuration
			if len(cfg.SuperadminEmails) > 0 {
				if err := db.BootstrapSuperadmins(context.Background(), cfg.SuperadminEmails); err != nil {
					slog.Warn("Failed to bootstrap superadmins", "error", err)
				} else {
					slog.Info("Superadmin accounts bootstrapped", "count", len(cfg.SuperadminEmails))
				}
			}

			if err := db.SyncLegacyAdminRoles(context.Background()); err != nil {
				slog.Warn("Failed to sync legacy admin roles", "error", err)
			}
		}
	}

	// Initialize shared storage and rate limiting / auth cache
	var storageEngine storage.Engine
	var storageErr error
	if cfg.StorageBackend == "s3" {
		storageEngine, storageErr = storage.NewS3Engine(cfg)
		if storageErr != nil {
			return fmt.Errorf("failed to initialize S3 storage engine: %w", storageErr)
		}
		slog.Info("Using S3 storage engine", "bucket", cfg.S3Bucket, "endpoint", cfg.S3Endpoint)
	} else {
		storageEngine, storageErr = storage.NewZstdEngine(cfg.StorageDir)
		if storageErr != nil {
			return fmt.Errorf("failed to initialize local storage engine: %w", storageErr)
		}
		slog.Info("Using local Zstd storage engine", "dir", cfg.StorageDir)
	}
	tokenCache := auth.NewTokenCache(5 * time.Minute)
	tokenLimiter := auth.NewTokenRateLimiter()

	// One limiter and one record of sign-in attempts for REST, gRPC and single sign-on
	proxies := clientip.PrivateNetworks
	if cfg.TrustedProxies != "" {
		if proxies, err = clientip.ParseNetworks(cfg.TrustedProxies); err != nil {
			return fmt.Errorf("invalid TRUSTED_PROXIES: %w", err)
		}
	}
	var apps clientip.Apps
	if db != nil && db.Pool != nil {
		apps = oidc.NewApps(db)
	}
	clients := clientip.NewResolver(proxies, apps)
	limiter := ratelimit.New()
	limiter.SetShared(ratelimit.PasteCreate, cfg.PasteSharedPerMinute)
	limiter.SetShared(ratelimit.PasteTotal, cfg.PasteSharedPerHour)
	limiter.SetShared(ratelimit.PasteBytes, cfg.PasteSharedMBPerHour<<20)
	loginGuard := service.NewLoginGuard(limiter)

	// One PASETO service (and session cache) shared by REST and gRPC, so a logout on one
	// transport is immediately honoured by the other
	pasetoSvc, err := auth.NewPasetoService(cfg.PASETOSymmetricKey)
	if err != nil {
		return fmt.Errorf("failed to initialize PASETO service: %w", err)
	}
	if db != nil && db.Pool != nil {
		pasetoSvc.SetSessionStore(repository.NewUserRepository(db))
	}

	// Apply Linux Landlock filesystem containment sandbox (local storage only)
	if cfg.StorageBackend != "s3" {
		_ = security.ApplyLandlockSandbox(cfg.StorageDir)
	}

	// Initialize Background Job Queue (River with PostgreSQL)
	var jobQueue queue.Queue
	if db != nil && db.Pool != nil {
		storageRepo := repository.NewStorageRepository(db)
		initialStorageSvc := service.NewStorageService(cfg, storageRepo, storageEngine)

		qCtx, qCancel := context.WithTimeout(context.Background(), 20*time.Second)
		var qErr error
		jobQueue, qErr = queue.New(qCtx, db.Pool, initialStorageSvc,
			service.NewPasteService(repository.NewPasteRepository(db)),
			service.NewNoteService(repository.NewNoteRepository(db), initialStorageSvc))
		qCancel()
		if qErr != nil {
			slog.Warn("Failed to initialize background job queue", "error", qErr)
		} else {
			if err := jobQueue.Start(context.Background()); err != nil {
				slog.Warn("Failed to start background job queue", "error", err)
			} else {
				slog.Info("River background job queue is active")
			}
		}
	}

	// OpenID Connect provider for single sign-on across realm apps (enabled by OIDC_ISSUER)
	var oidcServer *oidc.Server
	if cfg.OIDCIssuer != "" {
		if db == nil || db.Pool == nil {
			return errors.New("OIDC_ISSUER is set but no database is available")
		}
		userRepo := repository.NewUserRepository(db)
		var providers []string
		if cfg.GoogleClientID != "" && cfg.GoogleClientSecret != "" {
			providers = append(providers, "google")
		}
		if cfg.GitHubClientID != "" && cfg.GitHubClientSecret != "" {
			providers = append(providers, "github")
		}
		oidcCtx, oidcCancel := context.WithTimeout(context.Background(), 15*time.Second)
		oidcServer, err = oidc.New(oidcCtx, &oidc.Options{
			Issuer:            cfg.OIDCIssuer,
			Secret:            cfg.OIDCSecret,
			PortalURL:         cfg.PortalURL,
			PortalClientID:    cfg.PortalClientID,
			UpstreamProviders: providers,
			Limiter:           limiter,
		}, db, userRepo, service.NewAuthService(userRepo, pasetoSvc, loginGuard))
		oidcCancel()
		if err != nil {
			return fmt.Errorf("failed to initialize OIDC provider: %w", err)
		}
		// From here on every PASETO-protected route also accepts OIDC access tokens
		pasetoSvc = oidcServer.WrapPaseto(pasetoSvc, userRepo)
		slog.Info("OIDC provider active", "issuer", cfg.OIDCIssuer)
	}

	// 1. Initialize & Start gRPC Server with SO_REUSEPORT
	grpcServer := internalGRPC.NewServer(cfg, db, &internalGRPC.ServerDeps{
		TokenCache:    tokenCache,
		TokenLimiter:  tokenLimiter,
		StorageEngine: storageEngine,
		Queue:         jobQueue,
		Paseto:        pasetoSvc,
		OIDC:          oidcServer,
		Limiter:       limiter,
		Clients:       clients,
		LoginGuard:    loginGuard,
	})
	grpcAddr := ":" + cfg.GRPCPort

	listenConfig := &net.ListenConfig{
		Control: reusePortControl,
	}

	grpcListener, err := listenConfig.Listen(ctx, "tcp", grpcAddr)
	if err != nil {
		return fmt.Errorf("failed to listen on gRPC port %s: %w", cfg.GRPCPort, err)
	}

	go func() {
		slog.Info("Realm gRPC Server active", "addr", grpcAddr, "env", cfg.Environment)
		if err := grpcServer.Serve(grpcListener); err != nil {
			slog.Warn("gRPC server exited", "error", err)
		}
	}()

	// 2. Initialize & Start HTTP Gateway / API
	app := router.New(cfg, db, &router.ServerDeps{
		TokenCache:    tokenCache,
		TokenLimiter:  tokenLimiter,
		StorageEngine: storageEngine,
		Queue:         jobQueue,
		Paseto:        pasetoSvc,
		OIDC:          oidcServer,
		Limiter:       limiter,
		Clients:       clients,
		LoginGuard:    loginGuard,
	})
	httpAddr := ":" + cfg.Port

	// Channel for idle connections / graceful shutdown
	idleConnsClosed := make(chan struct{})

	go func() {
		sigint := make(chan os.Signal, 1)
		signal.Notify(sigint, os.Interrupt, syscall.SIGTERM)
		<-sigint

		slog.Info("Received shutdown signal, gracefully shutting down servers...")
		if jobQueue != nil {
			stopCtx, stopCancel := context.WithTimeout(context.Background(), 5*time.Second)
			if err := jobQueue.Stop(stopCtx); err != nil {
				slog.Warn("Error stopping background job queue", "error", err)
			}
			stopCancel()
		}
		// Long-lived streams (telemetry, logs) would otherwise hold graceful shutdown open forever.
		handler.CloseStreams()
		grpcStopped := make(chan struct{})
		go func() {
			grpcServer.GracefulStop()
			close(grpcStopped)
		}()
		select {
		case <-grpcStopped:
		case <-time.After(10 * time.Second):
			slog.Warn("gRPC graceful stop timed out, forcing stop")
			grpcServer.Stop()
		}
		if err := app.ShutdownWithTimeout(10 * time.Second); err != nil {
			slog.Error("HTTP server shutdown error", "error", err)
		}
		tokenCache.Close()
		tokenLimiter.Close()
		limiter.Close()
		// Flush and stop the DB log worker before the pool it writes to is closed.
		telemetry.CloseDBLogSink(3 * time.Second)
		if db != nil {
			db.Close()
		}
		close(idleConnsClosed)
	}()

	slog.Info("Realm HTTP API active", "addr", httpAddr, "env", cfg.Environment)
	if err := app.Listen(httpAddr); err != nil {
		slog.Warn("HTTP server exited", "error", err)
	}

	<-idleConnsClosed
	slog.Info("Servers stopped cleanly")
	return nil
}

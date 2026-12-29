package grpc

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/irvanmalik48/realm-api/internal/auth"
	"github.com/irvanmalik48/realm-api/internal/clientip"
	"github.com/irvanmalik48/realm-api/internal/config"
	"github.com/irvanmalik48/realm-api/internal/database"
	"github.com/irvanmalik48/realm-api/internal/grpc/interceptors"
	grpcServer "github.com/irvanmalik48/realm-api/internal/grpc/server"
	"github.com/irvanmalik48/realm-api/internal/oidc"
	"github.com/irvanmalik48/realm-api/internal/queue"
	"github.com/irvanmalik48/realm-api/internal/ratelimit"
	"github.com/irvanmalik48/realm-api/internal/repository"
	"github.com/irvanmalik48/realm-api/internal/service"
	"github.com/irvanmalik48/realm-api/internal/storage"
	realmv1 "github.com/irvanmalik48/realm-api/pkg/pb/realm/v1"
	"go.opentelemetry.io/contrib/instrumentation/google.golang.org/grpc/otelgrpc"
	"google.golang.org/grpc"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/grpc/reflection"
)

type ServerDeps struct {
	TokenCache    *auth.TokenCache
	TokenLimiter  *auth.TokenRateLimiter
	StorageEngine storage.Engine
	Queue         queue.Queue
	TokenRepo     repository.TokenRepository
	AdminRepo     repository.AdminRepository
	PasteRepo     repository.PasteRepository
	Paseto        auth.PasetoService
	OIDC          *oidc.Server
	// Limiter, Clients and LoginGuard should be the ones REST uses, so both count together.
	Limiter    *ratelimit.Limiter
	Clients    *clientip.Resolver
	LoginGuard *service.LoginGuard
}

const (
	maxStreamsPerConnection = 250
	connectionTimeout       = 20 * time.Second
	idleConnectionTimeout   = 5 * time.Minute
	unaryTimeout            = time.Minute
	// maxStreamAge ends streams that would otherwise stay open for ever; clients reconnect.
	maxStreamAge = 30 * time.Minute
)

var (
	fallbackAuthOnce    sync.Once
	fallbackTokenCache  *auth.TokenCache
	fallbackRateLimiter *auth.TokenRateLimiter
	fallbackLimiter     *ratelimit.Limiter
)

// sharedFallbackAuth lazily builds one process-wide cache and limiter for callers that do not
// inject their own. *grpc.Server has no stop hook to close per-server instances, so sharing them
// keeps repeated NewServer calls (e.g. in tests) from each leaking two cleanup goroutines.
func sharedFallbackAuth() (*auth.TokenCache, *auth.TokenRateLimiter, *ratelimit.Limiter) {
	fallbackAuthOnce.Do(func() {
		fallbackTokenCache = auth.NewTokenCache(5 * time.Minute)
		fallbackRateLimiter = auth.NewTokenRateLimiter()
		fallbackLimiter = ratelimit.New()
	})
	return fallbackTokenCache, fallbackRateLimiter, fallbackLimiter
}

// NewServer creates and configures a new gRPC server with all services and interceptors registered.
func NewServer(cfg *config.Config, db *database.DB, deps ...*ServerDeps) *grpc.Server {
	// Initialize repositories
	var contactRepo repository.ContactRepository
	var storageRepo repository.StorageRepository
	var tokenRepo repository.TokenRepository
	var userRepo repository.UserRepository
	var reactionRepo repository.ReactionRepository
	var commentRepo repository.CommentRepository
	var adminRepo repository.AdminRepository
	var logRepo repository.LogRepository
	var pasteRepo repository.PasteRepository

	if db != nil {
		contactRepo = repository.NewContactRepository(db)
		storageRepo = repository.NewStorageRepository(db)
		tokenRepo = repository.NewTokenRepository(db)
		userRepo = repository.NewUserRepository(db)
		reactionRepo = repository.NewReactionRepository(db)
		commentRepo = repository.NewCommentRepository(db)
		adminRepo = service.AbilityBackedAdminRepository(repository.NewAdminRepository(db), service.NewAuthzService(repository.NewAuthzRepository(db)))
		logRepo = repository.NewLogRepository(db)
		pasteRepo = repository.NewPasteRepository(db)
	}

	var storageEngine storage.Engine
	var tokenCache *auth.TokenCache
	var tokenLimiter *auth.TokenRateLimiter
	var pasetoSvc auth.PasetoService

	if len(deps) > 0 && deps[0] != nil {
		storageEngine = deps[0].StorageEngine
		tokenCache = deps[0].TokenCache
		tokenLimiter = deps[0].TokenLimiter
		if deps[0].TokenRepo != nil {
			tokenRepo = deps[0].TokenRepo
		}
		if deps[0].AdminRepo != nil {
			adminRepo = deps[0].AdminRepo
		}
		pasetoSvc = deps[0].Paseto
		if deps[0].PasteRepo != nil {
			pasteRepo = deps[0].PasteRepo
		}
	}

	if storageEngine == nil {
		var err error
		storageEngine, err = storage.NewZstdEngine(cfg.StorageDir)
		if err != nil {
			panic(err)
		}
	}

	var shared ServerDeps
	if len(deps) > 0 && deps[0] != nil {
		shared = *deps[0]
	}
	limiter := shared.Limiter
	if tokenCache == nil || tokenLimiter == nil || limiter == nil {
		fallbackCache, fallbackTokens, fallbackLimits := sharedFallbackAuth()
		if limiter == nil {
			limiter = fallbackLimits
		}
		if tokenCache == nil {
			tokenCache = fallbackCache
		}
		if tokenLimiter == nil {
			tokenLimiter = fallbackTokens
		}
	}
	clients := shared.Clients
	if clients == nil {
		clients = clientip.NewResolver(clientip.PrivateNetworks, nil)
	}
	loginGuard := shared.LoginGuard
	if loginGuard == nil {
		loginGuard = service.NewLoginGuard(limiter)
	}

	if pasetoSvc == nil {
		var err error
		pasetoSvc, err = auth.NewPasetoService(cfg.PASETOSymmetricKey)
		if err != nil {
			panic(err)
		}
		if userRepo != nil {
			pasetoSvc.SetSessionStore(userRepo)
		}
	}

	lastFMSvc := service.NewLastFMService(cfg.LastFMAPIKey, cfg.LastFMAPISecret)
	contactSvc := service.NewContactService(cfg, contactRepo)
	storageSvc := service.NewStorageService(cfg, storageRepo, storageEngine)
	if len(deps) > 0 && deps[0] != nil && deps[0].Queue != nil {
		storageSvc.SetQueue(deps[0].Queue)
	}
	tokenSvc := service.NewTokenService(tokenRepo, tokenCache, tokenLimiter)
	authSvc := service.NewAuthService(userRepo, pasetoSvc, loginGuard)
	reactionSvc := service.NewReactionService(reactionRepo)
	commentSvc := service.NewCommentService(commentRepo)
	pasteSvc := service.NewPasteService(pasteRepo, limiter)

	var oidcVerifier interceptors.OIDCVerifier
	if len(deps) > 0 && deps[0] != nil && deps[0].OIDC != nil {
		oidcSrv := deps[0].OIDC
		oidcVerifier = func(ctx context.Context, raw string) (uuid.UUID, string, error) {
			info, err := oidcSrv.VerifyAccessToken(ctx, raw)
			if err != nil {
				if errors.Is(err, oidc.ErrInvalidAccessToken) {
					return uuid.Nil, "", interceptors.ErrTokenRejected
				}
				return uuid.Nil, "", err
			}
			sessionID := ""
			if info.SessionID != nil {
				sessionID = auth.SSOSessionPrefix + info.SessionID.String()
			}
			return info.UserID, sessionID, nil
		}
	}

	// Create gRPC Server with OpenTelemetry tracing and interceptors
	maxMsgSize := (cfg.MaxUploadSizeMB + 2) * 1024 * 1024
	if maxMsgSize <= 0 {
		maxMsgSize = 52 * 1024 * 1024
	}

	server := grpc.NewServer(
		grpc.StatsHandler(otelgrpc.NewServerHandler()),
		grpc.MaxRecvMsgSize(maxMsgSize),
		grpc.MaxSendMsgSize(maxMsgSize),
		grpc.InTapHandle(interceptors.ClientTap(clients, limiter)),
		grpc.MaxConcurrentStreams(maxStreamsPerConnection),
		grpc.ConnectionTimeout(connectionTimeout),
		grpc.KeepaliveParams(keepalive.ServerParameters{MaxConnectionIdle: idleConnectionTimeout}),
		grpc.ChainUnaryInterceptor(
			interceptors.RefuseUnaryInterceptor(),
			interceptors.ErrorUnaryInterceptor(),
			interceptors.AuthUnaryInterceptor(pasetoSvc, tokenSvc, tokenLimiter, oidcVerifier),
			interceptors.PolicyUnaryInterceptor(interceptors.MethodPolicies),
			interceptors.LimitUnaryInterceptor(limiter),
			interceptors.TimeoutUnaryInterceptor(unaryTimeout),
		),
		grpc.ChainStreamInterceptor(
			interceptors.RefuseStreamInterceptor(),
			interceptors.ErrorStreamInterceptor(),
			interceptors.AuthStreamInterceptor(pasetoSvc, tokenSvc, tokenLimiter, oidcVerifier),
			interceptors.PolicyStreamInterceptor(interceptors.MethodPolicies),
			interceptors.LimitStreamInterceptor(limiter),
			interceptors.TimeoutStreamInterceptor(maxStreamAge),
		),
	)

	// Register services
	realmv1.RegisterHealthServiceServer(server, grpcServer.NewHealthServer(db, adminRepo))
	realmv1.RegisterAuthServiceServer(server, grpcServer.NewAuthServer(authSvc))
	realmv1.RegisterContactServiceServer(server, grpcServer.NewContactServer(contactSvc, adminRepo, limiter))
	realmv1.RegisterLastFMServiceServer(server, grpcServer.NewLastFMServer(cfg, lastFMSvc))
	realmv1.RegisterStorageServiceServer(server, grpcServer.NewStorageServer(cfg, storageSvc, adminRepo))
	realmv1.RegisterReactionServiceServer(server, grpcServer.NewReactionServer(reactionSvc, adminRepo))
	realmv1.RegisterCommentServiceServer(server, grpcServer.NewCommentServer(commentSvc, adminRepo))
	realmv1.RegisterAdminRBACServiceServer(server, grpcServer.NewAdminServer(adminRepo))
	realmv1.RegisterLogServiceServer(server, grpcServer.NewLogServer(logRepo, adminRepo))
	realmv1.RegisterTokenServiceServer(server, grpcServer.NewTokenServer(tokenSvc, adminRepo))
	realmv1.RegisterPasteServiceServer(server, grpcServer.NewPasteServer(pasteSvc, adminRepo))

	// Register standard gRPC Health Checking Protocol (grpc.health.v1)
	standardHealthServer := health.NewServer()
	healthpb.RegisterHealthServer(server, standardHealthServer)
	standardHealthServer.SetServingStatus("", healthpb.HealthCheckResponse_SERVING)
	standardHealthServer.SetServingStatus("realm.v1.HealthService", healthpb.HealthCheckResponse_SERVING)
	standardHealthServer.SetServingStatus("realm.v1.AuthService", healthpb.HealthCheckResponse_SERVING)
	standardHealthServer.SetServingStatus("realm.v1.ContactService", healthpb.HealthCheckResponse_SERVING)
	standardHealthServer.SetServingStatus("realm.v1.LastFMService", healthpb.HealthCheckResponse_SERVING)
	standardHealthServer.SetServingStatus("realm.v1.StorageService", healthpb.HealthCheckResponse_SERVING)
	standardHealthServer.SetServingStatus("realm.v1.ReactionService", healthpb.HealthCheckResponse_SERVING)
	standardHealthServer.SetServingStatus("realm.v1.CommentService", healthpb.HealthCheckResponse_SERVING)
	standardHealthServer.SetServingStatus("realm.v1.AdminRBACService", healthpb.HealthCheckResponse_SERVING)
	standardHealthServer.SetServingStatus("realm.v1.LogService", healthpb.HealthCheckResponse_SERVING)
	standardHealthServer.SetServingStatus("realm.v1.TokenService", healthpb.HealthCheckResponse_SERVING)
	standardHealthServer.SetServingStatus("realm.v1.PasteService", healthpb.HealthCheckResponse_SERVING)

	// gRPC Server Reflection is only enabled outside production; it lets anyone enumerate every RPC
	if cfg.Environment != "production" {
		reflection.Register(server)
	}

	return server
}

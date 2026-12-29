package router

import (
	"context"
	"errors"
	"log"
	"net/http"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/gofiber/fiber/v2/middleware/adaptor"
	"github.com/gofiber/fiber/v2/middleware/compress"
	"github.com/gofiber/fiber/v2/middleware/cors"
	"github.com/gofiber/fiber/v2/middleware/limiter"
	"github.com/gofiber/fiber/v2/middleware/logger"
	"github.com/gofiber/fiber/v2/middleware/recover"
	"github.com/google/uuid"
	"github.com/irvanmalik48/realm-api/internal/auth"
	"github.com/irvanmalik48/realm-api/internal/config"
	"github.com/irvanmalik48/realm-api/internal/database"
	"github.com/irvanmalik48/realm-api/internal/handler"
	"github.com/irvanmalik48/realm-api/internal/middleware"
	"github.com/irvanmalik48/realm-api/internal/oidc"
	"github.com/irvanmalik48/realm-api/internal/openapi"
	"github.com/irvanmalik48/realm-api/internal/queue"
	"github.com/irvanmalik48/realm-api/internal/repository"
	"github.com/irvanmalik48/realm-api/internal/service"
	"github.com/irvanmalik48/realm-api/internal/storage"
)

type ServerDeps struct {
	TokenCache    *auth.TokenCache
	TokenLimiter  *auth.TokenRateLimiter
	StorageEngine storage.Engine
	Paseto        auth.PasetoService
	Queue         queue.Queue
	OIDC          *oidc.Server
}

func New(cfg *config.Config, db *database.DB, deps ...*ServerDeps) *fiber.App {
	bodyLimit := cfg.MaxUploadSizeMB * 1024 * 1024
	if bodyLimit <= 0 {
		bodyLimit = 10 * 1024 * 1024
	}

	app := fiber.New(fiber.Config{
		AppName:               "Realm API",
		DisableStartupMessage: cfg.Environment == "production",
		BodyLimit:             bodyLimit,
		// The default of 4 KB is too small once the apps share a host, as on localhost: their
		// session cookies are then sent here too
		ReadBufferSize: 16 * 1024,
		ErrorHandler: func(c *fiber.Ctx, err error) error {
			code := fiber.StatusInternalServerError
			var e *fiber.Error
			if errorsAs(err, &e) {
				code = e.Code
			}
			if code >= fiber.StatusInternalServerError {
				log.Printf("[HTTP] %s %s: %v", c.Method(), c.Path(), err)
				return handler.ErrorResponse(c, "An internal server error occurred", code)
			}
			return handler.ErrorResponse(c, err.Error(), code)
		},
	})

	// Middlewares
	app.Use(middleware.OpenTelemetryTracing())
	app.Use(recover.New())
	app.Use(logger.New(logger.Config{
		Format: "[${time}] ${status} - ${latency} ${method} ${path}\n",
	}))
	app.Use(compress.New(compress.Config{
		Level: compress.LevelDefault,
	}))

	allowedOrigins := cfg.AllowedOrigins
	if allowedOrigins == "" {
		allowedOrigins = "*"
	}
	corsConfig := cors.Config{
		AllowOrigins: allowedOrigins,
		AllowMethods: "GET,POST,PUT,PATCH,DELETE,OPTIONS",
		AllowHeaders: "Origin, Content-Type, Accept, Authorization, X-Realm-Request, X-Requested-With, X-API-Key, X-API-Token, X-Filename, Content-Disposition",
	}
	if allowedOrigins != "*" {
		corsConfig.AllowCredentials = true
	}
	app.Use(cors.New(corsConfig))
	app.Use(middleware.AbyssDefense())

	// Repositories & Services
	var contactRepo repository.ContactRepository
	var storageRepo repository.StorageRepository
	var tokenRepo repository.TokenRepository
	var userRepo repository.UserRepository
	var reactionRepo repository.ReactionRepository
	var commentRepo repository.CommentRepository
	var adminRepo repository.AdminRepository

	if db != nil {
		contactRepo = repository.NewContactRepository(db)
		storageRepo = repository.NewStorageRepository(db)
		tokenRepo = repository.NewTokenRepository(db)
		userRepo = repository.NewUserRepository(db)
		reactionRepo = repository.NewReactionRepository(db)
		commentRepo = repository.NewCommentRepository(db)
		adminRepo = service.AbilityBackedAdminRepository(repository.NewAdminRepository(db), service.NewAuthzService(repository.NewAuthzRepository(db)))
	}

	var storageEngine storage.Engine
	var tokenCache *auth.TokenCache
	var tokenLimiter *auth.TokenRateLimiter
	var pasetoSvc auth.PasetoService

	if len(deps) > 0 && deps[0] != nil {
		storageEngine = deps[0].StorageEngine
		tokenCache = deps[0].TokenCache
		tokenLimiter = deps[0].TokenLimiter
		pasetoSvc = deps[0].Paseto
	}

	if storageEngine == nil {
		var err error
		storageEngine, err = storage.NewZstdEngine(cfg.StorageDir)
		if err != nil {
			panic(err)
		}
	}

	if tokenCache == nil {
		tokenCache = auth.NewTokenCache(5 * time.Minute)
		app.Hooks().OnShutdown(func() error {
			tokenCache.Close()
			return nil
		})
	}

	if tokenLimiter == nil {
		tokenLimiter = auth.NewTokenRateLimiter()
		app.Hooks().OnShutdown(func() error {
			tokenLimiter.Close()
			return nil
		})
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
	oauthSvc := service.NewOAuthService(cfg)
	authSvc := service.NewAuthService(userRepo, pasetoSvc)
	reactionSvc := service.NewReactionService(reactionRepo)
	commentSvc := service.NewCommentService(commentRepo)

	rootHdlr := handler.NewRootHandler()
	healthHdlr := handler.NewHealthHandler(db)
	lastFMHdlr := handler.NewLastFMHandler(cfg, lastFMSvc)
	contactHdlr := handler.NewContactHandler(cfg, contactSvc)
	storageHdlr := handler.NewStorageHandler(cfg, storageSvc)
	authHdlr := handler.NewAuthHandler(cfg, authSvc, oauthSvc, pasetoSvc)
	authHdlr.SetStorage(storageSvc)
	if adminRepo != nil {
		authHdlr.SetAdminRepo(adminRepo)
	}
	if len(deps) > 0 && deps[0] != nil && deps[0].OIDC != nil {
		// Google and GitHub logins started from realm-portal finish single sign-on requests
		authHdlr.SetSSO(deps[0].OIDC)
	}
	reactionHdlr := handler.NewReactionHandler(cfg, reactionSvc)
	commentHdlr := handler.NewCommentHandler(cfg, commentSvc)
	postRepo := repository.NewPostRepository(db)
	postSvc := service.NewPostService(postRepo)
	postHdlr := handler.NewPostHandler(cfg, postSvc)

	pasteRepo := repository.NewPasteRepository(db)
	pasteSvc := service.NewPasteService(pasteRepo)
	pasteHdlr := handler.NewPasteHandler(cfg, pasteSvc)

	analyticsRepo := repository.NewAnalyticsRepository(db)
	analyticsSvc := service.NewAnalyticsService(analyticsRepo)
	analyticsHdlr := handler.NewAnalyticsHandler(cfg, analyticsSvc)
	userHdlr := handler.NewUserHandler(cfg, userRepo)
	if adminRepo != nil {
		userHdlr.SetAdminRepo(adminRepo)
	}
	userHdlr.SetSessionRevoker(authSvc)

	// Detailed runtime telemetry exposes internals; only admins with telemetry access may read it
	requireTelemetry := middleware.RequireTokenOrUserAuth(tokenSvc, pasetoSvc, adminRepo, tokenLimiter, "system:telemetry")

	// OpenID Connect provider: discovery, protocol endpoints, browser login steps and the portal login API
	if len(deps) > 0 && deps[0] != nil && deps[0].OIDC != nil {
		oidcHandler := adaptor.HTTPHandler(deps[0].OIDC.Handler())
		app.All("/.well-known/openid-configuration", oidcHandler)
		app.All("/oauth2/*", oidcHandler)
		app.All("/oidc/*", oidcHandler)
		app.All("/v1/oidc/*", oidcHandler)

		// Permission admin API for realm-portal, authenticated with OIDC access tokens
		if db != nil {
			oidcSrv := deps[0].OIDC
			verify := func(ctx context.Context, raw string) (uuid.UUID, error) {
				info, err := oidcSrv.VerifyAccessToken(ctx, raw)
				if err != nil {
					if errors.Is(err, oidc.ErrInvalidAccessToken) {
						return uuid.Nil, middleware.ErrBearerRejected
					}
					return uuid.Nil, err
				}
				return info.UserID, nil
			}
			authzHdlr := handler.NewAuthzHandler(
				repository.NewAuthzAdminRepository(db),
				userRepo,
				service.NewAuthzService(repository.NewAuthzRepository(db)),
				cfg.PortalClientID,
			)
			authzHdlr.Register(app.Group("/v1/authz", middleware.RequireBearerUser(verify)))
		}
	}

	// Root, Health, and Telemetry routes
	app.Get("/", rootHdlr.Handle)
	app.Get("/health", healthHdlr.Handle)
	app.Get("/telemetry", requireTelemetry, healthHdlr.Telemetry)
	app.Get("/health/stream", requireTelemetry, healthHdlr.Stream)
	app.Get("/telemetry/stream", requireTelemetry, healthHdlr.Stream)

	// OpenAPI Specification and Interactive Docs
	app.Get("/openapi.yaml", openapi.ServeYAML)
	app.Get("/openapi.json", openapi.ServeJSON)
	app.Get("/docs", openapi.ServeDocs)

	// v1 routes (/v1/health, /v1/telemetry, /v1/lastfm/track, /v1/lastfm/user, /v1/contact, /v1/storage, /v1/auth, /v1/posts)
	v1 := app.Group("/v1")
	v1.Get("/health", healthHdlr.Handle)
	v1.Get("/telemetry", requireTelemetry, healthHdlr.Telemetry)
	v1.Get("/health/stream", requireTelemetry, healthHdlr.Stream)
	v1.Get("/telemetry/stream", requireTelemetry, healthHdlr.Stream)
	v1.Get("/openapi.yaml", openapi.ServeYAML)
	v1.Get("/openapi.json", openapi.ServeJSON)
	v1.Get("/docs", openapi.ServeDocs)

	// Rate limiters for sensitive endpoints
	checkLimiter := limiter.New(limiter.Config{
		Max:        30,
		Expiration: 1 * time.Minute,
		LimitReached: func(c *fiber.Ctx) error {
			return handler.ErrorResponse(c, "Too many requests. Please try again later.", http.StatusTooManyRequests)
		},
	})
	authLimiter := limiter.New(limiter.Config{
		Max:        15,
		Expiration: 1 * time.Minute,
		LimitReached: func(c *fiber.Ctx) error {
			return handler.ErrorResponse(c, "Too many authentication attempts. Please try again later.", http.StatusTooManyRequests)
		},
	})
	// Counted per account: these requests come from realm-portal's server, not the browser
	avatarLimiter := limiter.New(limiter.Config{
		Max:        10,
		Expiration: 10 * time.Minute,
		KeyGenerator: func(c *fiber.Ctx) string {
			if id, ok := middleware.GetAuthenticatedUserID(c); ok {
				return id.String()
			}
			return c.IP()
		},
		LimitReached: func(c *fiber.Ctx) error {
			return handler.ErrorResponse(c, "Too many picture uploads. Please try again later.", http.StatusTooManyRequests)
		},
	})
	commentLimiter := limiter.New(limiter.Config{
		Max:        10,
		Expiration: 1 * time.Minute,
		LimitReached: func(c *fiber.Ctx) error {
			return handler.ErrorResponse(c, "Too many comments submitted. Please slow down.", http.StatusTooManyRequests)
		},
	})
	reactionLimiter := limiter.New(limiter.Config{
		Max:        60,
		Expiration: 1 * time.Minute,
		LimitReached: func(c *fiber.Ctx) error {
			return handler.ErrorResponse(c, "Too many reaction requests. Please slow down.", http.StatusTooManyRequests)
		},
	})
	pasteCreateLimiter := limiter.New(limiter.Config{
		Max:        20,
		Expiration: 1 * time.Minute,
		LimitReached: func(c *fiber.Ctx) error {
			return handler.ErrorResponse(c, "Too many pastes created. Please slow down.", http.StatusTooManyRequests)
		},
	})

	// User Auth endpoints (Traditional & OIDC/OAuth2 with PASETO tokens)
	authGroup := v1.Group("/auth")
	authGroup.Get("/check", checkLimiter, authHdlr.CheckAvailability)
	authGroup.Post("/register", authLimiter, authHdlr.Register)
	authGroup.Post("/login", authLimiter, authHdlr.Login)
	authGroup.Post("/2fa/verify", authLimiter, authHdlr.Verify2FA)
	authGroup.Post("/oauth/exchange", authLimiter, authHdlr.ExchangeOAuthCode)
	authGroup.Post("/logout", middleware.RequireUserAuth(pasetoSvc), authHdlr.Logout)
	authGroup.Post("/logout-others", middleware.RequireUserAuth(pasetoSvc), authHdlr.LogoutOthers)
	authGroup.Post("/oauth/link-ticket", middleware.RequireUserAuth(pasetoSvc), authHdlr.OAuthLinkTicket)
	authGroup.Post("/upload-token", middleware.RequireUserAuth(pasetoSvc), authHdlr.UploadToken)
	authGroup.Post("/2fa/setup", middleware.RequireUserAuth(pasetoSvc), authHdlr.Setup2FA)
	authGroup.Post("/2fa/enable", middleware.RequireUserAuth(pasetoSvc), authHdlr.Enable2FA)
	authGroup.Post("/2fa/disable", middleware.RequireUserAuth(pasetoSvc), authHdlr.Disable2FA)
	authGroup.Post("/delete-account", middleware.RequireUserAuth(pasetoSvc), authHdlr.DeleteAccount)
	authGroup.Get("/me", middleware.RequireUserAuth(pasetoSvc), authHdlr.GetMe)
	authGroup.Patch("/profile", middleware.RequireUserAuth(pasetoSvc), authHdlr.UpdateProfile)
	authGroup.Post("/avatar", middleware.RequireUserAuth(pasetoSvc), avatarLimiter, authHdlr.UploadAvatar)
	authGroup.Post("/password", middleware.RequireUserAuth(pasetoSvc), authHdlr.SetPassword)
	authGroup.Delete("/oauth/:provider", middleware.RequireUserAuth(pasetoSvc), authHdlr.UnlinkOAuth)
	authGroup.Get("/google", authHdlr.GoogleLogin)
	authGroup.Get("/google/callback", authHdlr.GoogleCallback)
	authGroup.Get("/github", authHdlr.GitHubLogin)
	authGroup.Get("/github/callback", authHdlr.GitHubCallback)

	// Post Article endpoints (served to realm-reference, managed by realm-hq)
	postsGroup := v1.Group("/posts")
	readDrafts := middleware.OptionalPermission(tokenSvc, adminRepo, "posts:read", "posts:write", "posts:publish", "posts:delete")
	postsGroup.Get("/", middleware.OptionalUserAuth(pasetoSvc), middleware.OptionalToken(tokenSvc, tokenLimiter), readDrafts, postHdlr.ListPosts)
	postsGroup.Get("/:slug", middleware.OptionalUserAuth(pasetoSvc), middleware.OptionalToken(tokenSvc, tokenLimiter), readDrafts, postHdlr.GetPost)
	postsGroup.Post("/", middleware.RequireTokenOrUserAuth(tokenSvc, pasetoSvc, adminRepo, tokenLimiter, "posts:write"), postHdlr.CreatePost)
	postsGroup.Patch("/:slug", middleware.RequireTokenOrUserAuth(tokenSvc, pasetoSvc, adminRepo, tokenLimiter, "posts:write"), postHdlr.UpdatePost)
	postsGroup.Put("/:slug", middleware.RequireTokenOrUserAuth(tokenSvc, pasetoSvc, adminRepo, tokenLimiter, "posts:write"), postHdlr.UpdatePost)
	postsGroup.Delete("/:slug", middleware.RequireTokenOrUserAuth(tokenSvc, pasetoSvc, adminRepo, tokenLimiter, "posts:delete"), postHdlr.DeletePost)

	// Pastebin endpoints (Dedicated pastebin service with 7-letter slugs)
	pastesGroup := v1.Group("/pastes")
	pastesGroup.Get("/", middleware.OptionalUserAuth(pasetoSvc), middleware.OptionalToken(tokenSvc, tokenLimiter),
		middleware.OptionalPermission(tokenSvc, adminRepo, "pastes:read", "pastes:delete"), pasteHdlr.ListPastes)
	pastesGroup.Post("/", pasteCreateLimiter, middleware.OptionalUserAuth(pasetoSvc), pasteHdlr.CreatePaste)
	pastesGroup.Get("/:slug", pasteHdlr.GetPaste)
	pastesGroup.Get("/:slug/raw", pasteHdlr.GetRawPaste)
	pastesGroup.Delete("/:slug", middleware.RequireTokenOrUserAuth(tokenSvc, pasetoSvc, adminRepo, tokenLimiter, "pastes:delete"), pasteHdlr.DeletePaste)

	// Analytics / Page Views endpoints
	analyticsGroup := v1.Group("/analytics")
	analyticsGroup.Post("/events", analyticsHdlr.TrackEvent)
	analyticsGroup.Get("/stats", middleware.RequireTokenOrUserAuth(tokenSvc, pasetoSvc, adminRepo, tokenLimiter, "analytics:read"), analyticsHdlr.GetStats)

	// Post Reaction endpoints
	reactionsGroup := v1.Group("/posts/:slug/reactions")
	reactionsGroup.Get("/", middleware.OptionalUserAuth(pasetoSvc), reactionHdlr.GetReactions)
	reactionsGroup.Post("/", middleware.RequireUserAuth(pasetoSvc), reactionLimiter, reactionHdlr.ToggleReaction)

	// Post Comment endpoints
	commentsGroup := v1.Group("/posts/:slug/comments")
	commentsGroup.Get("/", middleware.OptionalUserAuth(pasetoSvc), commentHdlr.GetComments)
	commentsGroup.Post("/", middleware.RequireUserAuth(pasetoSvc), commentLimiter, commentHdlr.CreateComment)
	commentsGroup.Patch("/:id", middleware.RequireUserAuth(pasetoSvc), commentHdlr.UpdateComment)
	commentsGroup.Delete("/:id", middleware.RequireUserAuth(pasetoSvc), commentHdlr.DeleteComment)

	// LastFM endpoints with optional token auth and dynamic rate limiting
	lastfm := v1.Group("/lastfm", middleware.OptionalToken(tokenSvc, tokenLimiter))
	lastfm.Get("/track", lastFMHdlr.GetRecentTracks)
	lastfm.Get("/user", lastFMHdlr.GetUserInfo)

	// Contact endpoint with CSRF protection and rate limiting (5 requests per 10 minutes)
	contactLimiter := limiter.New(limiter.Config{
		Max:        5,
		Expiration: 10 * time.Minute,
		LimitReached: func(c *fiber.Ctx) error {
			return handler.ErrorResponse(c, "Too many requests. Please try again later.", http.StatusTooManyRequests)
		},
	})
	v1.Post("/contact", middleware.CSRFProtection(cfg), contactLimiter, contactHdlr.Handle)

	// Storage endpoints (Zstd-compressed, Blurhash, on-the-fly WebP)
	storageGroup := v1.Group("/storage")
	storageGroup.Post("/image-metadata", middleware.OptionalToken(tokenSvc, tokenLimiter), storageHdlr.GetImageMetadata)
	storageGroup.Get("/image-metadata", middleware.OptionalToken(tokenSvc, tokenLimiter), storageHdlr.GetImageMetadata)
	storageGroup.Post("/upload", middleware.RequireTokenOrUploadAuth(tokenSvc, pasetoSvc, adminRepo, tokenLimiter, "storage:write"), storageHdlr.Upload)
	storageGroup.Get("/:id", middleware.OptionalToken(tokenSvc, tokenLimiter), storageHdlr.GetFile)
	storageGroup.Get("/:id/info", middleware.OptionalToken(tokenSvc, tokenLimiter), storageHdlr.GetFileInfo)
	storageGroup.Delete("/:id", middleware.RequireTokenOrUserAuth(tokenSvc, pasetoSvc, adminRepo, tokenLimiter, "storage:write"), storageHdlr.DeleteFile)

	// User Management endpoints
	usersGroup := v1.Group("/users")
	usersGroup.Get("/", middleware.RequireTokenOrUserAuth(tokenSvc, pasetoSvc, adminRepo, tokenLimiter, "users:read"), userHdlr.ListUsers)
	usersGroup.Patch("/:id", middleware.RequireTokenOrUserAuth(tokenSvc, pasetoSvc, adminRepo, tokenLimiter, "users:manage"), userHdlr.UpdateUser)
	usersGroup.Put("/:id", middleware.RequireTokenOrUserAuth(tokenSvc, pasetoSvc, adminRepo, tokenLimiter, "users:manage"), userHdlr.UpdateUser)
	usersGroup.Delete("/:id", middleware.RequireTokenOrUserAuth(tokenSvc, pasetoSvc, adminRepo, tokenLimiter, "users:manage"), userHdlr.DeleteUser)

	// Media aliases
	mediaGroup := v1.Group("/media")
	mediaGroup.Post("/image-metadata", middleware.OptionalToken(tokenSvc, tokenLimiter), storageHdlr.GetImageMetadata)
	mediaGroup.Get("/image-metadata", middleware.OptionalToken(tokenSvc, tokenLimiter), storageHdlr.GetImageMetadata)

	// 404 Not Found fallback handler
	app.Use(func(c *fiber.Ctx) error {
		return handler.ErrorResponse(c, "Endpoint not found", http.StatusNotFound)
	})

	return app
}

func errorsAs(err error, target interface{}) bool {
	if err == nil {
		return false
	}
	if e, ok := err.(*fiber.Error); ok {
		if t, ok := target.(**fiber.Error); ok {
			*t = e
			return true
		}
	}
	return false
}

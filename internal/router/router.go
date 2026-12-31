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
	"github.com/gofiber/fiber/v2/middleware/logger"
	"github.com/gofiber/fiber/v2/middleware/recover"
	"github.com/google/uuid"
	"github.com/irvanmalik48/realm-api/internal/auth"
	"github.com/irvanmalik48/realm-api/internal/clientip"
	"github.com/irvanmalik48/realm-api/internal/config"
	"github.com/irvanmalik48/realm-api/internal/database"
	"github.com/irvanmalik48/realm-api/internal/handler"
	"github.com/irvanmalik48/realm-api/internal/middleware"
	"github.com/irvanmalik48/realm-api/internal/oidc"
	"github.com/irvanmalik48/realm-api/internal/openapi"
	"github.com/irvanmalik48/realm-api/internal/queue"
	"github.com/irvanmalik48/realm-api/internal/ratelimit"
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
	// Limiter, Clients and LoginGuard should be the ones gRPC uses, so both count together.
	Limiter    *ratelimit.Limiter
	Clients    *clientip.Resolver
	LoginGuard *service.LoginGuard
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
		ReadTimeout:    readTimeout,
		WriteTimeout:   writeTimeout,
		IdleTimeout:    idleTimeout,
		Concurrency:    maxConnections,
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

	app.Server().HeaderReceived = requestConfig(bodyLimit)

	var shared ServerDeps
	if len(deps) > 0 && deps[0] != nil {
		shared = *deps[0]
	}
	limiter := shared.Limiter
	if limiter == nil {
		limiter = ratelimit.New()
		app.Hooks().OnShutdown(func() error {
			limiter.Close()
			return nil
		})
	}
	clients := shared.Clients
	if clients == nil {
		clients = clientip.NewResolver(clientip.PrivateNetworks, nil)
	}
	loginGuard := shared.LoginGuard
	if loginGuard == nil {
		loginGuard = service.NewLoginGuard(limiter)
	}
	limit := func(message string, policies ...ratelimit.Policy) fiber.Handler {
		return middleware.Limit(limiter, message, policies...)
	}

	// Middlewares
	app.Use(middleware.ResolveClient(clients))
	app.Use(middleware.OpenTelemetryTracing())
	app.Use(recover.New())
	app.Use(logger.New(logger.Config{
		Format: "[${time}] ${status} - ${latency} ${method} ${path}\n",
	}))
	app.Use(middleware.SecurityHeaders())
	app.Use(compress.New(compress.Config{
		Level: compress.LevelDefault,
	}))

	allowedOrigins := cfg.AllowedOrigins
	if allowedOrigins == "" {
		allowedOrigins = "*"
	}
	corsConfig := cors.Config{
		AllowOrigins:  allowedOrigins,
		AllowMethods:  "GET,POST,PUT,PATCH,DELETE,OPTIONS",
		AllowHeaders:  "Origin, Content-Type, Accept, Authorization, X-Realm-Request, X-Requested-With, X-API-Key, X-API-Token, X-Filename, Content-Disposition",
		ExposeHeaders: "Retry-After",
	}
	if allowedOrigins != "*" {
		corsConfig.AllowCredentials = true
	}
	app.Use(cors.New(corsConfig))
	overall := limit(tooManyRequests, ratelimit.Overall)
	public := limit(tooManyRequests, ratelimit.Public)
	app.Use(func(c *fiber.Ctx) error {
		if isPublicRead(c.Method(), c.Path()) {
			return public(c)
		}
		return overall(c)
	})
	app.Use(middleware.PlainBodies())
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
	authSvc := service.NewAuthService(userRepo, pasetoSvc, loginGuard)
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
	pasteSvc := service.NewPasteService(pasteRepo, limiter)
	pasteHdlr := handler.NewPasteHandler(cfg, pasteSvc)

	analyticsRepo := repository.NewAnalyticsRepository(db)
	analyticsSvc := service.NewAnalyticsService(analyticsRepo, cfg.PASETOSymmetricKey)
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
		// People open these pages; app servers call the rest for all their users
		browser := limit(tooManyRequests, ratelimit.Browser)
		app.All("/oauth2/authorize", browser, oidcHandler)
		app.All("/oauth2/authorize/*", browser, oidcHandler)
		app.All("/oauth2/end_session", browser, oidcHandler)
		app.All("/oidc/*", browser, oidcHandler)
		backchannel := limit(tooManyRequests, ratelimit.Backchannel)
		app.All("/oauth2/*", backchannel, oidcHandler)
		app.All("/v1/oidc/*", backchannel, oidcHandler)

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
			authzHdlr.Register(app.Group("/v1/authz", middleware.RequireBearerUser(verify), adminLimit(limiter)))
		}
	}

	adminRead := limit(tooManyRequests, ratelimit.AdminRead)
	streamLimit := limit(tooManyRequests, ratelimit.Stream)

	// Root, Health, and Telemetry routes
	app.Get("/", rootHdlr.Handle)
	app.Get("/health", healthHdlr.Handle)
	app.Get("/telemetry", requireTelemetry, adminRead, healthHdlr.Telemetry)
	app.Get("/health/stream", requireTelemetry, streamLimit, healthHdlr.Stream)
	app.Get("/telemetry/stream", requireTelemetry, streamLimit, healthHdlr.Stream)

	// OpenAPI Specification and Interactive Docs
	app.Get("/openapi.yaml", openapi.ServeYAML)
	app.Get("/openapi.json", openapi.ServeJSON)
	app.Get("/docs", openapi.ServeDocs)

	// v1 routes (/v1/health, /v1/telemetry, /v1/lastfm/track, /v1/lastfm/user, /v1/contact, /v1/storage, /v1/auth, /v1/posts)
	v1 := app.Group("/v1")
	v1.Get("/health", healthHdlr.Handle)
	v1.Get("/telemetry", requireTelemetry, adminRead, healthHdlr.Telemetry)
	v1.Get("/health/stream", requireTelemetry, streamLimit, healthHdlr.Stream)
	v1.Get("/telemetry/stream", requireTelemetry, streamLimit, healthHdlr.Stream)
	v1.Get("/openapi.yaml", openapi.ServeYAML)
	v1.Get("/openapi.json", openapi.ServeJSON)
	v1.Get("/docs", openapi.ServeDocs)

	const tooManyLogins = "Too many authentication attempts. Please try again later."
	authLimit := limit(tooManyLogins, ratelimit.Auth)
	accountLimit := limit("Too many account changes. Please try again later.", ratelimit.AccountChange)
	oauthLimit := limit(tooManyRequests, ratelimit.OAuthStart)
	uploadLimit := limit("Too many uploads. Please slow down.", ratelimit.Upload)
	adminWrite := limit(tooManyRequests, ratelimit.AdminWrite)
	listing := limit(tooManyRequests, ratelimit.Listing)
	requireUser := middleware.RequireUserAuth(pasetoSvc)

	// User Auth endpoints (Traditional & OIDC/OAuth2 with PASETO tokens)
	authGroup := v1.Group("/auth")
	authGroup.Get("/check", limit(tooManyRequests, ratelimit.Availability), authHdlr.CheckAvailability)
	authGroup.Post("/register", limit(tooManyLogins, ratelimit.Auth, ratelimit.Register), authHdlr.Register)
	authGroup.Post("/login", authLimit, authHdlr.Login)
	authGroup.Post("/2fa/verify", authLimit, authHdlr.Verify2FA)
	authGroup.Post("/oauth/exchange", authLimit, authHdlr.ExchangeOAuthCode)
	authGroup.Post("/logout", requireUser, authHdlr.Logout)
	authGroup.Post("/logout-others", requireUser, accountLimit, authHdlr.LogoutOthers)
	authGroup.Post("/oauth/link-ticket", requireUser, accountLimit, authHdlr.OAuthLinkTicket)
	authGroup.Post("/upload-token", requireUser, uploadLimit, authHdlr.UploadToken)
	authGroup.Post("/2fa/setup", requireUser, accountLimit, authHdlr.Setup2FA)
	authGroup.Post("/2fa/enable", requireUser, accountLimit, authHdlr.Enable2FA)
	authGroup.Post("/2fa/disable", requireUser, accountLimit, authHdlr.Disable2FA)
	authGroup.Post("/delete-account", requireUser, accountLimit, authHdlr.DeleteAccount)
	authGroup.Get("/me", requireUser, authHdlr.GetMe)
	authGroup.Patch("/profile", requireUser, limit(tooManyRequests, ratelimit.Profile), authHdlr.UpdateProfile)
	authGroup.Post("/avatar", requireUser, limit("Too many picture uploads. Please try again later.", ratelimit.Avatar), authHdlr.UploadAvatar)
	authGroup.Post("/password", requireUser, accountLimit, authHdlr.SetPassword)
	authGroup.Delete("/oauth/:provider", requireUser, accountLimit, authHdlr.UnlinkOAuth)
	authGroup.Get("/google", oauthLimit, authHdlr.GoogleLogin)
	authGroup.Get("/google/callback", oauthLimit, authHdlr.GoogleCallback)
	authGroup.Get("/github", oauthLimit, authHdlr.GitHubLogin)
	authGroup.Get("/github/callback", oauthLimit, authHdlr.GitHubCallback)

	// Post Article endpoints (served to realm-reference, managed by realm-hq)
	postsGroup := v1.Group("/posts")
	readDrafts := middleware.OptionalPermission(tokenSvc, adminRepo, "posts:read", "posts:write", "posts:publish", "posts:delete")
	postsGroup.Get("/", middleware.OptionalUserAuth(pasetoSvc), middleware.OptionalToken(tokenSvc, tokenLimiter), readDrafts, listing, postHdlr.ListPosts)
	postsGroup.Get("/:slug", middleware.OptionalUserAuth(pasetoSvc), middleware.OptionalToken(tokenSvc, tokenLimiter), readDrafts, postHdlr.GetPost)
	postsGroup.Post("/", middleware.RequireTokenOrUserAuth(tokenSvc, pasetoSvc, adminRepo, tokenLimiter, "posts:write"), adminWrite, postHdlr.CreatePost)
	postsGroup.Patch("/:slug", middleware.RequireTokenOrUserAuth(tokenSvc, pasetoSvc, adminRepo, tokenLimiter, "posts:write"), adminWrite, postHdlr.UpdatePost)
	postsGroup.Put("/:slug", middleware.RequireTokenOrUserAuth(tokenSvc, pasetoSvc, adminRepo, tokenLimiter, "posts:write"), adminWrite, postHdlr.UpdatePost)
	postsGroup.Delete("/:slug", middleware.RequireTokenOrUserAuth(tokenSvc, pasetoSvc, adminRepo, tokenLimiter, "posts:delete"), adminWrite, postHdlr.DeletePost)

	// Pastebin endpoints (Dedicated pastebin service with 7-letter slugs)
	pastesGroup := v1.Group("/pastes")
	pastesGroup.Get("/", middleware.OptionalUserAuth(pasetoSvc), middleware.OptionalToken(tokenSvc, tokenLimiter),
		middleware.OptionalPermission(tokenSvc, adminRepo, "pastes:read", "pastes:delete"), listing, pasteHdlr.ListPastes)
	pastesGroup.Post("/", limit("Too many pastes created. Please slow down.", ratelimit.PasteCreate, ratelimit.PasteTotal), middleware.OptionalUserAuth(pasetoSvc), pasteHdlr.CreatePaste)
	pastesGroup.Get("/:slug", pasteHdlr.GetPaste)
	pastesGroup.Get("/:slug/raw", pasteHdlr.GetRawPaste)
	pastesGroup.Delete("/:slug", middleware.RequireTokenOrUserAuth(tokenSvc, pasetoSvc, adminRepo, tokenLimiter, "pastes:delete"), adminWrite, pasteHdlr.DeletePaste)

	// Private notes of the signed-in user, for realm-notes
	if db != nil {
		noteHdlr := handler.NewNoteHandler(service.NewNoteService(repository.NewNoteRepository(db), storageSvc))
		noteRead := limit(tooManyRequests, ratelimit.NoteRead)
		noteSearch := onlyIf(isNoteSearch, limit("Too many searches. Please slow down.", ratelimit.NoteSearch))
		noteWrite := limit("Too many changes. Please slow down.", ratelimit.NoteWrite)
		notesGroup := v1.Group("/notes", requireUser)
		notesGroup.Get("/", noteRead, noteSearch, noteHdlr.List)
		notesGroup.Post("/", noteWrite, noteHdlr.Create)
		notesGroup.Get("/tags", noteRead, noteHdlr.Tags)
		notesGroup.Post("/images", uploadLimit, noteHdlr.UploadImage)
		notesGroup.Get("/images/:id", noteRead, noteHdlr.GetImage)
		notesGroup.Get("/:id", noteRead, noteHdlr.Get)
		notesGroup.Patch("/:id", noteWrite, noteHdlr.Update)
		notesGroup.Delete("/:id", noteWrite, noteHdlr.Delete)
		notesGroup.Post("/:id/restore", noteWrite, noteHdlr.Restore)
	}

	// Analytics / Page Views endpoints
	analyticsGroup := v1.Group("/analytics")
	analyticsGroup.Post("/events", limit(tooManyRequests, ratelimit.Event), analyticsHdlr.TrackEvent)
	analyticsGroup.Get("/stats", middleware.RequireTokenOrUserAuth(tokenSvc, pasetoSvc, adminRepo, tokenLimiter, "analytics:read"), adminRead, analyticsHdlr.GetStats)

	// Post Reaction endpoints
	reactionsGroup := v1.Group("/posts/:slug/reactions")
	reactionsGroup.Get("/", middleware.OptionalUserAuth(pasetoSvc), reactionHdlr.GetReactions)
	reactionsGroup.Post("/", requireUser, limit("Too many reaction requests. Please slow down.", ratelimit.Reaction), reactionHdlr.ToggleReaction)

	// Post Comment endpoints
	commentsGroup := v1.Group("/posts/:slug/comments")
	commentsGroup.Get("/", middleware.OptionalUserAuth(pasetoSvc), commentHdlr.GetComments)
	commentsGroup.Post("/", requireUser, limit("Too many comments submitted. Please slow down.", ratelimit.Comment), commentHdlr.CreateComment)
	commentsGroup.Patch("/:id", requireUser, limit(tooManyRequests, ratelimit.Profile), commentHdlr.UpdateComment)
	commentsGroup.Delete("/:id", requireUser, limit(tooManyRequests, ratelimit.Profile), commentHdlr.DeleteComment)

	// LastFM endpoints with optional token auth and dynamic rate limiting
	lastfm := v1.Group("/lastfm", middleware.OptionalToken(tokenSvc, tokenLimiter), limit(tooManyRequests, ratelimit.LastFM))
	lastfm.Get("/track", lastFMHdlr.GetRecentTracks)
	lastfm.Get("/user", lastFMHdlr.GetUserInfo)

	// Contact endpoint with CSRF protection
	v1.Post("/contact", middleware.CSRFProtection(cfg), limit(tooManyRequests, ratelimit.Contact), contactHdlr.Handle)

	// Storage endpoints (Zstd-compressed, Blurhash, on-the-fly WebP)
	storageGroup := v1.Group("/storage")
	imageMetadata := limit(tooManyRequests, ratelimit.ImageMetadata)
	storageGroup.Post("/image-metadata", imageMetadata, storageHdlr.GetImageMetadata)
	storageGroup.Get("/image-metadata", imageMetadata, storageHdlr.GetImageMetadata)
	storageGroup.Post("/upload", middleware.RequireTokenOrUploadAuth(tokenSvc, pasetoSvc, adminRepo, tokenLimiter, "storage:write"), uploadLimit, storageHdlr.Upload)
	storageGroup.Get("/:id", middleware.OptionalToken(tokenSvc, tokenLimiter), storageHdlr.GetFile)
	storageGroup.Get("/:id/info", middleware.OptionalToken(tokenSvc, tokenLimiter), storageHdlr.GetFileInfo)
	storageGroup.Delete("/:id", middleware.RequireTokenOrUserAuth(tokenSvc, pasetoSvc, adminRepo, tokenLimiter, "storage:delete"), adminWrite, storageHdlr.DeleteFile)

	// User Management endpoints
	usersGroup := v1.Group("/users")
	usersGroup.Get("/", middleware.RequireTokenOrUserAuth(tokenSvc, pasetoSvc, adminRepo, tokenLimiter, "users:read"), adminRead, userHdlr.ListUsers)
	usersGroup.Patch("/:id", middleware.RequireTokenOrUserAuth(tokenSvc, pasetoSvc, adminRepo, tokenLimiter, "users:manage"), adminWrite, userHdlr.UpdateUser)
	usersGroup.Put("/:id", middleware.RequireTokenOrUserAuth(tokenSvc, pasetoSvc, adminRepo, tokenLimiter, "users:manage"), adminWrite, userHdlr.UpdateUser)
	usersGroup.Delete("/:id", middleware.RequireTokenOrUserAuth(tokenSvc, pasetoSvc, adminRepo, tokenLimiter, "users:manage"), adminWrite, userHdlr.DeleteUser)

	// Media aliases
	mediaGroup := v1.Group("/media")
	mediaGroup.Post("/image-metadata", imageMetadata, storageHdlr.GetImageMetadata)
	mediaGroup.Get("/image-metadata", imageMetadata, storageHdlr.GetImageMetadata)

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

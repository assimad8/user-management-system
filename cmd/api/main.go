package main

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	_ "github.com/lib/pq"
	"github.com/redis/go-redis/v9"

	"manage/internal/config"
	"manage/internal/domain"
	httphandler "manage/internal/handler/http"
	"manage/internal/repository/postgres"
	"manage/internal/security"
	"manage/internal/usecase"
	"manage/pkg/logger"
	"manage/pkg/ratelimit"
)

func main() {
	cfg := config.Load()
	log := logger.New("info")
	log.Info("configuration loaded", "environment", cfg.Environment, "db_host", cfg.DBHost, "redis_addr", cfg.RedisAddr)

	// --- Infrastructure: database connection ---
	db, err := sql.Open("postgres", cfg.DSN())
	if err != nil {
		log.Error("failed to open database", "error", err)
		os.Exit(1)
	}
	defer db.Close()
	txManager := postgres.NewTxManager(db)

	ctxPing, cancelPing := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancelPing()
	if err := db.PingContext(ctxPing); err != nil {
		log.Error("failed to connect to database", "error", err)
		os.Exit(1)
	}
	log.Info("connected to database")

	// redis
	redisClient := redis.NewClient(&redis.Options{
		Addr:     cfg.RedisAddr,
		Password: cfg.RedisPassword,
	})
	ctxPingRedis, cancelPingRedis := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancelPingRedis()
	if err := redisClient.Ping(ctxPingRedis).Err(); err != nil {
		log.Error("failed to connect to redis", "error", err)
		os.Exit(1)
	}
	log.Info("connected to redis")
	defer redisClient.Close()

	revocationChecker := security.NewRedisRevocationChecker(redisClient)

	// --- Repository layer: concrete implementations of usecase interfaces ---
	userRepo := postgres.NewUserRepository(db)
	roleRepo := postgres.NewRoleRepository(db)
	webhookRepo := postgres.NewWebhookRepository(db)
	webhookDeliveryRepo := postgres.NewWebhookDeliveryRepository(db)
	refreshTokenRepo := postgres.NewRefreshTokenRepository(db)
	passwordResetTokenRepo := postgres.NewPasswordResetTokenRepository(db)
	verificationTokenRepo := postgres.NewEmailVerificationTokenRepository(db)
	auditLogRepo := postgres.NewAuditLogRepository(db)
	recoveryCodeRepo := postgres.NewRecoveryCodeRepository(db)
	loginChallengeRepo := postgres.NewLoginChallengeRepository(db)
	// To run against the in-memory repo instead (no Postgres needed),
	// comment the two lines above and uncomment:
	// userRepo := memory.NewUserRepository()

	// --- Security layer: concrete implementations of usecase interfaces ---
	hasher := security.NewBcryptHasher(cfg.BcryptCost)
	tokenHasher := security.NewSHA256TokenHasher()
	tokenGen := security.NewJWTGenerator([]byte(cfg.JWTSecret), cfg.JWTIssuer, cfg.JWTLifetime)
	idGen := security.NewUUIDGenerator()
	emailSender := security.NewConsoleEmailSender()
	auditLogger := usecase.NewAuditLogger(auditLogRepo, idGen)
	totpProvider := security.NewTOTPProvider()
	webhookDispatcher := security.NewWebhookDispatcher(webhookRepo, webhookDeliveryRepo, idGen, 4) // 4 background workers

	// --- Usecase layer: business logic, built from the interfaces above ---
	// Notice these constructors take interface types (usecase.UserRepository,
	// usecase.PasswordHasher, etc.) — but we're passing in *postgres.UserRepository,
	// *security.BcryptHasher, and so on. Go accepts this because those concrete
	// types implicitly satisfy the interfaces. This line is the DIP payoff:
	// swap postgres.NewUserRepository(db) for memory.NewUserRepository() and
	// nothing here or downstream needs to change.
	webhookManagementUC := usecase.NewWebhookManagementUseCase(webhookRepo, idGen)

	registrationUC := usecase.NewUserRegistrationUseCase(
		userRepo, roleRepo, webhookDispatcher, verificationTokenRepo, txManager, hasher, tokenHasher, idGen, emailSender, cfg.EmailVerificationLifetime,
	)
	authUC := usecase.NewUserAuthenticationUseCase(
		userRepo, refreshTokenRepo, loginChallengeRepo, revocationChecker,
		hasher, tokenHasher, tokenGen, idGen,
		cfg.RefreshLifetime, cfg.LoginChallengeLifetime,
		cfg.JWTLifetime,
	)

	refreshUC := usecase.NewTokenRefreshUseCase(
		userRepo, refreshTokenRepo, tokenHasher, tokenGen, idGen, cfg.RefreshLifetime,
	)
	profileUC := usecase.NewUserProfileUseCase(userRepo, roleRepo)
	authzUC := usecase.NewAuthorizationUseCase(userRepo, roleRepo)
	adminUC := usecase.NewAdminUserManagementUseCase(userRepo, roleRepo, webhookDispatcher, refreshTokenRepo, revocationChecker, hasher, idGen, auditLogger, cfg.JWTLifetime)
	roleManagementUC := usecase.NewRoleManagementUseCase(roleRepo)
	bootstrapUC := usecase.NewAdminBootstrapUseCase(userRepo, roleRepo, hasher, idGen, cfg.SetupToken)
	resetUC := usecase.NewPasswordResetUseCase(
		userRepo, passwordResetTokenRepo, refreshTokenRepo, tokenHasher, hasher, idGen, emailSender, cfg.PasswordResetLifetime)
	verificationUC := usecase.NewEmailVerificationUseCase(userRepo, verificationTokenRepo, tokenHasher)
	resendVerificationUC := usecase.NewResendVerificationUseCase(
		userRepo, verificationTokenRepo, tokenHasher, idGen, emailSender, cfg.EmailVerificationLifetime,
	)
	changePasswordUC := usecase.NewChangePasswordUseCase(userRepo, refreshTokenRepo, hasher)
	sessionUC := usecase.NewSessionManagementUseCase(refreshTokenRepo)
	auditLogQueryUC := usecase.NewAuditLogQueryUseCase(auditLogRepo)
	twoFactorSetupUC := usecase.NewTwoFactorSetupUseCase(
		userRepo, recoveryCodeRepo, totpProvider, tokenHasher, hasher, idGen, cfg.TwoFactorIssuerName,
	)
	twoFactorLoginUC := usecase.NewTwoFactorLoginUseCase(
		userRepo, loginChallengeRepo, recoveryCodeRepo, refreshTokenRepo, totpProvider,
		tokenHasher, tokenGen, idGen, cfg.RefreshLifetime,
	)
	deleteAccountUC := usecase.NewSelfAccountDeletionUseCase(userRepo, refreshTokenRepo, hasher)

	requireUserManage := httphandler.RequirePermission(authzUC, domain.PermissionWriteUsers)

	// --- Handler layer: HTTP glue ---
	webhookHandler := httphandler.NewWebhookHandler(webhookManagementUC)
	authHandler := httphandler.NewAuthHandler(registrationUC, authUC, refreshUC, bootstrapUC, verificationUC, resendVerificationUC)
	userHandler := httphandler.NewUserHandler(profileUC, changePasswordUC, deleteAccountUC)
	roleHandler := httphandler.NewRoleHandler(roleManagementUC)
	resetHandler := httphandler.NewPasswordResetHandler(resetUC)
	sessionHandler := httphandler.NewSessionHandler(sessionUC)
	adminHandler := httphandler.NewAdminHandler(adminUC, auditLogQueryUC)
	healthHandler := httphandler.NewHealthHandler(db)
	twoFactorHandler := httphandler.NewTwoFactorHandler(twoFactorSetupUC, twoFactorLoginUC)
	docsHandler := httphandler.NewDocsHandler()

	requireRoleManage := httphandler.RequirePermission(authzUC, domain.PermissionManageRoles)
	requireWebhookManage := httphandler.RequirePermission(authzUC, domain.PermissionManageWebhooks)
	authMiddleware := httphandler.AuthMiddleware(tokenGen, revocationChecker)
	requireAuditRead := httphandler.RequirePermission(authzUC, domain.PermissionReadAuditLog)
	requireUserDelete := httphandler.RequirePermission(authzUC, domain.PermissionDeleteUsers)
	loginLimiter := ratelimit.NewLoginLimiter(10, 5*time.Minute)
	resendLimiter := ratelimit.NewLoginLimiter(3, 5*time.Minute)
	twoFactorIPLimiter := ratelimit.NewLoginLimiter(10, 5*time.Minute)       // per IP
	twoFactorChallengeLimiter := ratelimit.NewLoginLimiter(5, 5*time.Minute) // per login_challenge — tighter, since a real user only needs a handful of tries
	mux := http.NewServeMux()
	// deliberately NOT behind auth — docs should be publicly browsable;
	// the actual API calls made FROM the docs page still require a real
	// JWT, entered via Swagger UI's "Authorize" button
	mux.HandleFunc("GET /docs", docsHandler.ServeUI)
	mux.HandleFunc("GET /docs/openapi.json", docsHandler.ServeSpec)
	// deliberately NOT behind auth or rate limiting — health checks need
	// to be reachable unconditionally by whatever's polling them
	mux.HandleFunc("GET /health", healthHandler.Health)
	mux.HandleFunc("POST /register", authHandler.Register)
	mux.Handle("POST /login", httphandler.RateLimitByIP(loginLimiter)(http.HandlerFunc(authHandler.Login)))
	mux.Handle("POST /2fa/setup", authMiddleware(http.HandlerFunc(twoFactorHandler.Setup)))
	mux.Handle("POST /2fa/confirm", authMiddleware(http.HandlerFunc(twoFactorHandler.Confirm)))
	mux.Handle("POST /2fa/disable", authMiddleware(http.HandlerFunc(twoFactorHandler.Disable)))
	mux.Handle("POST /login/2fa",
		httphandler.RateLimitByIP(twoFactorIPLimiter)(
			httphandler.RateLimitByField(twoFactorChallengeLimiter, "login_challenge")(
				http.HandlerFunc(twoFactorHandler.CompleteLogin),
			),
		),
	) // NOT behind authMiddleware — no JWT exists yet at this point
	mux.Handle("POST /admin/webhooks", authMiddleware(requireWebhookManage(http.HandlerFunc(webhookHandler.Create))))
	mux.Handle("GET /admin/webhooks", authMiddleware(requireWebhookManage(http.HandlerFunc(webhookHandler.List))))
	mux.Handle("PUT /admin/webhooks/{id}", authMiddleware(requireWebhookManage(http.HandlerFunc(webhookHandler.Update))))
	mux.Handle("DELETE /admin/webhooks/{id}", authMiddleware(requireWebhookManage(http.HandlerFunc(webhookHandler.Delete))))
	mux.HandleFunc("POST /refresh", authHandler.Refresh)
	mux.HandleFunc("POST /logout", authHandler.Logout)
	mux.HandleFunc("POST /password-reset/request", resetHandler.RequestReset)
	mux.HandleFunc("POST /password-reset/confirm", resetHandler.ConfirmReset)
	mux.Handle("GET /sessions", authMiddleware(http.HandlerFunc(sessionHandler.ListSessions)))
	mux.Handle("DELETE /sessions/{id}", authMiddleware(http.HandlerFunc(sessionHandler.RevokeSession)))
	mux.HandleFunc("POST /setup/admin", authHandler.BootstrapAdmin)
	mux.HandleFunc("POST /verify-email", authHandler.VerifyEmail)
	mux.Handle("POST /resend-verification", httphandler.RateLimitByIP(resendLimiter)(http.HandlerFunc(authHandler.ResendVerification)))
	mux.Handle("POST /change-password", authMiddleware(http.HandlerFunc(userHandler.ChangePassword)))
	mux.Handle("GET /profile", authMiddleware(http.HandlerFunc(userHandler.GetProfile)))
	mux.Handle("PUT /profile", authMiddleware(http.HandlerFunc(userHandler.UpdateProfile)))
	mux.Handle("DELETE /account", authMiddleware(http.HandlerFunc(userHandler.DeleteAccount)))
	// Admin users CRUD endpoints
	mux.Handle("GET /admin/users", authMiddleware(requireUserManage(http.HandlerFunc(adminHandler.ListUsers))))
	mux.Handle("POST /admin/users", authMiddleware(requireUserManage(http.HandlerFunc(adminHandler.CreateUser))))
	mux.Handle("GET /admin/users/{id}", authMiddleware(requireUserManage(http.HandlerFunc(adminHandler.GetUser))))
	mux.Handle("PUT /admin/users/{id}", authMiddleware(requireUserManage(http.HandlerFunc(adminHandler.UpdateUser))))
	mux.Handle("DELETE /admin/users/{id}", authMiddleware(requireUserDelete(http.HandlerFunc(adminHandler.DeleteUser))))
	mux.Handle("POST /admin/users/{id}/deactivate", authMiddleware(requireUserManage(http.HandlerFunc(adminHandler.DeactivateUser))))
	mux.Handle("POST /admin/users/{id}/activate", authMiddleware(requireUserManage(http.HandlerFunc(adminHandler.ActivateUser))))
	mux.Handle("PUT /admin/users/{id}/role", authMiddleware(requireUserManage(http.HandlerFunc(adminHandler.ChangeUserRole))))
	mux.Handle("GET /admin/roles",
		authMiddleware(requireRoleManage(http.HandlerFunc(roleHandler.ListRoles))))
	mux.Handle("POST /admin/roles",
		authMiddleware(requireRoleManage(http.HandlerFunc(roleHandler.CreateRole))))
	mux.Handle("PUT /admin/roles/{id}",
		authMiddleware(requireRoleManage(http.HandlerFunc(roleHandler.UpdateRole))))
	mux.Handle("DELETE /admin/roles/{id}",
		authMiddleware(requireRoleManage(http.HandlerFunc(roleHandler.DeleteRole))))
	mux.Handle("GET /admin/audit-logs",
		authMiddleware(requireAuditRead(http.HandlerFunc(adminHandler.ListAuditLogs))))

	// Wrap the entire mux with the request logger as the outermost layer,
	// so it fires for literally every request — including 404s on
	// unregistered routes, and requests that fail auth before reaching
	// any handler logic.
	var handler http.Handler = mux
	handler = httphandler.RequestLogger(log)(handler)
	// handler = httphandler.CSRF()(handler)
	handler = httphandler.CORS(cfg.AllowedOrigins)(handler)

	server := &http.Server{
		Addr:              ":" + cfg.ServerPort,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
	}

	// --- Start server with graceful shutdown ---
	go func() {
		log.Info("server starting", "port", cfg.ServerPort)
		if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Error("server failed", "error", err)
			os.Exit(1)
		}
	}()

	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
	<-quit

	log.Info("shutting down server...")
	ctxShutdown, cancelShutdown := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancelShutdown()

	if err := server.Shutdown(ctxShutdown); err != nil {
		log.Error("forced shutdown", "error", err)
	}
	log.Info("server stopped")
}

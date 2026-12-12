package main

import (
	"context"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"GoAuth/internal/auth"
	authhandler "GoAuth/internal/auth/handler"
	authrepo "GoAuth/internal/auth/repository"
	authservice "GoAuth/internal/auth/service"
	"GoAuth/internal/config"
	"GoAuth/internal/database"
	"GoAuth/internal/demo"
	"GoAuth/internal/health"
	"GoAuth/internal/logger"
	"GoAuth/internal/middleware"
	"GoAuth/internal/notification/email"
	"GoAuth/internal/openapi"
	"GoAuth/internal/router"
	"GoAuth/internal/worker"

	_ "github.com/lib/pq"
)

// @title                       GoAuth API
// @version                     1.0.0
// @description                 Authentication and RBAC foundation for Go monolithic web APIs featuring rotating refresh-token sessions with reuse detection, role-based access control (USER, ADMIN), sliding-window rate limiting, and email verification.
// @servers.url                 /
// @servers.description         Current Server
// @servers.url                 http://localhost:8080
// @servers.description         Local Development Server
// @securityDefinitions.bearerAuth  BearerAuth
// @bearerFormat                JWT
// @description                 Enter your JWT access token.
func main() {
	appLogger := logger.New(os.Getenv("ENV") == "production")
	slog.SetDefault(appLogger)

	cfg, err := config.Load()
	if err != nil {
		appLogger.Error("configuration error", slog.Any("error", err))
		os.Exit(1)
	}

	db, err := database.NewPostgresDB(cfg.DatabaseURL)
	if err != nil {
		appLogger.Error("failed to connect to database", slog.Any("error", err))
		os.Exit(1)
	}
	defer db.Close()

	redisClient := database.NewRedisClient(cfg.RedisAddr, cfg.RedisPass, cfg.RedisDB)
	if err := redisClient.Ping(context.Background()).Err(); err != nil {
		appLogger.Error("failed to connect to redis", slog.Any("error", err))
		os.Exit(1)
	}
	defer redisClient.Close()

	var provider email.Provider
	if cfg.IsLocalDevWithoutSMTP {
		provider = &email.MockProvider{Logger: appLogger}
	} else {
		provider = email.NewSMTPProvider(cfg.SMTPHost, cfg.SMTPPort, cfg.SMTPUser, cfg.SMTPPassword, cfg.SMTPFrom)
	}

	renderer, err := email.NewRenderer()
	if err != nil {
		appLogger.Error("failed to initialize email renderer", slog.Any("error", err))
		os.Exit(1)
	}

	jobQueue := worker.NewJobQueue(100, appLogger)
	emailSender := email.NewService(provider, renderer, jobQueue)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var workerWg sync.WaitGroup
	emailWorker := worker.NewEmailWorker(provider, jobQueue, appLogger)
	emailWorker.Start(ctx, 5, &workerWg)

	userRepo := authrepo.NewPostgresUserRepository(db)
	sessionRepo := authrepo.NewPostgresSessionRepository(db)
	otpRepo := authrepo.NewRedisOTPRepository(redisClient)

	worker.StartPeriodic(ctx, time.Hour, &workerWg, func(runCtx context.Context) {
		cutoff := time.Now().UTC().Add(-7 * 24 * time.Hour)
		deleted, err := sessionRepo.DeleteExpiredOrRevoked(runCtx, cutoff)
		if err != nil {
			appLogger.Error("session cleanup failed", slog.Any("error", err))
			return
		}
		if deleted > 0 {
			appLogger.Info("pruned expired/revoked sessions", slog.Int64("count", deleted))
		}
	})

	authSvc := authservice.NewAuthService(
		userRepo,
		sessionRepo,
		otpRepo,
		emailSender,
		authservice.AuthConfig{
			JWTSecret:            cfg.JWTSecret,
			BcryptCost:           cfg.BcryptCost,
			AccessTokenTTL:       time.Duration(cfg.AccessTokenTTLMinutes) * time.Minute,
			RefreshTokenTTL:      time.Duration(cfg.RefreshTokenTTLDays) * 24 * time.Hour,
			EmailVerificationTTL: cfg.EmailVerificationTTL,
			ForgotPasswordOTPTTL: cfg.ForgotPasswordOTPTTL,
			ResetTempTokenTTL:    cfg.ResetTempTokenTTL,
		},
		appLogger,
	)

	authMw := middleware.NewAuthMiddleware(cfg.JWTSecret, sessionRepo, userRepo)
	authH := authhandler.NewAuthHandler(authSvc)
	healthH := health.NewHandler(db, redisClient)
	rateLimiter := middleware.NewRateLimiter(redisClient)

	engine := router.New(router.Config{
		HealthHandler: healthH,
		CORSConfig:    middleware.DefaultCORSConfig(cfg.CORSAllowedOrigins),
		Logger:        appLogger,
	})

	openapi.RegisterRoutes(engine)

	v1 := engine.Group("/api/v1")
	auth.RegisterRoutes(v1, authH, authMw, rateLimiter)
	demo.RegisterRoutes(v1, authMw)

	srv := &http.Server{
		Addr:         ":" + cfg.Port,
		Handler:      engine,
		ReadTimeout:  15 * time.Second,
		WriteTimeout: 15 * time.Second,
		IdleTimeout:  60 * time.Second,
	}

	go func() {
		appLogger.Info("starting GoAuth server", slog.String("port", cfg.Port))
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			appLogger.Error("server listen failed", slog.Any("error", err))
			os.Exit(1)
		}
	}()

	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
	<-quit

	appLogger.Info("shutting down server")
	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer shutdownCancel()

	if err := srv.Shutdown(shutdownCtx); err != nil {
		appLogger.Error("server forced to shutdown", slog.Any("error", err))
	}

	cancel()
	workerWg.Wait()

	appLogger.Info("server exited cleanly")
}

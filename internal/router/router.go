package router

import (
	"log/slog"
	"net/http"

	apperrors "GoAuth/internal/errors"
	"GoAuth/internal/health"
	"GoAuth/internal/middleware"

	"github.com/gin-gonic/gin"
)

type Config struct {
	HealthHandler *health.Handler
	CORSConfig    middleware.CORSConfig
	Logger        *slog.Logger
}

func New(cfg Config) *gin.Engine {
	gin.SetMode(gin.ReleaseMode)
	r := gin.New()

	r.Use(middleware.RequestID())
	r.Use(middleware.RequestLogger(cfg.Logger))
	r.Use(middleware.CORS(cfg.CORSConfig))
	r.Use(middleware.Recovery(cfg.Logger))

	r.NoRoute(func(c *gin.Context) {
		apperrors.Write(c, apperrors.ErrNotFound)
	})
	r.NoMethod(func(c *gin.Context) {
		apperrors.Write(c, apperrors.ErrMethodNotAllowed)
	})

	if cfg.HealthHandler != nil {
		r.GET("/health", cfg.HealthHandler.Health)
		r.GET("/ready", cfg.HealthHandler.Ready)
	} else {
		r.GET("/health", func(c *gin.Context) {
			c.JSON(http.StatusOK, gin.H{"status": "ok"})
		})
	}

	return r
}

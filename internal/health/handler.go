package health

import (
	"context"
	"database/sql"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/redis/go-redis/v9"
)

type Handler struct {
	db    *sql.DB
	redis *redis.Client
}

func NewHandler(db *sql.DB, redisClient *redis.Client) *Handler {
	return &Handler{db: db, redis: redisClient}
}

type HealthResponse struct {
	Status string `json:"status" example:"ok"`
	Time   string `json:"time" example:"2026-12-12T05:30:00Z"`
}

type ReadyResponse struct {
	Status string            `json:"status" example:"ready"`
	Checks map[string]string `json:"checks"`
	Time   string            `json:"time" example:"2026-12-12T05:30:00Z"`
}

// Health godoc
// @Summary      Liveness probe
// @Description  Returns basic server liveness status and current UTC timestamp.
// @Tags         Health
// @Produce      json
// @Success      200  {object}  HealthResponse
// @Router       /health [get]
func (h *Handler) Health(c *gin.Context) {
	c.JSON(http.StatusOK, HealthResponse{
		Status: "ok",
		Time:   time.Now().UTC().Format(time.RFC3339),
	})
}

// Ready godoc
// @Summary      Readiness probe
// @Description  Verifies connectivity to PostgreSQL and Redis dependencies.
// @Tags         Health
// @Produce      json
// @Success      200  {object}  ReadyResponse
// @Failure      503  {object}  ReadyResponse
// @Router       /ready [get]
func (h *Handler) Ready(c *gin.Context) {
	ctx, cancel := context.WithTimeout(c.Request.Context(), 3*time.Second)
	defer cancel()

	checks := map[string]string{
		"database": "up",
		"redis":    "up",
	}
	isReady := true

	if h.db != nil {
		if err := h.db.PingContext(ctx); err != nil {
			checks["database"] = "down: " + err.Error()
			isReady = false
		}
	} else {
		checks["database"] = "not_configured"
		isReady = false
	}

	if h.redis != nil {
		if err := h.redis.Ping(ctx).Err(); err != nil {
			checks["redis"] = "down: " + err.Error()
			isReady = false
		}
	} else {
		checks["redis"] = "not_configured"
		isReady = false
	}

	status := http.StatusOK
	state := "ready"
	if !isReady {
		status = http.StatusServiceUnavailable
		state = "unhealthy"
	}

	c.JSON(status, ReadyResponse{
		Status: state,
		Checks: checks,
		Time:   time.Now().UTC().Format(time.RFC3339),
	})
}

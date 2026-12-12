package auth

import (
	"time"

	"GoAuth/internal/auth/handler"
	"GoAuth/internal/auth/model"
	"GoAuth/internal/middleware"

	"github.com/gin-gonic/gin"
)

func RegisterRoutes(v1 *gin.RouterGroup, h *handler.AuthHandler, authMw *middleware.AuthMiddleware, rl *middleware.RateLimiter) {
	loginLimiter := noopMiddleware()
	registerLimiter := noopMiddleware()
	otpLimiter := noopMiddleware()
	refreshLimiter := noopMiddleware()

	if rl != nil {
		loginLimiter = rl.Limit("login", 10, time.Minute)
		registerLimiter = rl.Limit("register", 5, time.Minute)
		otpLimiter = rl.Limit("otp", 5, time.Minute)
		refreshLimiter = rl.Limit("refresh", 20, time.Minute)
	}

	authGroup := v1.Group("/auth")
	{
		authGroup.POST("/signup", registerLimiter, h.Signup)
		authGroup.POST("/verify-email", otpLimiter, h.VerifyEmail)
		authGroup.POST("/resend-verification", otpLimiter, h.ResendVerification)
		authGroup.POST("/login", loginLimiter, h.Login)
		authGroup.POST("/refresh", refreshLimiter, h.RefreshSession)
		authGroup.POST("/forgot-password", otpLimiter, h.ForgotPassword)
		authGroup.POST("/forgot-password/verify-otp", otpLimiter, h.VerifyForgotPasswordOTP)
		authGroup.POST("/password-reset", otpLimiter, h.PasswordReset)
	}

	protectedAuth := authGroup.Group("")
	protectedAuth.Use(authMw.RequireAuth())
	{
		protectedAuth.POST("/logout", h.Logout)
		protectedAuth.POST("/logout-all", h.LogoutAll)
		protectedAuth.POST("/change-password", h.ChangePassword)
		protectedAuth.GET("/sessions", h.ListSessions)
		protectedAuth.DELETE("/sessions/:id", h.RevokeSessionByID)
	}

	users := v1.Group("/users")
	users.Use(authMw.RequireAuth())
	{
		users.GET("/me", h.GetMe)
	}

	admin := v1.Group("/admin")
	admin.Use(authMw.RequireAuth(), middleware.RequireRoles(model.RoleAdmin))
	{
		admin.GET("/users", h.ListUsers)
		admin.PATCH("/users/:id/status", h.UpdateUserStatus)
	}
}

func noopMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		c.Next()
	}
}

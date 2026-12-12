package demo

import (
	"GoAuth/internal/auth/model"
	"GoAuth/internal/middleware"

	"github.com/gin-gonic/gin"
)

func RegisterRoutes(v1 *gin.RouterGroup, authMw *middleware.AuthMiddleware) {
	g := v1.Group("/demo")
	{
		g.GET("/public", Public)
		g.GET("/admin-only", authMw.RequireAuth(), middleware.RequireRoles(model.RoleAdmin), AdminOnly)
		g.GET("/owner-only/:id", authMw.RequireAuth(), middleware.RequireOwner("id"), OwnerOnly)
		g.GET("/owner-or-admin/:id", authMw.RequireAuth(), middleware.RequireOwnerOrRoles("id", model.RoleAdmin), OwnerOrAdmin)
	}
}

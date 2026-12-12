package demo

import (
	"net/http"

	"GoAuth/internal/middleware"

	"github.com/gin-gonic/gin"
)

func Public(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{
		"message": "public endpoint: accessible without authentication",
	})
}

func AdminOnly(c *gin.Context) {
	principal, _ := middleware.Principal(c)
	c.JSON(http.StatusOK, gin.H{
		"message": "admin only endpoint",
		"user_id": principal.UserID,
		"role":    principal.Role,
	})
}

func OwnerOnly(c *gin.Context) {
	principal, _ := middleware.Principal(c)
	c.JSON(http.StatusOK, gin.H{
		"message":     "owner only endpoint",
		"resource_id": c.Param("id"),
		"user_id":     principal.UserID,
	})
}

func OwnerOrAdmin(c *gin.Context) {
	principal, _ := middleware.Principal(c)
	c.JSON(http.StatusOK, gin.H{
		"message":     "owner or admin endpoint",
		"resource_id": c.Param("id"),
		"user_id":     principal.UserID,
		"role":        principal.Role,
	})
}

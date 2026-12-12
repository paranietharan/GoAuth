package middleware

import (
	"GoAuth/internal/auth/model"
	apperrors "GoAuth/internal/errors"

	"github.com/gin-gonic/gin"
)

func RequireRoles(allowedRoles ...model.Role) gin.HandlerFunc {
	allowed := make(map[model.Role]struct{}, len(allowedRoles))
	for _, role := range allowedRoles {
		allowed[role] = struct{}{}
	}

	return func(c *gin.Context) {
		principal, ok := Principal(c)
		if !ok {
			apperrors.Write(c, apperrors.ErrForbidden)
			return
		}
		if _, exists := allowed[principal.Role]; !exists {
			apperrors.Write(c, apperrors.ErrForbidden)
			return
		}
		c.Next()
	}
}

func RequireOwner(paramName string) gin.HandlerFunc {
	return func(c *gin.Context) {
		principal, ok := Principal(c)
		if !ok {
			apperrors.Write(c, apperrors.ErrForbidden)
			return
		}
		targetID := c.Param(paramName)
		if targetID == "" || principal.UserID != targetID {
			apperrors.Write(c, apperrors.ErrForbidden)
			return
		}
		c.Next()
	}
}

func RequireOwnerOrRoles(paramName string, allowedRoles ...model.Role) gin.HandlerFunc {
	allowed := make(map[model.Role]struct{}, len(allowedRoles))
	for _, role := range allowedRoles {
		allowed[role] = struct{}{}
	}

	return func(c *gin.Context) {
		principal, ok := Principal(c)
		if !ok {
			apperrors.Write(c, apperrors.ErrForbidden)
			return
		}
		targetID := c.Param(paramName)
		if targetID != "" && principal.UserID == targetID {
			c.Next()
			return
		}
		if _, exists := allowed[principal.Role]; exists {
			c.Next()
			return
		}
		apperrors.Write(c, apperrors.ErrForbidden)
	}
}

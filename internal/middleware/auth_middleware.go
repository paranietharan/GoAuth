package middleware

import (
	"strings"
	"time"

	"GoAuth/internal/auth/model"
	"GoAuth/internal/auth/repository"
	"GoAuth/internal/auth/service"
	apperrors "GoAuth/internal/errors"

	"github.com/gin-gonic/gin"
)

const principalContextKey = "auth_principal"

type AuthMiddleware struct {
	jwtSecret   string
	sessionRepo repository.SessionRepository
	userRepo    repository.UserRepository
}

func NewAuthMiddleware(jwtSecret string, sessionRepo repository.SessionRepository, userRepo repository.UserRepository) *AuthMiddleware {
	return &AuthMiddleware{
		jwtSecret:   jwtSecret,
		sessionRepo: sessionRepo,
		userRepo:    userRepo,
	}
}

func SetPrincipal(c *gin.Context, p model.Principal) {
	c.Set(principalContextKey, p)
}

func Principal(c *gin.Context) (model.Principal, bool) {
	val, ok := c.Get(principalContextKey)
	if !ok {
		return model.Principal{}, false
	}
	p, ok := val.(model.Principal)
	return p, ok
}

func (m *AuthMiddleware) RequireAuth() gin.HandlerFunc {
	return func(c *gin.Context) {
		authHeader := c.GetHeader("Authorization")
		if !strings.HasPrefix(authHeader, "Bearer ") {
			apperrors.Write(c, apperrors.ErrUnauthorized)
			return
		}
		token := strings.TrimSpace(strings.TrimPrefix(authHeader, "Bearer "))
		if token == "" {
			apperrors.Write(c, apperrors.ErrUnauthorized)
			return
		}

		claims, err := service.ParseAccessToken(m.jwtSecret, token)
		if err != nil || strings.TrimSpace(claims.Subject) == "" || strings.TrimSpace(claims.SID) == "" {
			apperrors.Write(c, apperrors.ErrUnauthorized)
			return
		}

		session, err := m.sessionRepo.GetByAccessTokenHash(c.Request.Context(), service.HashToken(token))
		if err != nil {
			apperrors.Write(c, apperrors.ErrUnauthorized)
			return
		}
		if session.IsRevoked || session.AccessExpired(time.Now().UTC()) || session.ID.String() != claims.SID {
			apperrors.Write(c, apperrors.ErrUnauthorized)
			return
		}

		role := model.Role(claims.Role)
		email := claims.Email
		if m.userRepo != nil {
			user, err := m.userRepo.GetByID(c.Request.Context(), session.UserID)
			if err != nil || !user.IsActive {
				apperrors.Write(c, apperrors.ErrForbidden)
				return
			}
			role = user.Role
			email = user.Email
		}

		if !role.IsValid() {
			apperrors.Write(c, apperrors.ErrUnauthorized)
			return
		}

		SetPrincipal(c, model.Principal{
			UserID:    claims.Subject,
			Email:     email,
			Role:      role,
			SessionID: claims.SID,
		})
		c.Next()
	}
}

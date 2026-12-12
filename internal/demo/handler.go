package demo

import (
	"net/http"

	_ "GoAuth/internal/errors"
	"GoAuth/internal/middleware"

	"github.com/gin-gonic/gin"
)

type PublicResponse struct {
	Message string `json:"message" example:"public endpoint: accessible without authentication"`
}

type AdminOnlyResponse struct {
	Message string `json:"message" example:"admin only endpoint"`
	UserID  string `json:"user_id"`
	Role    string `json:"role" example:"ADMIN"`
}

type OwnerOnlyResponse struct {
	Message    string `json:"message" example:"owner only endpoint"`
	ResourceID string `json:"resource_id"`
	UserID     string `json:"user_id"`
}

type OwnerOrAdminResponse struct {
	Message    string `json:"message" example:"owner or admin endpoint"`
	ResourceID string `json:"resource_id"`
	UserID     string `json:"user_id"`
	Role       string `json:"role" example:"USER"`
}

// Public godoc
// @Summary      Public demo endpoint
// @Description  Accessible without authentication.
// @Tags         Demo
// @Produce      json
// @Success      200  {object}  PublicResponse
// @Router       /api/v1/demo/public [get]
func Public(c *gin.Context) {
	c.JSON(http.StatusOK, PublicResponse{
		Message: "public endpoint: accessible without authentication",
	})
}

// AdminOnly godoc
// @Summary      Admin-only demo endpoint
// @Description  Requires authentication and the ADMIN role.
// @Tags         Demo
// @Produce      json
// @Security     BearerAuth
// @Success      200  {object}  AdminOnlyResponse
// @Failure      401  {object}  errors.ErrorEnvelope
// @Failure      403  {object}  errors.ErrorEnvelope
// @Router       /api/v1/demo/admin-only [get]
func AdminOnly(c *gin.Context) {
	principal, _ := middleware.Principal(c)
	c.JSON(http.StatusOK, AdminOnlyResponse{
		Message: "admin only endpoint",
		UserID:  principal.UserID,
		Role:    string(principal.Role),
	})
}

// OwnerOnly godoc
// @Summary      Owner-only demo endpoint
// @Description  Requires the authenticated user's ID to match the resource ID path parameter.
// @Tags         Demo
// @Produce      json
// @Security     BearerAuth
// @Param        id   path      string  true  "Owner User ID"
// @Success      200  {object}  OwnerOnlyResponse
// @Failure      401  {object}  errors.ErrorEnvelope
// @Failure      403  {object}  errors.ErrorEnvelope
// @Router       /api/v1/demo/owner-only/{id} [get]
func OwnerOnly(c *gin.Context) {
	principal, _ := middleware.Principal(c)
	c.JSON(http.StatusOK, OwnerOnlyResponse{
		Message:    "owner only endpoint",
		ResourceID: c.Param("id"),
		UserID:     principal.UserID,
	})
}

// OwnerOrAdmin godoc
// @Summary      Owner-or-admin demo endpoint
// @Description  Accessible by the resource owner or a user with the ADMIN role.
// @Tags         Demo
// @Produce      json
// @Security     BearerAuth
// @Param        id   path      string  true  "Owner User ID"
// @Success      200  {object}  OwnerOrAdminResponse
// @Failure      401  {object}  errors.ErrorEnvelope
// @Failure      403  {object}  errors.ErrorEnvelope
// @Router       /api/v1/demo/owner-or-admin/{id} [get]
func OwnerOrAdmin(c *gin.Context) {
	principal, _ := middleware.Principal(c)
	c.JSON(http.StatusOK, OwnerOrAdminResponse{
		Message:    "owner or admin endpoint",
		ResourceID: c.Param("id"),
		UserID:     principal.UserID,
		Role:       string(principal.Role),
	})
}

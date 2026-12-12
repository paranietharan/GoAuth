package handler

import (
	"errors"
	"net/http"
	"reflect"
	"strconv"
	"strings"

	"GoAuth/internal/auth/dto"
	"GoAuth/internal/auth/service"
	apperrors "GoAuth/internal/errors"
	"GoAuth/internal/middleware"

	"github.com/gin-gonic/gin"
	"github.com/go-playground/validator/v10"
)

type AuthHandler struct {
	authService *service.AuthService
	validate    *validator.Validate
}

func NewAuthHandler(authService *service.AuthService) *AuthHandler {
	v := validator.New(validator.WithRequiredStructEnabled())
	v.RegisterTagNameFunc(func(fld reflect.StructField) string {
		name := strings.SplitN(fld.Tag.Get("json"), ",", 2)[0]
		if name == "-" || name == "" {
			return fld.Name
		}
		return name
	})
	return &AuthHandler{authService: authService, validate: v}
}

func (h *AuthHandler) Signup(c *gin.Context) {
	var req dto.SignupRequest
	if appErr := h.bindAndValidate(c, &req); appErr != nil {
		apperrors.Write(c, appErr)
		return
	}
	if appErr := h.authService.Signup(c.Request.Context(), req); appErr != nil {
		apperrors.Write(c, appErr)
		return
	}
	c.JSON(http.StatusCreated, dto.MessageResponse{Message: "signup successful, please verify email"})
}

func (h *AuthHandler) ResendVerification(c *gin.Context) {
	var req dto.ResendVerificationRequest
	if appErr := h.bindAndValidate(c, &req); appErr != nil {
		apperrors.Write(c, appErr)
		return
	}
	if appErr := h.authService.ResendVerification(c.Request.Context(), req); appErr != nil {
		apperrors.Write(c, appErr)
		return
	}
	c.JSON(http.StatusOK, dto.MessageResponse{Message: "if the account is unverified, a verification code has been sent"})
}

func (h *AuthHandler) Login(c *gin.Context) {
	var req dto.LoginRequest
	if appErr := h.bindAndValidate(c, &req); appErr != nil {
		apperrors.Write(c, appErr)
		return
	}
	resp, appErr := h.authService.Login(c.Request.Context(), req, requestMeta(c))
	if appErr != nil {
		apperrors.Write(c, appErr)
		return
	}
	c.JSON(http.StatusOK, resp)
}

func (h *AuthHandler) VerifyEmail(c *gin.Context) {
	var req dto.VerifyEmailRequest
	if appErr := h.bindAndValidate(c, &req); appErr != nil {
		apperrors.Write(c, appErr)
		return
	}
	if appErr := h.authService.VerifyEmail(c.Request.Context(), req); appErr != nil {
		apperrors.Write(c, appErr)
		return
	}
	c.JSON(http.StatusOK, dto.MessageResponse{Message: "email verified"})
}

func (h *AuthHandler) Logout(c *gin.Context) {
	var req dto.LogoutRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		req = dto.LogoutRequest{}
	}
	principal, ok := middleware.Principal(c)
	if !ok {
		apperrors.Write(c, apperrors.ErrUnauthorized)
		return
	}
	if appErr := h.authService.Logout(c.Request.Context(), principal, req.RefreshToken); appErr != nil {
		apperrors.Write(c, appErr)
		return
	}
	c.JSON(http.StatusOK, dto.MessageResponse{Message: "logout successful"})
}

func (h *AuthHandler) RefreshSession(c *gin.Context) {
	var req dto.RefreshSessionRequest
	if appErr := h.bindAndValidate(c, &req); appErr != nil {
		apperrors.Write(c, appErr)
		return
	}
	resp, appErr := h.authService.RefreshSession(c.Request.Context(), req.RefreshToken, requestMeta(c))
	if appErr != nil {
		apperrors.Write(c, appErr)
		return
	}
	c.JSON(http.StatusOK, resp)
}

func (h *AuthHandler) ListSessions(c *gin.Context) {
	principal, ok := middleware.Principal(c)
	if !ok {
		apperrors.Write(c, apperrors.ErrUnauthorized)
		return
	}
	resp, appErr := h.authService.ListSessions(c.Request.Context(), principal)
	if appErr != nil {
		apperrors.Write(c, appErr)
		return
	}
	c.JSON(http.StatusOK, resp)
}

func (h *AuthHandler) RevokeSessionByID(c *gin.Context) {
	principal, ok := middleware.Principal(c)
	if !ok {
		apperrors.Write(c, apperrors.ErrUnauthorized)
		return
	}
	sessionID := c.Param("id")
	if sessionID == "" {
		apperrors.Write(c, apperrors.ErrValidationFailed)
		return
	}
	if appErr := h.authService.RevokeSession(c.Request.Context(), principal, sessionID); appErr != nil {
		apperrors.Write(c, appErr)
		return
	}
	c.JSON(http.StatusOK, dto.MessageResponse{Message: "session revoked"})
}

func (h *AuthHandler) LogoutAll(c *gin.Context) {
	principal, ok := middleware.Principal(c)
	if !ok {
		apperrors.Write(c, apperrors.ErrUnauthorized)
		return
	}
	if appErr := h.authService.LogoutAll(c.Request.Context(), principal); appErr != nil {
		apperrors.Write(c, appErr)
		return
	}
	c.JSON(http.StatusOK, dto.MessageResponse{Message: "logged out from all sessions"})
}

func (h *AuthHandler) ChangePassword(c *gin.Context) {
	principal, ok := middleware.Principal(c)
	if !ok {
		apperrors.Write(c, apperrors.ErrUnauthorized)
		return
	}
	var req dto.ChangePasswordRequest
	if appErr := h.bindAndValidate(c, &req); appErr != nil {
		apperrors.Write(c, appErr)
		return
	}
	if appErr := h.authService.ChangePassword(c.Request.Context(), principal, req); appErr != nil {
		apperrors.Write(c, appErr)
		return
	}
	c.JSON(http.StatusOK, dto.MessageResponse{Message: "password changed successfully"})
}

func (h *AuthHandler) GetMe(c *gin.Context) {
	principal, ok := middleware.Principal(c)
	if !ok {
		apperrors.Write(c, apperrors.ErrUnauthorized)
		return
	}
	user, appErr := h.authService.GetMe(c.Request.Context(), principal)
	if appErr != nil {
		apperrors.Write(c, appErr)
		return
	}
	c.JSON(http.StatusOK, user)
}

func (h *AuthHandler) ListUsers(c *gin.Context) {
	limit := 20
	offset := 0
	if l := c.Query("limit"); l != "" {
		if parsed, err := strconv.Atoi(l); err == nil && parsed > 0 {
			limit = parsed
			if limit > 100 {
				limit = 100
			}
		}
	}
	if o := c.Query("offset"); o != "" {
		if parsed, err := strconv.Atoi(o); err == nil && parsed >= 0 {
			offset = parsed
		}
	}
	users, appErr := h.authService.ListUsers(c.Request.Context(), limit, offset)
	if appErr != nil {
		apperrors.Write(c, appErr)
		return
	}
	c.JSON(http.StatusOK, users)
}

func (h *AuthHandler) UpdateUserStatus(c *gin.Context) {
	principal, ok := middleware.Principal(c)
	if !ok {
		apperrors.Write(c, apperrors.ErrUnauthorized)
		return
	}
	userID := c.Param("id")
	if userID == "" {
		apperrors.Write(c, apperrors.ErrValidationFailed)
		return
	}
	var req dto.UpdateUserStatusRequest
	if appErr := h.bindAndValidate(c, &req); appErr != nil {
		apperrors.Write(c, appErr)
		return
	}
	if req.IsActive == nil {
		apperrors.Write(c, apperrors.ErrValidationFailed)
		return
	}
	if appErr := h.authService.UpdateUserStatus(c.Request.Context(), principal, userID, *req.IsActive); appErr != nil {
		apperrors.Write(c, appErr)
		return
	}
	c.JSON(http.StatusOK, dto.MessageResponse{Message: "user status updated"})
}

func (h *AuthHandler) ForgotPassword(c *gin.Context) {
	var req dto.ForgotPasswordRequest
	if appErr := h.bindAndValidate(c, &req); appErr != nil {
		apperrors.Write(c, appErr)
		return
	}
	if appErr := h.authService.ForgotPassword(c.Request.Context(), req); appErr != nil {
		apperrors.Write(c, appErr)
		return
	}
	c.JSON(http.StatusOK, dto.MessageResponse{Message: "if account exists, otp sent"})
}

func (h *AuthHandler) VerifyForgotPasswordOTP(c *gin.Context) {
	var req dto.ForgotPasswordOTPVerifyRequest
	if appErr := h.bindAndValidate(c, &req); appErr != nil {
		apperrors.Write(c, appErr)
		return
	}
	resp, appErr := h.authService.VerifyForgotPasswordOTP(c.Request.Context(), req)
	if appErr != nil {
		apperrors.Write(c, appErr)
		return
	}
	c.JSON(http.StatusOK, resp)
}

func (h *AuthHandler) PasswordReset(c *gin.Context) {
	var req dto.PasswordResetRequest
	if appErr := h.bindAndValidate(c, &req); appErr != nil {
		apperrors.Write(c, appErr)
		return
	}
	if appErr := h.authService.ResetPassword(c.Request.Context(), req); appErr != nil {
		apperrors.Write(c, appErr)
		return
	}
	c.JSON(http.StatusOK, dto.MessageResponse{Message: "password reset successful"})
}

func (h *AuthHandler) bindAndValidate(c *gin.Context, req any) *apperrors.AppError {
	if err := c.ShouldBindJSON(req); err != nil {
		return apperrors.ErrValidationFailed
	}
	if err := h.validate.Struct(req); err != nil {
		var valErrs validator.ValidationErrors
		if errors.As(err, &valErrs) {
			details := make(map[string]string, len(valErrs))
			for _, fe := range valErrs {
				details[fe.Field()] = validationMessage(fe)
			}
			return apperrors.WithDetails(apperrors.ErrValidationFailed, details)
		}
		return apperrors.ErrValidationFailed
	}
	return nil
}

func validationMessage(fe validator.FieldError) string {
	switch fe.Tag() {
	case "required":
		return "is required"
	case "email":
		return "must be a valid email address"
	case "min":
		return "must be at least " + fe.Param() + " characters"
	case "max":
		return "must be at most " + fe.Param() + " characters"
	case "len":
		return "must be exactly " + fe.Param() + " characters"
	case "numeric":
		return "must contain only digits"
	default:
		return "is invalid"
	}
}

func requestMeta(c *gin.Context) service.RequestMeta {
	userAgent := strings.TrimSpace(c.Request.UserAgent())
	return service.RequestMeta{
		IPAddress: strings.TrimSpace(c.ClientIP()),
		UserAgent: userAgent,
		Device:    deriveDevice(userAgent),
	}
}

func deriveDevice(userAgent string) string {
	ua := strings.ToLower(userAgent)
	switch {
	case strings.Contains(ua, "iphone"):
		return "iPhone"
	case strings.Contains(ua, "ipad"):
		return "iPad"
	case strings.Contains(ua, "android"):
		return "Android"
	case strings.Contains(ua, "windows"):
		return "Windows"
	case strings.Contains(ua, "macintosh") || strings.Contains(ua, "mac os"):
		return "macOS"
	case strings.Contains(ua, "linux"):
		return "Linux"
	default:
		return "Unknown Device"
	}
}

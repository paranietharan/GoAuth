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

// Signup godoc
// @Summary      Register a new user account
// @Description  Creates a new user account and sends an email verification OTP.
// @Tags         Auth
// @Accept       json
// @Produce      json
// @Param        payload  body      dto.SignupRequest  true  "Signup payload"
// @Success      201      {object}  dto.MessageResponse
// @Failure      400      {object}  errors.ErrorEnvelope
// @Failure      409      {object}  errors.ErrorEnvelope
// @Failure      429      {object}  errors.ErrorEnvelope
// @Router       /api/v1/auth/signup [post]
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

// ResendVerification godoc
// @Summary      Resend email verification OTP
// @Description  Sends a new email verification OTP if the account exists and is unverified.
// @Tags         Auth
// @Accept       json
// @Produce      json
// @Param        payload  body      dto.ResendVerificationRequest  true  "Resend verification payload"
// @Success      200      {object}  dto.MessageResponse
// @Failure      400      {object}  errors.ErrorEnvelope
// @Failure      429      {object}  errors.ErrorEnvelope
// @Router       /api/v1/auth/resend-verification [post]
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

// Login godoc
// @Summary      Authenticate user and create session
// @Description  Authenticates credentials and returns a JWT access token, rotating refresh token, and user profile.
// @Tags         Auth
// @Accept       json
// @Produce      json
// @Param        payload  body      dto.LoginRequest  true  "Login credentials"
// @Success      200      {object}  dto.AuthTokensResponse
// @Failure      400      {object}  errors.ErrorEnvelope
// @Failure      401      {object}  errors.ErrorEnvelope
// @Failure      403      {object}  errors.ErrorEnvelope
// @Failure      429      {object}  errors.ErrorEnvelope
// @Router       /api/v1/auth/login [post]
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

// VerifyEmail godoc
// @Summary      Verify user email address
// @Description  Verifies a user's email address using the 6-digit OTP sent during signup.
// @Tags         Auth
// @Accept       json
// @Produce      json
// @Param        payload  body      dto.VerifyEmailRequest  true  "Email verification OTP payload"
// @Success      200      {object}  dto.MessageResponse
// @Failure      400      {object}  errors.ErrorEnvelope
// @Failure      429      {object}  errors.ErrorEnvelope
// @Router       /api/v1/auth/verify-email [post]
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

// Logout godoc
// @Summary      Logout current session
// @Description  Revokes the current authenticated session (and optionally a provided refresh token).
// @Tags         Auth
// @Accept       json
// @Produce      json
// @Security     BearerAuth
// @Param        payload  body      dto.LogoutRequest  false  "Optional refresh token"
// @Success      200      {object}  dto.MessageResponse
// @Failure      401      {object}  errors.ErrorEnvelope
// @Router       /api/v1/auth/logout [post]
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

// RefreshSession godoc
// @Summary      Rotate refresh token and issue new tokens
// @Description  Validates the refresh token, rotates the session family, and returns fresh access and refresh tokens. Detects reuse and revokes the family if compromised.
// @Tags         Auth
// @Accept       json
// @Produce      json
// @Param        payload  body      dto.RefreshSessionRequest  true  "Refresh token payload"
// @Success      200      {object}  dto.AuthTokensResponse
// @Failure      400      {object}  errors.ErrorEnvelope
// @Failure      401      {object}  errors.ErrorEnvelope
// @Failure      429      {object}  errors.ErrorEnvelope
// @Router       /api/v1/auth/refresh [post]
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

// ListSessions godoc
// @Summary      List active sessions
// @Description  Returns all sessions belonging to the authenticated user.
// @Tags         Sessions
// @Produce      json
// @Security     BearerAuth
// @Success      200  {object}  dto.SessionsResponse
// @Failure      401  {object}  errors.ErrorEnvelope
// @Router       /api/v1/auth/sessions [get]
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

// RevokeSessionByID godoc
// @Summary      Revoke a specific session
// @Description  Revokes a single session by ID for the authenticated user.
// @Tags         Sessions
// @Produce      json
// @Security     BearerAuth
// @Param        id   path      string  true  "Session ID"
// @Success      200  {object}  dto.MessageResponse
// @Failure      400  {object}  errors.ErrorEnvelope
// @Failure      401  {object}  errors.ErrorEnvelope
// @Failure      404  {object}  errors.ErrorEnvelope
// @Router       /api/v1/auth/sessions/{id} [delete]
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

// LogoutAll godoc
// @Summary      Logout from all sessions
// @Description  Revokes all active sessions for the authenticated user across all devices.
// @Tags         Sessions
// @Produce      json
// @Security     BearerAuth
// @Success      200  {object}  dto.MessageResponse
// @Failure      401  {object}  errors.ErrorEnvelope
// @Router       /api/v1/auth/logout-all [post]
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

// ChangePassword godoc
// @Summary      Change password
// @Description  Updates the authenticated user's password and atomically revokes existing sessions.
// @Tags         Auth
// @Accept       json
// @Produce      json
// @Security     BearerAuth
// @Param        payload  body      dto.ChangePasswordRequest  true  "Password change payload"
// @Success      200      {object}  dto.MessageResponse
// @Failure      400      {object}  errors.ErrorEnvelope
// @Failure      401      {object}  errors.ErrorEnvelope
// @Router       /api/v1/auth/change-password [post]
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

// GetMe godoc
// @Summary      Get current user profile
// @Description  Returns the profile details of the currently authenticated user.
// @Tags         Users
// @Produce      json
// @Security     BearerAuth
// @Success      200  {object}  dto.UserProfileResponse
// @Failure      401  {object}  errors.ErrorEnvelope
// @Router       /api/v1/users/me [get]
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

// ListUsers godoc
// @Summary      List all users (Admin)
// @Description  Returns a paginated list of users. Requires ADMIN role.
// @Tags         Admin
// @Produce      json
// @Security     BearerAuth
// @Param        limit   query     int  false  "Maximum number of users to return (1-100)"  default(20)
// @Param        offset  query     int  false  "Pagination offset"                          default(0)
// @Success      200     {object}  dto.UsersListResponse
// @Failure      401     {object}  errors.ErrorEnvelope
// @Failure      403     {object}  errors.ErrorEnvelope
// @Router       /api/v1/admin/users [get]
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

// UpdateUserStatus godoc
// @Summary      Activate or deactivate a user (Admin)
// @Description  Enables or disables a user account by ID. Requires ADMIN role.
// @Tags         Admin
// @Accept       json
// @Produce      json
// @Security     BearerAuth
// @Param        id       path      string                       true  "User ID"
// @Param        payload  body      dto.UpdateUserStatusRequest  true  "Account status payload"
// @Success      200      {object}  dto.MessageResponse
// @Failure      400      {object}  errors.ErrorEnvelope
// @Failure      401      {object}  errors.ErrorEnvelope
// @Failure      403      {object}  errors.ErrorEnvelope
// @Failure      404      {object}  errors.ErrorEnvelope
// @Router       /api/v1/admin/users/{id}/status [patch]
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

// ForgotPassword godoc
// @Summary      Request password reset OTP
// @Description  Sends a 6-digit password reset OTP to the email address if an account exists.
// @Tags         Password Reset
// @Accept       json
// @Produce      json
// @Param        payload  body      dto.ForgotPasswordRequest  true  "Forgot password payload"
// @Success      200      {object}  dto.MessageResponse
// @Failure      400      {object}  errors.ErrorEnvelope
// @Failure      429      {object}  errors.ErrorEnvelope
// @Router       /api/v1/auth/forgot-password [post]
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

// VerifyForgotPasswordOTP godoc
// @Summary      Verify password reset OTP
// @Description  Verifies the password reset OTP and issues a short-lived temporary reset token.
// @Tags         Password Reset
// @Accept       json
// @Produce      json
// @Param        payload  body      dto.ForgotPasswordOTPVerifyRequest  true  "OTP verification payload"
// @Success      200      {object}  dto.ForgotPasswordOTPVerifyResponse
// @Failure      400      {object}  errors.ErrorEnvelope
// @Failure      429      {object}  errors.ErrorEnvelope
// @Router       /api/v1/auth/forgot-password/verify-otp [post]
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

// PasswordReset godoc
// @Summary      Reset password with temporary token
// @Description  Completes the password reset flow using the temporary token obtained from OTP verification.
// @Tags         Password Reset
// @Accept       json
// @Produce      json
// @Param        payload  body      dto.PasswordResetRequest  true  "Password reset payload"
// @Success      200      {object}  dto.MessageResponse
// @Failure      400      {object}  errors.ErrorEnvelope
// @Failure      429      {object}  errors.ErrorEnvelope
// @Router       /api/v1/auth/password-reset [post]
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

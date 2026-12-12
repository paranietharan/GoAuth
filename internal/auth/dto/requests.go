package dto

type SignupRequest struct {
	Email    string `json:"email" validate:"required,email,max=320"`
	Password string `json:"password" validate:"required,min=8,max=72"`
}

type VerifyEmailRequest struct {
	Email string `json:"email" validate:"required,email,max=320"`
	OTP   string `json:"otp" validate:"required,len=6,numeric"`
}

type ResendVerificationRequest struct {
	Email string `json:"email" validate:"required,email,max=320"`
}

type LoginRequest struct {
	Email    string `json:"email" validate:"required,email,max=320"`
	Password string `json:"password" validate:"required"`
}

type LogoutRequest struct {
	RefreshToken string `json:"refresh_token"`
}

type RefreshSessionRequest struct {
	RefreshToken string `json:"refresh_token" validate:"required"`
}

type ChangePasswordRequest struct {
	CurrentPassword string `json:"current_password" validate:"required"`
	NewPassword     string `json:"new_password" validate:"required,min=8,max=72"`
}

type ForgotPasswordRequest struct {
	Email string `json:"email" validate:"required,email,max=320"`
}

type ForgotPasswordOTPVerifyRequest struct {
	Email string `json:"email" validate:"required,email,max=320"`
	OTP   string `json:"otp" validate:"required,len=6,numeric"`
}

type PasswordResetRequest struct {
	Email       string `json:"email" validate:"required,email,max=320"`
	NewPassword string `json:"new_password" validate:"required,min=8,max=72"`
	TempToken   string `json:"temp_token" validate:"required"`
}

type UpdateUserStatusRequest struct {
	IsActive *bool `json:"is_active" validate:"required"`
}

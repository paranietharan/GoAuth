package dto

type MessageResponse struct {
	Message string `json:"message"`
}

type UserProfileResponse struct {
	ID              string `json:"id"`
	Email           string `json:"email"`
	Role            string `json:"role"`
	IsActive        bool   `json:"is_active"`
	IsEmailVerified bool   `json:"is_email_verified"`
}

type AuthTokensResponse struct {
	AccessToken  string              `json:"access_token"`
	RefreshToken string              `json:"refresh_token"`
	User         UserProfileResponse `json:"user"`
}

type SessionItemResponse struct {
	ID               string `json:"id"`
	AccessExpiresAt  string `json:"access_expires_at"`
	RefreshExpiresAt string `json:"refresh_expires_at"`
	IPAddress        string `json:"ip_address,omitempty"`
	UserAgent        string `json:"user_agent,omitempty"`
	Device           string `json:"device,omitempty"`
	IsRevoked        bool   `json:"is_revoked"`
	CreatedAt        string `json:"created_at"`
}

type SessionsResponse struct {
	Sessions []SessionItemResponse `json:"sessions"`
}

type UsersListResponse struct {
	Users  []UserProfileResponse `json:"users"`
	Total  int                   `json:"total"`
	Limit  int                   `json:"limit"`
	Offset int                   `json:"offset"`
}

type ForgotPasswordOTPVerifyResponse struct {
	TempToken string `json:"temp_token"`
}

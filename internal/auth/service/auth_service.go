package service

import (
	"context"
	"database/sql"
	"log/slog"
	"strings"
	"time"

	"GoAuth/internal/auth/dto"
	"GoAuth/internal/auth/model"
	"GoAuth/internal/auth/repository"
	apperrors "GoAuth/internal/errors"
	"GoAuth/internal/logger"

	"github.com/google/uuid"
)

const maxOTPAttempts = 5

func NewAuthService(
	userRepo repository.UserRepository,
	sessionRepo repository.SessionRepository,
	otpRepo repository.OTPRepository,
	emailSender EmailSender,
	cfg AuthConfig,
	log *slog.Logger,
) *AuthService {
	if cfg.BcryptCost == 0 {
		cfg.BcryptCost = 12
	}
	if cfg.AccessTokenTTL == 0 {
		cfg.AccessTokenTTL = 15 * time.Minute
	}
	if cfg.RefreshTokenTTL == 0 {
		cfg.RefreshTokenTTL = 30 * 24 * time.Hour
	}
	if cfg.EmailVerificationTTL == 0 {
		cfg.EmailVerificationTTL = 10 * time.Minute
	}
	if cfg.ForgotPasswordOTPTTL == 0 {
		cfg.ForgotPasswordOTPTTL = 10 * time.Minute
	}
	if cfg.ResetTempTokenTTL == 0 {
		cfg.ResetTempTokenTTL = 15 * time.Minute
	}
	if log == nil {
		log = slog.Default()
	}

	dummyHash, _ := HashPassword("goauth-dummy-timing-password", cfg.BcryptCost)

	return &AuthService{
		userRepo:          userRepo,
		sessionRepo:       sessionRepo,
		otpRepo:           otpRepo,
		emailSender:       emailSender,
		cfg:               cfg,
		logger:            log,
		dummyPasswordHash: dummyHash,
	}
}

func (s *AuthService) Signup(ctx context.Context, req dto.SignupRequest) *apperrors.AppError {
	normalizedEmail := normalizeEmail(req.Email)

	exists, err := s.userRepo.IsEmailTaken(ctx, normalizedEmail)
	if err != nil {
		s.logger.ErrorContext(ctx, "signup email check failed", "error", err)
		return apperrors.Wrap(apperrors.ErrInternal.Code, apperrors.ErrInternal.Message, apperrors.ErrInternal.HTTPStatus, err)
	}
	if exists {
		return apperrors.ErrUserAlreadyExists
	}

	passwordHash, err := HashPassword(req.Password, s.cfg.BcryptCost)
	if err != nil {
		s.logger.ErrorContext(ctx, "signup password hash failed", "error", err)
		return apperrors.Wrap(apperrors.ErrInternal.Code, apperrors.ErrInternal.Message, apperrors.ErrInternal.HTTPStatus, err)
	}

	now := nowUTC()
	user := &model.User{
		ID:              uuid.New(),
		Email:           normalizedEmail,
		PasswordHash:    passwordHash,
		Role:            model.RoleUser,
		IsActive:        true,
		IsEmailVerified: false,
		CreatedAt:       now,
		UpdatedAt:       now,
	}
	if err := s.userRepo.Create(ctx, user); err != nil {
		if isUniqueViolation(err) {
			return apperrors.ErrUserAlreadyExists
		}
		s.logger.ErrorContext(ctx, "signup user create failed", "error", err)
		return apperrors.Wrap(apperrors.ErrInternal.Code, apperrors.ErrInternal.Message, apperrors.ErrInternal.HTTPStatus, err)
	}

	if appErr := s.issueVerificationOTP(ctx, user.Email); appErr != nil {
		return appErr
	}

	s.logger.InfoContext(ctx, "signup success", "email", normalizedEmail)
	return nil
}

func (s *AuthService) ResendVerification(ctx context.Context, req dto.ResendVerificationRequest) *apperrors.AppError {
	normalizedEmail := normalizeEmail(req.Email)
	user, err := s.userRepo.GetByEmail(ctx, normalizedEmail)
	if err != nil {
		if err == sql.ErrNoRows {
			return nil
		}
		s.logger.ErrorContext(ctx, "resend verification user lookup failed", "error", err)
		return apperrors.Wrap(apperrors.ErrInternal.Code, apperrors.ErrInternal.Message, apperrors.ErrInternal.HTTPStatus, err)
	}
	if !user.IsActive || user.IsEmailVerified {
		return nil
	}
	return s.issueVerificationOTP(ctx, user.Email)
}

func (s *AuthService) issueVerificationOTP(ctx context.Context, normalizedEmail string) *apperrors.AppError {
	otp, err := randomOTP6()
	if err != nil {
		s.logger.ErrorContext(ctx, "verification otp generation failed", "error", err)
		return apperrors.Wrap(apperrors.ErrInternal.Code, apperrors.ErrInternal.Message, apperrors.ErrInternal.HTTPStatus, err)
	}
	if err := s.otpRepo.SetEmailVerificationOTP(ctx, normalizedEmail, otp, s.cfg.EmailVerificationTTL); err != nil {
		s.logger.ErrorContext(ctx, "verification otp save failed", "error", err)
		return apperrors.Wrap(apperrors.ErrInternal.Code, apperrors.ErrInternal.Message, apperrors.ErrInternal.HTTPStatus, err)
	}
	_ = s.otpRepo.DeleteEmailVerificationAttempts(ctx, normalizedEmail)

	expiryMinutes := int(s.cfg.EmailVerificationTTL.Minutes())
	if err := s.emailSender.SendSignupEmail(normalizedEmail, otp, expiryMinutes); err != nil {
		s.logger.ErrorContext(ctx, "failed to send verification email", "error", err, "email", normalizedEmail)
	}
	return nil
}

func (s *AuthService) Login(ctx context.Context, req dto.LoginRequest, meta RequestMeta) (*dto.AuthTokensResponse, *apperrors.AppError) {
	normalizedEmail := normalizeEmail(req.Email)
	user, err := s.userRepo.GetByEmail(ctx, normalizedEmail)
	if err != nil {
		if err == sql.ErrNoRows {
			_ = CheckPasswordHash(req.Password, s.dummyPasswordHash)
			logger.Audit(ctx, s.logger, "login_failed", "email", normalizedEmail, "ip", meta.IPAddress)
			return nil, apperrors.ErrInvalidCredentials
		}
		s.logger.ErrorContext(ctx, "login user lookup failed", "error", err)
		return nil, apperrors.Wrap(apperrors.ErrInternal.Code, apperrors.ErrInternal.Message, apperrors.ErrInternal.HTTPStatus, err)
	}

	if !CheckPasswordHash(req.Password, user.PasswordHash) {
		logger.Audit(ctx, s.logger, "login_failed", "user_id", user.ID.String(), "ip", meta.IPAddress)
		return nil, apperrors.ErrInvalidCredentials
	}
	if !user.IsActive {
		return nil, apperrors.ErrForbidden
	}
	if !user.IsEmailVerified {
		return nil, apperrors.ErrEmailNotVerified
	}

	now := nowUTC()
	sessionID := uuid.New()
	accessToken, accessExp, err := GenerateAccessToken(s.cfg.JWTSecret, user.ID.String(), user.Email, sessionID.String(), user.Role, s.cfg.AccessTokenTTL, now)
	if err != nil {
		s.logger.ErrorContext(ctx, "login access token issue failed", "error", err)
		return nil, apperrors.Wrap(apperrors.ErrInternal.Code, apperrors.ErrInternal.Message, apperrors.ErrInternal.HTTPStatus, err)
	}
	refreshToken, err := randomToken(48)
	if err != nil {
		s.logger.ErrorContext(ctx, "login refresh token issue failed", "error", err)
		return nil, apperrors.Wrap(apperrors.ErrInternal.Code, apperrors.ErrInternal.Message, apperrors.ErrInternal.HTTPStatus, err)
	}

	ip := strings.TrimSpace(meta.IPAddress)
	ua := strings.TrimSpace(meta.UserAgent)
	device := strings.TrimSpace(meta.Device)

	session := &model.Session{
		ID:               sessionID,
		UserID:           user.ID,
		FamilyID:         sessionID,
		AccessTokenHash:  HashToken(accessToken),
		RefreshTokenHash: HashToken(refreshToken),
		AccessExpiresAt:  accessExp,
		RefreshExpiresAt: now.Add(s.cfg.RefreshTokenTTL),
		IsRevoked:        false,
		CreatedAt:        now,
		UpdatedAt:        now,
	}
	if ip != "" {
		session.IPAddress = &ip
	}
	if ua != "" {
		session.UserAgent = &ua
	}
	if device != "" {
		session.Device = &device
	}

	if err := s.sessionRepo.CreateWithLoginMetadata(ctx, session, repository.LoginMetadata{
		UserID:    user.ID,
		At:        now,
		IPAddress: ip,
		UserAgent: ua,
		Device:    device,
	}); err != nil {
		s.logger.ErrorContext(ctx, "login session persist failed", "error", err)
		return nil, apperrors.Wrap(apperrors.ErrInternal.Code, apperrors.ErrInternal.Message, apperrors.ErrInternal.HTTPStatus, err)
	}

	if err := s.emailSender.SendLoginNotification(user.Email, meta.IPAddress, meta.Device); err != nil {
		s.logger.ErrorContext(ctx, "failed to send login notification", "error", err, "email", user.Email)
	}

	logger.Audit(ctx, s.logger, "login_success", "user_id", user.ID.String(), "session_id", sessionID.String(), "ip", ip)

	return &dto.AuthTokensResponse{
		AccessToken:  accessToken,
		RefreshToken: refreshToken,
		User: dto.UserProfileResponse{
			ID:              user.ID.String(),
			Email:           user.Email,
			Role:            string(user.Role),
			IsActive:        user.IsActive,
			IsEmailVerified: user.IsEmailVerified,
		},
	}, nil
}

func (s *AuthService) VerifyEmail(ctx context.Context, req dto.VerifyEmailRequest) *apperrors.AppError {
	normalizedEmail := normalizeEmail(req.Email)
	storedOTP, found, err := s.otpRepo.GetEmailVerificationOTP(ctx, normalizedEmail)
	if err != nil {
		s.logger.ErrorContext(ctx, "verify email redis read failed", "error", err)
		return apperrors.Wrap(apperrors.ErrInternal.Code, apperrors.ErrInternal.Message, apperrors.ErrInternal.HTTPStatus, err)
	}
	if !found {
		return apperrors.ErrInvalidOTP
	}
	if !safeStringEqual(storedOTP, req.OTP) {
		if attempts, err := s.otpRepo.IncrementEmailVerificationAttempts(ctx, normalizedEmail, s.cfg.EmailVerificationTTL); err == nil && attempts >= maxOTPAttempts {
			_ = s.otpRepo.DeleteEmailVerificationOTP(ctx, normalizedEmail)
			_ = s.otpRepo.DeleteEmailVerificationAttempts(ctx, normalizedEmail)
		}
		return apperrors.ErrInvalidOTP
	}

	user, err := s.userRepo.GetByEmail(ctx, normalizedEmail)
	if err != nil {
		if err == sql.ErrNoRows {
			return apperrors.ErrNotFound
		}
		s.logger.ErrorContext(ctx, "verify email user lookup failed", "error", err)
		return apperrors.Wrap(apperrors.ErrInternal.Code, apperrors.ErrInternal.Message, apperrors.ErrInternal.HTTPStatus, err)
	}
	if err := s.userRepo.MarkEmailVerified(ctx, user.ID, nowUTC()); err != nil {
		s.logger.ErrorContext(ctx, "verify email update failed", "error", err)
		return apperrors.Wrap(apperrors.ErrInternal.Code, apperrors.ErrInternal.Message, apperrors.ErrInternal.HTTPStatus, err)
	}
	_ = s.otpRepo.DeleteEmailVerificationOTP(ctx, normalizedEmail)
	_ = s.otpRepo.DeleteEmailVerificationAttempts(ctx, normalizedEmail)

	if err := s.emailSender.SendVerifyEmail(user.Email, "/login"); err != nil {
		s.logger.WarnContext(ctx, "failed to send verification success email", "error", err, "email", user.Email)
	}

	return nil
}

func (s *AuthService) Logout(ctx context.Context, principal model.Principal, refreshToken string) *apperrors.AppError {
	userID, err := uuid.Parse(principal.UserID)
	if err != nil {
		return apperrors.ErrUnauthorized
	}
	sessionID, err := uuid.Parse(principal.SessionID)
	if err != nil {
		return apperrors.ErrUnauthorized
	}
	if err := s.sessionRepo.RevokeByID(ctx, sessionID); err != nil {
		s.logger.ErrorContext(ctx, "logout revoke by session id failed", "error", err)
		return apperrors.Wrap(apperrors.ErrInternal.Code, apperrors.ErrInternal.Message, apperrors.ErrInternal.HTTPStatus, err)
	}

	if strings.TrimSpace(refreshToken) != "" {
		session, err := s.sessionRepo.GetByRefreshTokenHash(ctx, HashToken(refreshToken))
		if err == nil && session.UserID == userID {
			_ = s.sessionRepo.RevokeByID(ctx, session.ID)
		}
	}

	recipient := principal.Email
	if recipient == "" {
		if u, err := s.userRepo.GetByID(ctx, userID); err == nil {
			recipient = u.Email
		}
	}
	if recipient != "" {
		if err := s.emailSender.SendLogoutNotification(recipient, "Session Revoked"); err != nil {
			s.logger.ErrorContext(ctx, "failed to send revocation notification", "error", err, "email", recipient)
		}
	}
	return nil
}

func (s *AuthService) LogoutAll(ctx context.Context, principal model.Principal) *apperrors.AppError {
	userID, err := uuid.Parse(principal.UserID)
	if err != nil {
		return apperrors.ErrUnauthorized
	}
	if err := s.sessionRepo.RevokeAllByUserID(ctx, userID); err != nil {
		s.logger.ErrorContext(ctx, "logout all sessions failed", "error", err)
		return apperrors.Wrap(apperrors.ErrInternal.Code, apperrors.ErrInternal.Message, apperrors.ErrInternal.HTTPStatus, err)
	}

	recipient := principal.Email
	if recipient == "" {
		if u, err := s.userRepo.GetByID(ctx, userID); err == nil {
			recipient = u.Email
		}
	}
	if recipient != "" {
		_ = s.emailSender.SendLogoutNotification(recipient, "All active sessions have been revoked")
	}
	return nil
}

func (s *AuthService) RefreshSession(ctx context.Context, refreshToken string, meta RequestMeta) (*dto.AuthTokensResponse, *apperrors.AppError) {
	refreshHash := HashToken(refreshToken)
	session, err := s.sessionRepo.GetByRefreshTokenHash(ctx, refreshHash)
	if err != nil {
		if err == sql.ErrNoRows {
			return nil, apperrors.ErrUnauthorized
		}
		s.logger.ErrorContext(ctx, "refresh session lookup failed", "error", err)
		return nil, apperrors.Wrap(apperrors.ErrInternal.Code, apperrors.ErrInternal.Message, apperrors.ErrInternal.HTTPStatus, err)
	}

	now := nowUTC()

	if session.IsRevoked {
		logger.Audit(ctx, s.logger, "refresh_token_reuse", "family_id", session.FamilyID.String(), "user_id", session.UserID.String())
		_ = s.sessionRepo.RevokeAllByFamilyID(ctx, session.FamilyID)
		if u, err := s.userRepo.GetByID(ctx, session.UserID); err == nil {
			_ = s.emailSender.SendLogoutNotification(u.Email, "Security alert: suspicious token reuse detected, all family sessions terminated")
		}
		return nil, apperrors.ErrUnauthorized
	}

	if session.RefreshExpired(now) {
		return nil, apperrors.ErrRefreshExpired
	}

	user, err := s.userRepo.GetByID(ctx, session.UserID)
	if err != nil {
		if err == sql.ErrNoRows {
			return nil, apperrors.ErrUnauthorized
		}
		s.logger.ErrorContext(ctx, "refresh user lookup failed", "error", err)
		return nil, apperrors.Wrap(apperrors.ErrInternal.Code, apperrors.ErrInternal.Message, apperrors.ErrInternal.HTTPStatus, err)
	}
	if !user.IsActive {
		return nil, apperrors.ErrForbidden
	}

	newSessionID := uuid.New()
	accessToken, accessExp, err := GenerateAccessToken(s.cfg.JWTSecret, user.ID.String(), user.Email, newSessionID.String(), user.Role, s.cfg.AccessTokenTTL, now)
	if err != nil {
		s.logger.ErrorContext(ctx, "refresh issue access failed", "error", err)
		return nil, apperrors.Wrap(apperrors.ErrInternal.Code, apperrors.ErrInternal.Message, apperrors.ErrInternal.HTTPStatus, err)
	}
	newRefreshToken, err := randomToken(48)
	if err != nil {
		s.logger.ErrorContext(ctx, "refresh issue token failed", "error", err)
		return nil, apperrors.Wrap(apperrors.ErrInternal.Code, apperrors.ErrInternal.Message, apperrors.ErrInternal.HTTPStatus, err)
	}

	ip := strings.TrimSpace(meta.IPAddress)
	ua := strings.TrimSpace(meta.UserAgent)
	device := strings.TrimSpace(meta.Device)
	newSession := &model.Session{
		ID:               newSessionID,
		UserID:           user.ID,
		FamilyID:         session.FamilyID,
		AccessTokenHash:  HashToken(accessToken),
		RefreshTokenHash: HashToken(newRefreshToken),
		AccessExpiresAt:  accessExp,
		RefreshExpiresAt: now.Add(s.cfg.RefreshTokenTTL),
		IsRevoked:        false,
		CreatedAt:        now,
		UpdatedAt:        now,
	}
	if ip != "" {
		newSession.IPAddress = &ip
	}
	if ua != "" {
		newSession.UserAgent = &ua
	}
	if device != "" {
		newSession.Device = &device
	}

	rotated, err := s.sessionRepo.RotateSession(ctx, session.ID, newSession)
	if err != nil {
		s.logger.ErrorContext(ctx, "refresh rotate transaction failed", "error", err)
		return nil, apperrors.Wrap(apperrors.ErrInternal.Code, apperrors.ErrInternal.Message, apperrors.ErrInternal.HTTPStatus, err)
	}
	if !rotated {
		logger.Audit(ctx, s.logger, "refresh_token_reuse", "family_id", session.FamilyID.String(), "session_id", session.ID.String())
		_ = s.sessionRepo.RevokeAllByFamilyID(ctx, session.FamilyID)
		return nil, apperrors.ErrUnauthorized
	}

	return &dto.AuthTokensResponse{
		AccessToken:  accessToken,
		RefreshToken: newRefreshToken,
		User: dto.UserProfileResponse{
			ID:              user.ID.String(),
			Email:           user.Email,
			Role:            string(user.Role),
			IsActive:        user.IsActive,
			IsEmailVerified: user.IsEmailVerified,
		},
	}, nil
}

func (s *AuthService) ChangePassword(ctx context.Context, principal model.Principal, req dto.ChangePasswordRequest) *apperrors.AppError {
	userID, err := uuid.Parse(principal.UserID)
	if err != nil {
		return apperrors.ErrUnauthorized
	}

	user, err := s.userRepo.GetByID(ctx, userID)
	if err != nil {
		if err == sql.ErrNoRows {
			return apperrors.ErrNotFound
		}
		s.logger.ErrorContext(ctx, "change password user lookup failed", "error", err)
		return apperrors.Wrap(apperrors.ErrInternal.Code, apperrors.ErrInternal.Message, apperrors.ErrInternal.HTTPStatus, err)
	}

	if !CheckPasswordHash(req.CurrentPassword, user.PasswordHash) {
		return apperrors.ErrInvalidCredentials
	}

	newHash, err := HashPassword(req.NewPassword, s.cfg.BcryptCost)
	if err != nil {
		s.logger.ErrorContext(ctx, "change password hash failed", "error", err)
		return apperrors.Wrap(apperrors.ErrInternal.Code, apperrors.ErrInternal.Message, apperrors.ErrInternal.HTTPStatus, err)
	}

	if err := s.userRepo.UpdatePasswordAndRevokeSessions(ctx, user.ID, newHash); err != nil {
		s.logger.ErrorContext(ctx, "change password update failed", "error", err)
		return apperrors.Wrap(apperrors.ErrInternal.Code, apperrors.ErrInternal.Message, apperrors.ErrInternal.HTTPStatus, err)
	}

	logger.Audit(ctx, s.logger, "password_changed", "user_id", user.ID.String())

	if err := s.emailSender.SendPasswordChangedEmail(user.Email, "/login"); err != nil {
		s.logger.WarnContext(ctx, "change password notification failed", "error", err)
	}

	return nil
}

func (s *AuthService) GetMe(ctx context.Context, principal model.Principal) (*dto.UserProfileResponse, *apperrors.AppError) {
	userID, err := uuid.Parse(principal.UserID)
	if err != nil {
		return nil, apperrors.ErrUnauthorized
	}

	user, err := s.userRepo.GetByID(ctx, userID)
	if err != nil {
		if err == sql.ErrNoRows {
			return nil, apperrors.ErrNotFound
		}
		s.logger.ErrorContext(ctx, "get me user lookup failed", "error", err)
		return nil, apperrors.Wrap(apperrors.ErrInternal.Code, apperrors.ErrInternal.Message, apperrors.ErrInternal.HTTPStatus, err)
	}

	return &dto.UserProfileResponse{
		ID:              user.ID.String(),
		Email:           user.Email,
		Role:            string(user.Role),
		IsActive:        user.IsActive,
		IsEmailVerified: user.IsEmailVerified,
	}, nil
}

func (s *AuthService) ListUsers(ctx context.Context, limit, offset int) (*dto.UsersListResponse, *apperrors.AppError) {
	users, err := s.userRepo.ListUsers(ctx, limit, offset)
	if err != nil {
		s.logger.ErrorContext(ctx, "list users failed", "error", err)
		return nil, apperrors.Wrap(apperrors.ErrInternal.Code, apperrors.ErrInternal.Message, apperrors.ErrInternal.HTTPStatus, err)
	}
	total, err := s.userRepo.CountUsers(ctx)
	if err != nil {
		s.logger.ErrorContext(ctx, "count users failed", "error", err)
		return nil, apperrors.Wrap(apperrors.ErrInternal.Code, apperrors.ErrInternal.Message, apperrors.ErrInternal.HTTPStatus, err)
	}

	items := make([]dto.UserProfileResponse, 0, len(users))
	for _, u := range users {
		items = append(items, dto.UserProfileResponse{
			ID:              u.ID.String(),
			Email:           u.Email,
			Role:            string(u.Role),
			IsActive:        u.IsActive,
			IsEmailVerified: u.IsEmailVerified,
		})
	}

	return &dto.UsersListResponse{
		Users:  items,
		Total:  total,
		Limit:  limit,
		Offset: offset,
	}, nil
}

func (s *AuthService) UpdateUserStatus(ctx context.Context, principal model.Principal, targetUserID string, isActive bool) *apperrors.AppError {
	uid, err := uuid.Parse(targetUserID)
	if err != nil {
		return apperrors.ErrValidationFailed
	}
	if !isActive && principal.UserID == uid.String() {
		return apperrors.New(apperrors.ErrForbidden.Code, "cannot deactivate your own account", apperrors.ErrForbidden.HTTPStatus)
	}

	if err := s.userRepo.SetIsActive(ctx, uid, isActive); err != nil {
		if err == sql.ErrNoRows {
			return apperrors.ErrNotFound
		}
		s.logger.ErrorContext(ctx, "update user status failed", "error", err)
		return apperrors.Wrap(apperrors.ErrInternal.Code, apperrors.ErrInternal.Message, apperrors.ErrInternal.HTTPStatus, err)
	}

	if !isActive {
		_ = s.sessionRepo.RevokeAllByUserID(ctx, uid)
	}

	logger.Audit(ctx, s.logger, "user_status_updated", "actor_id", principal.UserID, "target_user_id", uid.String(), "is_active", isActive)
	return nil
}

func (s *AuthService) ListSessions(ctx context.Context, principal model.Principal) (*dto.SessionsResponse, *apperrors.AppError) {
	userID, err := uuid.Parse(principal.UserID)
	if err != nil {
		return nil, apperrors.ErrUnauthorized
	}
	sessions, err := s.sessionRepo.ListActiveByUserID(ctx, userID)
	if err != nil {
		s.logger.ErrorContext(ctx, "list sessions failed", "error", err)
		return nil, apperrors.Wrap(apperrors.ErrInternal.Code, apperrors.ErrInternal.Message, apperrors.ErrInternal.HTTPStatus, err)
	}

	items := make([]dto.SessionItemResponse, 0, len(sessions))
	for _, session := range sessions {
		item := dto.SessionItemResponse{
			ID:               session.ID.String(),
			AccessExpiresAt:  session.AccessExpiresAt.Format(time.RFC3339),
			RefreshExpiresAt: session.RefreshExpiresAt.Format(time.RFC3339),
			IsRevoked:        session.IsRevoked,
			CreatedAt:        session.CreatedAt.Format(time.RFC3339),
		}
		if session.IPAddress != nil {
			item.IPAddress = *session.IPAddress
		}
		if session.UserAgent != nil {
			item.UserAgent = *session.UserAgent
		}
		if session.Device != nil {
			item.Device = *session.Device
		}
		items = append(items, item)
	}
	return &dto.SessionsResponse{Sessions: items}, nil
}

func (s *AuthService) RevokeSession(ctx context.Context, principal model.Principal, targetSessionID string) *apperrors.AppError {
	userID, err := uuid.Parse(principal.UserID)
	if err != nil {
		return apperrors.ErrUnauthorized
	}
	sessionID, err := uuid.Parse(targetSessionID)
	if err != nil {
		return apperrors.ErrValidationFailed
	}

	revoked, err := s.sessionRepo.RevokeByIDForUser(ctx, sessionID, userID)
	if err != nil {
		s.logger.ErrorContext(ctx, "revoke session failed", "error", err)
		return apperrors.Wrap(apperrors.ErrInternal.Code, apperrors.ErrInternal.Message, apperrors.ErrInternal.HTTPStatus, err)
	}
	if !revoked {
		return apperrors.ErrNotFound
	}
	return nil
}

func (s *AuthService) ForgotPassword(ctx context.Context, req dto.ForgotPasswordRequest) *apperrors.AppError {
	normalizedEmail := normalizeEmail(req.Email)
	user, err := s.userRepo.GetByEmail(ctx, normalizedEmail)
	if err != nil {
		if err == sql.ErrNoRows {
			return nil
		}
		s.logger.ErrorContext(ctx, "forgot password user lookup failed", "error", err)
		return apperrors.Wrap(apperrors.ErrInternal.Code, apperrors.ErrInternal.Message, apperrors.ErrInternal.HTTPStatus, err)
	}

	otp, err := randomOTP6()
	if err != nil {
		s.logger.ErrorContext(ctx, "forgot password otp generation failed", "error", err)
		return apperrors.Wrap(apperrors.ErrInternal.Code, apperrors.ErrInternal.Message, apperrors.ErrInternal.HTTPStatus, err)
	}
	if err := s.otpRepo.SetForgotPasswordOTP(ctx, normalizedEmail, otp, s.cfg.ForgotPasswordOTPTTL); err != nil {
		s.logger.ErrorContext(ctx, "forgot password redis otp save failed", "error", err)
		return apperrors.Wrap(apperrors.ErrInternal.Code, apperrors.ErrInternal.Message, apperrors.ErrInternal.HTTPStatus, err)
	}
	_ = s.otpRepo.DeleteForgotPasswordAttempts(ctx, normalizedEmail)

	expiryMinutes := int(s.cfg.ForgotPasswordOTPTTL.Minutes())
	if err := s.emailSender.SendPasswordResetEmail(user.Email, otp, expiryMinutes); err != nil {
		s.logger.ErrorContext(ctx, "failed to send password reset email", "error", err, "email", user.Email)
	}
	return nil
}

func (s *AuthService) VerifyForgotPasswordOTP(ctx context.Context, req dto.ForgotPasswordOTPVerifyRequest) (*dto.ForgotPasswordOTPVerifyResponse, *apperrors.AppError) {
	normalizedEmail := normalizeEmail(req.Email)
	storedOTP, found, err := s.otpRepo.GetForgotPasswordOTP(ctx, normalizedEmail)
	if err != nil {
		s.logger.ErrorContext(ctx, "forgot otp redis read failed", "error", err)
		return nil, apperrors.Wrap(apperrors.ErrInternal.Code, apperrors.ErrInternal.Message, apperrors.ErrInternal.HTTPStatus, err)
	}
	if !found {
		return nil, apperrors.ErrInvalidOTP
	}
	if !safeStringEqual(storedOTP, req.OTP) {
		if attempts, err := s.otpRepo.IncrementForgotPasswordAttempts(ctx, normalizedEmail, s.cfg.ForgotPasswordOTPTTL); err == nil && attempts >= maxOTPAttempts {
			_ = s.otpRepo.DeleteForgotPasswordOTP(ctx, normalizedEmail)
			_ = s.otpRepo.DeleteForgotPasswordAttempts(ctx, normalizedEmail)
		}
		return nil, apperrors.ErrInvalidOTP
	}

	tempToken, err := randomToken(48)
	if err != nil {
		s.logger.ErrorContext(ctx, "temp token generation failed", "error", err)
		return nil, apperrors.Wrap(apperrors.ErrInternal.Code, apperrors.ErrInternal.Message, apperrors.ErrInternal.HTTPStatus, err)
	}
	tempTokenHash := HashToken(tempToken)
	if err := s.otpRepo.SetPasswordResetTempToken(ctx, tempTokenHash, normalizedEmail, s.cfg.ResetTempTokenTTL); err != nil {
		s.logger.ErrorContext(ctx, "temp token redis save failed", "error", err)
		return nil, apperrors.Wrap(apperrors.ErrInternal.Code, apperrors.ErrInternal.Message, apperrors.ErrInternal.HTTPStatus, err)
	}
	_ = s.otpRepo.DeleteForgotPasswordOTP(ctx, normalizedEmail)
	_ = s.otpRepo.DeleteForgotPasswordAttempts(ctx, normalizedEmail)
	return &dto.ForgotPasswordOTPVerifyResponse{TempToken: tempToken}, nil
}

func (s *AuthService) ResetPassword(ctx context.Context, req dto.PasswordResetRequest) *apperrors.AppError {
	normalizedEmail := normalizeEmail(req.Email)
	tokenHash := HashToken(req.TempToken)

	storedEmail, found, err := s.otpRepo.GetPasswordResetTempTokenEmail(ctx, tokenHash)
	if err != nil {
		s.logger.ErrorContext(ctx, "reset password temp token lookup failed", "error", err)
		return apperrors.Wrap(apperrors.ErrInternal.Code, apperrors.ErrInternal.Message, apperrors.ErrInternal.HTTPStatus, err)
	}
	if !found || !safeStringEqual(storedEmail, normalizedEmail) {
		return apperrors.ErrUnauthorized
	}

	user, err := s.userRepo.GetByEmail(ctx, normalizedEmail)
	if err != nil {
		if err == sql.ErrNoRows {
			return apperrors.ErrNotFound
		}
		s.logger.ErrorContext(ctx, "reset password user lookup failed", "error", err)
		return apperrors.Wrap(apperrors.ErrInternal.Code, apperrors.ErrInternal.Message, apperrors.ErrInternal.HTTPStatus, err)
	}

	passwordHash, err := HashPassword(req.NewPassword, s.cfg.BcryptCost)
	if err != nil {
		s.logger.ErrorContext(ctx, "reset password hash failed", "error", err)
		return apperrors.Wrap(apperrors.ErrInternal.Code, apperrors.ErrInternal.Message, apperrors.ErrInternal.HTTPStatus, err)
	}
	if err := s.userRepo.UpdatePasswordAndRevokeSessions(ctx, user.ID, passwordHash); err != nil {
		s.logger.ErrorContext(ctx, "reset password update failed", "error", err)
		return apperrors.Wrap(apperrors.ErrInternal.Code, apperrors.ErrInternal.Message, apperrors.ErrInternal.HTTPStatus, err)
	}
	_ = s.otpRepo.DeletePasswordResetTempToken(ctx, tokenHash)

	logger.Audit(ctx, s.logger, "password_reset", "user_id", user.ID.String())

	if err := s.emailSender.SendPasswordChangedEmail(user.Email, "/login"); err != nil {
		s.logger.WarnContext(ctx, "reset password notification failed", "error", err)
	}
	return nil
}

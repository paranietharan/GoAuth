package repository

import (
	"context"
	"fmt"
	"time"

	"github.com/redis/go-redis/v9"
)

type RedisOTPRepository struct {
	client *redis.Client
}

func NewRedisOTPRepository(client *redis.Client) *RedisOTPRepository {
	return &RedisOTPRepository{client: client}
}

func (r *RedisOTPRepository) SetEmailVerificationOTP(ctx context.Context, normalizedEmail, otp string, ttl time.Duration) error {
	return r.client.Set(ctx, emailVerifyOTPKey(normalizedEmail), otp, ttl).Err()
}

func (r *RedisOTPRepository) GetEmailVerificationOTP(ctx context.Context, normalizedEmail string) (string, bool, error) {
	return r.getOptional(ctx, emailVerifyOTPKey(normalizedEmail))
}

func (r *RedisOTPRepository) DeleteEmailVerificationOTP(ctx context.Context, normalizedEmail string) error {
	return r.client.Del(ctx, emailVerifyOTPKey(normalizedEmail)).Err()
}

func (r *RedisOTPRepository) IncrementEmailVerificationAttempts(ctx context.Context, normalizedEmail string, ttl time.Duration) (int64, error) {
	return r.incrementWithTTL(ctx, emailVerifyAttemptsKey(normalizedEmail), ttl)
}

func (r *RedisOTPRepository) DeleteEmailVerificationAttempts(ctx context.Context, normalizedEmail string) error {
	return r.client.Del(ctx, emailVerifyAttemptsKey(normalizedEmail)).Err()
}

func (r *RedisOTPRepository) SetForgotPasswordOTP(ctx context.Context, normalizedEmail, otp string, ttl time.Duration) error {
	return r.client.Set(ctx, forgotPasswordOTPKey(normalizedEmail), otp, ttl).Err()
}

func (r *RedisOTPRepository) GetForgotPasswordOTP(ctx context.Context, normalizedEmail string) (string, bool, error) {
	return r.getOptional(ctx, forgotPasswordOTPKey(normalizedEmail))
}

func (r *RedisOTPRepository) DeleteForgotPasswordOTP(ctx context.Context, normalizedEmail string) error {
	return r.client.Del(ctx, forgotPasswordOTPKey(normalizedEmail)).Err()
}

func (r *RedisOTPRepository) IncrementForgotPasswordAttempts(ctx context.Context, normalizedEmail string, ttl time.Duration) (int64, error) {
	return r.incrementWithTTL(ctx, forgotPasswordAttemptsKey(normalizedEmail), ttl)
}

func (r *RedisOTPRepository) DeleteForgotPasswordAttempts(ctx context.Context, normalizedEmail string) error {
	return r.client.Del(ctx, forgotPasswordAttemptsKey(normalizedEmail)).Err()
}

func (r *RedisOTPRepository) SetPasswordResetTempToken(ctx context.Context, tokenHash, normalizedEmail string, ttl time.Duration) error {
	return r.client.Set(ctx, passwordResetTempTokenKey(tokenHash), normalizedEmail, ttl).Err()
}

func (r *RedisOTPRepository) GetPasswordResetTempTokenEmail(ctx context.Context, tokenHash string) (string, bool, error) {
	return r.getOptional(ctx, passwordResetTempTokenKey(tokenHash))
}

func (r *RedisOTPRepository) DeletePasswordResetTempToken(ctx context.Context, tokenHash string) error {
	return r.client.Del(ctx, passwordResetTempTokenKey(tokenHash)).Err()
}

func (r *RedisOTPRepository) getOptional(ctx context.Context, key string) (string, bool, error) {
	value, err := r.client.Get(ctx, key).Result()
	if err == redis.Nil {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return value, true, nil
}

func (r *RedisOTPRepository) incrementWithTTL(ctx context.Context, key string, ttl time.Duration) (int64, error) {
	pipe := r.client.TxPipeline()
	incr := pipe.Incr(ctx, key)
	pipe.Expire(ctx, key, ttl)
	if _, err := pipe.Exec(ctx); err != nil {
		return 0, err
	}
	return incr.Val(), nil
}

func emailVerifyOTPKey(normalizedEmail string) string {
	return fmt.Sprintf("auth:verify-email:otp:%s", normalizedEmail)
}

func emailVerifyAttemptsKey(normalizedEmail string) string {
	return fmt.Sprintf("auth:verify-email:attempts:%s", normalizedEmail)
}

func forgotPasswordOTPKey(normalizedEmail string) string {
	return fmt.Sprintf("auth:forgot-password:otp:%s", normalizedEmail)
}

func forgotPasswordAttemptsKey(normalizedEmail string) string {
	return fmt.Sprintf("auth:forgot-password:attempts:%s", normalizedEmail)
}

func passwordResetTempTokenKey(tokenHash string) string {
	return fmt.Sprintf("auth:forgot-password:temp-token:%s", tokenHash)
}

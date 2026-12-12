package seeds

import (
	"context"
	"database/sql"
	"fmt"
	"log/slog"

	"GoAuth/internal/auth/model"
	"GoAuth/internal/auth/service"
	"GoAuth/internal/config"
)

func SeedAdminUser(ctx context.Context, db *sql.DB, cfg *config.Config, log *slog.Logger) error {
	if log == nil {
		log = slog.Default()
	}

	var exists bool
	if err := db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM users WHERE email = $1)`, cfg.SeedAdminEmail).Scan(&exists); err != nil {
		return fmt.Errorf("failed to check if admin exists: %w", err)
	}
	if exists {
		log.Info("seed admin user already exists, skipping", slog.String("email", cfg.SeedAdminEmail))
		return nil
	}

	passwordHash, err := service.HashPassword(cfg.SeedAdminPassword, cfg.BcryptCost)
	if err != nil {
		return fmt.Errorf("failed to hash admin password: %w", err)
	}

	const insertQuery = `
		INSERT INTO users (email, password_hash, role, is_active, is_email_verified, email_verified_at)
		VALUES ($1, $2, $3, $4, $5, NOW())
	`
	if _, err := db.ExecContext(ctx, insertQuery, cfg.SeedAdminEmail, passwordHash, model.RoleAdmin, true, true); err != nil {
		return fmt.Errorf("failed to insert admin user: %w", err)
	}

	log.Info("seed admin user created", slog.String("email", cfg.SeedAdminEmail))
	return nil
}

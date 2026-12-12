package seeds

import (
	"context"
	"database/sql"
	"fmt"
	"log/slog"

	"GoAuth/internal/config"
)

func RunAll(ctx context.Context, db *sql.DB, cfg *config.Config, log *slog.Logger) error {
	if log == nil {
		log = slog.Default()
	}
	log.Info("starting database seeding")

	if err := SeedAdminUser(ctx, db, cfg, log); err != nil {
		return fmt.Errorf("admin user seeding failed: %w", err)
	}

	log.Info("database seeding completed")
	return nil
}

package runner

import (
	"context"
	"database/sql"
	"fmt"
	"log/slog"

	"GoAuth/database/seeds"
	"GoAuth/internal/config"
)

func RunSeeds(ctx context.Context, db *sql.DB, cfg *config.Config, log *slog.Logger) error {
	if err := seeds.RunAll(ctx, db, cfg, log); err != nil {
		return fmt.Errorf("seeding failed: %w", err)
	}
	return nil
}

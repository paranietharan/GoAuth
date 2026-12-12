package main

import (
	"context"
	"flag"
	"log/slog"
	"os"

	"GoAuth/database/migrations"
	"GoAuth/database/runner"
	"GoAuth/internal/config"
	"GoAuth/internal/database"
	"GoAuth/internal/logger"

	_ "github.com/lib/pq"
)

func main() {
	migrateCmd := flag.String("migrate", "", "Migration command: up, down, or drop")
	seedCmd := flag.Bool("seed", false, "Run database seeds")
	flag.Parse()

	appLogger := logger.New(os.Getenv("ENV") == "production")
	ctx := context.Background()

	cfg, err := config.Load()
	if err != nil {
		appLogger.Error("configuration error", slog.Any("error", err))
		os.Exit(1)
	}

	db, err := database.NewPostgresDB(cfg.DatabaseURL)
	if err != nil {
		appLogger.Error("failed to connect to database", slog.Any("error", err))
		os.Exit(1)
	}
	defer db.Close()

	if *migrateCmd != "" {
		switch *migrateCmd {
		case "up":
			if err := runner.MigrateUp(ctx, db, migrations.FS, appLogger); err != nil {
				appLogger.Error("migration up failed", slog.Any("error", err))
				os.Exit(1)
			}
		case "down":
			if err := runner.MigrateDown(ctx, db, migrations.FS, appLogger); err != nil {
				appLogger.Error("migration down failed", slog.Any("error", err))
				os.Exit(1)
			}
		case "drop":
			if err := runner.DropAll(ctx, db, appLogger); err != nil {
				appLogger.Error("drop all failed", slog.Any("error", err))
				os.Exit(1)
			}
		default:
			appLogger.Error("unknown migration command", slog.String("command", *migrateCmd))
			os.Exit(1)
		}
	}

	if *seedCmd {
		if err := runner.RunSeeds(ctx, db, cfg, appLogger); err != nil {
			appLogger.Error("seeding failed", slog.Any("error", err))
			os.Exit(1)
		}
	}

	if *migrateCmd == "" && !*seedCmd {
		appLogger.Info("no command provided; use -migrate up|down|drop or -seed")
	}
}

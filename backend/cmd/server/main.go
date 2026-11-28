package main

import (
	"context"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/ChangChunCheng/secra/internal/config"
)

func main() {
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{
		Level: slog.LevelInfo,
	}))
	slog.SetDefault(logger)

	cfg := config.Load()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	app, err := NewApp(ctx, AppOptions{
		Config: cfg,
		Logger: logger,
	})
	if err != nil {
		logger.Error("failed to initialize SECRA v2 server", "error", err)
		os.Exit(1)
	}

	if err := app.Start(ctx); err != nil {
		logger.Error("failed to start SECRA v2 server", "error", err)
		os.Exit(1)
	}

	<-ctx.Done()
	logger.Info("received shutdown signal; draining SECRA v2 server")

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	if err := app.Shutdown(shutdownCtx); err != nil {
		logger.Error("SECRA v2 server shutdown completed with errors", "error", err)
		os.Exit(1)
	}
	logger.Info("SECRA v2 server stopped cleanly")
}

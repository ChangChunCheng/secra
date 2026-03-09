package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/health"
	"google.golang.org/grpc/health/grpc_health_v1"

	"gitlab.com/jacky850509/secra/cmd/server/grpc_server"
	"gitlab.com/jacky850509/secra/cmd/server/http_server"
	"gitlab.com/jacky850509/secra/internal/config"
	"gitlab.com/jacky850509/secra/internal/db"
	"gitlab.com/jacky850509/secra/internal/notifier"
	"gitlab.com/jacky850509/secra/internal/scheduler"
	"gitlab.com/jacky850509/secra/internal/storage"
)

func main() {
	cfg := config.Load()

	// 1. Unified Database Connection
	dbWrapper := storage.NewDB(cfg.PostgresDSN, true)
	defer dbWrapper.Close()

	// 2. Auto-run database migrations (if enabled)
	if cfg.AutoMigrate {
		log.Println("🔄 Auto-migration enabled, checking database schema...")
		db.RunUp(dbWrapper.DB)
	} else {
		log.Println("⚠️  Auto-migration disabled, skipping. Use 'secra migrate up' to apply manually.")
	}

	// 3. Initialize default admin user if not exists
	initializeDefaultAdmin(dbWrapper, cfg)

	// 3b. Seed notification providers from env (first startup only)
	seedNotificationProviders(dbWrapper, cfg)

	// 4. Initialize notification dispatcher
	notifRegistry := notifier.DefaultRegistry()
	dispatcher := notifier.NewDispatcher(dbWrapper.DB, notifRegistry)

	// 5. Initialize and start scheduler (if enabled)
	var sched *scheduler.Scheduler
	if cfg.ImportEnabled {
		sched = scheduler.NewScheduler(dbWrapper, cfg)
		nvdImporter := scheduler.NewNVDImporter(dbWrapper, cfg, dispatcher)
		sched.RegisterImporter(nvdImporter)

		schedulerCtx := context.Background()
		go func() {
			if err := sched.Start(schedulerCtx); err != nil {
				log.Printf("⚠️ Scheduler failed to start: %v", err)
			}
		}()
		log.Printf("✅ CVE Import Scheduler started (schedule: %s)", cfg.ImportSchedule)
	} else {
		log.Println("ℹ️ CVE Import Scheduler is disabled")
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// 4. Prepare gRPC - Ensure it listens on all interfaces (0.0.0.0)
	grpcAddr := cfg.GRPCPort
	if strings.Contains(grpcAddr, "127.0.0.1") {
		grpcAddr = ":" + strings.Split(grpcAddr, ":")[1]
	}

	grpcListener, err := net.Listen("tcp", grpcAddr)
	if err != nil {
		log.Fatalf("❌ Failed to listen on gRPC port %s: %v", grpcAddr, err)
	}
	grpcSrv := grpc.NewServer()

	healthSrv := health.NewServer()
	grpc_health_v1.RegisterHealthServer(grpcSrv, healthSrv)
	healthSrv.SetServingStatus("", grpc_health_v1.HealthCheckResponse_SERVING)

	grpc_server.RegisterServices(grpcSrv, dbWrapper.DB)

	// 5. Prepare HTTP
	httpSrv := http_server.NewServer(dbWrapper.DB, notifRegistry, dispatcher)
	webSrv := &http.Server{
		Addr:    cfg.HTTPPort,
		Handler: httpSrv,
	}

	// 6. Start Servers
	go func() {
		log.Printf("🚀 gRPC Server starting on %s", grpcAddr)
		if err := grpcSrv.Serve(grpcListener); err != nil && err != grpc.ErrServerStopped {
			log.Fatalf("❌ gRPC server error: %v", err)
		}
	}()

	go func() {
		log.Printf("🚀 HTTP Server (Web + REST) starting on %s", cfg.HTTPPort)
		if err := webSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("❌ HTTP server error: %v", err)
		}
	}()

	// 7. Graceful Shutdown
	<-ctx.Done()
	log.Println("🛑 Shutting down servers...")

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// Stop scheduler first
	if sched != nil {
		log.Println("🛑 Stopping CVE Import Scheduler...")
		sched.Stop()
	}

	if err := webSrv.Shutdown(shutdownCtx); err != nil {
		log.Printf("⚠️ HTTP shutdown error: %v", err)
	}
	grpcSrv.GracefulStop()
	log.Println("✅ Shutdown complete")
}

func initializeDefaultAdmin(db *storage.DBWrapper, cfg *config.AppConfig) {
	ctx := context.Background()

	// Check if any user exists
	var count int
	err := db.DB.NewSelect().Table("users").ColumnExpr("COUNT(*)").Scan(ctx, &count)
	if err != nil {
		log.Printf("⚠️  Failed to check existing users: %v", err)
		return
	}

	if count > 0 {
		return // Users already exist, skip initialization
	}

	// Create default admin user
	log.Printf("📝 Creating default admin user: %s", cfg.DefaultAdminUsername)

	email := cfg.DefaultAdminUsername + "@secra.local"

	// Use Bun's raw query for SQL functions
	query := fmt.Sprintf(`
		INSERT INTO users (id, username, email, password_hash, role, status, must_change_password, created_at, updated_at)
		VALUES (gen_random_uuid(), '%s', '%s', crypt('%s', gen_salt('bf')), 'admin', 'active', false, now(), now())
	`, cfg.DefaultAdminUsername, email, cfg.DefaultAdminPassword)

	_, err = db.DB.ExecContext(ctx, query)

	if err != nil {
		log.Printf("⚠️  Failed to create default admin user: %v", err)
		log.Printf("💡 You can create an admin user manually via /register endpoint")
	} else {
		log.Printf("✅ Default admin user '%s' created successfully", cfg.DefaultAdminUsername)
		log.Printf("🔑 Username: %s, Password: %s", cfg.DefaultAdminUsername, cfg.DefaultAdminPassword)
	}
}

func seedNotificationProviders(dbw *storage.DBWrapper, cfg *config.AppConfig) {
	ctx := context.Background()

	// Check if providers have already been seeded (migration inserts 1 email row)
	var count int
	err := dbw.DB.NewSelect().Table("notification_providers").ColumnExpr("COUNT(*)").Scan(ctx, &count)
	if err != nil {
		log.Printf("⚠️  Failed to check notification providers: %v", err)
		return
	}

	if count > 1 {
		return // Already seeded beyond the initial migration row
	}

	log.Println("📝 Seeding notification providers from environment...")

	type providerSeed struct {
		typ     string
		name    string
		enabled bool
		config  map[string]interface{}
	}

	// Build email config from SMTP settings
	emailEnabled := cfg.SMTPConfig.Host != ""
	emailConfig := map[string]interface{}{}
	if emailEnabled {
		emailConfig = map[string]interface{}{
			"host":       cfg.SMTPConfig.Host,
			"port":       cfg.SMTPConfig.Port,
			"user":       cfg.SMTPConfig.User,
			"password":   cfg.SMTPConfig.Password,
			"from":       cfg.SMTPConfig.From,
			"encryption": cfg.SMTPConfig.Encryption,
		}
	}

	// Build telegram config
	telegramEnabled := cfg.TelegramBotToken != ""
	telegramConfig := map[string]interface{}{}
	if telegramEnabled {
		telegramConfig = map[string]interface{}{
			"bot_token": cfg.TelegramBotToken,
		}
	}

	// Build LINE config
	lineEnabled := cfg.LINEChannelAccessToken != ""
	lineConfig := map[string]interface{}{}
	if lineEnabled {
		lineConfig = map[string]interface{}{
			"channel_access_token": cfg.LINEChannelAccessToken,
		}
	}

	providers := []providerSeed{
		{typ: "email", name: "Email (SMTP)", enabled: emailEnabled, config: emailConfig},
		{typ: "slack", name: "Slack", enabled: false, config: map[string]interface{}{}},
		{typ: "discord", name: "Discord", enabled: false, config: map[string]interface{}{}},
		{typ: "telegram", name: "Telegram", enabled: telegramEnabled, config: telegramConfig},
		{typ: "line", name: "LINE", enabled: lineEnabled, config: lineConfig},
		{typ: "teams", name: "Microsoft Teams", enabled: false, config: map[string]interface{}{}},
		{typ: "webhook", name: "Webhook", enabled: false, config: map[string]interface{}{}},
	}

	for _, p := range providers {
		cfgJSON, err := json.Marshal(p.config)
		if err != nil {
			log.Printf("⚠️  Failed to marshal config for provider %s: %v", p.typ, err)
			continue
		}

		_, err = dbw.DB.ExecContext(ctx, `
			INSERT INTO notification_providers (id, type, name, enabled, config, created_at, updated_at)
			VALUES (gen_random_uuid(), ?, ?, ?, ?::jsonb, now(), now())
			ON CONFLICT (type) DO NOTHING
		`, p.typ, p.name, p.enabled, string(cfgJSON))

		if err != nil {
			log.Printf("⚠️  Failed to seed notification provider %s: %v", p.typ, err)
		}
	}

	log.Println("✅ Notification providers seeded successfully")
}

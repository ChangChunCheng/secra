package health

import (
	"fmt"
	"log"

	"github.com/spf13/cobra"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"gitlab.com/jacky850509/secra/internal/config"
	"gitlab.com/jacky850509/secra/internal/storage"
)

var (
	checkType string
	testEmail string
)

var checkCmd = &cobra.Command{
	Use:   "check",
	Short: "Check system health or test services",
	Run: func(cmd *cobra.Command, args []string) {
		cfg := config.Load()

		switch checkType {
		case "db":
			db := storage.NewDB(cfg.PostgresDSN, false)
			defer db.Close()
			if err := db.DB.Ping(); err != nil {
				log.Fatalf("❌ Database connection failed: %v", err)
			}
			fmt.Println("✅ Database is healthy.")

		case "grpc":
			conn, err := grpc.Dial(cfg.GRPCPort, grpc.WithTransportCredentials(insecure.NewCredentials()))
			if err != nil {
				log.Fatalf("❌ gRPC connection failed: %v", err)
			}
			defer conn.Close()
			fmt.Println("✅ gRPC server is reachable.")

		case "email":
			fmt.Println("ℹ️  Email health check has been removed.")
			fmt.Println("   Notification providers are now managed via the admin web UI at /admin/notifications.")
			fmt.Println("   Use the \"Test\" button on the admin notifications page to verify email delivery.")

		default:
			fmt.Println("Usage: secra health check --type [db|grpc] [--to recipient@example.com]")
		}
	},
}

func init() {
	checkCmd.Flags().StringVar(&checkType, "type", "db", "Type of health check (db, grpc)")
	checkCmd.Flags().StringVar(&testEmail, "to", "", "(Deprecated) Recipient email — email tests now run via /admin/notifications")
}

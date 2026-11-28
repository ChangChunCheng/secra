package health

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/health/grpc_health_v1"

	"github.com/ChangChunCheng/secra/internal/config"
	"github.com/ChangChunCheng/secra/internal/domain"
)

// NewHealthCommand constructs the `secra health` subcommand tree (`secra health check --type http|grpc`).
func NewHealthCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "health",
		Short: "Probe SECRA v2 HTTP or gRPC server health",
	}
	cmd.AddCommand(newHealthCheckCmd())
	return cmd
}

func newHealthCheckCmd() *cobra.Command {
	var (
		checkType string
		targetURL string
		grpcAddr  string
		service   string
		timeout   time.Duration
	)

	cmd := &cobra.Command{
		Use:          "check",
		Short:        "Check SECRA v2 server liveness over HTTP (/healthz) or gRPC (grpc.health.v1.Health)",
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			baseCtx := cmd.Context()
			if baseCtx == nil {
				baseCtx = context.Background()
			}
			if timeout <= 0 {
				timeout = 5 * time.Second
			}
			ctx, cancel := context.WithTimeout(baseCtx, timeout)
			defer cancel()

			cfg := config.Load()

			switch strings.ToLower(strings.TrimSpace(checkType)) {
			case "", "http":
				urlStr := strings.TrimSpace(targetURL)
				if urlStr == "" {
					urlStr = defaultHTTPHealthURL(cfg.HTTPPort)
				}
				if err := checkHTTPHealth(ctx, urlStr, timeout); err != nil {
					return err
				}
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "HTTP health check OK (%s)\n", urlStr)
				return nil

			case "grpc":
				addr := strings.TrimSpace(grpcAddr)
				if addr == "" {
					addr = strings.TrimSpace(targetURL)
				}
				if addr == "" {
					addr = defaultGRPCAddr(cfg.GRPCPort)
				}
				if err := checkGRPCHealth(ctx, addr, service); err != nil {
					return err
				}
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "gRPC health check SERVING (%s)\n", addr)
				return nil

			default:
				return fmt.Errorf("%w: unsupported --type %q (expected http or grpc)", domain.ErrInvalidInput, checkType)
			}
		},
	}

	cmd.Flags().StringVar(&checkType, "type", "http", "Health check transport type (http|grpc)")
	cmd.Flags().StringVar(&targetURL, "url", "", "Override target HTTP health URL (defaults to http://127.0.0.1:<HTTP_PORT>/healthz)")
	cmd.Flags().StringVar(&grpcAddr, "addr", "", "Override target gRPC host:port (defaults to 127.0.0.1:<GRPC_PORT>)")
	cmd.Flags().StringVar(&service, "service", "", "Optional gRPC health service name")
	cmd.Flags().DurationVar(&timeout, "timeout", 5*time.Second, "Health check timeout")
	return cmd
}

func defaultHTTPHealthURL(httpPort string) string {
	p := strings.TrimSpace(httpPort)
	if p == "" {
		return "http://127.0.0.1:8080/healthz"
	}
	if strings.HasPrefix(p, "http://") || strings.HasPrefix(p, "https://") {
		return strings.TrimRight(p, "/") + "/healthz"
	}
	if strings.HasPrefix(p, ":") {
		return "http://127.0.0.1" + p + "/healthz"
	}
	return "http://" + p + "/healthz"
}

func defaultGRPCAddr(grpcPort string) string {
	p := strings.TrimSpace(grpcPort)
	if p == "" {
		return "127.0.0.1:50051"
	}
	if strings.HasPrefix(p, ":") {
		return "127.0.0.1" + p
	}
	return p
}

func checkHTTPHealth(ctx context.Context, urlStr string, timeout time.Duration) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, urlStr, nil)
	if err != nil {
		return fmt.Errorf("build HTTP health request: %w", err)
	}
	client := &http.Client{Timeout: timeout}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("HTTP health check failed (%s): %w", urlStr, err)
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP health check failed (%s): status %d", urlStr, resp.StatusCode)
	}
	return nil
}

func checkGRPCHealth(ctx context.Context, addr, serviceName string) error {
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		return fmt.Errorf("dial gRPC health target %s: %w", addr, err)
	}
	defer func() { _ = conn.Close() }()

	client := grpc_health_v1.NewHealthClient(conn)
	resp, err := client.Check(ctx, &grpc_health_v1.HealthCheckRequest{Service: serviceName})
	if err != nil {
		return fmt.Errorf("gRPC health check failed (%s): %w", addr, err)
	}
	if resp.GetStatus() != grpc_health_v1.HealthCheckResponse_SERVING {
		return fmt.Errorf("gRPC health check not serving (%s): status=%s", addr, resp.GetStatus().String())
	}
	return nil
}

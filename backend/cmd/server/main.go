package main

import (
	"context"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/grpc-ecosystem/grpc-gateway/v2/runtime"
	"google.golang.org/grpc"
	"google.golang.org/grpc/health"
	"google.golang.org/grpc/health/grpc_health_v1"

	secrav2 "github.com/ChangChunCheng/secra/api/gen/v2"
	"github.com/ChangChunCheng/secra/internal/config"
)

func main() {
	cfg := config.Load()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	grpcListener, err := net.Listen("tcp", cfg.GRPCPort)
	if err != nil {
		log.Fatalf("failed to listen on gRPC port %s: %v", cfg.GRPCPort, err)
	}

	grpcSrv := grpc.NewServer()
	healthSrv := health.NewServer()
	grpc_health_v1.RegisterHealthServer(grpcSrv, healthSrv)
	healthSrv.SetServingStatus("", grpc_health_v1.HealthCheckResponse_SERVING)

	// Register unimplemented v2 service stubs until domain services are wired in M1-M4.
	secrav2.RegisterAuthServiceServer(grpcSrv, &secrav2.UnimplementedAuthServiceServer{})
	secrav2.RegisterTeamServiceServer(grpcSrv, &secrav2.UnimplementedTeamServiceServer{})
	secrav2.RegisterSourceServiceServer(grpcSrv, &secrav2.UnimplementedSourceServiceServer{})
	secrav2.RegisterAdvisoryServiceServer(grpcSrv, &secrav2.UnimplementedAdvisoryServiceServer{})
	secrav2.RegisterVulnerabilityServiceServer(grpcSrv, &secrav2.UnimplementedVulnerabilityServiceServer{})
	secrav2.RegisterAssetServiceServer(grpcSrv, &secrav2.UnimplementedAssetServiceServer{})
	secrav2.RegisterAlertServiceServer(grpcSrv, &secrav2.UnimplementedAlertServiceServer{})

	gwMux := runtime.NewServeMux()
	httpMux := http.NewServeMux()
	httpMux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	httpMux.Handle("/", gwMux)

	httpSrv := &http.Server{
		Addr:              cfg.HTTPPort,
		Handler:           httpMux,
		ReadHeaderTimeout: 10 * time.Second,
	}

	go func() {
		log.Printf("SECRA v2 (%s) gRPC server listening on %s", config.Version, cfg.GRPCPort)
		if err := grpcSrv.Serve(grpcListener); err != nil && err != grpc.ErrServerStopped {
			log.Fatalf("gRPC server error: %v", err)
		}
	}()

	go func() {
		log.Printf("SECRA v2 (%s) HTTP server listening on %s", config.Version, cfg.HTTPPort)
		if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("HTTP server error: %v", err)
		}
	}()

	<-ctx.Done()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if err := httpSrv.Shutdown(shutdownCtx); err != nil {
		log.Printf("HTTP shutdown error: %v", err)
	}
	grpcSrv.GracefulStop()
}

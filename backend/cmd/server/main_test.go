package main

import (
	"context"
	"testing"

	"github.com/grpc-ecosystem/grpc-gateway/v2/runtime"

	secrav2 "github.com/ChangChunCheng/secra/api/gen/v2"
)

func TestRegisterV2GatewayHandlers(t *testing.T) {
	ctx := context.Background()
	mux := runtime.NewServeMux()

	registrations := []struct {
		name string
		fn   func() error
	}{
		{"AuthService", func() error {
			return secrav2.RegisterAuthServiceHandlerServer(ctx, mux, &secrav2.UnimplementedAuthServiceServer{})
		}},
		{"TeamService", func() error {
			return secrav2.RegisterTeamServiceHandlerServer(ctx, mux, &secrav2.UnimplementedTeamServiceServer{})
		}},
		{"SourceService", func() error {
			return secrav2.RegisterSourceServiceHandlerServer(ctx, mux, &secrav2.UnimplementedSourceServiceServer{})
		}},
		{"AdvisoryService", func() error {
			return secrav2.RegisterAdvisoryServiceHandlerServer(ctx, mux, &secrav2.UnimplementedAdvisoryServiceServer{})
		}},
		{"VulnerabilityService", func() error {
			return secrav2.RegisterVulnerabilityServiceHandlerServer(ctx, mux, &secrav2.UnimplementedVulnerabilityServiceServer{})
		}},
		{"AssetService", func() error {
			return secrav2.RegisterAssetServiceHandlerServer(ctx, mux, &secrav2.UnimplementedAssetServiceServer{})
		}},
		{"AlertService", func() error {
			return secrav2.RegisterAlertServiceHandlerServer(ctx, mux, &secrav2.UnimplementedAlertServiceServer{})
		}},
	}

	for _, reg := range registrations {
		if err := reg.fn(); err != nil {
			t.Fatalf("failed to register %s gateway handler: %v", reg.name, err)
		}
	}
}

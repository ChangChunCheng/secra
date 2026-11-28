package grpctransport_test

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	googlegrpc "google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/structpb"

	secrav2 "github.com/ChangChunCheng/secra/api/gen/v2"
	"github.com/ChangChunCheng/secra/internal/auth"
	"github.com/ChangChunCheng/secra/internal/domain"
	"github.com/ChangChunCheng/secra/internal/ingest"
	"github.com/ChangChunCheng/secra/internal/matching"
	"github.com/ChangChunCheng/secra/internal/service"
	grpctransport "github.com/ChangChunCheng/secra/internal/transport/grpc"
)

func TestAssetGRPCHandlerIntegration(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test in -short mode")
	}

	ctx := context.Background()
	repos, cleanup := setupGRPCTestDB(t)
	defer cleanup()

	// Bootstrap admin + default team, and create JWT/Token authenticator.
	boot, err := auth.BootstrapDefaultAdmin(ctx, repos.Users, repos.Teams, "admin", "asset-grpc-secret-pass", "admin@asset.local")
	require.NoError(t, err)

	jwtMgr, err := auth.NewJWTManager("asset-grpc-jwt-secret", time.Hour)
	require.NoError(t, err)
	tokenMgr := auth.NewTokenManager(repos.APITokens, repos.Users)
	authenticator := auth.NewAuthenticator(jwtMgr, tokenMgr, repos.Users)

	bus := domain.NewInMemoryEventBus()
	matcher := matching.NewEngine(matching.EngineDeps{
		Assets:          repos.Assets,
		Advisories:      repos.Advisories,
		Vulnerabilities: repos.Vulnerabilities,
		Exposures:       repos.Exposures,
	})
	matcher.RegisterEventHandlers(bus)

	pipeline := ingest.NewPipeline(ingest.PipelineDeps{
		Sources:         repos.Sources,
		Advisories:      repos.Advisories,
		Vulnerabilities: repos.Vulnerabilities,
		Exposures:       repos.Exposures,
		EventBus:        bus,
	})

	assetSvc := service.NewAssetService(service.AssetServiceDeps{
		Assets:    repos.Assets,
		Exposures: repos.Exposures,
		Teams:     repos.Teams,
		Triage:    repos.Triage,
		AuditLogs: repos.AuditLogs,
		Matcher:   matcher,
		EventBus:  bus,
	})

	assetHandler := grpctransport.NewAssetHandler(assetSvc)
	var _ secrav2.AssetServiceServer = assetHandler

	// Start in-process gRPC server with real Authenticator interceptor.
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = lis.Close() }()

	srv := googlegrpc.NewServer(
		googlegrpc.UnaryInterceptor(authenticator.UnaryServerInterceptor()),
	)
	secrav2.RegisterAssetServiceServer(srv, assetHandler)
	go func() { _ = srv.Serve(lis) }()
	defer srv.Stop()

	conn, err := googlegrpc.NewClient(lis.Addr().String(), googlegrpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()
	client := secrav2.NewAssetServiceClient(conn)

	// Issue admin JWT & read-only Agent Scoped API Token.
	adminJWT, _, err := jwtMgr.Issue(boot.Admin)
	require.NoError(t, err)
	adminCtx := metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+adminJWT)

	rawReadToken, _, err := tokenMgr.CreateToken(
		ctx,
		boot.Admin.ID,
		&boot.Team.ID,
		"mcp-reader",
		[]string{domain.ScopeIntelRead, domain.ScopeAssetsRead},
		nil,
	)
	require.NoError(t, err)
	agentReadCtx := metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+rawReadToken)

	// 1. Seed a published Cisco IOS XE advisory (17.9.1 .. < 17.9.4b).
	now := time.Now().UTC()
	score := 9.1
	_, err = pipeline.IngestAdvisory(ctx, ingest.IngestAdvisoryInput{
		SourceSlug:  "cisco",
		ExternalID:  "cisco-sa-iosxe-2026-001",
		Region:      "GLOBAL",
		Title:       "Cisco IOS XE Web UI Privilege Escalation",
		Summary:     "Affects Cisco IOS XE 17.9.1 through 17.9.4a; fixed in 17.9.4b.",
		CVEIDs:      []string{"CVE-2026-8801"},
		Severity:    domain.SeverityCritical,
		CVSSScore:   &score,
		PublishedAt: &now,
		AffectedPackages: []ingest.AffectedPackageInput{
			{
				VendorNorm:            "cisco",
				ProductNorm:           "ios_xe",
				CPE:                   "cpe:2.3:o:cisco:ios_xe:*:*:*:*:*:*:*:*",
				VersionScheme:         domain.VersionSchemeVendor,
				VersionStart:          "17.9.1",
				VersionStartInclusive: true,
				FixedVersion:          "17.9.4b",
			},
		},
	})
	require.NoError(t, err)

	// 2. Unauthenticated call -> Unauthenticated; Read-only Agent write -> PermissionDenied.
	_, err = client.ListAssets(ctx, &secrav2.ListAssetsRequest{TeamId: boot.Team.ID.String()})
	assert.Equal(t, codes.Unauthenticated, status.Code(err))

	_, err = client.CreateAsset(agentReadCtx, &secrav2.CreateAssetRequest{
		TeamId: boot.Team.ID.String(),
		Name:   "Blocked Write",
	})
	assert.Equal(t, codes.PermissionDenied, status.Code(err))

	// 3. Import CycloneDX SBOM via payload_text using Team slug -> confirmed_affected exposure detected!
	cdxPayload := `{
		"bomFormat": "CycloneDX",
		"specVersion": "1.5",
		"components": [
			{
				"type": "operating-system",
				"publisher": "Cisco",
				"name": "IOS-XE",
				"version": "17.9.4a",
				"cpe": "cpe:2.3:o:cisco:ios_xe:17.9.4a:*:*:*:*:*:*:*"
			}
		]
	}`
	impResp, err := client.ImportAssets(adminCtx, &secrav2.ImportAssetsRequest{
		TeamId:      boot.Team.Slug, // Resolve by team slug!
		Format:      "cyclonedx_json",
		PayloadText: cdxPayload,
	})
	require.NoError(t, err)
	assert.Equal(t, int32(1), impResp.GetImportedCount())
	assert.Equal(t, int32(1), impResp.GetExposuresDetected())

	// 4. ListExposures via read-only Agent token returns the confirmed_affected exposure.
	expResp, err := client.ListExposures(agentReadCtx, &secrav2.ListExposuresRequest{
		TeamId:          boot.Team.ID.String(),
		MatchConfidence: secrav2.MatchConfidence_MATCH_CONFIDENCE_CONFIRMED_AFFECTED,
		Severity:        secrav2.Severity_SEVERITY_CRITICAL,
	})
	require.NoError(t, err)
	assert.Equal(t, int64(1), expResp.GetPage().GetTotalCount())
	require.Len(t, expResp.GetExposures(), 1)
	assert.Equal(t, "CVE-2026-8801", expResp.GetExposures()[0].GetCveId())
	assert.Equal(t, secrav2.MatchConfidence_MATCH_CONFIDENCE_CONFIRMED_AFFECTED, expResp.GetExposures()[0].GetMatchConfidence())
	assert.Equal(t, secrav2.TriageStatus_TRIAGE_STATUS_NEW, expResp.GetExposures()[0].GetTriageStatus())

	// 5. UpdateAsset to patched Cisco IOS XE 17.9.4b -> exposure cleared (zero false positive!).
	ciscoAssetID := expResp.GetExposures()[0].GetAssetId()
	patchedVersion := "17.9.4b"
	updResp, err := client.UpdateAsset(adminCtx, &secrav2.UpdateAssetRequest{
		TeamId:  boot.Team.ID.String(),
		Id:      ciscoAssetID,
		Version: &patchedVersion,
	})
	require.NoError(t, err)
	assert.Equal(t, "17.9.4b", updResp.GetAsset().GetVersion())

	expAfterPatch, err := client.ListExposures(agentReadCtx, &secrav2.ListExposuresRequest{
		TeamId: boot.Team.ID.String(),
	})
	require.NoError(t, err)
	assert.Equal(t, int64(0), expAfterPatch.GetPage().GetTotalCount())

	// 6. CreateAsset with metadata & keywords, then publish Pre-CVE Advisory ->
	//    EventBus automatically generates a potential exposure!
	metaStruct, err := structpb.NewStruct(map[string]any{"env": "production"})
	require.NoError(t, err)
	createResp, err := client.CreateAsset(adminCtx, &secrav2.CreateAssetRequest{
		TeamId:      boot.Team.ID.String(),
		Name:        "F5 Perimeter LTM",
		AssetType:   "hardware",
		VendorNorm:  "F5",
		ProductNorm: "BIG-IP",
		Version:     "17.1.1.3",
		Keywords:    []string{"BIG-IP", "TMUI"},
		Metadata:    metaStruct,
	})
	require.NoError(t, err)
	assert.Equal(t, "f5", createResp.GetAsset().GetVendorNorm())
	assert.Equal(t, "big_ip", createResp.GetAsset().GetProductNorm())
	assert.Equal(t, "production", createResp.GetAsset().GetMetadata().AsMap()["env"])

	// GetAsset & ListAssets work cleanly.
	getResp, err := client.GetAsset(agentReadCtx, &secrav2.GetAssetRequest{
		TeamId: boot.Team.ID.String(),
		Id:     createResp.GetAsset().GetId(),
	})
	require.NoError(t, err)
	assert.Equal(t, "F5 Perimeter LTM", getResp.GetAsset().GetName())

	listResp, err := client.ListAssets(agentReadCtx, &secrav2.ListAssetsRequest{
		TeamId:      boot.Team.ID.String(),
		ProductNorm: "BIG-IP",
	})
	require.NoError(t, err)
	assert.Equal(t, int64(1), listResp.GetPage().GetTotalCount())

	// Publish Pre-CVE Advisory matching "BIG-IP" keyword.
	_, err = pipeline.IngestAdvisory(ctx, ingest.IngestAdvisoryInput{
		SourceSlug:  "f5",
		ExternalID:  "K00099999",
		Region:      "GLOBAL",
		Title:       "Emerging BIG-IP TMUI Authentication Bypass (Pre-CVE)",
		Summary:     "Vendor investigating active exploitation on BIG-IP management interface.",
		Severity:    domain.SeverityHigh,
		PublishedAt: &now,
	})
	require.NoError(t, err)

	// 7. CheckExposure via gRPC:
	//    (a) Ad-hoc check for vulnerable Cisco IOS XE 17.9.4a -> confirmed_affected
	adhocResp, err := client.CheckExposure(agentReadCtx, &secrav2.CheckExposureRequest{
		Vendor:  "cisco",
		Product: "IOS-XE",
		Version: "17.9.4a",
	})
	require.NoError(t, err)
	assert.Equal(t, int32(1), adhocResp.GetConfirmedCount())
	assert.Equal(t, int32(0), adhocResp.GetPotentialCount())
	require.Len(t, adhocResp.GetExposures(), 1)
	assert.Equal(t, "CVE-2026-8801", adhocResp.GetExposures()[0].GetCveId())
	assert.Empty(t, adhocResp.GetExposures()[0].GetAssetId(), "ad-hoc exposure should not emit nil UUID")

	//    (b) Ad-hoc check for patched Cisco IOS XE 17.9.4b -> 0 exposures
	adhocSafe, err := client.CheckExposure(agentReadCtx, &secrav2.CheckExposureRequest{
		Vendor:  "cisco",
		Product: "IOS-XE",
		Version: "17.9.4b",
	})
	require.NoError(t, err)
	assert.Empty(t, adhocSafe.GetExposures())

	//    (c) Team-scoped CheckExposure with include_pre_cve=true -> returns the potential Pre-CVE exposure!
	teamCheckResp, err := client.CheckExposure(agentReadCtx, &secrav2.CheckExposureRequest{
		TeamId:        boot.Team.Slug,
		IncludePreCve: true,
	})
	require.NoError(t, err)
	assert.Equal(t, int32(0), teamCheckResp.GetConfirmedCount())
	assert.Equal(t, int32(1), teamCheckResp.GetPotentialCount())
	require.Len(t, teamCheckResp.GetExposures(), 1)
	assert.Equal(t, secrav2.MatchConfidence_MATCH_CONFIDENCE_POTENTIAL, teamCheckResp.GetExposures()[0].GetMatchConfidence())
	assert.Empty(t, teamCheckResp.GetExposures()[0].GetCveId())

	// 8. DeleteAsset works cleanly.
	delResp, err := client.DeleteAsset(adminCtx, &secrav2.DeleteAssetRequest{
		TeamId: boot.Team.ID.String(),
		Id:     createResp.GetAsset().GetId(),
	})
	require.NoError(t, err)
	assert.True(t, delResp.GetDeleted())
}

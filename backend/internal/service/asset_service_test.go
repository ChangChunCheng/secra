package service_test

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ChangChunCheng/secra/internal/auth"
	"github.com/ChangChunCheng/secra/internal/domain"
	"github.com/ChangChunCheng/secra/internal/ingest"
	"github.com/ChangChunCheng/secra/internal/matching"
	"github.com/ChangChunCheng/secra/internal/service"
)

func TestAssetServiceIntegration(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test in -short mode")
	}

	ctx := context.Background()
	repos, bus, cleanup := setupServiceTestDB(t)
	defer cleanup()

	// Seed users & teams.
	hash, err := auth.HashPassword("password123")
	require.NoError(t, err)

	analyst := &domain.User{Username: "asset-analyst", Email: "asset-analyst@secra.local", PasswordHash: hash, OrgRole: domain.OrgRoleAnalyst}
	memberA := &domain.User{Username: "team-a-dev", Email: "teama@secra.local", PasswordHash: hash, OrgRole: domain.OrgRoleMember}
	outsider := &domain.User{Username: "outsider-dev", Email: "outsider@secra.local", PasswordHash: hash, OrgRole: domain.OrgRoleMember}
	require.NoError(t, repos.Users.Create(ctx, analyst))
	require.NoError(t, repos.Users.Create(ctx, memberA))
	require.NoError(t, repos.Users.Create(ctx, outsider))

	teamA := &domain.Team{Slug: "platform-sec", Name: "Platform Security"}
	teamB := &domain.Team{Slug: "payments-eng", Name: "Payments Engineering"}
	require.NoError(t, repos.Teams.Create(ctx, teamA))
	require.NoError(t, repos.Teams.Create(ctx, teamB))
	require.NoError(t, repos.Teams.AddMember(ctx, &domain.TeamMembership{TeamID: teamA.ID, UserID: memberA.ID, TeamRole: domain.TeamRoleMember}))

	analystCtx := userCtx(ctx, analyst)
	memberACtx := userCtx(ctx, memberA)
	outsiderCtx := userCtx(ctx, outsider)

	readOnlyTokenCtx := auth.WithPrincipal(ctx, &auth.Principal{
		ActorType: domain.ActorTypeAgent,
		UserID:    memberA.ID,
		Username:  "ro-bot",
		TeamID:    &teamA.ID,
		Scopes:    []string{domain.ScopeAssetsRead, domain.ScopeIntelRead},
	})
	wrongTeamTokenCtx := auth.WithPrincipal(ctx, &auth.Principal{
		ActorType: domain.ActorTypeAgent,
		UserID:    memberA.ID,
		Username:  "team-b-bot",
		TeamID:    &teamB.ID,
		Scopes:    []string{domain.ScopeAssetsRead, domain.ScopeAssetsWrite},
	})

	// Wire matching Engine + EventBus + Ingestion Pipeline + AssetService + VulnerabilityService.
	var (
		cbMu            sync.Mutex
		callbackBatches [][]*domain.Exposure
	)
	matcher := matching.NewEngine(matching.EngineDeps{
		Assets:          repos.Assets,
		Advisories:      repos.Advisories,
		Vulnerabilities: repos.Vulnerabilities,
		Exposures:       repos.Exposures,
		OnExposuresDetected: func(_ context.Context, exposures []*domain.Exposure) error {
			cbMu.Lock()
			defer cbMu.Unlock()
			cp := append([]*domain.Exposure(nil), exposures...)
			callbackBatches = append(callbackBatches, cp)
			return nil
		},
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
	vulnSvc := service.NewVulnerabilityService(service.VulnerabilityServiceDeps{
		Vulnerabilities: repos.Vulnerabilities,
		Advisories:      repos.Advisories,
		Sources:         repos.Sources,
		CollectorRuns:   repos.CollectorRuns,
		Exposures:       repos.Exposures,
		Triage:          repos.Triage,
		AuditLogs:       repos.AuditLogs,
	})

	// 1. Ingest published advisories:
	//    (a) FortiOS 7.2.0..7.2.6 (fixed 7.2.7) CRITICAL + KEV
	//    (b) Go golang.org/x/crypto < 0.21.0 HIGH via PURL
	now := time.Now().UTC()
	_, err = pipeline.IngestAdvisory(ctx, ingest.IngestAdvisoryInput{
		SourceSlug:  "fortinet",
		ExternalID:  "FG-IR-26-500",
		Region:      "GLOBAL",
		Title:       "FortiOS SSL-VPN Critical Heap Buffer Overflow",
		Summary:     "Remote code execution on FortiOS 7.2.0 through 7.2.6.",
		CVEIDs:      []string{"CVE-2026-5001"},
		Severity:    domain.SeverityCritical,
		CVSSScore:   ptrF64(9.8),
		PublishedAt: &now,
		KEVSignal: &ingest.KEVMetadata{
			DateAdded:      &now,
			RequiredAction: "Upgrade to FortiOS 7.2.7+",
		},
		AffectedPackages: []ingest.AffectedPackageInput{
			{
				VendorNorm:            "fortinet",
				ProductNorm:           "fortios",
				CPE:                   "cpe:2.3:o:fortinet:fortios:*:*:*:*:*:*:*:*",
				VersionScheme:         domain.VersionSchemeVendor,
				VersionStart:          "7.2.0",
				VersionStartInclusive: true,
				FixedVersion:          "7.2.7",
			},
		},
	})
	require.NoError(t, err)

	_, err = pipeline.IngestAdvisory(ctx, ingest.IngestAdvisoryInput{
		SourceSlug:  "nvd",
		ExternalID:  "CVE-2026-5002",
		Region:      "US",
		Title:       "golang.org/x/crypto SSH Authentication Bypass",
		Summary:     "Affected versions before 0.21.0.",
		CVEIDs:      []string{"CVE-2026-5002"},
		Severity:    domain.SeverityHigh,
		CVSSScore:   ptrF64(8.1),
		PublishedAt: &now,
		AffectedPackages: []ingest.AffectedPackageInput{
			{
				PURL:          "pkg:golang/golang.org/x/crypto",
				Ecosystem:     "golang",
				VersionScheme: domain.VersionSchemeSemver,
				FixedVersion:  "0.21.0",
			},
		},
	})
	require.NoError(t, err)

	// 2. RBAC & Team Membership enforcement.
	_, err = assetSvc.CreateAsset(ctx, service.CreateAssetInput{TeamID: teamA.ID, Name: "Unauth"})
	assert.ErrorIs(t, err, domain.ErrUnauthorized)

	_, err = assetSvc.CreateAsset(outsiderCtx, service.CreateAssetInput{TeamID: teamA.ID, Name: "Outsider"})
	assert.ErrorIs(t, err, domain.ErrForbidden)

	_, err = assetSvc.CreateAsset(readOnlyTokenCtx, service.CreateAssetInput{TeamID: teamA.ID, Name: "ReadOnlyBot"})
	assert.ErrorIs(t, err, domain.ErrForbidden)

	_, err = assetSvc.CreateAsset(wrongTeamTokenCtx, service.CreateAssetInput{TeamID: teamA.ID, Name: "WrongTeamBot"})
	assert.ErrorIs(t, err, domain.ErrForbidden)

	// 3. Import CycloneDX 1.5 JSON SBOM into teamA -> confirmed_affected exposures created automatically!
	sbomJSON := `{
		"bomFormat": "CycloneDX",
		"specVersion": "1.5",
		"components": [
			{
				"type": "operating-system",
				"bom-ref": "edge-fw",
				"publisher": "Fortinet",
				"name": "FortiOS",
				"version": "7.2.6",
				"cpe": "cpe:2.3:o:fortinet:fortios:7.2.6:*:*:*:*:*:*:*"
			},
			{
				"type": "library",
				"bom-ref": "go-crypto",
				"group": "golang.org/x",
				"name": "crypto",
				"version": "0.20.0",
				"purl": "pkg:golang/golang.org/x/crypto@0.20.0"
			},
			{
				"type": "library",
				"bom-ref": "safe-lib",
				"group": "golang.org/x",
				"name": "net",
				"version": "0.30.0",
				"purl": "pkg:golang/golang.org/x/net@0.30.0"
			}
		]
	}`

	impRes, err := assetSvc.ImportAssets(memberACtx, service.ImportAssetsInput{
		TeamID:  teamA.ID,
		Format:  "cyclonedx_json",
		Payload: []byte(sbomJSON),
	})
	require.NoError(t, err)
	assert.Equal(t, 3, impRes.ImportedCount)
	assert.Equal(t, 0, impRes.UpdatedCount)
	assert.Equal(t, 0, impRes.SkippedCount)
	assert.Equal(t, 2, impRes.ExposuresDetected)

	// Verify ListExposures returns both confirmed_affected exposures with default TriageStatus "new".
	exps, expPage, err := assetSvc.ListExposures(readOnlyTokenCtx, domain.ExposureFilter{
		TeamID: teamA.ID,
	})
	require.NoError(t, err)
	assert.Equal(t, int64(2), expPage.TotalCount)
	require.Len(t, exps, 2)
	// Ordered by KEV DESC: CVE-2026-5001 (FortiOS, KEV) first, CVE-2026-5002 (Go) second.
	assert.Equal(t, "CVE-2026-5001", exps[0].CVEID)
	assert.Equal(t, domain.MatchConfidenceConfirmedAffected, exps[0].MatchConfidence)
	assert.Equal(t, domain.TriageStatusNew, exps[0].TriageStatus)
	assert.True(t, exps[0].IsKEV)

	assert.Equal(t, "CVE-2026-5002", exps[1].CVEID)
	assert.Equal(t, domain.MatchConfidenceConfirmedAffected, exps[1].MatchConfidence)

	// 4. Update Team TriageStatus on CVE-2026-5001 -> ListExposures reflects "investigating" and filters cleanly.
	_, _, err = vulnSvc.UpdateTriageStatus(ctx, service.Actor{
		UserID:   analyst.ID,
		Username: analyst.Username,
		Type:     domain.ActorTypeUser,
		OrgRole:  domain.OrgRoleAnalyst,
	}, service.UpdateTriageStatusInput{
		TeamID:               teamA.ID,
		VulnerabilityIDOrCVE: "CVE-2026-5001",
		Status:               domain.TriageStatusInvestigating,
		NoteMarkdown:         "Emergency patch window scheduled.",
	})
	require.NoError(t, err)

	invExps, invPage, err := assetSvc.ListExposures(memberACtx, domain.ExposureFilter{
		TeamID:       teamA.ID,
		TriageStatus: domain.TriageStatusInvestigating,
	})
	require.NoError(t, err)
	assert.Equal(t, int64(1), invPage.TotalCount)
	require.Len(t, invExps, 1)
	assert.Equal(t, "CVE-2026-5001", invExps[0].CVEID)
	assert.Equal(t, domain.TriageStatusInvestigating, invExps[0].TriageStatus)

	// 5. Patch FortiOS asset to 7.2.7 via UpdateAsset -> exposure cleared automatically (ZERO false positives!).
	fortiAssetID := exps[0].AssetID
	patchedVer := "7.2.7"
	updatedAsset, err := assetSvc.UpdateAsset(memberACtx, service.UpdateAssetInput{
		TeamID:  teamA.ID,
		AssetID: fortiAssetID,
		Version: &patchedVer,
	})
	require.NoError(t, err)
	assert.Equal(t, "7.2.7", updatedAsset.Version)

	afterPatchExps, afterPatchPage, err := assetSvc.ListExposures(memberACtx, domain.ExposureFilter{
		TeamID: teamA.ID,
	})
	require.NoError(t, err)
	assert.Equal(t, int64(1), afterPatchPage.TotalCount, "patched FortiOS exposure must be pruned")
	assert.Equal(t, "CVE-2026-5002", afterPatchExps[0].CVEID)

	// 6. Register a keyword-tracked Asset (without version) & publish a Pre-CVE Advisory ->
	//    EventBus automatically triggers matching.Engine and creates a "potential" Pre-CVE exposure!
	vpnAsset, err := assetSvc.CreateAsset(memberACtx, service.CreateAssetInput{
		TeamID:      teamA.ID,
		Name:        "Taiwan Edge Appliance",
		AssetType:   "hardware",
		VendorNorm:  "AcmeNet",
		ProductNorm: "ZeroTrust-GW",
		Keywords:    []string{"ZeroTrust-GW", "AcmeNet"},
	})
	require.NoError(t, err)
	assert.Equal(t, "acmenet", vpnAsset.VendorNorm)
	assert.Equal(t, "zerotrust_gw", vpnAsset.ProductNorm)

	cbMu.Lock()
	callbackBatches = nil
	cbMu.Unlock()

	preRes, err := pipeline.IngestAdvisory(ctx, ingest.IngestAdvisoryInput{
		SourceSlug:  "twcert",
		ExternalID:  "TVN-2026-00999",
		Region:      "TW",
		Title:       "Zero-day RCE in AcmeNet ZeroTrust-GW",
		Summary:     "Active exploitation reported before CVE assignment.",
		Severity:    domain.SeverityCritical,
		PublishedAt: &now,
	})
	require.NoError(t, err)
	assert.Empty(t, preRes.LinkedCVEIDs)

	// Callback must have fired for the newly detected Pre-CVE exposure.
	cbMu.Lock()
	totalCBExposures := 0
	for _, b := range callbackBatches {
		totalCBExposures += len(b)
	}
	cbMu.Unlock()
	assert.GreaterOrEqual(t, totalCBExposures, 1)

	potExps, potPage, err := assetSvc.ListExposures(memberACtx, domain.ExposureFilter{
		TeamID:          teamA.ID,
		MatchConfidence: domain.MatchConfidencePotential,
	})
	require.NoError(t, err)
	assert.Equal(t, int64(1), potPage.TotalCount)
	require.Len(t, potExps, 1)
	assert.Nil(t, potExps[0].VulnerabilityID)
	require.NotNil(t, potExps[0].AdvisoryID)
	assert.Equal(t, preRes.Advisory.ID, *potExps[0].AdvisoryID)
	assert.Equal(t, domain.MatchConfidencePotential, potExps[0].MatchConfidence)

	// 7. CheckExposure:
	//    (a) Ad-hoc check for vulnerable FortiOS 7.2.6 -> confirmed_affected
	adhocVuln, err := assetSvc.CheckExposure(readOnlyTokenCtx, service.CheckExposureInput{
		Vendor:  "fortinet",
		Product: "fortios",
		Version: "7.2.6",
	})
	require.NoError(t, err)
	assert.Equal(t, 1, adhocVuln.ConfirmedCount)
	assert.Equal(t, 0, adhocVuln.PotentialCount)
	require.Len(t, adhocVuln.Exposures, 1)
	assert.Equal(t, "CVE-2026-5001", adhocVuln.Exposures[0].CVEID)

	//    (b) Ad-hoc check for patched FortiOS 7.2.7 -> 0 exposures
	adhocPatched, err := assetSvc.CheckExposure(readOnlyTokenCtx, service.CheckExposureInput{
		Vendor:  "fortinet",
		Product: "fortios",
		Version: "7.2.7",
	})
	require.NoError(t, err)
	assert.Empty(t, adhocPatched.Exposures)

	//    (c) Team-scoped CheckExposure with IncludePreCVE=true -> returns both confirmed (Go) + potential (Pre-CVE)
	teamCheckAll, err := assetSvc.CheckExposure(analystCtx, service.CheckExposureInput{
		TeamID:        &teamA.ID,
		IncludePreCVE: true,
	})
	require.NoError(t, err)
	assert.Equal(t, 1, teamCheckAll.ConfirmedCount)
	assert.Equal(t, 1, teamCheckAll.PotentialCount)
	assert.Len(t, teamCheckAll.Exposures, 2)

	//    (d) Team-scoped CheckExposure with IncludePreCVE=false -> excludes Pre-CVE exposure
	teamCheckCVEOnly, err := assetSvc.CheckExposure(analystCtx, service.CheckExposureInput{
		TeamID:        &teamA.ID,
		IncludePreCVE: false,
	})
	require.NoError(t, err)
	assert.Equal(t, 1, teamCheckCVEOnly.ConfirmedCount)
	assert.Equal(t, 0, teamCheckCVEOnly.PotentialCount)

	// 8. DeleteAsset removes asset and cascades exposures; verify AuditLogs recorded all mutations.
	require.NoError(t, assetSvc.DeleteAsset(memberACtx, teamA.ID, vpnAsset.ID))
	_, err = assetSvc.GetAsset(memberACtx, teamA.ID, vpnAsset.ID)
	assert.ErrorIs(t, err, domain.ErrNotFound)

	assetLogs, _, err := repos.AuditLogs.List(ctx, domain.AuditLogFilter{
		ResourceType: "asset",
		Page:         domain.PageRequest{Page: 1, PageSize: 50},
	})
	require.NoError(t, err)
	actionCounts := make(map[string]int)
	for _, entry := range assetLogs {
		actionCounts[entry.Action]++
	}
	assert.Equal(t, 1, actionCounts["asset.create"])
	assert.Equal(t, 1, actionCounts["asset.update"])
	assert.Equal(t, 1, actionCounts["asset.delete"])

	teamImportLogs, _, err := repos.AuditLogs.List(ctx, domain.AuditLogFilter{
		Action:       "asset.import",
		ResourceType: "team",
		ResourceID:   teamA.ID.String(),
		Page:         domain.PageRequest{Page: 1, PageSize: 10},
	})
	require.NoError(t, err)
	assert.Len(t, teamImportLogs, 1)

	// Verify CSV import with skipped row reports skipped_count cleanly.
	csvRes, err := assetSvc.ImportAssets(memberACtx, service.ImportAssetsInput{
		TeamID:  teamA.ID,
		Format:  "csv",
		Payload: []byte("name,vendor,product,version\nOpenSSL Service,openssl,openssl,3.0.13\n,,,\n"),
	})
	require.NoError(t, err)
	assert.Equal(t, 1, csvRes.ImportedCount)
	assert.Equal(t, 0, csvRes.SkippedCount) // blank row ignored

	// Verify JSON import with invalid empty entry increments SkippedCount and populates Warnings.
	jsonRes, err := assetSvc.ImportAssets(memberACtx, service.ImportAssetsInput{
		TeamID:  teamA.ID,
		Format:  "json",
		Payload: []byte(`{"assets":[{"name":"Redis Cache","vendor":"redis","product":"redis","version":"7.2.4"},{}]}`),
	})
	require.NoError(t, err)
	assert.Equal(t, 1, jsonRes.ImportedCount)
	assert.Equal(t, 1, jsonRes.SkippedCount)
	assert.Len(t, jsonRes.Warnings, 1)

	// Suppress unused uuid import check if needed.
	_ = uuid.Nil
}

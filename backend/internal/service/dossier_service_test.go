package service_test

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ChangChunCheng/secra/internal/domain"
	"github.com/ChangChunCheng/secra/internal/ingest"
	"github.com/ChangChunCheng/secra/internal/search"
	"github.com/ChangChunCheng/secra/internal/service"
)

// Compile-time seam assertions verifying M4-1 implementations plug directly into VulnerabilityService.
var (
	_ service.DossierBuilder        = (*service.DossierService)(nil)
	_ service.VulnerabilitySearcher = (*search.PostgresSearchProvider)(nil)
	_ service.VulnerabilitySearcher = (*search.HybridSearchProvider)(nil)
)

func TestNormalizeReferenceURL(t *testing.T) {
	tests := []struct {
		raw  string
		want string
	}{
		{
			raw:  "HTTPS://SEC.CLOUDAPPS.CISCO.COM:443/advisory/cisco-sa-123/",
			want: "https://sec.cloudapps.cisco.com/advisory/cisco-sa-123",
		},
		{
			raw:  "https://sec.cloudapps.cisco.com/advisory/cisco-sa-123",
			want: "https://sec.cloudapps.cisco.com/advisory/cisco-sa-123",
		},
		{
			raw:  "http://Example.ORG:80/notes/?b=2&a=1",
			want: "http://example.org/notes?a=1&b=2",
		},
		{
			raw:  "   ",
			want: "",
		},
	}

	for _, tc := range tests {
		assert.Equal(t, tc.want, service.NormalizeReferenceURL(tc.raw))
	}
}

func TestDossierService_InvalidInput(t *testing.T) {
	svc := service.NewDossierService(service.DossierServiceDeps{})
	_, err := svc.GetCVEDossier(context.Background(), "CVE-2026-0001", nil)
	require.ErrorIs(t, err, domain.ErrInvalidInput)
}

func TestDossierService_MultiSourceAssemblyIntegration(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test in -short mode")
	}

	ctx := context.Background()
	repos, bus, cleanup := setupServiceTestDB(t)
	defer cleanup()

	pipeline := ingest.NewPipeline(ingest.PipelineDeps{
		Sources:         repos.Sources,
		Advisories:      repos.Advisories,
		Vulnerabilities: repos.Vulnerabilities,
		Exposures:       repos.Exposures,
		EventBus:        bus,
	})

	dossierSvc := service.NewDossierService(service.DossierServiceDeps{
		Vulnerabilities: repos.Vulnerabilities,
		Advisories:      repos.Advisories,
		Sources:         repos.Sources,
		Exposures:       repos.Exposures,
		Triage:          repos.Triage,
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
	vulnSvc.SetDossierBuilder(dossierSvc)

	// Cross-region/vendor timestamps (deliberately ingested out of chronological order;
	// Cisco & NVD share t2 so timeline tie-break by priority_rank ASC puts Cisco before NVD).
	t1 := time.Date(2026, 3, 1, 6, 0, 0, 0, time.UTC)  // TWCERT early warning
	t2 := time.Date(2026, 3, 2, 12, 0, 0, 0, time.UTC) // Cisco PSIRT (rank 10) + NVD (rank 20)
	t3 := time.Date(2026, 3, 3, 15, 0, 0, 0, time.UTC) // ENISA EUVD (EU)
	t4 := time.Date(2026, 3, 4, 9, 0, 0, 0, time.UTC)  // JVN (JP)
	t5 := time.Date(2026, 3, 5, 18, 0, 0, 0, time.UTC) // CISA KEV (US)
	due := time.Date(2026, 3, 26, 0, 0, 0, 0, time.UTC)

	// 1. Ingest JP JVN (rank 30, t4)
	_, err := pipeline.IngestAdvisory(ctx, ingest.IngestAdvisoryInput{
		SourceSlug:  "jvn",
		ExternalID:  "JVNDB-2026-008801",
		Region:      "JP",
		Title:       "Cisco IOS XE におけるリモートコード実行の脆弱性",
		Summary:     "JVNDB 日本語要約。",
		Severity:    domain.SeverityHigh,
		CVSSScore:   ptrF64(8.8),
		CVSSVector:  "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:L",
		CVEIDs:      []string{"CVE-2026-8801"},
		PublishedAt: &t4,
		References: []ingest.ReferenceInput{
			{URL: "https://jvndb.jvn.jp/ja/contents/2026/JVNDB-2026-008801.html", RefType: "advisory", Label: "JVNDB", Tags: []string{"regional"}},
		},
	})
	require.NoError(t, err)

	// 2. Ingest US NVD (rank 20, t2) — supplies CPE but no fixed_version, plus duplicate Cisco URL with trailing slash
	_, err = pipeline.IngestAdvisory(ctx, ingest.IngestAdvisoryInput{
		SourceSlug:  "nvd",
		ExternalID:  "CVE-2026-8801",
		Region:      "US",
		Title:       "Cisco IOS XE Web UI Remote Code Execution",
		Summary:     "NVD canonical description for CVE-2026-8801.",
		Severity:    domain.SeverityHigh,
		CVSSScore:   ptrF64(8.8),
		CVSSVector:  "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:L",
		CVEIDs:      []string{"CVE-2026-8801"},
		CWEs:        []string{"CWE-78"},
		PublishedAt: &t2,
		AffectedPackages: []ingest.AffectedPackageInput{
			{
				VendorNorm:            "cisco",
				ProductNorm:           "ios_xe",
				CPE:                   "cpe:2.3:o:cisco:ios_xe:*:*:*:*:*:*:*:*",
				VersionScheme:         domain.VersionSchemeSemver,
				VersionStart:          "17.0.0",
				VersionStartInclusive: true,
				VersionEnd:            "17.9.5",
			},
		},
		References: []ingest.ReferenceInput{
			{URL: "HTTPS://SEC.CLOUDAPPS.CISCO.COM:443/security/center/content/CiscoSecurityAdvisory/cisco-sa-8801/", RefType: "vendor", Tags: []string{"nvd-ref"}},
		},
	})
	require.NoError(t, err)

	// 3. Ingest Vendor Cisco PSIRT (rank 10 — Canonical Score winner!, t2) — supplies fixed_version + same range + second product
	_, err = pipeline.IngestAdvisory(ctx, ingest.IngestAdvisoryInput{
		SourceSlug:  "cisco",
		ExternalID:  "cisco-sa-8801",
		Region:      "GLOBAL",
		Title:       "Cisco IOS XE Software Web UI RCE Advisory",
		Summary:     "Cisco PSIRT official advisory.",
		Severity:    domain.SeverityCritical,
		CVSSScore:   ptrF64(9.8),
		CVSSVector:  "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
		CVEIDs:      []string{"CVE-2026-8801"},
		PublishedAt: &t2,
		AffectedPackages: []ingest.AffectedPackageInput{
			{
				VendorNorm:            "cisco",
				ProductNorm:           "ios_xe",
				VersionScheme:         domain.VersionSchemeSemver,
				VersionStart:          "17.0.0",
				VersionStartInclusive: true,
				VersionEnd:            "17.9.5",
				FixedVersion:          "17.9.5a",
			},
			{
				VendorNorm:    "cisco",
				ProductNorm:   "catalyst_center",
				PURL:          "pkg:generic/cisco/catalyst_center",
				VersionScheme: domain.VersionSchemeSemver,
				VersionEnd:    "2.3.7",
				FixedVersion:  "2.3.7.4",
			},
		},
		References: []ingest.ReferenceInput{
			{URL: "https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-8801", Label: "Cisco PSIRT", Tags: []string{"vendor-advisory", "patch"}},
		},
	})
	require.NoError(t, err)

	// 4. Ingest EU ENISA EUVD (rank 30, t3) with EPSS signal
	_, err = pipeline.IngestAdvisory(ctx, ingest.IngestAdvisoryInput{
		SourceSlug:     "enisa-euvd",
		ExternalID:     "EUVD-2026-8801",
		Region:         "EU",
		Title:          "ENISA EUVD Notice for Cisco IOS XE",
		Severity:       domain.SeverityCritical,
		CVSSScore:      ptrF64(9.8),
		CVEIDs:         []string{"CVE-2026-8801"},
		EPSSScore:      ptrF64(0.942),
		EPSSPercentile: ptrF64(0.996),
		PublishedAt:    &t3,
	})
	require.NoError(t, err)

	// 5. Ingest TW TWCERT/CC (rank 30, earliest t1!)
	_, err = pipeline.IngestAdvisory(ctx, ingest.IngestAdvisoryInput{
		SourceSlug:  "twcert",
		ExternalID:  "TVN-2026-08801",
		Region:      "TW",
		Title:       "Cisco IOS XE 遠端程式碼執行漏洞通報",
		Severity:    domain.SeverityCritical,
		CVSSScore:   ptrF64(9.8),
		CVEIDs:      []string{"CVE-2026-8801"},
		PublishedAt: &t1,
	})
	require.NoError(t, err)

	// 6. Ingest US CISA KEV (rank 30, t5) — Exploitation Signal override
	_, err = pipeline.IngestAdvisory(ctx, ingest.IngestAdvisoryInput{
		SourceSlug:  "cisa-kev",
		ExternalID:  "KEV-CVE-2026-8801",
		Region:      "US",
		Title:       "CISA KEV: Cisco IOS XE RCE",
		CVEIDs:      []string{"CVE-2026-8801"},
		PublishedAt: &t5,
		KEVSignal: &ingest.KEVMetadata{
			DateAdded:      &t5,
			DueDate:        &due,
			RansomwareUse:  true,
			RequiredAction: "Apply vendor mitigations immediately.",
		},
	})
	require.NoError(t, err)

	// 7. Ingest a pending_review manual submission (must NEVER appear in Dossier!)
	_, err = pipeline.IngestAdvisory(ctx, ingest.IngestAdvisoryInput{
		SourceSlug:   "manual",
		ExternalID:   "MANUAL-UNAPPROVED-8801",
		Region:       "TW",
		Title:        "Unapproved draft note",
		Severity:     domain.SeverityLow,
		CVEIDs:       []string{"CVE-2026-8801"},
		TrustTier:    domain.TrustTierReviewRequired,
		ReviewStatus: domain.ReviewStatusPendingReview,
		PublishedAt:  &t1,
	})
	require.NoError(t, err)

	// Seed User, Team, Assets, Exposure, and multi-entry chronological Triage history
	analyst := &domain.User{Username: "lead-analyst", Email: "lead@secra.local", OrgRole: domain.OrgRoleAnalyst}
	require.NoError(t, repos.Users.Create(ctx, analyst))
	team := &domain.Team{Slug: "netsec", Name: "Network Security"}
	require.NoError(t, repos.Teams.Create(ctx, team))
	asset := &domain.Asset{
		TeamID:      team.ID,
		Name:        "border-gw-01",
		AssetType:   "firmware",
		VendorNorm:  "cisco",
		ProductNorm: "ios_xe",
		Version:     "17.9.4",
	}
	require.NoError(t, repos.Assets.Create(ctx, asset))

	vuln, err := repos.Vulnerabilities.GetByCVEID(ctx, "CVE-2026-8801")
	require.NoError(t, err)

	require.NoError(t, repos.Exposures.Upsert(ctx, &domain.Exposure{
		TeamID:          team.ID,
		AssetID:         asset.ID,
		VulnerabilityID: &vuln.ID,
		MatchConfidence: domain.MatchConfidenceConfirmedAffected,
		MatchedReason:   "17.9.4 in [17.0.0, 17.9.5)",
	}))

	actor := service.Actor{UserID: analyst.ID, Username: "lead-analyst", Type: domain.ActorTypeUser, OrgRole: domain.OrgRoleAnalyst}
	_, _, err = vulnSvc.UpdateTriageStatus(ctx, actor, service.UpdateTriageStatusInput{
		TeamID:               team.ID,
		VulnerabilityIDOrCVE: "CVE-2026-8801",
		Status:               domain.TriageStatusInvestigating,
		NoteMarkdown:         "Step 1: Verified border-gw-01 exposure.",
	})
	require.NoError(t, err)

	time.Sleep(5 * time.Millisecond) // ensure strictly distinct created_at ordering
	_, _, err = vulnSvc.AddTriageNote(ctx, actor, service.AddTriageNoteInput{
		TeamID:               team.ID,
		VulnerabilityIDOrCVE: "CVE-2026-8801",
		BodyMarkdown:         "Step 2: Upgrade to 17.9.5a scheduled tonight.",
	})
	require.NoError(t, err)

	// Fetch Dossier via VulnerabilityService (exercising DossierBuilder seam!) with lowercase CVE ID & TeamID
	dossier, err := vulnSvc.GetCVEDossier(ctx, "cve-2026-8801", &team.ID)
	require.NoError(t, err)
	require.NotNil(t, dossier.Vulnerability)

	// Verify Canonical Vulnerability + Exploitation Signals (KEV + EPSS)
	assert.Equal(t, "CVE-2026-8801", dossier.Vulnerability.CVEID)
	assert.Equal(t, domain.SeverityCritical, dossier.Vulnerability.CanonicalSeverity)
	require.NotNil(t, dossier.Vulnerability.CanonicalCVSSScore)
	assert.Equal(t, 9.8, *dossier.Vulnerability.CanonicalCVSSScore)
	assert.Equal(t, "cisco", dossier.Vulnerability.CanonicalScoreSourceSlug)
	assert.True(t, dossier.Vulnerability.IsKEV)
	assert.True(t, dossier.Vulnerability.KEVRansomwareUse)
	assert.Equal(t, "Apply vendor mitigations immediately.", dossier.Vulnerability.KEVRequiredAction)
	require.NotNil(t, dossier.Vulnerability.KEVDueDate)
	assert.Equal(t, due, dossier.Vulnerability.KEVDueDate.UTC())
	require.NotNil(t, dossier.Vulnerability.EPSSScore)
	assert.InDelta(t, 0.942, *dossier.Vulnerability.EPSSScore, 1e-6)
	require.NotNil(t, dossier.Vulnerability.EPSSPercentile)
	assert.InDelta(t, 0.996, *dossier.Vulnerability.EPSSPercentile, 1e-6)
	assert.Equal(t, 1, dossier.Vulnerability.TeamExposureCount)
	assert.Equal(t, domain.TriageStatusInvestigating, dossier.Vulnerability.TeamTriageStatus)

	// Verify Chronological Advisory Timeline (published_at ASC, then priority_rank ASC; pending_review excluded)
	require.Len(t, dossier.Advisories, 6)
	gotTimelineSlugs := make([]string, len(dossier.Advisories))
	for i, adv := range dossier.Advisories {
		gotTimelineSlugs[i] = adv.SourceSlug
	}
	assert.Equal(t, []string{"twcert", "cisco", "nvd", "enisa-euvd", "jvn", "cisa-kev"}, gotTimelineSlugs)

	// Verify Score Matrix sorted by priority_rank ASC with exactly one Canonical Score winner (cisco)
	require.Len(t, dossier.ScoreMatrix, 6)
	assert.Equal(t, "cisco", dossier.ScoreMatrix[0].SourceSlug)
	assert.Equal(t, 10, dossier.ScoreMatrix[0].PriorityRank)
	assert.True(t, dossier.ScoreMatrix[0].IsCanonical)
	assert.Equal(t, "nvd", dossier.ScoreMatrix[1].SourceSlug)
	assert.Equal(t, 20, dossier.ScoreMatrix[1].PriorityRank)
	assert.False(t, dossier.ScoreMatrix[1].IsCanonical)

	canonicalCount := 0
	for i, entry := range dossier.ScoreMatrix {
		if i > 0 {
			assert.LessOrEqual(t, dossier.ScoreMatrix[i-1].PriorityRank, entry.PriorityRank, "score matrix must be sorted by priority_rank ASC")
		}
		if entry.IsCanonical {
			canonicalCount++
		}
	}
	assert.Equal(t, 1, canonicalCount)

	// Verify Merged & Deduplicated Affected Packages (NVD CPE + Cisco FixedVersion merged into 1 ios_xe entry + catalyst_center)
	require.Len(t, dossier.AffectedPackages, 2)
	assert.Equal(t, "catalyst_center", dossier.AffectedPackages[0].ProductNorm)
	assert.Equal(t, "2.3.7.4", dossier.AffectedPackages[0].FixedVersion)
	assert.Equal(t, "pkg:generic/cisco/catalyst_center", dossier.AffectedPackages[0].PURL)

	assert.Equal(t, "ios_xe", dossier.AffectedPackages[1].ProductNorm)
	assert.Equal(t, "cpe:2.3:o:cisco:ios_xe:*:*:*:*:*:*:*:*", dossier.AffectedPackages[1].CPE, "CPE from NVD must be preserved on merge")
	assert.Equal(t, "17.9.5a", dossier.AffectedPackages[1].FixedVersion, "FixedVersion from Cisco must be preserved on merge")

	// Verify Deduplicated References by Normalized URL (Cisco URL from NVD + Cisco collapsed into 1 with merged tags)
	require.Len(t, dossier.References, 2)
	assert.Equal(t, "https://jvndb.jvn.jp/ja/contents/2026/JVNDB-2026-008801.html", dossier.References[0].URL)
	assert.Equal(t, "Cisco PSIRT", dossier.References[1].Label)
	assert.Equal(t, "vendor", dossier.References[1].RefType)
	assert.ElementsMatch(t, []string{"nvd-ref", "patch", "vendor-advisory"}, dossier.References[1].Tags)

	// Verify Team Exposures & Triage History
	require.Len(t, dossier.Exposures, 1)
	assert.Equal(t, "border-gw-01", dossier.Exposures[0].AssetName)
	assert.Equal(t, "17.9.4", dossier.Exposures[0].AssetVersion)
	assert.Equal(t, domain.MatchConfidenceConfirmedAffected, dossier.Exposures[0].MatchConfidence)

	require.NotNil(t, dossier.TriageRecord)
	assert.Equal(t, domain.TriageStatusInvestigating, dossier.TriageRecord.Status)
	require.Len(t, dossier.TriageNotes, 2)
	assert.Equal(t, "Step 1: Verified border-gw-01 exposure.", dossier.TriageNotes[0].BodyMarkdown)
	assert.Equal(t, "Step 2: Upgrade to 17.9.5a scheduled tonight.", dossier.TriageNotes[1].BodyMarkdown)

	// Verify lookup by UUID with teamID == nil omits Team Exposures and Triage
	noTeamDossier, err := dossierSvc.GetCVEDossier(ctx, vuln.ID.String(), nil)
	require.NoError(t, err)
	assert.Equal(t, "CVE-2026-8801", noTeamDossier.Vulnerability.CVEID)
	assert.Empty(t, noTeamDossier.Exposures)
	assert.Nil(t, noTeamDossier.TriageRecord)
	assert.Empty(t, noTeamDossier.TriageNotes)
}

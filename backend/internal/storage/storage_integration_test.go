package storage_test

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/modules/postgres"
	"github.com/testcontainers/testcontainers-go/wait"

	"github.com/ChangChunCheng/secra/internal/domain"
	"github.com/ChangChunCheng/secra/internal/storage"
)

func startTestPostgres(t *testing.T) (*storage.DBWrapper, func()) {
	t.Helper()
	ctx := context.Background()

	pgContainer, err := postgres.Run(ctx,
		"pgvector/pgvector:pg17",
		postgres.WithDatabase("secra_test"),
		postgres.WithUsername("postgres"),
		postgres.WithPassword("postgres"),
		testcontainers.WithWaitStrategy(
			wait.ForLog("database system is ready to accept connections").
				WithOccurrence(2).
				WithStartupTimeout(60*time.Second),
		),
	)
	require.NoError(t, err, "start pgvector/pgvector:pg17 container")

	dsn, err := pgContainer.ConnectionString(ctx, "sslmode=disable")
	require.NoError(t, err, "get postgres connection string")

	wrapper, err := storage.Connect(ctx, storage.ConnectConfig{
		DSN:           dsn,
		MaxRetries:    10,
		RetryInterval: 500 * time.Millisecond,
	})
	require.NoError(t, err, "connect bun to test postgres")

	cleanup := func() {
		_ = wrapper.Close()
		_ = pgContainer.Terminate(context.Background())
	}
	return wrapper, cleanup
}

func ptrFloat64(v float64) *float64 { return &v }
func ptrBool(v bool) *bool          { return &v }
func ptrTime(v time.Time) *time.Time {
	t := v.UTC()
	return &t
}

func TestV2SchemaAndRepositoriesIntegration(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test in -short mode")
	}

	ctx := context.Background()
	wrapper, cleanup := startTestPostgres(t)
	defer cleanup()
	db := wrapper.DB

	// 1. Migrations: Up -> Status -> Down -> Up
	t.Run("MigrationsUpDownUp", func(t *testing.T) {
		applied, err := storage.MigrateUp(ctx, db)
		require.NoError(t, err)
		assert.Equal(t, []string{"0001_v2_init"}, applied)

		// Second MigrateUp is a no-op
		appliedAgain, err := storage.MigrateUp(ctx, db)
		require.NoError(t, err)
		assert.Empty(t, appliedAgain)

		status, err := storage.MigrationStatus(ctx, db)
		require.NoError(t, err)
		require.Len(t, status, 1)
		assert.True(t, status[0].Applied)
		assert.NotNil(t, status[0].AppliedAt)

		reverted, err := storage.MigrateDown(ctx, db)
		require.NoError(t, err)
		assert.Equal(t, []string{"0001_v2_init"}, reverted)

		// Verify tables are dropped
		var tableCount int
		err = db.NewRaw(`
			SELECT COUNT(*) FROM information_schema.tables
			WHERE table_schema = 'public' AND table_name = 'vulnerabilities'
		`).Scan(ctx, &tableCount)
		require.NoError(t, err)
		assert.Equal(t, 0, tableCount)

		// MigrateUp again cleanly
		appliedReup, err := storage.MigrateUp(ctx, db)
		require.NoError(t, err)
		assert.Equal(t, []string{"0001_v2_init"}, appliedReup)
	})

	// 2. Verify Extensions, All 19 Tables, and GIN / pg_trgm Indexes
	t.Run("ExtensionsTablesAndIndexes", func(t *testing.T) {
		var extensions []string
		err := db.NewRaw(`SELECT extname FROM pg_extension`).Scan(ctx, &extensions)
		require.NoError(t, err)
		for _, ext := range []string{"uuid-ossp", "pgcrypto", "pg_trgm", "vector"} {
			assert.Contains(t, extensions, ext, "missing required extension %s", ext)
		}

		expectedTables := []string{
			"users", "teams", "team_memberships", "api_tokens", "audit_logs",
			"sources", "collector_runs", "vulnerabilities", "advisories",
			"advisory_vulnerabilities", "affected_packages", "advisory_references",
			"assets", "exposures", "triage_records", "triage_notes",
			"notification_channels", "alert_rules", "alert_deliveries",
		}
		var tables []string
		err = db.NewRaw(`SELECT table_name FROM information_schema.tables WHERE table_schema = 'public'`).Scan(ctx, &tables)
		require.NoError(t, err)
		for _, tbl := range expectedTables {
			assert.Contains(t, tables, tbl, "missing required table %s", tbl)
		}

		var indexes []string
		err = db.NewRaw(`SELECT indexname FROM pg_indexes WHERE schemaname = 'public'`).Scan(ctx, &indexes)
		require.NoError(t, err)
		expectedIndexes := []string{
			"idx_vulnerabilities_search_tsv",
			"idx_advisories_search_tsv",
			"idx_vulnerabilities_cve_id_trgm",
			"idx_vulnerabilities_title_trgm",
			"idx_vulnerabilities_summary_trgm",
			"idx_advisories_external_id_trgm",
			"idx_advisories_title_trgm",
			"idx_advisories_summary_trgm",
			"idx_exposures_asset_vuln_unique",
			"idx_exposures_asset_adv_unique",
			"idx_triage_records_team_vuln_unique",
			"idx_triage_records_team_adv_unique",
		}
		for _, idx := range expectedIndexes {
			assert.Contains(t, indexes, idx, "missing required index %s", idx)
		}
	})

	repos := storage.NewRepositories(db)

	// 3. SeedDefaultSources idempotency & priority ranks
	t.Run("SeedDefaultSourcesIdempotent", func(t *testing.T) {
		require.NoError(t, storage.SeedDefaultSources(ctx, db))
		require.NoError(t, storage.SeedDefaultSources(ctx, db))

		sources, total, err := repos.Sources.List(ctx, domain.SourceFilter{Page: domain.PageRequest{Page: 1, PageSize: 50}})
		require.NoError(t, err)
		assert.Equal(t, int64(11), total)
		assert.Len(t, sources, 11)

		bySlug := make(map[string]*domain.Source, len(sources))
		for _, s := range sources {
			bySlug[s.Slug] = s
		}
		assert.Equal(t, 10, bySlug["cisco"].PriorityRank)
		assert.Equal(t, 10, bySlug["fortinet"].PriorityRank)
		assert.Equal(t, 10, bySlug["f5"].PriorityRank)
		assert.Equal(t, 20, bySlug["nvd"].PriorityRank)
		assert.Equal(t, 30, bySlug["cisa-kev"].PriorityRank)
		assert.Equal(t, 30, bySlug["cisa-advisories"].PriorityRank)
		assert.Equal(t, 30, bySlug["enisa-euvd"].PriorityRank)
		assert.Equal(t, 30, bySlug["jvn"].PriorityRank)
		assert.Equal(t, 30, bySlug["twcert"].PriorityRank)
		assert.Equal(t, 40, bySlug["manual"].PriorityRank)
		assert.Equal(t, 40, bySlug["agent"].PriorityRank)
	})

	// Shared fixtures for downstream subtests
	adminUser := &domain.User{
		Username:     "admin",
		Email:        "admin@secra.local",
		PasswordHash: "$2a$10$dummyhash",
		OrgRole:      domain.OrgRoleAdmin,
		Locale:       "zh-TW",
		Timezone:     "Asia/Taipei",
	}
	analystUser := &domain.User{
		Username:     "analyst",
		Email:        "analyst@secra.local",
		PasswordHash: "$2a$10$dummyhash2",
		OrgRole:      domain.OrgRoleAnalyst,
		Locale:       "ja",
		Timezone:     "Asia/Tokyo",
	}
	teamSecOps := &domain.Team{
		Slug:        "secops",
		Name:        "Security Operations",
		Description: "Primary SOC team",
	}

	// 4. Users, Teams, Team Memberships, API Tokens & Audit Logs
	t.Run("IdentityTeamsTokensAndAudit", func(t *testing.T) {
		require.NoError(t, repos.Users.Create(ctx, adminUser))
		require.NoError(t, repos.Users.Create(ctx, analystUser))

		// Duplicate username -> ErrConflict
		dupErr := repos.Users.Create(ctx, &domain.User{
			Username: "admin",
			Email:    "other@secra.local",
		})
		assert.ErrorIs(t, dupErr, domain.ErrConflict)

		cnt, err := repos.Users.Count(ctx)
		require.NoError(t, err)
		assert.Equal(t, int64(2), cnt)

		// Team CRUD & memberships
		require.NoError(t, repos.Teams.Create(ctx, teamSecOps))
		fetchedTeam, err := repos.Teams.GetByIDOrSlug(ctx, "secops")
		require.NoError(t, err)
		assert.Equal(t, teamSecOps.ID, fetchedTeam.ID)

		require.NoError(t, repos.Teams.AddMember(ctx, &domain.TeamMembership{
			TeamID:   teamSecOps.ID,
			UserID:   adminUser.ID,
			TeamRole: domain.TeamRoleLead,
		}))
		require.NoError(t, repos.Teams.AddMember(ctx, &domain.TeamMembership{
			TeamID:   teamSecOps.ID,
			UserID:   analystUser.ID,
			TeamRole: domain.TeamRoleMember,
		}))
		require.NoError(t, repos.Teams.UpdateMemberRole(ctx, teamSecOps.ID, analystUser.ID, domain.TeamRoleLead))

		members, mTotal, err := repos.Teams.ListMembers(ctx, teamSecOps.ID, domain.PageRequest{Page: 1, PageSize: 10})
		require.NoError(t, err)
		assert.Equal(t, int64(2), mTotal)
		assert.Len(t, members, 2)

		userTeams, err := repos.Teams.ListUserTeams(ctx, adminUser.ID)
		require.NoError(t, err)
		require.Len(t, userTeams, 1)
		assert.Equal(t, "secops", userTeams[0].TeamSlug)

		// Scoped API Token create, hash lookup, last_used update, revoke
		tok := &domain.APIToken{
			UserID:      adminUser.ID,
			TeamID:      &teamSecOps.ID,
			Name:        "soc-agent-token",
			TokenPrefix: "secra_abc123",
			TokenHash:   "sha256-unique-hash-001",
			Scopes:      []string{domain.ScopeIntelRead, domain.ScopeTriageWrite},
		}
		require.NoError(t, repos.APITokens.Create(ctx, tok))

		byHash, err := repos.APITokens.GetByHash(ctx, "sha256-unique-hash-001")
		require.NoError(t, err)
		assert.Equal(t, tok.ID, byHash.ID)
		assert.Equal(t, []string{domain.ScopeIntelRead, domain.ScopeTriageWrite}, byHash.Scopes)

		usedNow := time.Now().UTC()
		require.NoError(t, repos.APITokens.UpdateLastUsed(ctx, tok.ID, usedNow))

		revoked, err := repos.APITokens.Revoke(ctx, tok.ID, time.Now().UTC())
		require.NoError(t, err)
		assert.NotNil(t, revoked.RevokedAt)

		activeTokens, activeTotal, err := repos.APITokens.List(ctx, domain.APITokenFilter{
			UserID:         &adminUser.ID,
			IncludeRevoked: false,
		})
		require.NoError(t, err)
		assert.Equal(t, int64(0), activeTotal)
		assert.Empty(t, activeTokens)

		// Audit Log
		require.NoError(t, repos.AuditLogs.Create(ctx, &domain.AuditLog{
			ActorType:    domain.ActorTypeAgent,
			ActorID:      &adminUser.ID,
			TokenID:      &tok.ID,
			Action:       "triage.update",
			ResourceType: "vulnerability",
			ResourceID:   "CVE-2026-1001",
			Metadata:     map[string]any{"status": "investigating"},
		}))
		logs, lTotal, err := repos.AuditLogs.List(ctx, domain.AuditLogFilter{
			ActorID: &adminUser.ID,
			Action:  "triage.update",
		})
		require.NoError(t, err)
		assert.Equal(t, int64(1), lTotal)
		assert.Equal(t, "admin", logs[0].ActorName)
	})

	// 5. Collector Runs & Source Status
	ciscoSrc, err := repos.Sources.GetBySlug(ctx, "cisco")
	require.NoError(t, err)
	twcertSrc, err := repos.Sources.GetBySlug(ctx, "twcert")
	require.NoError(t, err)
	agentSrc, err := repos.Sources.GetBySlug(ctx, "agent")
	require.NoError(t, err)

	t.Run("CollectorRunsAndCursorUpdate", func(t *testing.T) {
		run := &domain.CollectorRun{
			SourceID:   ciscoSrc.ID,
			Status:     domain.CollectorRunRunning,
			IsBackfill: true,
		}
		require.NoError(t, repos.CollectorRuns.Create(ctx, run))

		now := time.Now().UTC()
		run.Status = domain.CollectorRunSucceeded
		run.FinishedAt = &now
		run.ItemsFetched = 42
		run.ItemsUpserted = 40
		require.NoError(t, repos.CollectorRuns.Update(ctx, run))

		require.NoError(t, repos.Sources.UpdateCursorAndStatus(ctx, ciscoSrc.ID,
			map[string]any{"lastModified": now.Format(time.RFC3339)}, &now, ""))

		latestMap, err := repos.CollectorRuns.GetLatestBySources(ctx, []uuid.UUID{ciscoSrc.ID, twcertSrc.ID})
		require.NoError(t, err)
		require.Contains(t, latestMap, ciscoSrc.ID)
		assert.Equal(t, domain.CollectorRunSucceeded, latestMap[ciscoSrc.ID].Status)
		assert.Equal(t, "cisco", latestMap[ciscoSrc.ID].SourceSlug)
	})

	// 6. Dual-Entity Vulnerabilities & Advisories (Multi-CVE + Pre-CVE + Review Queue + FTS/trgm)
	vuln1 := &domain.Vulnerability{
		CVEID:                  "CVE-2026-1001",
		Title:                  "Cisco IOS XE Remote Code Execution Vulnerability",
		Summary:                "Critical RCE flaw in Cisco IOS XE web UI allowing unauthenticated root access.",
		CanonicalSeverity:      domain.SeverityCritical,
		CanonicalCVSSScore:     ptrFloat64(9.8),
		CanonicalCVSSVector:    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
		CanonicalScoreSourceID: &ciscoSrc.ID,
		IsKEV:                  true,
		KEVAddedDate:           ptrTime(time.Now()),
		KEVRansomwareUse:       true,
		CWEs:                   []string{"CWE-78"},
		PublishedAt:            ptrTime(time.Now().Add(-24 * time.Hour)),
	}
	vuln2 := &domain.Vulnerability{
		CVEID:              "CVE-2026-1002",
		Title:              "Cisco IOS XE Privilege Escalation",
		Summary:            "High severity local privilege escalation.",
		CanonicalSeverity:  domain.SeverityHigh,
		CanonicalCVSSScore: ptrFloat64(8.1),
		CWEs:               []string{"CWE-269"},
		PublishedAt:        ptrTime(time.Now().Add(-12 * time.Hour)),
	}
	var preCVEAdv *domain.Advisory

	t.Run("VulnerabilitiesMultiCVEAndPreCVEAdvisories", func(t *testing.T) {
		require.NoError(t, repos.Vulnerabilities.Upsert(ctx, vuln1))
		require.NoError(t, repos.Vulnerabilities.Upsert(ctx, vuln2))

		// EnsureStub idempotency
		stub, err := repos.Vulnerabilities.EnsureStub(ctx, "cve-2026-9999")
		require.NoError(t, err)
		assert.Equal(t, "CVE-2026-9999", stub.CVEID)
		stub2, err := repos.Vulnerabilities.EnsureStub(ctx, "CVE-2026-9999")
		require.NoError(t, err)
		assert.Equal(t, stub.ID, stub2.ID)

		// Multi-CVE vendor advisory (links to 2 CVEs)
		multiAdv := &domain.Advisory{
			SourceID:        ciscoSrc.ID,
			ExternalID:      "cisco-sa-iosxe-2026-rce",
			Region:          "GLOBAL",
			Title:           "Cisco IOS XE Multiple Vulnerabilities",
			Summary:         "Covers both RCE and privilege escalation in IOS XE.",
			ContentMarkdown: "# Cisco IOS XE Advisory\nUpgrade to 17.9.5 immediately.",
			RawPayload:      json.RawMessage(`{"document":{"tracking":{"id":"cisco-sa-iosxe-2026-rce"}}}`),
			SourceURL:       "https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-iosxe-2026-rce",
			Severity:        domain.SeverityCritical,
			CVSSScore:       ptrFloat64(9.8),
			TrustTier:       domain.TrustTierOfficial,
			ReviewStatus:    domain.ReviewStatusPublished,
			SubmittedByType: domain.SubmittedByCollector,
			Tags:            []string{"ios-xe", "rce"},
			PublishedAt:     ptrTime(time.Now().Add(-20 * time.Hour)),
			ContentHash:     "hash-cisco-001",
		}
		require.NoError(t, repos.Advisories.Upsert(ctx, multiAdv))
		require.NoError(t, repos.Advisories.LinkVulnerabilities(ctx, multiAdv.ID, []uuid.UUID{vuln1.ID, vuln2.ID}))

		// Upsert same (source_id, external_id) updates in place
		multiAdv.Summary = "Updated summary covering CVE-2026-1001 and CVE-2026-1002."
		require.NoError(t, repos.Advisories.Upsert(ctx, multiAdv))

		// AffectedPackages & References
		require.NoError(t, repos.Advisories.ReplaceAffectedPackages(ctx, multiAdv.ID, []*domain.AffectedPackage{
			{
				VulnerabilityID:       &vuln1.ID,
				VendorNorm:            "cisco",
				ProductNorm:           "ios_xe",
				CPE:                   "cpe:2.3:o:cisco:ios_xe:*:*:*:*:*:*:*:*",
				VersionScheme:         domain.VersionSchemeSemver,
				VersionStart:          "17.0.0",
				VersionStartInclusive: true,
				VersionEnd:            "17.9.5",
				VersionEndInclusive:   false,
				FixedVersion:          "17.9.5",
			},
		}))
		require.NoError(t, repos.Advisories.ReplaceReferences(ctx, multiAdv.ID, []*domain.AdvisoryReference{
			{
				URL:     "https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-iosxe-2026-rce",
				RefType: "vendor",
				Label:   "Cisco Advisory",
				Tags:    []string{"Vendor Advisory"},
			},
		}))

		cves, err := repos.Advisories.ListCVEIDsByAdvisoryID(ctx, multiAdv.ID)
		require.NoError(t, err)
		assert.Equal(t, []string{"CVE-2026-1001", "CVE-2026-1002"}, cves)

		byVuln, err := repos.Advisories.ListByVulnerabilityID(ctx, vuln1.ID)
		require.NoError(t, err)
		require.Len(t, byVuln, 1)
		assert.Equal(t, "cisco", byVuln[0].SourceSlug)

		pkgs, err := repos.Advisories.ListAffectedPackagesByVulnerabilityID(ctx, vuln1.ID)
		require.NoError(t, err)
		require.Len(t, pkgs, 1)
		assert.Equal(t, "ios_xe", pkgs[0].ProductNorm)

		refs, err := repos.Advisories.ListReferencesByVulnerabilityID(ctx, vuln1.ID)
		require.NoError(t, err)
		require.Len(t, refs, 1)

		// Pre-CVE Advisory (0 linked CVEs) in zh-TW for FTS/trgm test
		preCVEAdv = &domain.Advisory{
			SourceID:        twcertSrc.ID,
			ExternalID:      "TVN-2026-00042",
			Region:          "TW",
			Title:           "台灣路由器零時差遠端程式碼執行漏洞預警",
			Summary:         "尚未指派 CVE 編號之高風險零時差漏洞。",
			ContentMarkdown: "請儘速停用管理介面外網存取。",
			Severity:        domain.SeverityCritical,
			TrustTier:       domain.TrustTierOfficial,
			ReviewStatus:    domain.ReviewStatusPublished,
			SubmittedByType: domain.SubmittedByCollector,
			Tags:            []string{"zero-day", "router"},
			PublishedAt:     ptrTime(time.Now().Add(-2 * time.Hour)),
		}
		require.NoError(t, repos.Advisories.Upsert(ctx, preCVEAdv))

		// Pending Review Agent Advisory
		pendingAdv := &domain.Advisory{
			SourceID:        agentSrc.ID,
			ExternalID:      "agent-sub-001",
			Region:          "JP",
			Title:           "未公開脆弱性に関する日本語レポート",
			Summary:         "エージェントによる初期分析レポート。",
			Severity:        domain.SeverityHigh,
			TrustTier:       domain.TrustTierReviewRequired,
			ReviewStatus:    domain.ReviewStatusPendingReview,
			SubmittedByType: domain.SubmittedByAgent,
			SubmittedByID:   &analystUser.ID,
		}
		require.NoError(t, repos.Advisories.Upsert(ctx, pendingAdv))

		// Query Pre-CVE published advisories (HasCVE = false)
		preCVEs, preTotal, err := repos.Advisories.List(ctx, domain.AdvisoryFilter{
			HasCVE:       ptrBool(false),
			ReviewStatus: domain.ReviewStatusPublished,
		})
		require.NoError(t, err)
		assert.Equal(t, int64(1), preTotal)
		assert.Equal(t, "TVN-2026-00042", preCVEs[0].ExternalID)

		// Verify search_tsv trigger populated & zh-TW substring search works via pg_trgm/ILIKE
		twResults, twTotal, err := repos.Advisories.List(ctx, domain.AdvisoryFilter{
			Query: "零時差",
		})
		require.NoError(t, err)
		assert.Equal(t, int64(1), twTotal)
		assert.Equal(t, preCVEAdv.ID, twResults[0].ID)

		// Verify FTS search on Vulnerabilities
		searchRes, searchTotal, err := repos.Vulnerabilities.Search(ctx, domain.VulnerabilityFilter{
			Query:      "IOS XE",
			Severities: []domain.Severity{domain.SeverityCritical},
			IsKEV:      ptrBool(true),
			Vendor:     "cisco",
			Product:    "ios_xe",
		})
		require.NoError(t, err)
		assert.Equal(t, int64(1), searchTotal)
		assert.Equal(t, "CVE-2026-1001", searchRes[0].CVEID)
		assert.Equal(t, "cisco", searchRes[0].CanonicalScoreSourceSlug)

		// Approve pending review advisory
		approved, err := repos.Advisories.UpdateReviewStatus(ctx, pendingAdv.ID, domain.ReviewStatusPublished, adminUser.ID, "verified by admin")
		require.NoError(t, err)
		assert.Equal(t, domain.ReviewStatusPublished, approved.ReviewStatus)
		assert.Equal(t, "verified by admin", approved.ReviewNote)
	})

	// 7. Assets, Exposures & Triage (including DB CHECK + Partial Unique Constraints)
	t.Run("AssetsExposuresAndTriageConstraints", func(t *testing.T) {
		routerAsset := &domain.Asset{
			TeamID:      teamSecOps.ID,
			Name:        "core-router-01",
			AssetType:   "firmware",
			VendorNorm:  "cisco",
			ProductNorm: "ios_xe",
			Version:     "17.9.4",
			CPE:         "cpe:2.3:o:cisco:ios_xe:17.9.4:*:*:*:*:*:*:*",
		}
		require.NoError(t, repos.Assets.Create(ctx, routerAsset))

		// UpsertBatch: 1 update (matching CPE) + 1 create
		created, updated, err := repos.Assets.UpsertBatch(ctx, teamSecOps.ID, []*domain.Asset{
			{
				Name:        "core-router-01-updated",
				AssetType:   "firmware",
				VendorNorm:  "cisco",
				ProductNorm: "ios_xe",
				Version:     "17.9.4",
				CPE:         "cpe:2.3:o:cisco:ios_xe:17.9.4:*:*:*:*:*:*:*",
			},
			{
				Name:        "openssl-lib",
				AssetType:   "library",
				VendorNorm:  "openssl",
				ProductNorm: "openssl",
				Version:     "3.0.12",
				PURL:        "pkg:generic/openssl@3.0.12",
			},
		})
		require.NoError(t, err)
		assert.Equal(t, 1, created)
		assert.Equal(t, 1, updated)

		// Exposure: vulnerability-backed upsert idempotency via partial unique index
		expVuln := &domain.Exposure{
			TeamID:          teamSecOps.ID,
			AssetID:         routerAsset.ID,
			VulnerabilityID: &vuln1.ID,
			MatchConfidence: domain.MatchConfidencePotential,
			MatchedReason:   "initial vendor+product match",
		}
		require.NoError(t, repos.Exposures.Upsert(ctx, expVuln))

		expVulnUpdate := &domain.Exposure{
			TeamID:          teamSecOps.ID,
			AssetID:         routerAsset.ID,
			VulnerabilityID: &vuln1.ID,
			MatchConfidence: domain.MatchConfidenceConfirmedAffected,
			MatchedReason:   "17.9.4 in [17.0.0, 17.9.5)",
		}
		require.NoError(t, repos.Exposures.Upsert(ctx, expVulnUpdate))
		assert.Equal(t, expVuln.ID, expVulnUpdate.ID, "partial unique index should upsert existing exposure row")

		// Exposure: Pre-CVE advisory-backed upsert idempotency via partial unique index
		expPreCVE := &domain.Exposure{
			TeamID:          teamSecOps.ID,
			AssetID:         routerAsset.ID,
			AdvisoryID:      &preCVEAdv.ID,
			MatchConfidence: domain.MatchConfidencePotential,
			MatchedReason:   "keyword match on pre-CVE advisory",
		}
		require.NoError(t, repos.Exposures.Upsert(ctx, expPreCVE))
		expPreCVE2 := &domain.Exposure{
			TeamID:          teamSecOps.ID,
			AssetID:         routerAsset.ID,
			AdvisoryID:      &preCVEAdv.ID,
			MatchConfidence: domain.MatchConfidencePotential,
			MatchedReason:   "re-evaluated keyword match",
		}
		require.NoError(t, repos.Exposures.Upsert(ctx, expPreCVE2))
		assert.Equal(t, expPreCVE.ID, expPreCVE2.ID)

		// Exposure DB CHECK constraint rejects both NULL
		_, checkErr := db.ExecContext(ctx, `
			INSERT INTO exposures (team_id, asset_id, vulnerability_id, advisory_id, match_confidence)
			VALUES (?, ?, NULL, NULL, 'potential')
		`, teamSecOps.ID, routerAsset.ID)
		assert.Error(t, checkErr, "exposures CHECK constraint must reject both vulnerability_id and advisory_id NULL")

		// Triage Record: Vulnerability-backed + Pre-CVE Advisory-backed partial unique upserts
		trVuln, err := repos.Triage.UpsertRecord(ctx, &domain.TriageRecord{
			TeamID:          teamSecOps.ID,
			VulnerabilityID: &vuln1.ID,
			Status:          domain.TriageStatusInvestigating,
			UpdatedByID:     &analystUser.ID,
		})
		require.NoError(t, err)
		trVuln2, err := repos.Triage.UpsertRecord(ctx, &domain.TriageRecord{
			TeamID:          teamSecOps.ID,
			VulnerabilityID: &vuln1.ID,
			Status:          domain.TriageStatusMitigated,
			UpdatedByID:     &adminUser.ID,
		})
		require.NoError(t, err)
		assert.Equal(t, trVuln.ID, trVuln2.ID)
		assert.Equal(t, domain.TriageStatusMitigated, trVuln2.Status)

		trPreCVE, err := repos.Triage.UpsertRecord(ctx, &domain.TriageRecord{
			TeamID:      teamSecOps.ID,
			AdvisoryID:  &preCVEAdv.ID,
			Status:      domain.TriageStatusInvestigating,
			UpdatedByID: &analystUser.ID,
		})
		require.NoError(t, err)
		fetchedPreTriage, err := repos.Triage.GetByAdvisory(ctx, teamSecOps.ID, preCVEAdv.ID)
		require.NoError(t, err)
		assert.Equal(t, trPreCVE.ID, fetchedPreTriage.ID)

		// Triage DB CHECK constraint rejects both NULL
		_, triageCheckErr := db.ExecContext(ctx, `
			INSERT INTO triage_records (team_id, vulnerability_id, advisory_id, status)
			VALUES (?, NULL, NULL, 'new')
		`, teamSecOps.ID)
		assert.Error(t, triageCheckErr, "triage_records CHECK constraint must reject both vulnerability_id and advisory_id NULL")

		// Triage Notes
		require.NoError(t, repos.Triage.AddNote(ctx, &domain.TriageNote{
			TriageRecordID: trVuln.ID,
			AuthorType:     domain.ActorTypeAgent,
			AuthorID:       &analystUser.ID,
			BodyMarkdown:   "Verified ACL mitigation applied on edge router.",
		}))
		notes, nTotal, err := repos.Triage.ListNotes(ctx, trVuln.ID, domain.PageRequest{Page: 1, PageSize: 10})
		require.NoError(t, err)
		assert.Equal(t, int64(1), nTotal)
		assert.Equal(t, "analyst", notes[0].AuthorName)

		// Enriched Exposure list includes triage status and KEV flag
		exposures, eTotal, err := repos.Exposures.List(ctx, domain.ExposureFilter{TeamID: teamSecOps.ID})
		require.NoError(t, err)
		assert.Equal(t, int64(2), eTotal)
		assert.Equal(t, "CVE-2026-1001", exposures[0].CVEID)
		assert.True(t, exposures[0].IsKEV)
		assert.Equal(t, domain.TriageStatusMitigated, exposures[0].TriageStatus)

		// Dashboard KPI counts
		stats, err := repos.Vulnerabilities.GetDashboardCounts(ctx, &teamSecOps.ID)
		require.NoError(t, err)
		assert.Equal(t, int64(3), stats.TotalVulnerabilities)
		assert.Equal(t, int64(1), stats.CriticalCount)
		assert.Equal(t, int64(1), stats.KEVCount)
		assert.Equal(t, int64(2), stats.TeamExposureCount)
		assert.Equal(t, int64(1), stats.TeamConfirmedExposureCount)
	})

	// 8. Notification Channels, Alert Rules & Deduplicated Alert Deliveries
	t.Run("AlertingChannelsRulesAndDeduplicatedDeliveries", func(t *testing.T) {
		ch := &domain.NotificationChannel{
			TeamID:      teamSecOps.ID,
			Name:        "SOC Slack",
			ChannelType: domain.ChannelTypeSlack,
			ConfigEncrypted: map[string]any{
				"webhook_url": "https://hooks.slack.com/services/T000/B000/XXX",
			},
			Enabled: true,
		}
		require.NoError(t, repos.Alerts.CreateChannel(ctx, ch))

		rule := &domain.AlertRule{
			TeamID: teamSecOps.ID,
			Name:   "Critical & KEV Immediate Alert",
			Conditions: domain.AlertRuleConditions{
				MatchTeamAssets:    true,
				MinMatchConfidence: domain.MatchConfidencePotential,
				MinSeverity:        domain.SeverityHigh,
				KEVOnly:            false,
				Regions:            []string{"TW", "US", "GLOBAL"},
				IncludePreCVE:      true,
			},
			ChannelIDs:   []uuid.UUID{ch.ID},
			DeliveryMode: domain.DeliveryModeImmediate,
			Timezone:     "Asia/Taipei",
			Enabled:      true,
		}
		require.NoError(t, repos.Alerts.CreateRule(ctx, rule))

		enabledRules, err := repos.Alerts.ListEnabledRules(ctx, domain.DeliveryModeImmediate)
		require.NoError(t, err)
		require.Len(t, enabledRules, 1)
		assert.Equal(t, rule.ID, enabledRules[0].ID)

		channelsByID, err := repos.Alerts.ListChannelsByIDs(ctx, enabledRules[0].ChannelIDs)
		require.NoError(t, err)
		require.Len(t, channelsByID, 1)

		// First delivery inserts cleanly
		del := &domain.AlertDelivery{
			AlertRuleID:    rule.ID,
			ChannelID:      ch.ID,
			DedupKey:       "rule:cve-2026-1001:v1",
			Status:         domain.DeliveryStatusPending,
			PayloadSummary: "CVE-2026-1001 CRITICAL KEV on core-router-01",
		}
		created, err := repos.Alerts.CreateDelivery(ctx, del)
		require.NoError(t, err)
		assert.True(t, created)

		// Duplicate dedup_key is skipped cleanly
		dupCreated, err := repos.Alerts.CreateDelivery(ctx, &domain.AlertDelivery{
			AlertRuleID:    rule.ID,
			ChannelID:      ch.ID,
			DedupKey:       "rule:cve-2026-1001:v1",
			Status:         domain.DeliveryStatusPending,
			PayloadSummary: "duplicate",
		})
		require.NoError(t, err)
		assert.False(t, dupCreated)

		sentAt := time.Now().UTC()
		require.NoError(t, repos.Alerts.UpdateDeliveryStatus(ctx, del.ID, domain.DeliveryStatusSent, 1, "", &sentAt))

		deliveries, dTotal, err := repos.Alerts.ListDeliveries(ctx, domain.AlertDeliveryFilter{
			TeamID: teamSecOps.ID,
			Status: domain.DeliveryStatusSent,
		})
		require.NoError(t, err)
		assert.Equal(t, int64(1), dTotal)
		assert.Equal(t, "SOC Slack", deliveries[0].ChannelName)
		assert.Equal(t, "Critical & KEV Immediate Alert", deliveries[0].AlertRuleName)
	})
}

package search_test

import (
	"context"
	"sort"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/modules/postgres"
	"github.com/testcontainers/testcontainers-go/wait"
	"github.com/uptrace/bun"

	"github.com/ChangChunCheng/secra/internal/domain"
	"github.com/ChangChunCheng/secra/internal/ingest"
	"github.com/ChangChunCheng/secra/internal/search"
	"github.com/ChangChunCheng/secra/internal/storage"
)

func setupSearchTestDB(t *testing.T) (*bun.DB, *storage.Repositories, func()) {
	t.Helper()
	ctx := context.Background()

	pgContainer, err := postgres.Run(ctx,
		"pgvector/pgvector:pg17",
		postgres.WithDatabase("secra_search_test"),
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

	_, err = storage.MigrateUp(ctx, wrapper.DB)
	require.NoError(t, err, "apply v2 migrations")
	require.NoError(t, storage.SeedDefaultSources(ctx, wrapper.DB), "seed built-in sources")

	repos := storage.NewRepositories(wrapper.DB)
	cleanup := func() {
		_ = wrapper.Close()
		_ = pgContainer.Terminate(context.Background())
	}
	return wrapper.DB, repos, cleanup
}

func ptrF64(v float64) *float64 { return &v }
func ptrBool(v bool) *bool      { return &v }

func TestPostgresSearchProvider_MultilingualAndFiltersIntegration(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test in -short mode")
	}

	ctx := context.Background()
	db, repos, cleanup := setupSearchTestDB(t)
	defer cleanup()

	provider := search.NewPostgresSearchProvider(db)
	pipeline := ingest.NewPipeline(ingest.PipelineDeps{
		Sources:         repos.Sources,
		Advisories:      repos.Advisories,
		Vulnerabilities: repos.Vulnerabilities,
		Exposures:       repos.Exposures,
	})

	t1 := time.Date(2026, 1, 15, 8, 0, 0, 0, time.UTC)
	t2 := time.Date(2026, 2, 10, 12, 0, 0, 0, time.UTC)
	t3 := time.Date(2026, 3, 5, 16, 0, 0, 0, time.UTC)

	// 1. CVE-2026-1001: English NVD + Traditional Chinese TWCERT + CISA KEV (Microsoft RCE)
	_, err := pipeline.IngestAdvisory(ctx, ingest.IngestAdvisoryInput{
		SourceSlug:  "nvd",
		ExternalID:  "CVE-2026-1001",
		Region:      "US",
		Title:       "Microsoft Exchange Remote Code Execution Vulnerability",
		Summary:     "An unauthenticated attacker can execute arbitrary code via crafted HTTP requests.",
		Severity:    domain.SeverityCritical,
		CVSSScore:   ptrF64(9.8),
		CVEIDs:      []string{"CVE-2026-1001"},
		PublishedAt: &t1,
		AffectedPackages: []ingest.AffectedPackageInput{
			{VendorNorm: "microsoft", ProductNorm: "exchange_server", VersionEnd: "15.2.1544", VersionScheme: domain.VersionSchemeSemver},
		},
	})
	require.NoError(t, err)

	_, err = pipeline.IngestAdvisory(ctx, ingest.IngestAdvisoryInput{
		SourceSlug:  "twcert",
		ExternalID:  "TVN-2026-01001",
		Region:      "TW",
		Title:       "微軟遠端程式碼執行漏洞與零時差攻擊警訊",
		Summary:     "台灣電腦網路危機處理暨協調中心通報微軟系統遭駭客利用零時差攻擊執行遠端程式碼。",
		Severity:    domain.SeverityCritical,
		CVSSScore:   ptrF64(9.8),
		CVEIDs:      []string{"CVE-2026-1001"},
		PublishedAt: &t2,
	})
	require.NoError(t, err)

	_, err = pipeline.IngestAdvisory(ctx, ingest.IngestAdvisoryInput{
		SourceSlug:  "cisa-kev",
		ExternalID:  "KEV-CVE-2026-1001",
		Region:      "US",
		Title:       "Microsoft Exchange Server RCE KEV",
		CVEIDs:      []string{"CVE-2026-1001"},
		KEVSignal:   &ingest.KEVMetadata{DateAdded: &t2, RansomwareUse: true},
		PublishedAt: &t2,
	})
	require.NoError(t, err)

	// 2. CVE-2026-2002: English Cisco + Japanese JVN (Buffer Overflow & Privilege Escalation)
	_, err = pipeline.IngestAdvisory(ctx, ingest.IngestAdvisoryInput{
		SourceSlug:  "cisco",
		ExternalID:  "cisco-sa-iosxe-2002",
		Region:      "GLOBAL",
		Title:       "Cisco IOS XE Software Buffer Overflow and Privilege Escalation Vulnerability",
		Summary:     "A heap-based buffer overflow in the IOS XE web UI allows privilege escalation.",
		Severity:    domain.SeverityHigh,
		CVSSScore:   ptrF64(8.8),
		CVEIDs:      []string{"CVE-2026-2002"},
		PublishedAt: &t2,
		AffectedPackages: []ingest.AffectedPackageInput{
			{VendorNorm: "cisco", ProductNorm: "ios_xe", VersionStart: "17.0.0", VersionStartInclusive: true, VersionEnd: "17.9.5", VersionScheme: domain.VersionSchemeSemver},
		},
	})
	require.NoError(t, err)

	_, err = pipeline.IngestAdvisory(ctx, ingest.IngestAdvisoryInput{
		SourceSlug:  "jvn",
		ExternalID:  "JVNDB-2026-002002",
		Region:      "JP",
		Title:       "Cisco IOS XE におけるバッファオーバーフローおよび権限昇格の脆弱性",
		Summary:     "細工されたリクエストによりバッファオーバーフローが発生し権限昇格につながる恐れがあります。",
		Severity:    domain.SeverityHigh,
		CVSSScore:   ptrF64(8.8),
		CVEIDs:      []string{"CVE-2026-2002"},
		PublishedAt: &t3,
	})
	require.NoError(t, err)

	// 3. CVE-2026-3003: Non-KEV Remote Code Execution (lower score than KEV CVE-2026-1001)
	_, err = pipeline.IngestAdvisory(ctx, ingest.IngestAdvisoryInput{
		SourceSlug:  "nvd",
		ExternalID:  "CVE-2026-3003",
		Region:      "US",
		Title:       "Generic App Remote Code Execution Vulnerability",
		Summary:     "Remote code execution flaw in example application.",
		Severity:    domain.SeverityMedium,
		CVSSScore:   ptrF64(6.5),
		CVEIDs:      []string{"CVE-2026-3003"},
		PublishedAt: &t3,
	})
	require.NoError(t, err)

	// 4. Pre-CVE Advisories (no CVE assigned yet!) in TW and JP
	_, err = pipeline.IngestAdvisory(ctx, ingest.IngestAdvisoryInput{
		SourceSlug:  "twcert",
		ExternalID:  "TVN-2026-PRE-99",
		Region:      "TW",
		Title:       "某防火牆零時差攻擊早期預警（尚無CVE）",
		Summary:     "偵測到針對邊界設備的零時差攻擊活動。",
		Severity:    domain.SeverityHigh,
		PublishedAt: &t3,
	})
	require.NoError(t, err)

	_, err = pipeline.IngestAdvisory(ctx, ingest.IngestAdvisoryInput{
		SourceSlug:  "jvn",
		ExternalID:  "JVN-2026-PRE-88",
		Region:      "JP",
		Title:       "未割り当て脆弱性における権限昇格の注意喚起",
		Summary:     "CVE未採番の権限昇格問題に関する速報。",
		Severity:    domain.SeverityMedium,
		PublishedAt: &t3,
	})
	require.NoError(t, err)

	// 5. Pending-review Advisory (must NOT surface via SearchVulnerabilities!)
	_, err = pipeline.IngestAdvisory(ctx, ingest.IngestAdvisoryInput{
		SourceSlug:   "manual",
		ExternalID:   "MANUAL-PENDING-1",
		Region:       "TW",
		Title:        "未審核秘密關鍵字測試",
		Summary:      "This pending advisory should not leak into vulnerability search.",
		Severity:     domain.SeverityLow,
		CVEIDs:       []string{"CVE-2026-3003"},
		TrustTier:    domain.TrustTierReviewRequired,
		ReviewStatus: domain.ReviewStatusPendingReview,
		PublishedAt:  &t3,
	})
	require.NoError(t, err)

	// Seed Team + Asset + Exposure + Triage for Team-scoped filters
	team := &domain.Team{Slug: "soc-team", Name: "SOC Team"}
	require.NoError(t, repos.Teams.Create(ctx, team))
	asset := &domain.Asset{
		TeamID:      team.ID,
		Name:        "core-router",
		AssetType:   "firmware",
		VendorNorm:  "cisco",
		ProductNorm: "ios_xe",
		Version:     "17.9.4",
	}
	require.NoError(t, repos.Assets.Create(ctx, asset))

	vulnCisco, err := repos.Vulnerabilities.GetByCVEID(ctx, "CVE-2026-2002")
	require.NoError(t, err)
	require.NoError(t, repos.Exposures.Upsert(ctx, &domain.Exposure{
		TeamID:          team.ID,
		AssetID:         asset.ID,
		VulnerabilityID: &vulnCisco.ID,
		MatchConfidence: domain.MatchConfidenceConfirmedAffected,
		MatchedReason:   "17.9.4 < 17.9.5",
	}))
	_, err = repos.Triage.UpsertRecord(ctx, &domain.TriageRecord{
		TeamID:          team.ID,
		VulnerabilityID: &vulnCisco.ID,
		Status:          domain.TriageStatusInvestigating,
	})
	require.NoError(t, err)

	t.Run("Traditional Chinese zh-TW search finds canonical Vulnerability via TWCERT advisory", func(t *testing.T) {
		for _, q := range []string{"微軟遠端程式碼執行漏洞", "零時差攻擊", "漏洞"} {
			vulns, total, err := provider.SearchVulnerabilities(ctx, domain.VulnerabilityFilter{Query: q})
			require.NoError(t, err, "query=%q", q)
			require.GreaterOrEqual(t, total, int64(1), "query=%q", q)
			require.NotEmpty(t, vulns, "query=%q", q)
			assert.Equal(t, "CVE-2026-1001", vulns[0].CVEID, "query=%q", q)
		}
	})

	t.Run("Japanese ja search finds canonical Vulnerability via JVN advisory including 2-char short CJK", func(t *testing.T) {
		for _, q := range []string{"バッファオーバーフロー", "権限昇格", "権限"} {
			vulns, total, err := provider.SearchVulnerabilities(ctx, domain.VulnerabilityFilter{Query: q})
			require.NoError(t, err, "query=%q", q)
			require.GreaterOrEqual(t, total, int64(1), "query=%q", q)
			require.NotEmpty(t, vulns, "query=%q", q)
			assert.Equal(t, "CVE-2026-2002", vulns[0].CVEID, "query=%q", q)
		}
	})

	t.Run("English search ranks exact CVE ID first and KEV above non-KEV on equal text", func(t *testing.T) {
		// Exact CVE ID (case-insensitive)
		vulns, total, err := provider.SearchVulnerabilities(ctx, domain.VulnerabilityFilter{Query: "cve-2026-2002"})
		require.NoError(t, err)
		assert.Equal(t, int64(1), total)
		require.Len(t, vulns, 1)
		assert.Equal(t, "CVE-2026-2002", vulns[0].CVEID)

		// English phrase matching both CVE-2026-1001 (KEV, 9.8) and CVE-2026-3003 (non-KEV, 6.5)
		vulns, total, err = provider.SearchVulnerabilities(ctx, domain.VulnerabilityFilter{Query: "Remote Code Execution"})
		require.NoError(t, err)
		assert.Equal(t, int64(2), total)
		require.Len(t, vulns, 2)
		assert.Equal(t, "CVE-2026-1001", vulns[0].CVEID, "KEV + higher CVSS must rank first")
		assert.Equal(t, "CVE-2026-3003", vulns[1].CVEID)
	})

	t.Run("Fuzzy pg_trgm typo matching finds Vulnerability", func(t *testing.T) {
		vulns, total, err := provider.SearchVulnerabilities(ctx, domain.VulnerabilityFilter{Query: "Privilge Escalation"})
		require.NoError(t, err)
		require.GreaterOrEqual(t, total, int64(1))
		require.NotEmpty(t, vulns)
		assert.Equal(t, "CVE-2026-2002", vulns[0].CVEID)
	})

	t.Run("Pending review advisory does not leak into SearchVulnerabilities", func(t *testing.T) {
		vulns, total, err := provider.SearchVulnerabilities(ctx, domain.VulnerabilityFilter{Query: "未審核秘密關鍵字測試"})
		require.NoError(t, err)
		assert.Equal(t, int64(0), total)
		assert.Empty(t, vulns)
	})

	t.Run("Structured filters on SearchVulnerabilities", func(t *testing.T) {
		// Vendor + Product + Region + Team OnlyExposed
		after := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
		before := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)
		vulns, total, err := provider.SearchVulnerabilities(ctx, domain.VulnerabilityFilter{
			Severities:      []domain.Severity{domain.SeverityHigh},
			IsKEV:           ptrBool(false),
			Regions:         []string{"JP"},
			SourceSlugs:     []string{"cisco"},
			Vendor:          "cisco",
			Product:         "ios_xe",
			PublishedAfter:  &after,
			PublishedBefore: &before,
			TeamID:          &team.ID,
			OnlyExposed:     true,
		})
		require.NoError(t, err)
		assert.Equal(t, int64(1), total)
		require.Len(t, vulns, 1)
		assert.Equal(t, "CVE-2026-2002", vulns[0].CVEID)
		assert.Equal(t, 1, vulns[0].TeamExposureCount)
		assert.Equal(t, domain.TriageStatusInvestigating, vulns[0].TeamTriageStatus)
		assert.Contains(t, vulns[0].Regions, "JP")
		assert.Contains(t, vulns[0].SourceSlugs, "cisco")
	})

	t.Run("SearchAdvisories multilingual and HasCVE=false strictly returns Pre-CVE Advisories", func(t *testing.T) {
		// Pre-CVE only (has_cve=false)
		preCVEs, total, err := provider.SearchAdvisories(ctx, domain.AdvisoryFilter{
			ReviewStatus: domain.ReviewStatusPublished,
			HasCVE:       ptrBool(false),
		})
		require.NoError(t, err)
		assert.Equal(t, int64(2), total)
		require.Len(t, preCVEs, 2)
		for _, adv := range preCVEs {
			assert.Empty(t, adv.CVEIDs, "Pre-CVE advisory must have zero linked CVEs")
		}

		// Pre-CVE in Traditional Chinese
		twPre, total, err := provider.SearchAdvisories(ctx, domain.AdvisoryFilter{
			Query:        "零時差攻擊",
			Region:       "TW",
			SourceSlug:   "twcert",
			ReviewStatus: domain.ReviewStatusPublished,
			HasCVE:       ptrBool(false),
		})
		require.NoError(t, err)
		assert.Equal(t, int64(1), total)
		require.Len(t, twPre, 1)
		assert.Equal(t, "TVN-2026-PRE-99", twPre[0].ExternalID)

		// CVE-linked Japanese advisory (has_cve=true)
		jpLinked, total, err := provider.SearchAdvisories(ctx, domain.AdvisoryFilter{
			Query:        "権限昇格",
			Region:       "JP",
			HasCVE:       ptrBool(true),
			ReviewStatus: domain.ReviewStatusPublished,
		})
		require.NoError(t, err)
		assert.Equal(t, int64(1), total)
		require.Len(t, jpLinked, 1)
		assert.Equal(t, "JVNDB-2026-002002", jpLinked[0].ExternalID)
		assert.Equal(t, []string{"CVE-2026-2002"}, jpLinked[0].CVEIDs)
	})

	t.Run("HybridSearchProvider with real PostgresSearchProvider + mock VectorSearchHook hydrates vector-only hits", func(t *testing.T) {
		vuln1, err := repos.Vulnerabilities.GetByCVEID(ctx, "CVE-2026-1001")
		require.NoError(t, err)
		vuln3, err := repos.Vulnerabilities.GetByCVEID(ctx, "CVE-2026-3003")
		require.NoError(t, err)

		// Lexical query for "バッファオーバーフロー" only finds CVE-2026-2002;
		// vector hook simulates semantic recall of CVE-2026-1001 and CVE-2026-3003.
		vecHook := &mockVectorHook{
			vulnHits: []search.RankedCandidate{
				{ID: vulnCisco.ID, Rank: 1, Score: 0.96},
				{ID: vuln1.ID, Rank: 2, Score: 0.87},
				{ID: vuln3.ID, Rank: 3, Score: 0.75},
			},
		}
		hybrid := search.NewHybridSearchProvider(provider, vecHook, search.HybridSearchConfig{RRFK: 60})
		items, total, err := hybrid.SearchVulnerabilities(ctx, domain.VulnerabilityFilter{
			Query:  "バッファオーバーフロー",
			TeamID: &team.ID,
			Page:   domain.PageRequest{Page: 1, PageSize: 10},
		})
		require.NoError(t, err)
		assert.Equal(t, int64(3), total)
		require.Len(t, items, 3)
		assert.Equal(t, "CVE-2026-2002", items[0].CVEID, "overlap of lexical #1 + vector #1 wins")
		assert.Equal(t, 1, items[0].TeamExposureCount)
		assert.Equal(t, "CVE-2026-1001", items[1].CVEID, "vector-only hit hydrated from Postgres")
		assert.Equal(t, "CVE-2026-3003", items[2].CVEID)
	})
}

func TestPostgresSearchProvider_10kLatencyGate(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping 10k latency benchmark in -short mode")
	}

	ctx := context.Background()
	db, repos, cleanup := setupSearchTestDB(t)
	defer cleanup()

	provider := search.NewPostgresSearchProvider(db)

	nvdSrc, err := repos.Sources.GetBySlug(ctx, "nvd")
	require.NoError(t, err)
	twcertSrc, err := repos.Sources.GetBySlug(ctx, "twcert")
	require.NoError(t, err)
	jvnSrc, err := repos.Sources.GetBySlug(ctx, "jvn")
	require.NoError(t, err)
	ciscoSrc, err := repos.Sources.GetBySlug(ctx, "cisco")
	require.NoError(t, err)

	seedStart := time.Now()

	// Bulk-insert 10,000 synthetic vulnerabilities with multilingual distribution.
	_, err = db.NewRaw(`
		INSERT INTO vulnerabilities (
			cve_id, title, summary, canonical_severity, canonical_cvss_score,
			canonical_score_source_id, is_kev, cwes, published_at, modified_at
		)
		SELECT
			'CVE-2026-' || LPAD(g::text, 5, '0'),
			CASE
				WHEN g = 4242 THEN 'Microsoft Exchange Remote Code Execution Vulnerability'
				WHEN g % 100 = 0 THEN 'Cisco IOS XE Command Injection Vulnerability #' || g
				WHEN g % 100 = 1 THEN 'OpenSSL Heap Buffer Overflow in TLS Parser #' || g
				WHEN g % 100 = 2 THEN 'Fortinet FortiOS Authentication Bypass Vulnerability #' || g
				WHEN g % 100 = 3 THEN 'Apache HTTP Server Path Traversal Flaw #' || g
				ELSE 'Enterprise Software Security Vulnerability Component ' || (g % 250) || ' Build ' || g
			END,
			'Synthetic vulnerability description for record ' || g || ' affecting network appliance module ' || (g % 500) || '.',
			CASE (g % 5)
				WHEN 0 THEN 'CRITICAL'
				WHEN 1 THEN 'HIGH'
				WHEN 2 THEN 'MEDIUM'
				WHEN 3 THEN 'LOW'
				ELSE 'INFO'
			END,
			ROUND((3.0 + ((g % 70)::numeric / 10.0)), 1)::double precision,
			CASE WHEN g % 4 = 0 THEN ?::uuid ELSE ?::uuid END,
			(g % 50 = 0),
			ARRAY['CWE-' || (79 + (g % 20))],
			NOW() - ((g % 365) || ' days')::interval,
			NOW() - ((g % 90) || ' days')::interval
		FROM generate_series(1, 10000) AS g
	`, ciscoSrc.ID, nvdSrc.ID).Exec(ctx)
	require.NoError(t, err, "seed 10,000 vulnerabilities")

	// Bulk-insert 10,000 advisories (including zh-TW TWCERT, ja JVN, and 500 Pre-CVE advisories).
	_, err = db.NewRaw(`
		INSERT INTO advisories (
			source_id, external_id, region, title, summary, severity, cvss_score,
			review_status, trust_tier, submitted_by_type, published_at
		)
		SELECT
			CASE
				WHEN g % 20 = 0 THEN ?::uuid
				WHEN g % 20 = 1 THEN ?::uuid
				WHEN g % 5 = 0 THEN ?::uuid
				ELSE ?::uuid
			END,
			'ADV-2026-' || LPAD(g::text, 5, '0'),
			CASE
				WHEN g % 20 = 0 THEN 'TW'
				WHEN g % 20 = 1 THEN 'JP'
				WHEN g % 5 = 0 THEN 'GLOBAL'
				ELSE 'US'
			END,
			CASE
				WHEN g = 4240 THEN '微軟遠端程式碼執行漏洞緊急修補通報'
				WHEN g = 4241 THEN 'バッファオーバーフローおよび権限昇格の脆弱性対策'
				WHEN g % 20 = 0 THEN '台灣資安弱點通報 系統編號 ' || g || ' 零時差防護建議'
				WHEN g % 20 = 1 THEN '日本脆弱性対策情報 システム番号 ' || g || ' 緊急アップデート'
				WHEN g % 5 = 0 THEN 'Cisco Security Advisory Bundle ' || g
				ELSE 'NVD Security Record Summary ' || g
			END,
			CASE
				WHEN g % 20 = 0 THEN '詳細說明包含修補方式與緩解措施 編號 ' || g
				WHEN g % 20 = 1 THEN '対象製品に対する修正プログラムの適用を推奨します 番号 ' || g
				ELSE 'Standard English advisory summary body for item ' || g
			END,
			CASE (g % 3)
				WHEN 0 THEN 'CRITICAL'
				WHEN 1 THEN 'HIGH'
				ELSE 'MEDIUM'
			END,
			ROUND((4.0 + ((g % 60)::numeric / 10.0)), 1)::double precision,
			'published',
			'official',
			'collector',
			NOW() - ((g % 365) || ' days')::interval
		FROM generate_series(1, 10000) AS g
	`, twcertSrc.ID, jvnSrc.ID, ciscoSrc.ID, nvdSrc.ID).Exec(ctx)
	require.NoError(t, err, "seed 10,000 advisories")

	// Link first 9,500 advisories 1-to-1 to vulnerabilities; leave last 500 as Pre-CVE advisories.
	_, err = db.NewRaw(`
		INSERT INTO advisory_vulnerabilities (advisory_id, vulnerability_id)
		SELECT a.id, v.id
		FROM advisories a
		JOIN vulnerabilities v
		  ON v.cve_id = 'CVE-2026-' || SUBSTRING(a.external_id FROM 10)
		WHERE SUBSTRING(a.external_id FROM 10)::int <= 9500
	`).Exec(ctx)
	require.NoError(t, err, "link 9,500 advisories to vulnerabilities")

	// Seed affected_packages for vendor/product structured filtering.
	_, err = db.NewRaw(`
		INSERT INTO affected_packages (
			advisory_id, vulnerability_id, vendor_norm, product_norm, version_scheme, version_end
		)
		SELECT
			av.advisory_id,
			av.vulnerability_id,
			CASE (row_number() OVER () % 4)
				WHEN 0 THEN 'cisco'
				WHEN 1 THEN 'microsoft'
				WHEN 2 THEN 'fortinet'
				ELSE 'openssl'
			END,
			CASE (row_number() OVER () % 4)
				WHEN 0 THEN 'ios_xe'
				WHEN 1 THEN 'exchange_server'
				WHEN 2 THEN 'fortios'
				ELSE 'openssl'
			END,
			'semver',
			'17.9.5'
		FROM advisory_vulnerabilities av
		LIMIT 2000
	`).Exec(ctx)
	require.NoError(t, err, "seed affected packages")

	_, err = db.NewRaw("ANALYZE vulnerabilities, advisories, advisory_vulnerabilities, affected_packages").Exec(ctx)
	require.NoError(t, err)
	t.Logf("seeded 10,000 vulnerabilities + 10,000 advisories in %v", time.Since(seedStart))

	recentCutoff := time.Now().UTC().AddDate(0, 0, -90)

	// 20 representative search queries covering multilingual FTS+trgm, exact CVE, structured filters, and Pre-CVE advisories.
	type benchQuery struct {
		name string
		run  func() (int64, error)
	}
	queries := []benchQuery{
		{"exact_cve_id", func() (int64, error) {
			_, n, err := provider.SearchVulnerabilities(ctx, domain.VulnerabilityFilter{Query: "CVE-2026-04242"})
			return n, err
		}},
		{"cve_prefix", func() (int64, error) {
			_, n, err := provider.SearchVulnerabilities(ctx, domain.VulnerabilityFilter{Query: "CVE-2026-0424"})
			return n, err
		}},
		{"en_phrase_rce", func() (int64, error) {
			_, n, err := provider.SearchVulnerabilities(ctx, domain.VulnerabilityFilter{Query: "Microsoft Exchange Remote Code Execution"})
			return n, err
		}},
		{"en_cisco_cmd_inj", func() (int64, error) {
			_, n, err := provider.SearchVulnerabilities(ctx, domain.VulnerabilityFilter{Query: "Cisco IOS XE Command Injection"})
			return n, err
		}},
		{"en_openssl_overflow", func() (int64, error) {
			_, n, err := provider.SearchVulnerabilities(ctx, domain.VulnerabilityFilter{Query: "OpenSSL Heap Buffer Overflow"})
			return n, err
		}},
		{"en_fortinet_auth", func() (int64, error) {
			_, n, err := provider.SearchVulnerabilities(ctx, domain.VulnerabilityFilter{Query: "Fortinet FortiOS Authentication Bypass"})
			return n, err
		}},
		{"en_apache_traversal", func() (int64, error) {
			_, n, err := provider.SearchVulnerabilities(ctx, domain.VulnerabilityFilter{Query: "Apache Path Traversal"})
			return n, err
		}},
		{"zh_tw_microsoft_rce", func() (int64, error) {
			_, n, err := provider.SearchVulnerabilities(ctx, domain.VulnerabilityFilter{Query: "微軟遠端程式碼執行漏洞"})
			return n, err
		}},
		{"zh_tw_zero_day", func() (int64, error) {
			_, n, err := provider.SearchVulnerabilities(ctx, domain.VulnerabilityFilter{Query: "零時差防護建議"})
			return n, err
		}},
		{"ja_buffer_overflow", func() (int64, error) {
			_, n, err := provider.SearchVulnerabilities(ctx, domain.VulnerabilityFilter{Query: "バッファオーバーフロー"})
			return n, err
		}},
		{"ja_priv_esc", func() (int64, error) {
			_, n, err := provider.SearchVulnerabilities(ctx, domain.VulnerabilityFilter{Query: "権限昇格"})
			return n, err
		}},
		{"structured_critical_kev", func() (int64, error) {
			_, n, err := provider.SearchVulnerabilities(ctx, domain.VulnerabilityFilter{
				Severities: []domain.Severity{domain.SeverityCritical},
				IsKEV:      ptrBool(true),
			})
			return n, err
		}},
		{"structured_region_tw", func() (int64, error) {
			_, n, err := provider.SearchVulnerabilities(ctx, domain.VulnerabilityFilter{
				Regions:        []string{"TW"},
				PublishedAfter: &recentCutoff,
			})
			return n, err
		}},
		{"structured_vendor_product", func() (int64, error) {
			_, n, err := provider.SearchVulnerabilities(ctx, domain.VulnerabilityFilter{
				Vendor:  "cisco",
				Product: "ios_xe",
			})
			return n, err
		}},
		{"structured_source_slug", func() (int64, error) {
			_, n, err := provider.SearchVulnerabilities(ctx, domain.VulnerabilityFilter{
				SourceSlugs: []string{"jvn"},
				Severities:  []domain.Severity{domain.SeverityCritical, domain.SeverityHigh},
			})
			return n, err
		}},
		{"combined_query_and_filters", func() (int64, error) {
			_, n, err := provider.SearchVulnerabilities(ctx, domain.VulnerabilityFilter{
				Query:          "Command Injection",
				Severities:     []domain.Severity{domain.SeverityCritical, domain.SeverityHigh},
				PublishedAfter: &recentCutoff,
			})
			return n, err
		}},
		{"advisory_pre_cve_list", func() (int64, error) {
			_, n, err := provider.SearchAdvisories(ctx, domain.AdvisoryFilter{
				ReviewStatus: domain.ReviewStatusPublished,
				HasCVE:       ptrBool(false),
			})
			return n, err
		}},
		{"advisory_zh_tw_search", func() (int64, error) {
			_, n, err := provider.SearchAdvisories(ctx, domain.AdvisoryFilter{
				Query:  "微軟遠端程式碼執行漏洞",
				Region: "TW",
			})
			return n, err
		}},
		{"advisory_ja_search", func() (int64, error) {
			_, n, err := provider.SearchAdvisories(ctx, domain.AdvisoryFilter{
				Query:  "バッファオーバーフロー",
				Region: "JP",
			})
			return n, err
		}},
		{"advisory_en_filtered", func() (int64, error) {
			_, n, err := provider.SearchAdvisories(ctx, domain.AdvisoryFilter{
				Query:        "Cisco Security Advisory",
				SourceSlug:   "cisco",
				Severity:     domain.SeverityCritical,
				ReviewStatus: domain.ReviewStatusPublished,
			})
			return n, err
		}},
	}

	// Warm up connection pool & shared buffers with 1 untimed query.
	_, _, err = provider.SearchVulnerabilities(ctx, domain.VulnerabilityFilter{Query: "CVE-2026-00001"})
	require.NoError(t, err)

	latencies := make([]time.Duration, 0, len(queries))
	for _, q := range queries {
		start := time.Now()
		total, err := q.run()
		elapsed := time.Since(start)
		require.NoError(t, err, "query=%s", q.name)
		assert.Greater(t, total, int64(0), "query=%s expected >=1 match", q.name)
		latencies = append(latencies, elapsed)
		t.Logf("10k query %-28s -> total=%-5d latency=%v", q.name, total, elapsed)
	}

	sorted := append([]time.Duration(nil), latencies...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })

	p50 := sorted[len(sorted)/2]
	p95Idx := int(float64(len(sorted))*0.95) - 1
	if p95Idx < 0 {
		p95Idx = 0
	}
	if p95Idx >= len(sorted) {
		p95Idx = len(sorted) - 1
	}
	p95 := sorted[p95Idx]
	maxLat := sorted[len(sorted)-1]

	t.Logf("10k search latency summary (n=%d): p50=%v p95=%v max=%v", len(sorted), p50, p95, maxLat)
	assert.Less(t, p95, 100*time.Millisecond, "p95 search latency on 10k records must be < 100ms (got %v)", p95)
}

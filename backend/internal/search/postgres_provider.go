package search

import (
	"context"
	"fmt"
	"strings"

	"github.com/google/uuid"
	"github.com/uptrace/bun"
	"github.com/uptrace/bun/dialect/pgdialect"

	"github.com/ChangChunCheng/secra/internal/domain"
)

// PostgresSearchProvider implements SearchProvider, service.VulnerabilitySearcher, and
// EntityBatchLoader using PostgreSQL 17 full-text search ('simple' tsvector), pg_trgm
// trigram GIN indexes, and short-CJK ILIKE fallback for multilingual (zh-TW/ja/en) search.
type PostgresSearchProvider struct {
	db *bun.DB
}

// Compile-time interface assertions.
var (
	_ SearchProvider    = (*PostgresSearchProvider)(nil)
	_ EntityBatchLoader = (*PostgresSearchProvider)(nil)
)

// NewPostgresSearchProvider creates a PostgreSQL FTS + pg_trgm search engine backed by db.
func NewPostgresSearchProvider(db *bun.DB) *PostgresSearchProvider {
	return &PostgresSearchProvider{db: db}
}

// Name returns the canonical identifier for this SearchProvider.
func (p *PostgresSearchProvider) Name() string {
	return "postgres"
}

type vulnSearchRow struct {
	domain.Vulnerability `bun:",extend"`
	TotalCount           int64 `bun:"_total_count,scanonly"`
}

type advisorySearchRow struct {
	domain.Advisory `bun:",extend"`
	TotalCount      int64 `bun:"_total_count,scanonly"`
}

type sqlBuilder struct {
	buf  strings.Builder
	args []any
}

func (b *sqlBuilder) write(fragment string, args ...any) {
	b.buf.WriteString(fragment)
	if len(args) > 0 {
		b.args = append(b.args, args...)
	}
}

// SearchVulnerabilities searches canonical Vulnerabilities across both direct vulnerability
// metadata and linked published Advisories (enabling zh-TW/ja/en cross-lingual discovery),
// ranking by: exact CVE ID match > FTS ts_rank_cd + pg_trgm similarity > is_kev > CVSS > published_at DESC.
//
// Execution uses a two-tier index strategy:
//  1. Primary pass: pure GIN intersection (search_tsv @@ + pg_trgm ILIKE + B-tree cve_id) for <15ms p95 on 10k+ rows.
//  2. Fuzzy fallback: if primary yields 0 hits for a >=3-rune query (e.g., user typo), runs pg_trgm % / <% similarity.
func (p *PostgresSearchProvider) SearchVulnerabilities(
	ctx context.Context,
	filter domain.VulnerabilityFilter,
) ([]*domain.Vulnerability, int64, error) {
	if p == nil || p.db == nil {
		return nil, 0, fmt.Errorf("%w: database connection is required", domain.ErrInvalidInput)
	}

	page := filter.Page.Normalize()
	profile := ClassifyQuery(filter.Query)

	vulns, total, err := p.execSearchVulnerabilities(ctx, filter, page, profile, false)
	if err != nil {
		return nil, 0, err
	}
	if total == 0 && supportsFuzzyTrgmFallback(profile) {
		return p.execSearchVulnerabilities(ctx, filter, page, profile, true)
	}
	return vulns, total, nil
}

func (p *PostgresSearchProvider) execSearchVulnerabilities(
	ctx context.Context,
	filter domain.VulnerabilityFilter,
	page domain.PageRequest,
	profile QueryProfile,
	fuzzy bool,
) ([]*domain.Vulnerability, int64, error) {
	var sb sqlBuilder
	sb.write("WITH ")

	if profile.Kind != QueryKindEmpty {
		p.writeVulnTextCTEs(&sb, profile, fuzzy)
		sb.write(", ")
	}

	orderExpr := vulnOrderExpr(profile.Kind != QueryKindEmpty)

	// Ranked & paginated candidate IDs (computes COUNT(*) OVER() before LIMIT/OFFSET).
	sb.write("ranked AS (\n\tSELECT\n\t\tv.id,\n\t\tCOUNT(*) OVER() AS _total_count,\n\t\tROW_NUMBER() OVER (ORDER BY ")
	sb.write(orderExpr)
	sb.write(") AS _row_num\n")

	if profile.Kind != QueryKindEmpty {
		sb.write("\tFROM text_hits th\n\tJOIN vulnerabilities v ON v.id = th.id\n")
	} else {
		sb.write("\tFROM vulnerabilities v\n")
	}

	p.writeVulnStructuredWhere(&sb, filter)

	sb.write("\tORDER BY ")
	sb.write(orderExpr)
	sb.write("\n\tLIMIT ? OFFSET ?\n)\n", page.Limit(), page.Offset())

	// Enrich only the final paginated slice (<= 100 rows) to avoid per-row correlated subqueries on 10k+ tables.
	p.writeVulnEnrichedSelect(&sb, filter.TeamID)
	sb.write("\nFROM ranked\nJOIN vulnerabilities AS v ON v.id = ranked.id\nLEFT JOIN sources AS cs ON cs.id = v.canonical_score_source_id\nORDER BY ranked._row_num ASC")

	var rows []vulnSearchRow
	if err := p.db.NewRaw(sb.buf.String(), sb.args...).Scan(ctx, &rows); err != nil {
		return nil, 0, fmt.Errorf("search vulnerabilities: %w", err)
	}

	if len(rows) == 0 {
		// If caller requested an out-of-range page, still return accurate total count.
		if page.Offset() > 0 {
			total, err := p.countVulnerabilities(ctx, filter, profile, fuzzy)
			if err != nil {
				return nil, 0, err
			}
			return []*domain.Vulnerability{}, total, nil
		}
		return []*domain.Vulnerability{}, 0, nil
	}

	total := rows[0].TotalCount
	vulns := make([]*domain.Vulnerability, len(rows))
	for i := range rows {
		v := rows[i].Vulnerability
		vulns[i] = &v
	}
	return vulns, total, nil
}

func vulnOrderExpr(hasQuery bool) string {
	if hasQuery {
		return "th.exact_cve DESC, (th.text_score + CASE WHEN v.is_kev THEN 1.0 ELSE 0.0 END + COALESCE(v.canonical_cvss_score, 0.0) * 0.05) DESC, v.is_kev DESC, v.canonical_cvss_score DESC NULLS LAST, v.published_at DESC NULLS LAST, v.created_at DESC, v.id ASC"
	}
	return "v.is_kev DESC, v.canonical_cvss_score DESC NULLS LAST, v.published_at DESC NULLS LAST, v.created_at DESC, v.id ASC"
}

func (p *PostgresSearchProvider) countVulnerabilities(
	ctx context.Context,
	filter domain.VulnerabilityFilter,
	profile QueryProfile,
	fuzzy bool,
) (int64, error) {
	var sb sqlBuilder
	if profile.Kind != QueryKindEmpty {
		sb.write("WITH ")
		p.writeVulnTextCTEs(&sb, profile, fuzzy)
		sb.write("\nSELECT COUNT(*) FROM text_hits th JOIN vulnerabilities v ON v.id = th.id\n")
	} else {
		sb.write("SELECT COUNT(*) FROM vulnerabilities v\n")
	}
	p.writeVulnStructuredWhere(&sb, filter)

	var total int64
	if err := p.db.NewRaw(sb.buf.String(), sb.args...).Scan(ctx, &total); err != nil {
		return 0, fmt.Errorf("count vulnerabilities: %w", err)
	}
	return total, nil
}

func (p *PostgresSearchProvider) writeVulnTextCTEs(sb *sqlBuilder, profile QueryProfile, fuzzy bool) {
	// 1. Direct hits on canonical vulnerabilities table (GIN search_tsv + pg_trgm + B-tree cve_id).
	sb.write("direct_hits AS (\n\tSELECT\n\t\tv.id,\n\t\tCASE WHEN v.cve_id = ? THEN 1 ELSE 0 END AS exact_cve,\n\t\t", profile.Upper)
	writeVulnDirectScoreExpr(sb, profile)
	sb.write(" AS text_score\n\tFROM vulnerabilities v\n\tWHERE ")
	writeVulnDirectWhereExpr(sb, profile, fuzzy)
	sb.write("\n),\n")

	// 2. Linked published advisory hits (surfaces canonical Vulnerabilities when searching
	// regional/localized titles such as TWCERT zh-TW or JVN ja).
	sb.write("advisory_hits AS (\n\tSELECT\n\t\tav.vulnerability_id AS id,\n\t\tMAX(")
	writeAdvScoreExpr(sb, profile)
	sb.write(") AS text_score\n\tFROM advisories a\n\tJOIN advisory_vulnerabilities av ON av.advisory_id = a.id\n\tWHERE a.review_status = 'published' AND (")
	writeAdvTextWhereExpr(sb, profile, fuzzy)
	sb.write(")\n\tGROUP BY av.vulnerability_id\n),\n")

	// 3. Deduplicate & keep best relevance signal per Vulnerability.
	sb.write(`text_hits AS (
	SELECT id, MAX(exact_cve) AS exact_cve, MAX(text_score) AS text_score
	FROM (
		SELECT id, exact_cve, text_score FROM direct_hits
		UNION ALL
		SELECT id, 0 AS exact_cve, text_score FROM advisory_hits
	) u
	GROUP BY id
)`)
}

func supportsFuzzyTrgmFallback(profile QueryProfile) bool {
	return (profile.Kind == QueryKindGeneral || profile.Kind == QueryKindCJK) && profile.NonSpaceRunes >= 3
}

func writeVulnDirectScoreExpr(sb *sqlBuilder, profile QueryProfile) {
	switch profile.Kind {
	case QueryKindCVEID:
		sb.write(
			`(CASE WHEN v.cve_id = ? THEN 100.0 ELSE 10.0 + COALESCE(similarity(v.cve_id, ?), 0.0) * 5.0 END)`,
			profile.Upper, profile.Upper,
		)
	case QueryKindCVEPrefix:
		sb.write(
			`(CASE WHEN v.cve_id ILIKE ? THEN 20.0 ELSE 0.0 END + COALESCE(similarity(v.cve_id, ?), 0.0) * 5.0 + COALESCE(ts_rank_cd(v.search_tsv, plainto_tsquery('simple', ?), 32), 0.0) * 3.0)`,
			profile.PrefixPattern, profile.Upper, profile.Upper,
		)
	case QueryKindShortCJK, QueryKindCJK:
		sb.write(
			`(CASE WHEN v.cve_id = ? THEN 100.0 ELSE 0.0 END`+
				` + COALESCE(ts_rank_cd(v.search_tsv, plainto_tsquery('simple', ?), 32), 0.0) * 4.0`+
				` + GREATEST(COALESCE(word_similarity(?, v.title), 0.0) * 2.5, COALESCE(similarity(v.title, ?), 0.0) * 2.0, COALESCE(word_similarity(?, v.summary), 0.0) * 1.0)`+
				` + CASE WHEN v.title ILIKE ? THEN 1.5 ELSE 0.0 END`+
				` + CASE WHEN v.summary ILIKE ? THEN 0.5 ELSE 0.0 END)`,
			profile.Upper, profile.Normalized,
			profile.Normalized, profile.Normalized, profile.Normalized,
			profile.LikePattern, profile.LikePattern,
		)
	default: // QueryKindGeneral
		sb.write(
			`(CASE WHEN v.cve_id = ? THEN 100.0 ELSE 0.0 END`+
				` + COALESCE(ts_rank_cd(v.search_tsv, websearch_to_tsquery('simple', ?), 32), 0.0) * 4.0`+
				` + GREATEST(COALESCE(word_similarity(?, v.title), 0.0) * 2.5, COALESCE(similarity(v.title, ?), 0.0) * 2.0, COALESCE(similarity(v.cve_id, ?), 0.0) * 2.0, COALESCE(word_similarity(?, v.summary), 0.0) * 1.0)`+
				` + CASE WHEN v.title ILIKE ? THEN 1.5 ELSE 0.0 END)`,
			profile.Upper, profile.Normalized,
			profile.Normalized, profile.Normalized, profile.Upper, profile.Normalized,
			profile.LikePattern,
		)
	}
}

func writeVulnDirectWhereExpr(sb *sqlBuilder, profile QueryProfile, fuzzy bool) {
	if fuzzy {
		sb.write(
			`v.title % ? OR ? <% v.title OR v.cve_id % ?`,
			profile.Normalized, profile.Normalized, profile.Upper,
		)
		return
	}

	switch profile.Kind {
	case QueryKindCVEID:
		sb.write(`v.cve_id = ? OR v.cve_id ILIKE ?`, profile.Upper, profile.PrefixPattern)
	case QueryKindCVEPrefix:
		sb.write(`v.cve_id ILIKE ? OR v.search_tsv @@ plainto_tsquery('simple', ?)`, profile.PrefixPattern, profile.Upper)
	case QueryKindShortCJK:
		sb.write(
			`v.search_tsv @@ plainto_tsquery('simple', ?) OR v.title ILIKE ? OR v.summary ILIKE ?`,
			profile.Normalized, profile.LikePattern, profile.LikePattern,
		)
	case QueryKindCJK:
		if len(profile.Terms) <= 1 {
			sb.write(
				`v.search_tsv @@ plainto_tsquery('simple', ?) OR v.title ILIKE ? OR v.summary ILIKE ?`,
				profile.Normalized, profile.LikePattern, profile.LikePattern,
			)
			return
		}
		// Multi-term CJK or mixed CJK+Latin (e.g., "Cisco 遠端程式碼執行"): every term must match.
		sb.write(`(`)
		for i, term := range profile.Terms {
			if i > 0 {
				sb.write(` AND `)
			}
			sb.write(
				`(v.title ILIKE ? OR v.summary ILIKE ? OR v.search_tsv @@ plainto_tsquery('simple', ?))`,
				profile.TermLikePatterns[i], profile.TermLikePatterns[i], term,
			)
		}
		sb.write(`)`)
	default: // QueryKindGeneral
		if profile.NonSpaceRunes >= 3 {
			// Pure GIN intersection predicates (search_tsv + gin_trgm_ops ILIKE) for fast index lookups.
			sb.write(
				`v.search_tsv @@ websearch_to_tsquery('simple', ?) OR v.title ILIKE ? OR v.summary ILIKE ?`,
				profile.Normalized, profile.LikePattern, profile.LikePattern,
			)
		} else {
			sb.write(
				`v.search_tsv @@ websearch_to_tsquery('simple', ?) OR v.title ILIKE ? OR v.cve_id ILIKE ?`,
				profile.Normalized, profile.LikePattern, profile.LikePattern,
			)
		}
	}
}

func (p *PostgresSearchProvider) writeVulnStructuredWhere(sb *sqlBuilder, filter domain.VulnerabilityFilter) {
	var conds []string
	var args []any

	if len(filter.Severities) > 0 {
		sevs := make([]string, 0, len(filter.Severities))
		for _, s := range filter.Severities {
			if trimmed := strings.TrimSpace(string(s)); trimmed != "" {
				sevs = append(sevs, strings.ToUpper(trimmed))
			}
		}
		if len(sevs) > 0 {
			conds = append(conds, "v.canonical_severity = ANY(?)")
			args = append(args, pgdialect.Array(sevs))
		}
	}

	if filter.IsKEV != nil {
		conds = append(conds, "v.is_kev = ?")
		args = append(args, *filter.IsKEV)
	}

	if len(filter.Regions) > 0 {
		regions := normalizeUpperStrings(filter.Regions)
		if len(regions) > 0 {
			conds = append(conds, `EXISTS (
				SELECT 1
				FROM advisory_vulnerabilities av
				JOIN advisories a ON a.id = av.advisory_id
				WHERE av.vulnerability_id = v.id
				  AND a.review_status = 'published'
				  AND a.region = ANY(?)
			)`)
			args = append(args, pgdialect.Array(regions))
		}
	}

	if len(filter.SourceSlugs) > 0 {
		slugs := normalizeLowerStrings(filter.SourceSlugs)
		if len(slugs) > 0 {
			conds = append(conds, `EXISTS (
				SELECT 1
				FROM advisory_vulnerabilities av
				JOIN advisories a ON a.id = av.advisory_id
				JOIN sources s ON s.id = a.source_id
				WHERE av.vulnerability_id = v.id
				  AND a.review_status = 'published'
				  AND s.slug = ANY(?)
			)`)
			args = append(args, pgdialect.Array(slugs))
		}
	}

	vendor := strings.ToLower(strings.TrimSpace(filter.Vendor))
	product := strings.ToLower(strings.TrimSpace(filter.Product))
	if vendor != "" || product != "" {
		pkgCond, pkgArgs := buildAffectedPackagePredicate(vendor, product)
		// Single Hash Semi Join from affected_packages instead of correlated OR EXISTS probes.
		conds = append(conds, fmt.Sprintf(`v.id IN (
			SELECT ap.vulnerability_id
			FROM affected_packages ap
			JOIN advisories a ON a.id = ap.advisory_id
			WHERE ap.vulnerability_id IS NOT NULL
			  AND a.review_status = 'published'
			  AND %s
			UNION
			SELECT av.vulnerability_id
			FROM affected_packages ap
			JOIN advisories a ON a.id = ap.advisory_id
			JOIN advisory_vulnerabilities av ON av.advisory_id = ap.advisory_id
			WHERE a.review_status = 'published'
			  AND %s
		)`, pkgCond, pkgCond))
		args = append(args, pkgArgs...)
		args = append(args, pkgArgs...)
	}

	if filter.PublishedAfter != nil {
		conds = append(conds, "v.published_at >= ?")
		args = append(args, filter.PublishedAfter.UTC())
	}

	if filter.PublishedBefore != nil {
		conds = append(conds, "v.published_at <= ?")
		args = append(args, filter.PublishedBefore.UTC())
	}

	if filter.OnlyExposed && filter.TeamID != nil && *filter.TeamID != uuid.Nil {
		conds = append(conds, `EXISTS (
			SELECT 1
			FROM exposures ex
			WHERE ex.vulnerability_id = v.id
			  AND ex.team_id = ?
		)`)
		args = append(args, *filter.TeamID)
	}

	if len(conds) > 0 {
		sb.write("\tWHERE "+strings.Join(conds, "\n\t  AND ")+"\n", args...)
	}
}

func buildAffectedPackagePredicate(vendor, product string) (string, []any) {
	var parts []string
	var args []any
	if vendor != "" {
		parts = append(parts, "ap.vendor_norm ILIKE ?")
		args = append(args, "%"+escapeLike(vendor)+"%")
	}
	if product != "" {
		parts = append(parts, "ap.product_norm ILIKE ?")
		args = append(args, "%"+escapeLike(product)+"%")
	}
	return strings.Join(parts, " AND "), args
}

func (p *PostgresSearchProvider) writeVulnEnrichedSelect(sb *sqlBuilder, teamID *uuid.UUID) {
	sb.write(`SELECT
	v.*,
	COALESCE(cs.slug, '') AS canonical_score_source_slug,
	COALESCE((
		SELECT ARRAY_AGG(DISTINCT a.region ORDER BY a.region)
		FROM advisory_vulnerabilities av
		JOIN advisories a ON a.id = av.advisory_id
		WHERE av.vulnerability_id = v.id AND a.review_status = 'published'
	), '{}') AS regions,
	COALESCE((
		SELECT ARRAY_AGG(DISTINCT s.slug ORDER BY s.slug)
		FROM advisory_vulnerabilities av
		JOIN advisories a ON a.id = av.advisory_id
		JOIN sources s ON s.id = a.source_id
		WHERE av.vulnerability_id = v.id AND a.review_status = 'published'
	), '{}') AS source_slugs,
	(
		SELECT COUNT(*)
		FROM advisory_vulnerabilities av
		JOIN advisories a ON a.id = av.advisory_id
		WHERE av.vulnerability_id = v.id AND a.review_status = 'published'
	) AS advisory_count`)

	if teamID != nil && *teamID != uuid.Nil {
		sb.write(`,
	(
		SELECT COUNT(*)
		FROM exposures ex
		WHERE ex.vulnerability_id = v.id AND ex.team_id = ?
	) AS team_exposure_count,
	COALESCE((
		SELECT tr.status
		FROM triage_records tr
		WHERE tr.vulnerability_id = v.id AND tr.team_id = ?
		LIMIT 1
	), '') AS team_triage_status`, *teamID, *teamID)
	}

	sb.write(`,
	ranked._total_count`)
}

// SearchAdvisories searches Advisories (including Pre-CVE Advisories when HasCVE=false)
// using PostgreSQL FTS + pg_trgm + short-CJK ILIKE fallback and full structured filters.
func (p *PostgresSearchProvider) SearchAdvisories(
	ctx context.Context,
	filter domain.AdvisoryFilter,
) ([]*domain.Advisory, int64, error) {
	if p == nil || p.db == nil {
		return nil, 0, fmt.Errorf("%w: database connection is required", domain.ErrInvalidInput)
	}

	page := filter.Page.Normalize()
	profile := ClassifyQuery(filter.Query)

	advs, total, err := p.execSearchAdvisories(ctx, filter, page, profile, false)
	if err != nil {
		return nil, 0, err
	}
	if total == 0 && supportsFuzzyTrgmFallback(profile) {
		return p.execSearchAdvisories(ctx, filter, page, profile, true)
	}
	return advs, total, nil
}

func (p *PostgresSearchProvider) execSearchAdvisories(
	ctx context.Context,
	filter domain.AdvisoryFilter,
	page domain.PageRequest,
	profile QueryProfile,
	fuzzy bool,
) ([]*domain.Advisory, int64, error) {
	var sb sqlBuilder
	sb.write("WITH ranked AS (\n\tSELECT\n\t\ta.id,\n\t\tCOUNT(*) OVER() AS _total_count,\n\t\tROW_NUMBER() OVER (ORDER BY ")
	if profile.Kind != QueryKindEmpty {
		sb.write("CASE WHEN UPPER(a.external_id) = ? THEN 1 ELSE 0 END DESC, ", profile.Upper)
		writeAdvScoreExpr(&sb, profile)
		sb.write(" DESC, a.cvss_score DESC NULLS LAST, ")
	}
	sb.write("a.published_at DESC NULLS LAST, a.created_at DESC, a.id ASC) AS _row_num\n")
	sb.write("\tFROM advisories a\n\tJOIN sources s ON s.id = a.source_id\n")

	p.writeAdvWhere(&sb, filter, profile, fuzzy)

	sb.write("\tORDER BY ")
	if profile.Kind != QueryKindEmpty {
		sb.write("CASE WHEN UPPER(a.external_id) = ? THEN 1 ELSE 0 END DESC, ", profile.Upper)
		writeAdvScoreExpr(&sb, profile)
		sb.write(" DESC, a.cvss_score DESC NULLS LAST, ")
	}
	sb.write("a.published_at DESC NULLS LAST, a.created_at DESC, a.id ASC\n")
	sb.write("\tLIMIT ? OFFSET ?\n)\n", page.Limit(), page.Offset())

	sb.write(`SELECT
	a.*,
	s.slug AS source_slug,
	s.name AS source_name,
	s.priority_rank AS source_priority,
	COALESCE(u.username, '') AS submitted_by_name,
	COALESCE((
		SELECT ARRAY_AGG(v.cve_id ORDER BY v.cve_id)
		FROM advisory_vulnerabilities av
		JOIN vulnerabilities v ON v.id = av.vulnerability_id
		WHERE av.advisory_id = a.id
	), '{}') AS cve_ids,
	ranked._total_count
FROM ranked
JOIN advisories AS a ON a.id = ranked.id
JOIN sources AS s ON s.id = a.source_id
LEFT JOIN users AS u ON u.id = a.submitted_by_id
ORDER BY ranked._row_num ASC`)

	var rows []advisorySearchRow
	if err := p.db.NewRaw(sb.buf.String(), sb.args...).Scan(ctx, &rows); err != nil {
		return nil, 0, fmt.Errorf("search advisories: %w", err)
	}

	if len(rows) == 0 {
		if page.Offset() > 0 {
			total, err := p.countAdvisories(ctx, filter, profile, fuzzy)
			if err != nil {
				return nil, 0, err
			}
			return []*domain.Advisory{}, total, nil
		}
		return []*domain.Advisory{}, 0, nil
	}

	total := rows[0].TotalCount
	advs := make([]*domain.Advisory, len(rows))
	for i := range rows {
		a := rows[i].Advisory
		advs[i] = &a
	}
	return advs, total, nil
}

func (p *PostgresSearchProvider) countAdvisories(
	ctx context.Context,
	filter domain.AdvisoryFilter,
	profile QueryProfile,
	fuzzy bool,
) (int64, error) {
	var sb sqlBuilder
	sb.write("SELECT COUNT(*) FROM advisories a JOIN sources s ON s.id = a.source_id\n")
	p.writeAdvWhere(&sb, filter, profile, fuzzy)

	var total int64
	if err := p.db.NewRaw(sb.buf.String(), sb.args...).Scan(ctx, &total); err != nil {
		return 0, fmt.Errorf("count advisories: %w", err)
	}
	return total, nil
}

func (p *PostgresSearchProvider) writeAdvWhere(sb *sqlBuilder, filter domain.AdvisoryFilter, profile QueryProfile, fuzzy bool) {
	var parts []string
	var args []any

	if profile.Kind != QueryKindEmpty {
		var textBuf sqlBuilder
		textBuf.write("(")
		writeAdvTextWhereExpr(&textBuf, profile, fuzzy)
		textBuf.write(")")
		parts = append(parts, textBuf.buf.String())
		args = append(args, textBuf.args...)
	}

	if region := strings.ToUpper(strings.TrimSpace(filter.Region)); region != "" {
		parts = append(parts, "a.region = ?")
		args = append(args, region)
	}

	if slug := strings.ToLower(strings.TrimSpace(filter.SourceSlug)); slug != "" {
		parts = append(parts, "s.slug = ?")
		args = append(args, slug)
	}

	if sev := strings.ToUpper(strings.TrimSpace(string(filter.Severity))); sev != "" {
		parts = append(parts, "a.severity = ?")
		args = append(args, sev)
	}

	if status := strings.TrimSpace(string(filter.ReviewStatus)); status != "" {
		parts = append(parts, "a.review_status = ?")
		args = append(args, status)
	}

	if filter.HasCVE != nil {
		if *filter.HasCVE {
			parts = append(parts, "EXISTS (SELECT 1 FROM advisory_vulnerabilities av WHERE av.advisory_id = a.id)")
		} else {
			parts = append(parts, "NOT EXISTS (SELECT 1 FROM advisory_vulnerabilities av WHERE av.advisory_id = a.id)")
		}
	}

	if filter.PublishedAfter != nil {
		parts = append(parts, "a.published_at >= ?")
		args = append(args, filter.PublishedAfter.UTC())
	}

	if filter.PublishedBefore != nil {
		parts = append(parts, "a.published_at <= ?")
		args = append(args, filter.PublishedBefore.UTC())
	}

	if len(parts) > 0 {
		sb.write("\tWHERE "+strings.Join(parts, "\n\t  AND ")+"\n", args...)
	}
}

func writeAdvScoreExpr(sb *sqlBuilder, profile QueryProfile) {
	switch profile.Kind {
	case QueryKindCVEID, QueryKindCVEPrefix:
		sb.write(
			`(CASE WHEN UPPER(a.external_id) = ? THEN 25.0 ELSE 0.0 END`+
				` + COALESCE(ts_rank_cd(a.search_tsv, plainto_tsquery('simple', ?), 32), 0.0) * 3.5`+
				` + COALESCE(similarity(a.external_id, ?), 0.0) * 2.0)`,
			profile.Upper, profile.Upper, profile.Upper,
		)
	case QueryKindShortCJK, QueryKindCJK:
		sb.write(
			`(CASE WHEN UPPER(a.external_id) = ? THEN 25.0 ELSE 0.0 END`+
				` + COALESCE(ts_rank_cd(a.search_tsv, plainto_tsquery('simple', ?), 32), 0.0) * 3.5`+
				` + GREATEST(COALESCE(word_similarity(?, a.title), 0.0) * 2.2, COALESCE(similarity(a.title, ?), 0.0) * 1.8, COALESCE(word_similarity(?, a.summary), 0.0) * 0.9)`+
				` + CASE WHEN a.title ILIKE ? THEN 1.2 ELSE 0.0 END`+
				` + CASE WHEN a.summary ILIKE ? THEN 0.4 ELSE 0.0 END)`,
			profile.Upper, profile.Normalized,
			profile.Normalized, profile.Normalized, profile.Normalized,
			profile.LikePattern, profile.LikePattern,
		)
	default: // QueryKindGeneral
		sb.write(
			`(CASE WHEN UPPER(a.external_id) = ? THEN 25.0 ELSE 0.0 END`+
				` + COALESCE(ts_rank_cd(a.search_tsv, websearch_to_tsquery('simple', ?), 32), 0.0) * 3.5`+
				` + GREATEST(COALESCE(word_similarity(?, a.title), 0.0) * 2.2, COALESCE(similarity(a.title, ?), 0.0) * 1.8, COALESCE(similarity(a.external_id, ?), 0.0) * 1.8, COALESCE(word_similarity(?, a.summary), 0.0) * 0.9)`+
				` + CASE WHEN a.title ILIKE ? THEN 1.2 ELSE 0.0 END)`,
			profile.Upper, profile.Normalized,
			profile.Normalized, profile.Normalized, profile.Upper, profile.Normalized,
			profile.LikePattern,
		)
	}
}

func writeAdvTextWhereExpr(sb *sqlBuilder, profile QueryProfile, fuzzy bool) {
	if fuzzy {
		sb.write(
			`a.title % ? OR ? <% a.title OR a.external_id % ?`,
			profile.Normalized, profile.Normalized, profile.Upper,
		)
		return
	}

	switch profile.Kind {
	case QueryKindCVEID, QueryKindCVEPrefix:
		sb.write(
			`a.external_id ILIKE ? OR a.search_tsv @@ plainto_tsquery('simple', ?)`,
			profile.PrefixPattern, profile.Upper,
		)
	case QueryKindShortCJK:
		sb.write(
			`a.search_tsv @@ plainto_tsquery('simple', ?) OR a.title ILIKE ? OR a.summary ILIKE ?`,
			profile.Normalized, profile.LikePattern, profile.LikePattern,
		)
	case QueryKindCJK:
		if len(profile.Terms) <= 1 {
			sb.write(
				`a.search_tsv @@ plainto_tsquery('simple', ?) OR a.title ILIKE ? OR a.summary ILIKE ?`,
				profile.Normalized, profile.LikePattern, profile.LikePattern,
			)
			return
		}
		sb.write(`(`)
		for i, term := range profile.Terms {
			if i > 0 {
				sb.write(` AND `)
			}
			sb.write(
				`(a.title ILIKE ? OR a.summary ILIKE ? OR a.search_tsv @@ plainto_tsquery('simple', ?))`,
				profile.TermLikePatterns[i], profile.TermLikePatterns[i], term,
			)
		}
		sb.write(`)`)
	default: // QueryKindGeneral
		if profile.NonSpaceRunes >= 3 {
			sb.write(
				`a.search_tsv @@ websearch_to_tsquery('simple', ?) OR a.title ILIKE ? OR a.summary ILIKE ?`,
				profile.Normalized, profile.LikePattern, profile.LikePattern,
			)
		} else {
			sb.write(
				`a.search_tsv @@ websearch_to_tsquery('simple', ?) OR a.title ILIKE ? OR a.external_id ILIKE ?`,
				profile.Normalized, profile.LikePattern, profile.LikePattern,
			)
		}
	}
}

// GetVulnerabilitiesByIDs hydrates a batch of Vulnerabilities by UUID (used by HybridSearchProvider
// to materialize Phase 2 pgvector semantic-only candidates).
func (p *PostgresSearchProvider) GetVulnerabilitiesByIDs(
	ctx context.Context,
	ids []uuid.UUID,
	teamID *uuid.UUID,
) (map[uuid.UUID]*domain.Vulnerability, error) {
	result := make(map[uuid.UUID]*domain.Vulnerability, len(ids))
	if len(ids) == 0 {
		return result, nil
	}
	if p == nil || p.db == nil {
		return nil, fmt.Errorf("%w: database connection is required", domain.ErrInvalidInput)
	}

	var sb sqlBuilder
	sb.write(`SELECT
	v.*,
	COALESCE(cs.slug, '') AS canonical_score_source_slug,
	COALESCE((
		SELECT ARRAY_AGG(DISTINCT a.region ORDER BY a.region)
		FROM advisory_vulnerabilities av
		JOIN advisories a ON a.id = av.advisory_id
		WHERE av.vulnerability_id = v.id AND a.review_status = 'published'
	), '{}') AS regions,
	COALESCE((
		SELECT ARRAY_AGG(DISTINCT s.slug ORDER BY s.slug)
		FROM advisory_vulnerabilities av
		JOIN advisories a ON a.id = av.advisory_id
		JOIN sources s ON s.id = a.source_id
		WHERE av.vulnerability_id = v.id AND a.review_status = 'published'
	), '{}') AS source_slugs,
	(
		SELECT COUNT(*)
		FROM advisory_vulnerabilities av
		JOIN advisories a ON a.id = av.advisory_id
		WHERE av.vulnerability_id = v.id AND a.review_status = 'published'
	) AS advisory_count`)

	if teamID != nil && *teamID != uuid.Nil {
		sb.write(`,
	(
		SELECT COUNT(*)
		FROM exposures ex
		WHERE ex.vulnerability_id = v.id AND ex.team_id = ?
	) AS team_exposure_count,
	COALESCE((
		SELECT tr.status
		FROM triage_records tr
		WHERE tr.vulnerability_id = v.id AND tr.team_id = ?
		LIMIT 1
	), '') AS team_triage_status`, *teamID, *teamID)
	}

	sb.write(`
FROM vulnerabilities AS v
LEFT JOIN sources AS cs ON cs.id = v.canonical_score_source_id
WHERE v.id = ANY(?)`, pgdialect.Array(ids))

	var vulns []*domain.Vulnerability
	if err := p.db.NewRaw(sb.buf.String(), sb.args...).Scan(ctx, &vulns); err != nil {
		return nil, fmt.Errorf("batch load vulnerabilities: %w", err)
	}
	for _, v := range vulns {
		if v != nil {
			result[v.ID] = v
		}
	}
	return result, nil
}

// GetAdvisoriesByIDs hydrates a batch of Advisories by UUID (used by HybridSearchProvider
// to materialize Phase 2 pgvector semantic-only candidates).
func (p *PostgresSearchProvider) GetAdvisoriesByIDs(
	ctx context.Context,
	ids []uuid.UUID,
) (map[uuid.UUID]*domain.Advisory, error) {
	result := make(map[uuid.UUID]*domain.Advisory, len(ids))
	if len(ids) == 0 {
		return result, nil
	}
	if p == nil || p.db == nil {
		return nil, fmt.Errorf("%w: database connection is required", domain.ErrInvalidInput)
	}

	var advs []*domain.Advisory
	err := p.db.NewRaw(`SELECT
	a.*,
	s.slug AS source_slug,
	s.name AS source_name,
	s.priority_rank AS source_priority,
	COALESCE(u.username, '') AS submitted_by_name,
	COALESCE((
		SELECT ARRAY_AGG(v.cve_id ORDER BY v.cve_id)
		FROM advisory_vulnerabilities av
		JOIN vulnerabilities v ON v.id = av.vulnerability_id
		WHERE av.advisory_id = a.id
	), '{}') AS cve_ids
FROM advisories AS a
JOIN sources AS s ON s.id = a.source_id
LEFT JOIN users AS u ON u.id = a.submitted_by_id
WHERE a.id = ANY(?)`, pgdialect.Array(ids)).Scan(ctx, &advs)
	if err != nil {
		return nil, fmt.Errorf("batch load advisories: %w", err)
	}
	for _, adv := range advs {
		if adv != nil {
			result[adv.ID] = adv
		}
	}
	return result, nil
}

func normalizeUpperStrings(in []string) []string {
	out := make([]string, 0, len(in))
	for _, s := range in {
		if trimmed := strings.TrimSpace(s); trimmed != "" {
			out = append(out, strings.ToUpper(trimmed))
		}
	}
	return out
}

func normalizeLowerStrings(in []string) []string {
	out := make([]string, 0, len(in))
	for _, s := range in {
		if trimmed := strings.TrimSpace(s); trimmed != "" {
			out = append(out, strings.ToLower(trimmed))
		}
	}
	return out
}

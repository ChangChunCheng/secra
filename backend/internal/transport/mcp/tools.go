package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/ChangChunCheng/secra/internal/auth"
	"github.com/ChangChunCheng/secra/internal/domain"
	"github.com/ChangChunCheng/secra/internal/ingest"
	"github.com/ChangChunCheng/secra/internal/search"
	"github.com/ChangChunCheng/secra/internal/service"
)

// Canonical MCP tool names (Phase 1 core 6-tool surface).
const (
	ToolSearchVulnerabilities = "search_vulnerabilities"
	ToolGetCVEDossier         = "get_cve_dossier"
	ToolListAdvisories        = "list_advisories"
	ToolCheckExposure         = "check_exposure"
	ToolSubmitAdvisory        = "submit_advisory"
	ToolUpdateTriageStatus    = "update_triage_status"
)

func (s *Server) registerCoreTools() {
	s.registerTool(searchVulnerabilitiesToolDef(), s.handleSearchVulnerabilities)
	s.registerTool(getCVEDossierToolDef(), s.handleGetCVEDossier)
	s.registerTool(listAdvisoriesToolDef(), s.handleListAdvisories)
	s.registerTool(checkExposureToolDef(), s.handleCheckExposure)
	s.registerTool(submitAdvisoryToolDef(), s.handleSubmitAdvisory)
	s.registerTool(updateTriageStatusToolDef(), s.handleUpdateTriageStatus)
}

// --- Tool Definitions (JSON Schema) ---

func searchVulnerabilitiesToolDef() ToolDefinition {
	return ToolDefinition{
		Name:        ToolSearchVulnerabilities,
		Description: "Search canonical Vulnerabilities across multilingual (en, zh-TW, ja) titles, summaries, and linked regional/vendor Advisories with structured filtering by severity, CISA KEV status, region, source, vendor, product, and publication date.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"query": map[string]any{
					"type":        "string",
					"description": "Free-text search query or CVE ID (supports English, Traditional Chinese, Japanese, and CVE prefix matching).",
				},
				"severity": map[string]any{
					"type":        "string",
					"enum":        []string{"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "UNKNOWN"},
					"description": "Filter by canonical severity level.",
				},
				"severities": map[string]any{
					"type": "array",
					"items": map[string]any{
						"type": "string",
						"enum": []string{"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "UNKNOWN"},
					},
					"description": "Optional list of canonical severity levels to include.",
				},
				"is_kev": map[string]any{
					"type":        "boolean",
					"description": "Filter by CISA Known Exploited Vulnerabilities (KEV) Exploitation Signal.",
				},
				"region": map[string]any{
					"type":        "string",
					"description": "Filter by linked Advisory region (e.g., US, EU, JP, TW, GLOBAL).",
				},
				"regions": map[string]any{
					"type":        "array",
					"items":       map[string]any{"type": "string"},
					"description": "Optional list of Advisory regions to include.",
				},
				"source": map[string]any{
					"type":        "string",
					"description": "Filter by linked Source slug (e.g., nvd, cisa-kev, cisa-advisories, enisa-euvd, jvn, twcert, cisco, fortinet, f5).",
				},
				"source_slugs": map[string]any{
					"type":        "array",
					"items":       map[string]any{"type": "string"},
					"description": "Optional list of Source slugs to include.",
				},
				"vendor": map[string]any{
					"type":        "string",
					"description": "Filter by affected vendor name.",
				},
				"product": map[string]any{
					"type":        "string",
					"description": "Filter by affected product name.",
				},
				"published_after": map[string]any{
					"type":        "string",
					"description": "Inclusive lower bound on publication timestamp (RFC3339 or YYYY-MM-DD).",
				},
				"published_before": map[string]any{
					"type":        "string",
					"description": "Inclusive upper bound on publication timestamp (RFC3339 or YYYY-MM-DD).",
				},
				"team_id": map[string]any{
					"type":        "string",
					"description": "Optional Team UUID or slug to enrich results with team exposure counts and triage status.",
				},
				"only_exposed": map[string]any{
					"type":        "boolean",
					"description": "When true (with team_id), return only Vulnerabilities matching the Team's Asset inventory.",
				},
				"limit": map[string]any{
					"type":        "integer",
					"minimum":     1,
					"maximum":     100,
					"default":     20,
					"description": "Maximum number of results to return (1-100, default 20).",
				},
				"page": map[string]any{
					"type":        "integer",
					"minimum":     1,
					"default":     1,
					"description": "1-based page number.",
				},
			},
		},
	}
}

func getCVEDossierToolDef() ToolDefinition {
	return ToolDefinition{
		Name:        ToolGetCVEDossier,
		Description: "Fetch the complete consolidated cross-source CVE Dossier for a Vulnerability, including its Canonical Score, per-Source score comparison matrix, chronological cross-region/vendor Advisory timeline, deduplicated affected package ranges, references, and optional Team Exposures and Triage history.",
		InputSchema: map[string]any{
			"type":     "object",
			"required": []string{"cve_id"},
			"properties": map[string]any{
				"cve_id": map[string]any{
					"type":        "string",
					"description": "Canonical CVE identifier (e.g., CVE-2025-12345) or Vulnerability UUID.",
				},
				"team_id": map[string]any{
					"type":        "string",
					"description": "Optional Team UUID or slug for enriching Team Exposures and Triage Notes (defaults to token's bound Team if applicable).",
				},
			},
		},
	}
}

func listAdvisoriesToolDef() ToolDefinition {
	return ToolDefinition{
		Name:        ToolListAdvisories,
		Description: "List security Advisories across regional CERTs (US, EU, JP, TW), vendor PSIRTs (Cisco, Fortinet, F5), and manual/Agent submissions. Set has_cve=false to inspect Pre-CVE Advisories (zero-day or emerging notices without a CVE ID yet).",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"query": map[string]any{
					"type":        "string",
					"description": "Full-text or identifier search query across Advisory title, summary, and external_id.",
				},
				"region": map[string]any{
					"type":        "string",
					"description": "Filter by region code (US, EU, JP, TW, GLOBAL).",
				},
				"source": map[string]any{
					"type":        "string",
					"description": "Filter by Source slug (e.g., nvd, cisa-advisories, enisa-euvd, jvn, twcert, cisco, fortinet, f5, manual, agent).",
				},
				"severity": map[string]any{
					"type":        "string",
					"enum":        []string{"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "UNKNOWN"},
					"description": "Filter by Advisory severity.",
				},
				"review_status": map[string]any{
					"type":        "string",
					"enum":        []string{"published", "pending_review", "rejected"},
					"description": "Filter by Review Queue status (published, pending_review, rejected).",
				},
				"has_cve": map[string]any{
					"type":        "boolean",
					"description": "Set false to return only Pre-CVE Advisories (no linked CVE ID); true to return only CVE-linked Advisories.",
				},
				"published_after": map[string]any{
					"type":        "string",
					"description": "Inclusive lower bound on publication timestamp (RFC3339 or YYYY-MM-DD).",
				},
				"published_before": map[string]any{
					"type":        "string",
					"description": "Inclusive upper bound on publication timestamp (RFC3339 or YYYY-MM-DD).",
				},
				"limit": map[string]any{
					"type":        "integer",
					"minimum":     1,
					"maximum":     100,
					"default":     20,
					"description": "Maximum number of Advisories to return (1-100, default 20).",
				},
				"page": map[string]any{
					"type":        "integer",
					"minimum":     1,
					"default":     1,
					"description": "1-based page number.",
				},
			},
		},
	}
}

func checkExposureToolDef() ToolDefinition {
	return ToolDefinition{
		Name:        ToolCheckExposure,
		Description: "Evaluate Exposure with deterministic Match Confidence (confirmed_affected vs potential) either for an ad-hoc software/firmware/library identifier (vendor, product, version, cpe, purl, keywords) OR across a Team's full registered Asset inventory (team_id).",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"team_id": map[string]any{
					"type":        "string",
					"description": "Team UUID or slug to evaluate the Team's entire Asset inventory. Omit to run an ad-hoc check using vendor/product/version/cpe/purl.",
				},
				"vendor": map[string]any{
					"type":        "string",
					"description": "Ad-hoc software/hardware vendor name (e.g., cisco, fortinet, apache).",
				},
				"product": map[string]any{
					"type":        "string",
					"description": "Ad-hoc product or package name (e.g., fortios, openssl, big-ip).",
				},
				"version": map[string]any{
					"type":        "string",
					"description": "Ad-hoc installed version string for deterministic version range evaluation.",
				},
				"cpe": map[string]any{
					"type":        "string",
					"description": "Ad-hoc CPE 2.3 URI (e.g., cpe:2.3:o:fortinet:fortios:7.4.1:*:*:*:*:*:*:*).",
				},
				"purl": map[string]any{
					"type":        "string",
					"description": "Ad-hoc Package URL (e.g., pkg:golang/github.com/example/lib@1.2.3).",
				},
				"keywords": map[string]any{
					"type":        "array",
					"items":       map[string]any{"type": "string"},
					"description": "Optional fallback keywords for advisory title/summary matching.",
				},
				"min_severity": map[string]any{
					"type":        "string",
					"enum":        []string{"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"},
					"description": "Optional minimum severity filter.",
				},
				"include_pre_cve": map[string]any{
					"type":        "boolean",
					"default":     false,
					"description": "Whether to include matches against Pre-CVE Advisories.",
				},
			},
		},
	}
}

func submitAdvisoryToolDef() ToolDefinition {
	return ToolDefinition{
		Name:        ToolSubmitAdvisory,
		Description: "Submit a structured security Advisory into SECRA. Honors Scoped API Token Trust Tier: tokens with ingest:publish publish immediately and update Canonical Scores; tokens with ingest:submit enqueue the Advisory in pending_review for Analyst/Admin review. Supports Pre-CVE Advisories when cve_ids is omitted.",
		InputSchema: map[string]any{
			"type":     "object",
			"required": []string{"title"},
			"properties": map[string]any{
				"title": map[string]any{
					"type":        "string",
					"description": "Concise security Advisory title (required).",
				},
				"summary": map[string]any{
					"type":        "string",
					"description": "Short executive summary of the threat or flaw.",
				},
				"content_markdown": map[string]any{
					"type":        "string",
					"description": "Full Advisory technical analysis in Markdown.",
				},
				"external_id": map[string]any{
					"type":        "string",
					"description": "Optional caller-assigned Advisory identifier for idempotent upserts.",
				},
				"source_url": map[string]any{
					"type":        "string",
					"description": "Authoritative upstream advisory URL.",
				},
				"region": map[string]any{
					"type":        "string",
					"description": "Origin region code (US, EU, JP, TW, GLOBAL).",
				},
				"cve_ids": map[string]any{
					"type":        "array",
					"items":       map[string]any{"type": "string"},
					"description": "Zero or more CVE IDs (e.g., [\"CVE-2025-12345\"]). Leave empty for Pre-CVE Advisories.",
				},
				"cwes": map[string]any{
					"type":        "array",
					"items":       map[string]any{"type": "string"},
					"description": "Optional CWE identifiers (e.g., [\"CWE-787\"]).",
				},
				"severity": map[string]any{
					"type":        "string",
					"enum":        []string{"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "UNKNOWN"},
					"description": "Advisory severity level.",
				},
				"cvss_score": map[string]any{
					"type":        "number",
					"minimum":     0.0,
					"maximum":     10.0,
					"description": "CVSS base score between 0.0 and 10.0.",
				},
				"cvss_vector": map[string]any{
					"type":        "string",
					"description": "CVSS v3.1/v4.0 vector string.",
				},
				"remediation": map[string]any{
					"type":        "string",
					"description": "Recommended mitigation, patch version, or workaround.",
				},
				"tags": map[string]any{
					"type":        "array",
					"items":       map[string]any{"type": "string"},
					"description": "Optional classification tags.",
				},
				"published_at": map[string]any{
					"type":        "string",
					"description": "Optional publication timestamp (RFC3339 or YYYY-MM-DD).",
				},
				"affected_packages": map[string]any{
					"type":        "array",
					"description": "Structured list of affected products and version ranges.",
					"items": map[string]any{
						"type": "object",
						"properties": map[string]any{
							"vendor":                  map[string]any{"type": "string"},
							"vendor_norm":             map[string]any{"type": "string"},
							"product":                 map[string]any{"type": "string"},
							"product_norm":            map[string]any{"type": "string"},
							"cpe":                     map[string]any{"type": "string"},
							"purl":                    map[string]any{"type": "string"},
							"ecosystem":               map[string]any{"type": "string"},
							"version_scheme":          map[string]any{"type": "string", "enum": []string{"semver", "vendor", "exact", "unknown"}},
							"version_start":           map[string]any{"type": "string"},
							"version_start_inclusive": map[string]any{"type": "boolean"},
							"version_end":             map[string]any{"type": "string"},
							"version_end_inclusive":   map[string]any{"type": "boolean"},
							"fixed_version":           map[string]any{"type": "string"},
						},
					},
				},
				"references": map[string]any{
					"type":        "array",
					"description": "External citation links for the Advisory.",
					"items": map[string]any{
						"type":     "object",
						"required": []string{"url"},
						"properties": map[string]any{
							"url":      map[string]any{"type": "string"},
							"ref_type": map[string]any{"type": "string"},
							"label":    map[string]any{"type": "string"},
							"tags":     map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
						},
					},
				},
			},
		},
	}
}

func updateTriageStatusToolDef() ToolDefinition {
	return ToolDefinition{
		Name:        ToolUpdateTriageStatus,
		Description: "Update a Team's Triage Status (new, investigating, mitigated, ignored) for a Vulnerability (CVE ID or UUID) or Pre-CVE Advisory and optionally append an attributed Triage Note. Requires triage:write scope for Agents.",
		InputSchema: map[string]any{
			"type":     "object",
			"required": []string{"status"},
			"properties": map[string]any{
				"team_id": map[string]any{
					"type":        "string",
					"description": "Team UUID or slug (defaults to token's bound Team if scoped to a single Team).",
				},
				"vulnerability_id": map[string]any{
					"type":        "string",
					"description": "Canonical Vulnerability UUID or CVE ID (e.g., CVE-2025-12345).",
				},
				"cve_id": map[string]any{
					"type":        "string",
					"description": "Alias for vulnerability_id accepting a CVE ID.",
				},
				"advisory_id": map[string]any{
					"type":        "string",
					"description": "Pre-CVE Advisory UUID (use when triaging an Advisory without a CVE ID).",
				},
				"status": map[string]any{
					"type":        "string",
					"enum":        []string{"new", "investigating", "mitigated", "ignored"},
					"description": "Target Team Triage Status.",
				},
				"note_markdown": map[string]any{
					"type":        "string",
					"description": "Optional Markdown assessment comment recorded as an attributed Triage Note.",
				},
			},
		},
	}
}

// --- Tool Handlers ---

type searchVulnerabilitiesArgs struct {
	Query           string   `json:"query"`
	Severity        string   `json:"severity"`
	Severities      []string `json:"severities"`
	IsKEV           *bool    `json:"is_kev"`
	Region          string   `json:"region"`
	Regions         []string `json:"regions"`
	Source          string   `json:"source"`
	SourceSlugs     []string `json:"source_slugs"`
	Vendor          string   `json:"vendor"`
	Product         string   `json:"product"`
	PublishedAfter  string   `json:"published_after"`
	PublishedBefore string   `json:"published_before"`
	TeamID          string   `json:"team_id"`
	OnlyExposed     bool     `json:"only_exposed"`
	Limit           int      `json:"limit"`
	Page            int      `json:"page"`
}

func (s *Server) handleSearchVulnerabilities(ctx context.Context, p *auth.Principal, raw json.RawMessage) (*toolExecResult, error) {
	if !p.CanReadIntel() {
		return nil, fmt.Errorf("%w: intel:read scope required to search vulnerabilities", domain.ErrForbidden)
	}
	if s.vulnerabilities == nil {
		return nil, fmt.Errorf("%w: vulnerability service is not configured", domain.ErrInvalidInput)
	}

	var args searchVulnerabilitiesArgs
	if err := json.Unmarshal(raw, &args); err != nil {
		return nil, fmt.Errorf("%w: invalid search_vulnerabilities arguments: %v", domain.ErrInvalidInput, err)
	}

	sevs, err := parseSeverities(args.Severity, args.Severities)
	if err != nil {
		return nil, err
	}
	pubAfter, err := parseOptionalTimestamp(args.PublishedAfter, "published_after")
	if err != nil {
		return nil, err
	}
	pubBefore, err := parseOptionalTimestamp(args.PublishedBefore, "published_before")
	if err != nil {
		return nil, err
	}

	teamID, err := s.resolveOptionalTeamID(ctx, p, args.TeamID, true)
	if err != nil {
		return nil, err
	}

	regions := collectStrings(args.Region, args.Regions)
	sources := collectStrings(args.Source, args.SourceSlugs)

	pageSize := args.Limit
	if pageSize <= 0 {
		pageSize = domain.DefaultPageSize
	}
	if pageSize > domain.MaxPageSize {
		pageSize = domain.MaxPageSize
	}
	pageNum := args.Page
	if pageNum <= 0 {
		pageNum = 1
	}

	items, pageRes, err := s.vulnerabilities.SearchVulnerabilities(ctx, domain.VulnerabilityFilter{
		Query:           strings.TrimSpace(args.Query),
		Severities:      sevs,
		IsKEV:           args.IsKEV,
		Regions:         regions,
		SourceSlugs:     sources,
		Vendor:          strings.TrimSpace(args.Vendor),
		Product:         strings.TrimSpace(args.Product),
		PublishedAfter:  pubAfter,
		PublishedBefore: pubBefore,
		TeamID:          teamID,
		OnlyExposed:     args.OnlyExposed,
		Page:            domain.PageRequest{Page: pageNum, PageSize: pageSize},
	})
	if err != nil {
		return nil, err
	}

	return &toolExecResult{
		Payload: map[string]any{
			"vulnerabilities": items,
			"total":           pageRes.TotalCount,
			"page":            pageRes.Page,
			"page_size":       pageRes.PageSize,
			"total_pages":     pageRes.TotalPages,
		},
		ResourceType: "vulnerability",
		ResourceID:   "",
		AuditMeta: map[string]any{
			"query":    strings.TrimSpace(args.Query),
			"total":    pageRes.TotalCount,
			"returned": len(items),
		},
	}, nil
}

type getCVEDossierArgs struct {
	CVEID  string `json:"cve_id"`
	TeamID string `json:"team_id"`
}

func (s *Server) handleGetCVEDossier(ctx context.Context, p *auth.Principal, raw json.RawMessage) (*toolExecResult, error) {
	if !p.CanReadIntel() {
		return nil, fmt.Errorf("%w: intel:read scope required to read CVE dossiers", domain.ErrForbidden)
	}
	if s.vulnerabilities == nil {
		return nil, fmt.Errorf("%w: vulnerability service is not configured", domain.ErrInvalidInput)
	}

	var args getCVEDossierArgs
	if err := json.Unmarshal(raw, &args); err != nil {
		return nil, fmt.Errorf("%w: invalid get_cve_dossier arguments: %v", domain.ErrInvalidInput, err)
	}
	cveID := strings.TrimSpace(args.CVEID)
	if cveID == "" {
		return nil, fmt.Errorf("%w: cve_id is required", domain.ErrInvalidInput)
	}

	teamID, err := s.resolveOptionalTeamID(ctx, p, args.TeamID, true)
	if err != nil {
		return nil, err
	}

	dossier, err := s.vulnerabilities.GetCVEDossier(ctx, cveID, teamID)
	if err != nil {
		return nil, err
	}

	compact := compactDossierView(dossier)
	resID := cveID
	if dossier != nil && dossier.Vulnerability != nil && dossier.Vulnerability.CVEID != "" {
		resID = dossier.Vulnerability.CVEID
	}

	meta := map[string]any{
		"cve_id":         resID,
		"advisory_count": len(dossier.Advisories),
	}
	if teamID != nil {
		meta["team_id"] = teamID.String()
	}

	return &toolExecResult{
		Payload:      compact,
		ResourceType: "vulnerability",
		ResourceID:   resID,
		AuditMeta:    meta,
	}, nil
}

type listAdvisoriesArgs struct {
	Query           string `json:"query"`
	Region          string `json:"region"`
	Source          string `json:"source"`
	SourceSlug      string `json:"source_slug"`
	Severity        string `json:"severity"`
	ReviewStatus    string `json:"review_status"`
	HasCVE          *bool  `json:"has_cve"`
	PublishedAfter  string `json:"published_after"`
	PublishedBefore string `json:"published_before"`
	Limit           int    `json:"limit"`
	Page            int    `json:"page"`
}

func (s *Server) handleListAdvisories(ctx context.Context, p *auth.Principal, raw json.RawMessage) (*toolExecResult, error) {
	if !p.CanReadIntel() {
		return nil, fmt.Errorf("%w: intel:read scope required to list advisories", domain.ErrForbidden)
	}
	if s.advisories == nil && s.searcher == nil {
		return nil, fmt.Errorf("%w: advisory service is not configured", domain.ErrInvalidInput)
	}

	var args listAdvisoriesArgs
	if err := json.Unmarshal(raw, &args); err != nil {
		return nil, fmt.Errorf("%w: invalid list_advisories arguments: %v", domain.ErrInvalidInput, err)
	}

	var severity domain.Severity
	if strings.TrimSpace(args.Severity) != "" {
		sev := domain.Severity(strings.ToUpper(strings.TrimSpace(args.Severity)))
		if !sev.IsValid() {
			return nil, fmt.Errorf("%w: invalid severity %q", domain.ErrInvalidInput, args.Severity)
		}
		severity = sev
	}

	var reviewStatus domain.ReviewStatus
	if strings.TrimSpace(args.ReviewStatus) != "" {
		rs := domain.ReviewStatus(strings.ToLower(strings.TrimSpace(args.ReviewStatus)))
		if !rs.IsValid() {
			return nil, fmt.Errorf("%w: invalid review_status %q", domain.ErrInvalidInput, args.ReviewStatus)
		}
		reviewStatus = rs
	}

	pubAfter, err := parseOptionalTimestamp(args.PublishedAfter, "published_after")
	if err != nil {
		return nil, err
	}
	pubBefore, err := parseOptionalTimestamp(args.PublishedBefore, "published_before")
	if err != nil {
		return nil, err
	}

	sourceSlug := strings.TrimSpace(args.Source)
	if sourceSlug == "" {
		sourceSlug = strings.TrimSpace(args.SourceSlug)
	}

	pageSize := args.Limit
	if pageSize <= 0 {
		pageSize = domain.DefaultPageSize
	}
	if pageSize > domain.MaxPageSize {
		pageSize = domain.MaxPageSize
	}
	pageNum := args.Page
	if pageNum <= 0 {
		pageNum = 1
	}

	filter := domain.AdvisoryFilter{
		Query:           strings.TrimSpace(args.Query),
		Region:          strings.ToUpper(strings.TrimSpace(args.Region)),
		SourceSlug:      strings.ToLower(sourceSlug),
		Severity:        severity,
		ReviewStatus:    reviewStatus,
		HasCVE:          args.HasCVE,
		PublishedAfter:  pubAfter,
		PublishedBefore: pubBefore,
		Page:            domain.PageRequest{Page: pageNum, PageSize: pageSize},
	}

	var (
		items   []*domain.Advisory
		pageRes domain.PageResult
	)
	if s.searcher != nil {
		items, pageRes, err = search.SearchAdvisoriesPage(ctx, s.searcher, filter)
		if err != nil {
			return nil, err
		}
		for _, adv := range items {
			if adv != nil && adv.ReviewStatus != domain.ReviewStatusPublished && len(adv.CVEIDs) == 0 {
				adv.CVEIDs = ingest.ExtractStoredCVEIDs(adv.RawPayload)
			}
		}
	} else {
		items, pageRes, err = s.advisories.ListAdvisories(ctx, filter)
		if err != nil {
			return nil, err
		}
	}

	compactItems := make([]compactAdvisory, 0, len(items))
	for _, adv := range items {
		compactItems = append(compactItems, toCompactAdvisory(adv))
	}

	meta := map[string]any{
		"query":    filter.Query,
		"region":   filter.Region,
		"source":   filter.SourceSlug,
		"total":    pageRes.TotalCount,
		"returned": len(compactItems),
	}
	if filter.HasCVE != nil {
		meta["has_cve"] = *filter.HasCVE
	}

	return &toolExecResult{
		Payload: map[string]any{
			"advisories":  compactItems,
			"total":       pageRes.TotalCount,
			"page":        pageRes.Page,
			"page_size":   pageRes.PageSize,
			"total_pages": pageRes.TotalPages,
		},
		ResourceType: "advisory",
		ResourceID:   "",
		AuditMeta:    meta,
	}, nil
}

type checkExposureArgs struct {
	TeamID        string   `json:"team_id"`
	Vendor        string   `json:"vendor"`
	Product       string   `json:"product"`
	Version       string   `json:"version"`
	CPE           string   `json:"cpe"`
	PURL          string   `json:"purl"`
	Keywords      []string `json:"keywords"`
	MinSeverity   string   `json:"min_severity"`
	IncludePreCVE bool     `json:"include_pre_cve"`
}

func (s *Server) handleCheckExposure(ctx context.Context, p *auth.Principal, raw json.RawMessage) (*toolExecResult, error) {
	if !p.CanReadIntel() && !p.CanReadAssets() {
		return nil, fmt.Errorf("%w: intel:read or assets:read scope required to check exposure", domain.ErrForbidden)
	}
	if s.assets == nil {
		return nil, fmt.Errorf("%w: asset service is not configured", domain.ErrInvalidInput)
	}

	var args checkExposureArgs
	if err := json.Unmarshal(raw, &args); err != nil {
		return nil, fmt.Errorf("%w: invalid check_exposure arguments: %v", domain.ErrInvalidInput, err)
	}

	var minSeverity domain.Severity
	if strings.TrimSpace(args.MinSeverity) != "" {
		sev := domain.Severity(strings.ToUpper(strings.TrimSpace(args.MinSeverity)))
		if !sev.IsValid() {
			return nil, fmt.Errorf("%w: invalid min_severity %q", domain.ErrInvalidInput, args.MinSeverity)
		}
		minSeverity = sev
	}

	hasAdHoc := strings.TrimSpace(args.Vendor) != "" ||
		strings.TrimSpace(args.Product) != "" ||
		strings.TrimSpace(args.CPE) != "" ||
		strings.TrimSpace(args.PURL) != "" ||
		len(args.Keywords) > 0

	var teamID *uuid.UUID
	var err error
	if strings.TrimSpace(args.TeamID) != "" {
		teamID, err = s.resolveOptionalTeamID(ctx, p, args.TeamID, false)
		if err != nil {
			return nil, err
		}
	} else if !hasAdHoc && p.TeamID != nil && *p.TeamID != uuid.Nil {
		tid := *p.TeamID
		teamID = &tid
	}

	res, err := s.assets.CheckExposure(ctx, service.CheckExposureInput{
		TeamID:        teamID,
		Vendor:        strings.TrimSpace(args.Vendor),
		Product:       strings.TrimSpace(args.Product),
		Version:       strings.TrimSpace(args.Version),
		CPE:           strings.TrimSpace(args.CPE),
		PURL:          strings.TrimSpace(args.PURL),
		Keywords:      args.Keywords,
		MinSeverity:   minSeverity,
		IncludePreCVE: args.IncludePreCVE,
	})
	if err != nil {
		return nil, err
	}

	mode := "ad_hoc"
	resourceID := ""
	meta := map[string]any{
		"confirmed_count": res.ConfirmedCount,
		"potential_count": res.PotentialCount,
		"total":           len(res.Exposures),
	}
	if teamID != nil {
		mode = "team_inventory"
		resourceID = teamID.String()
		meta["team_id"] = teamID.String()
	} else {
		meta["vendor"] = strings.TrimSpace(args.Vendor)
		meta["product"] = strings.TrimSpace(args.Product)
		meta["version"] = strings.TrimSpace(args.Version)
	}
	meta["mode"] = mode

	return &toolExecResult{
		Payload: map[string]any{
			"mode":            mode,
			"exposures":       res.Exposures,
			"confirmed_count": res.ConfirmedCount,
			"potential_count": res.PotentialCount,
			"total":           len(res.Exposures),
		},
		ResourceType: "exposure",
		ResourceID:   resourceID,
		AuditMeta:    meta,
	}, nil
}

type submitAdvisoryAffectedPkgArgs struct {
	Vendor                string `json:"vendor"`
	VendorNorm            string `json:"vendor_norm"`
	Product               string `json:"product"`
	ProductNorm           string `json:"product_norm"`
	CPE                   string `json:"cpe"`
	PURL                  string `json:"purl"`
	Ecosystem             string `json:"ecosystem"`
	VersionScheme         string `json:"version_scheme"`
	VersionStart          string `json:"version_start"`
	VersionStartInclusive bool   `json:"version_start_inclusive"`
	VersionEnd            string `json:"version_end"`
	VersionEndInclusive   bool   `json:"version_end_inclusive"`
	FixedVersion          string `json:"fixed_version"`
}

type submitAdvisoryRefArgs struct {
	URL     string   `json:"url"`
	RefType string   `json:"ref_type"`
	Label   string   `json:"label"`
	Tags    []string `json:"tags"`
}

type submitAdvisoryArgs struct {
	ExternalID       string                          `json:"external_id"`
	Title            string                          `json:"title"`
	Summary          string                          `json:"summary"`
	ContentMarkdown  string                          `json:"content_markdown"`
	SourceURL        string                          `json:"source_url"`
	Region           string                          `json:"region"`
	CVEIDs           []string                        `json:"cve_ids"`
	CWEs             []string                        `json:"cwes"`
	Severity         string                          `json:"severity"`
	CVSSScore        *float64                        `json:"cvss_score"`
	CVSSVector       string                          `json:"cvss_vector"`
	Remediation      string                          `json:"remediation"`
	Tags             []string                        `json:"tags"`
	PublishedAt      string                          `json:"published_at"`
	AffectedPackages []submitAdvisoryAffectedPkgArgs `json:"affected_packages"`
	References       []submitAdvisoryRefArgs         `json:"references"`
}

func (s *Server) handleSubmitAdvisory(ctx context.Context, p *auth.Principal, raw json.RawMessage) (*toolExecResult, error) {
	if !p.CanSubmitAdvisory() {
		return nil, fmt.Errorf("%w: ingest:submit or ingest:publish scope required to submit advisories", domain.ErrForbidden)
	}
	if s.advisories == nil {
		return nil, fmt.Errorf("%w: advisory service is not configured", domain.ErrInvalidInput)
	}

	var args submitAdvisoryArgs
	if err := json.Unmarshal(raw, &args); err != nil {
		return nil, fmt.Errorf("%w: invalid submit_advisory arguments: %v", domain.ErrInvalidInput, err)
	}

	var severity domain.Severity
	if strings.TrimSpace(args.Severity) != "" {
		sev := domain.Severity(strings.ToUpper(strings.TrimSpace(args.Severity)))
		if !sev.IsValid() {
			return nil, fmt.Errorf("%w: invalid severity %q", domain.ErrInvalidInput, args.Severity)
		}
		severity = sev
	}

	pubAt, err := parseOptionalTimestamp(args.PublishedAt, "published_at")
	if err != nil {
		return nil, err
	}

	pkgs := make([]ingest.AffectedPackageInput, 0, len(args.AffectedPackages))
	for _, ap := range args.AffectedPackages {
		vendor := strings.TrimSpace(ap.VendorNorm)
		if vendor == "" {
			vendor = strings.TrimSpace(ap.Vendor)
		}
		product := strings.TrimSpace(ap.ProductNorm)
		if product == "" {
			product = strings.TrimSpace(ap.Product)
		}
		scheme := domain.VersionScheme(strings.ToLower(strings.TrimSpace(ap.VersionScheme)))
		if scheme != "" && !scheme.IsValid() {
			return nil, fmt.Errorf("%w: invalid version_scheme %q", domain.ErrInvalidInput, ap.VersionScheme)
		}
		pkgs = append(pkgs, ingest.AffectedPackageInput{
			VendorNorm:            vendor,
			ProductNorm:           product,
			CPE:                   strings.TrimSpace(ap.CPE),
			PURL:                  strings.TrimSpace(ap.PURL),
			Ecosystem:             strings.TrimSpace(ap.Ecosystem),
			VersionScheme:         scheme,
			VersionStart:          strings.TrimSpace(ap.VersionStart),
			VersionStartInclusive: ap.VersionStartInclusive,
			VersionEnd:            strings.TrimSpace(ap.VersionEnd),
			VersionEndInclusive:   ap.VersionEndInclusive,
			FixedVersion:          strings.TrimSpace(ap.FixedVersion),
		})
	}

	refs := make([]ingest.ReferenceInput, 0, len(args.References))
	for _, r := range args.References {
		if strings.TrimSpace(r.URL) == "" {
			continue
		}
		refs = append(refs, ingest.ReferenceInput{
			URL:     strings.TrimSpace(r.URL),
			RefType: strings.TrimSpace(r.RefType),
			Label:   strings.TrimSpace(r.Label),
			Tags:    r.Tags,
		})
	}

	actor := ActorFromPrincipal(p)
	adv, err := s.advisories.SubmitAdvisory(ctx, actor, service.SubmitAdvisoryInput{
		ExternalID:       strings.TrimSpace(args.ExternalID),
		Title:            strings.TrimSpace(args.Title),
		Summary:          strings.TrimSpace(args.Summary),
		ContentMarkdown:  strings.TrimSpace(args.ContentMarkdown),
		SourceURL:        strings.TrimSpace(args.SourceURL),
		Region:           strings.TrimSpace(args.Region),
		CVEIDs:           args.CVEIDs,
		CWEs:             args.CWEs,
		AffectedPackages: pkgs,
		References:       refs,
		Severity:         severity,
		CVSSScore:        args.CVSSScore,
		CVSSVector:       strings.TrimSpace(args.CVSSVector),
		Remediation:      strings.TrimSpace(args.Remediation),
		Tags:             args.Tags,
		PublishedAt:      pubAt,
	})
	if err != nil {
		return nil, err
	}

	return &toolExecResult{
		Payload: map[string]any{
			"advisory":      toCompactAdvisory(adv),
			"review_status": adv.ReviewStatus,
			"trust_tier":    adv.TrustTier,
		},
		ResourceType: "advisory",
		ResourceID:   adv.ID.String(),
		AuditMeta: map[string]any{
			"external_id":   adv.ExternalID,
			"review_status": string(adv.ReviewStatus),
			"trust_tier":    string(adv.TrustTier),
			"cve_ids":       adv.CVEIDs,
		},
	}, nil
}

type updateTriageStatusArgs struct {
	TeamID          string `json:"team_id"`
	VulnerabilityID string `json:"vulnerability_id"`
	CVEID           string `json:"cve_id"`
	AdvisoryID      string `json:"advisory_id"`
	Status          string `json:"status"`
	NoteMarkdown    string `json:"note_markdown"`
	Note            string `json:"note"`
}

func (s *Server) handleUpdateTriageStatus(ctx context.Context, p *auth.Principal, raw json.RawMessage) (*toolExecResult, error) {
	if !p.CanWriteTriage() {
		return nil, fmt.Errorf("%w: triage:write scope required to update triage status", domain.ErrForbidden)
	}
	if s.vulnerabilities == nil {
		return nil, fmt.Errorf("%w: vulnerability service is not configured", domain.ErrInvalidInput)
	}

	var args updateTriageStatusArgs
	if err := json.Unmarshal(raw, &args); err != nil {
		return nil, fmt.Errorf("%w: invalid update_triage_status arguments: %v", domain.ErrInvalidInput, err)
	}

	teamIDPtr, err := s.resolveOptionalTeamID(ctx, p, args.TeamID, true)
	if err != nil {
		return nil, err
	}
	if teamIDPtr == nil || *teamIDPtr == uuid.Nil {
		return nil, fmt.Errorf("%w: team_id is required", domain.ErrInvalidInput)
	}

	status := domain.TriageStatus(strings.ToLower(strings.TrimSpace(args.Status)))
	if !status.IsValid() {
		return nil, fmt.Errorf("%w: valid status is required (new, investigating, mitigated, ignored)", domain.ErrInvalidInput)
	}

	vulnRef := strings.TrimSpace(args.VulnerabilityID)
	if vulnRef == "" {
		vulnRef = strings.TrimSpace(args.CVEID)
	}

	var advID *uuid.UUID
	if trimmedAdv := strings.TrimSpace(args.AdvisoryID); trimmedAdv != "" {
		parsed, err := uuid.Parse(trimmedAdv)
		if err != nil || parsed == uuid.Nil {
			return nil, fmt.Errorf("%w: invalid advisory_id UUID %q", domain.ErrInvalidInput, trimmedAdv)
		}
		advID = &parsed
	}

	noteBody := strings.TrimSpace(args.NoteMarkdown)
	if noteBody == "" {
		noteBody = strings.TrimSpace(args.Note)
	}

	actor := ActorFromPrincipal(p)
	rec, note, err := s.vulnerabilities.UpdateTriageStatus(ctx, actor, service.UpdateTriageStatusInput{
		TeamID:               *teamIDPtr,
		VulnerabilityIDOrCVE: vulnRef,
		AdvisoryID:           advID,
		Status:               status,
		NoteMarkdown:         noteBody,
	})
	if err != nil {
		return nil, err
	}

	return &toolExecResult{
		Payload: map[string]any{
			"triage_record": rec,
			"triage_note":   note,
		},
		ResourceType: "triage",
		ResourceID:   rec.ID.String(),
		AuditMeta: map[string]any{
			"team_id": teamIDPtr.String(),
			"status":  string(rec.Status),
			"target":  firstNonEmpty(vulnRef, args.AdvisoryID),
		},
	}, nil
}

// --- Compact LLM-friendly response shapes ---

type compactAdvisory struct {
	ID              uuid.UUID                   `json:"id"`
	SourceID        uuid.UUID                   `json:"source_id"`
	SourceSlug      string                      `json:"source_slug,omitempty"`
	SourceName      string                      `json:"source_name,omitempty"`
	ExternalID      string                      `json:"external_id"`
	Region          string                      `json:"region"`
	Title           string                      `json:"title"`
	Summary         string                      `json:"summary"`
	ContentMarkdown string                      `json:"content_markdown,omitempty"`
	SourceURL       string                      `json:"source_url,omitempty"`
	Severity        domain.Severity             `json:"severity"`
	CVSSScore       *float64                    `json:"cvss_score,omitempty"`
	CVSSVector      string                      `json:"cvss_vector,omitempty"`
	Remediation     string                      `json:"remediation,omitempty"`
	Tags            []string                    `json:"tags,omitempty"`
	TrustTier       domain.TrustTier            `json:"trust_tier"`
	ReviewStatus    domain.ReviewStatus         `json:"review_status"`
	SubmittedByType domain.SubmittedByType      `json:"submitted_by_type"`
	CVEIDs          []string                    `json:"cve_ids"`
	PublishedAt     *time.Time                  `json:"published_at,omitempty"`
	UpdatedAt       time.Time                   `json:"updated_at"`
	Affected        []*domain.AffectedPackage   `json:"affected_packages,omitempty"`
	References      []*domain.AdvisoryReference `json:"references,omitempty"`
}

func toCompactAdvisory(a *domain.Advisory) compactAdvisory {
	if a == nil {
		return compactAdvisory{CVEIDs: []string{}}
	}
	cves := a.CVEIDs
	if cves == nil {
		cves = []string{}
	}
	return compactAdvisory{
		ID:              a.ID,
		SourceID:        a.SourceID,
		SourceSlug:      a.SourceSlug,
		SourceName:      a.SourceName,
		ExternalID:      a.ExternalID,
		Region:          a.Region,
		Title:           a.Title,
		Summary:         a.Summary,
		ContentMarkdown: a.ContentMarkdown,
		SourceURL:       a.SourceURL,
		Severity:        a.Severity,
		CVSSScore:       a.CVSSScore,
		CVSSVector:      a.CVSSVector,
		Remediation:     a.Remediation,
		Tags:            a.Tags,
		TrustTier:       a.TrustTier,
		ReviewStatus:    a.ReviewStatus,
		SubmittedByType: a.SubmittedByType,
		CVEIDs:          cves,
		PublishedAt:     a.PublishedAt,
		UpdatedAt:       a.UpdatedAt,
		Affected:        a.Affected,
		References:      a.References,
	}
}

type compactDossier struct {
	Vulnerability    *domain.Vulnerability       `json:"vulnerability"`
	ScoreMatrix      []*domain.SourceScoreEntry  `json:"score_matrix"`
	Advisories       []compactAdvisory           `json:"advisories"`
	AffectedPackages []*domain.AffectedPackage   `json:"affected_packages"`
	References       []*domain.AdvisoryReference `json:"references"`
	Exposures        []*domain.ExposureView      `json:"exposures,omitempty"`
	TriageRecord     *domain.TriageRecord        `json:"triage_record,omitempty"`
	TriageNotes      []*domain.TriageNote        `json:"triage_notes,omitempty"`
}

func compactDossierView(d *domain.CVEDossier) *compactDossier {
	if d == nil {
		return &compactDossier{}
	}
	advs := make([]compactAdvisory, 0, len(d.Advisories))
	for _, a := range d.Advisories {
		advs = append(advs, toCompactAdvisory(a))
	}
	return &compactDossier{
		Vulnerability:    d.Vulnerability,
		ScoreMatrix:      d.ScoreMatrix,
		Advisories:       advs,
		AffectedPackages: d.AffectedPackages,
		References:       d.References,
		Exposures:        d.Exposures,
		TriageRecord:     d.TriageRecord,
		TriageNotes:      d.TriageNotes,
	}
}

// --- Parsing & Team Resolution Helpers ---

func (s *Server) resolveOptionalTeamID(ctx context.Context, p *auth.Principal, rawTeam string, defaultToTokenTeam bool) (*uuid.UUID, error) {
	trimmed := strings.TrimSpace(rawTeam)
	if trimmed == "" {
		if defaultToTokenTeam && p != nil && p.TeamID != nil && *p.TeamID != uuid.Nil {
			tid := *p.TeamID
			return &tid, nil
		}
		return nil, nil
	}

	var resolved uuid.UUID
	if parsed, err := uuid.Parse(trimmed); err == nil && parsed != uuid.Nil {
		resolved = parsed
	} else if s.assets != nil {
		tid, err := s.assets.ResolveTeamID(ctx, trimmed)
		if err != nil {
			return nil, err
		}
		resolved = tid
	} else if s.teams != nil {
		team, err := s.teams.GetByIDOrSlug(ctx, trimmed)
		if err != nil {
			return nil, err
		}
		resolved = team.ID
	} else {
		return nil, fmt.Errorf("%w: invalid team_id %q", domain.ErrInvalidInput, rawTeam)
	}

	if p != nil && p.IsAgent() && !p.IsAdmin() && p.TeamID != nil && *p.TeamID != uuid.Nil && *p.TeamID != resolved {
		return nil, fmt.Errorf("%w: api token is scoped to a different team", domain.ErrForbidden)
	}
	return &resolved, nil
}

func parseSeverities(single string, list []string) ([]domain.Severity, error) {
	raw := collectStrings(single, list)
	if len(raw) == 0 {
		return nil, nil
	}
	out := make([]domain.Severity, 0, len(raw))
	for _, item := range raw {
		sev := domain.Severity(strings.ToUpper(item))
		if !sev.IsValid() {
			return nil, fmt.Errorf("%w: invalid severity %q", domain.ErrInvalidInput, item)
		}
		out = append(out, sev)
	}
	return out, nil
}

func collectStrings(single string, list []string) []string {
	seen := make(map[string]struct{}, len(list)+1)
	out := make([]string, 0, len(list)+1)
	add := func(raw string) {
		v := strings.TrimSpace(raw)
		if v == "" {
			return
		}
		key := strings.ToLower(v)
		if _, dup := seen[key]; dup {
			return
		}
		seen[key] = struct{}{}
		out = append(out, v)
	}
	add(single)
	for _, item := range list {
		add(item)
	}
	return out
}

func parseOptionalTimestamp(raw, fieldName string) (*time.Time, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil
	}
	layouts := []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02",
	}
	for _, layout := range layouts {
		if t, err := time.Parse(layout, trimmed); err == nil {
			utc := t.UTC()
			return &utc, nil
		}
	}
	return nil, fmt.Errorf("%w: invalid %s timestamp %q (expected RFC3339 or YYYY-MM-DD)", domain.ErrInvalidInput, fieldName, raw)
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if trimmed := strings.TrimSpace(v); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

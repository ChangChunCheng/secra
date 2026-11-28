package notify

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/robfig/cron/v3"

	"github.com/ChangChunCheng/secra/internal/domain"
	"github.com/ChangChunCheng/secra/internal/notify/channels"
)

// AlertCandidate represents an evaluable Vulnerability, Pre-CVE Advisory, or Team Exposure
// subject to AlertRule condition matching and deduplication.
type AlertCandidate struct {
	EntityKey       string
	VulnerabilityID *uuid.UUID
	AdvisoryID      *uuid.UUID
	CVEID           string
	ExternalID      string
	Title           string
	Summary         string
	Remediation     string
	Severity        domain.Severity
	CVSSScore       *float64
	IsKEV           bool
	IsPreCVE        bool
	HasFixedVersion bool
	FixedVersion    string
	Regions         []string
	SourceSlugs     []string
	LinkURL         string
	Timestamp       time.Time

	// Team-scoped exposure fields (hydrated per team during rule evaluation).
	TeamID              *uuid.UUID
	TeamMatched         bool
	BestMatchConfidence domain.MatchConfidence
	MatchedAssetNames   []string
}

// ToAlertItem projects an AlertCandidate into a channel-agnostic AlertItem.
func (c AlertCandidate) ToAlertItem() channels.AlertItem {
	region := ""
	if len(c.Regions) > 0 {
		region = strings.Join(c.Regions, ", ")
	}
	source := ""
	if len(c.SourceSlugs) > 0 {
		source = strings.Join(c.SourceSlugs, ", ")
	}
	assets := make([]string, len(c.MatchedAssetNames))
	copy(assets, c.MatchedAssetNames)

	return channels.AlertItem{
		CVEID:           c.CVEID,
		ExternalID:      c.ExternalID,
		Title:           c.Title,
		Severity:        c.Severity,
		CVSSScore:       c.CVSSScore,
		IsKEV:           c.IsKEV,
		IsPreCVE:        c.IsPreCVE,
		Region:          region,
		SourceSlug:      source,
		MatchConfidence: c.BestMatchConfidence,
		AssetNames:      assets,
		Summary:         c.Summary,
		Remediation:     c.Remediation,
		FixedVersion:    c.FixedVersion,
		LinkURL:         c.LinkURL,
		Timestamp:       c.Timestamp,
	}
}

// ParseConditionsMap parses an untyped JSONB conditions map into domain.AlertRuleConditions,
// accepting both canonical "min_match_confidence" and alias "match_confidence".
func ParseConditionsMap(raw map[string]any) domain.AlertRuleConditions {
	var c domain.AlertRuleConditions
	if len(raw) == 0 {
		return c
	}

	if v, ok := raw["match_team_assets"].(bool); ok {
		c.MatchTeamAssets = v
	}
	if v, ok := raw["min_match_confidence"].(string); ok && strings.TrimSpace(v) != "" {
		c.MinMatchConfidence = domain.MatchConfidence(strings.ToLower(strings.TrimSpace(v)))
	} else if v, ok := raw["match_confidence"].(string); ok && strings.TrimSpace(v) != "" {
		c.MinMatchConfidence = domain.MatchConfidence(strings.ToLower(strings.TrimSpace(v)))
	}
	if v, ok := raw["min_severity"].(string); ok && strings.TrimSpace(v) != "" {
		c.MinSeverity = domain.Severity(strings.ToUpper(strings.TrimSpace(v)))
	}
	if v, ok := raw["kev_only"].(bool); ok {
		c.KEVOnly = v
	}
	if v, ok := raw["include_pre_cve"].(bool); ok {
		c.IncludePreCVE = v
	}
	c.Regions = extractStringList(raw["regions"])
	c.SourceSlugs = extractStringList(raw["source_slugs"])
	return c
}

// MatchesRule deterministically evaluates whether candidate satisfies every configured condition
// on rule (Pre-CVE toggle, KEV-only filter, minimum severity rank, region/source allowlists,
// and team asset exposure + match confidence threshold).
func MatchesRule(rule *domain.AlertRule, candidate AlertCandidate) bool {
	if rule == nil || !rule.Enabled {
		return false
	}

	cond := rule.Conditions

	// 1. Pre-CVE Advisory toggle.
	if candidate.IsPreCVE && !cond.IncludePreCVE {
		return false
	}

	// 2. CISA KEV-only filter.
	if cond.KEVOnly && !candidate.IsKEV {
		return false
	}

	// 3. Minimum severity threshold.
	if cond.MinSeverity != "" && cond.MinSeverity.IsValid() {
		if candidate.Severity.Rank() < cond.MinSeverity.Rank() {
			return false
		}
	}

	// 4. Region allowlist (case-insensitive intersection).
	if len(cond.Regions) > 0 && !hasFoldOverlap(cond.Regions, candidate.Regions) {
		return false
	}

	// 5. Source slug allowlist (case-insensitive intersection).
	if len(cond.SourceSlugs) > 0 && !hasFoldOverlap(cond.SourceSlugs, candidate.SourceSlugs) {
		return false
	}

	// 6. Team Asset exposure requirement and minimum Match Confidence.
	if cond.MatchTeamAssets {
		if !candidate.TeamMatched {
			return false
		}
		if candidate.TeamID != nil && *candidate.TeamID != uuid.Nil && rule.TeamID != uuid.Nil && *candidate.TeamID != rule.TeamID {
			return false
		}
		requiredRank := matchConfidenceRank(cond.MinMatchConfidence)
		if requiredRank == 0 {
			// Default when match_team_assets=true and min_match_confidence is unspecified: any match (potential or confirmed).
			requiredRank = 1
		}
		actualRank := matchConfidenceRank(candidate.BestMatchConfidence)
		if actualRank < requiredRank {
			return false
		}
	}

	return true
}

// ComputeDedupKey builds a deterministic SHA-256 deduplication key for an AlertRule and entity.
// Identical significance attributes produce the same key (suppressing duplicate notifications),
// while severity escalation, KEV addition, or fix version availability yields a new key to re-notify.
func ComputeDedupKey(ruleID uuid.UUID, entityKey string, severity domain.Severity, isKEV bool, hasFixedVersion bool) string {
	normEntity := strings.ToLower(strings.TrimSpace(entityKey))
	normSev := strings.ToUpper(strings.TrimSpace(string(severity)))
	if normSev == "" {
		normSev = string(domain.SeverityUnknown)
	}
	raw := fmt.Sprintf("v1|%s|%s|%s|kev=%t|fixed=%t",
		ruleID.String(),
		normEntity,
		normSev,
		isKEV,
		hasFixedVersion,
	)
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

// ComputeDigestDedupKey builds a deterministic deduplication key for a scheduled digest window.
func ComputeDigestDedupKey(ruleID uuid.UUID, windowEnd time.Time, itemKeys []string) string {
	sorted := make([]string, len(itemKeys))
	copy(sorted, itemKeys)
	sort.Strings(sorted)
	bucket := windowEnd.UTC().Truncate(time.Minute).Format(time.RFC3339)
	raw := fmt.Sprintf("digest|v1|%s|%s|%s", ruleID.String(), bucket, strings.Join(sorted, ","))
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

// ValidateDigestSchedule validates a standard 5-field cron expression (or @descriptor)
// and IANA timezone name for scheduled digest delivery.
func ValidateDigestSchedule(cronExpr, timezone string) error {
	expr := strings.TrimSpace(cronExpr)
	if expr == "" {
		return fmt.Errorf("%w: digest_cron is required when delivery_mode is digest", domain.ErrInvalidInput)
	}
	tz := strings.TrimSpace(timezone)
	if tz == "" {
		tz = "UTC"
	}
	if _, err := time.LoadLocation(tz); err != nil {
		return fmt.Errorf("%w: invalid timezone %q: %v", domain.ErrInvalidInput, tz, err)
	}

	spec := fmt.Sprintf("CRON_TZ=%s %s", tz, expr)
	parser := cron.NewParser(cron.Minute | cron.Hour | cron.Dom | cron.Month | cron.Dow | cron.Descriptor)
	if _, err := parser.Parse(spec); err != nil {
		return fmt.Errorf("%w: invalid digest_cron %q: %v", domain.ErrInvalidInput, expr, err)
	}
	return nil
}

func matchConfidenceRank(c domain.MatchConfidence) int {
	switch c {
	case domain.MatchConfidenceConfirmedAffected:
		return 2
	case domain.MatchConfidencePotential:
		return 1
	default:
		return 0
	}
}

func hasFoldOverlap(allowed, actual []string) bool {
	if len(allowed) == 0 {
		return true
	}
	if len(actual) == 0 {
		return false
	}
	set := make(map[string]struct{}, len(allowed))
	for _, a := range allowed {
		if t := strings.ToLower(strings.TrimSpace(a)); t != "" {
			set[t] = struct{}{}
		}
	}
	if len(set) == 0 {
		return true
	}
	for _, v := range actual {
		if _, ok := set[strings.ToLower(strings.TrimSpace(v))]; ok {
			return true
		}
	}
	return false
}

func extractStringList(raw any) []string {
	switch v := raw.(type) {
	case []string:
		out := make([]string, 0, len(v))
		for _, s := range v {
			if t := strings.TrimSpace(s); t != "" {
				out = append(out, t)
			}
		}
		return out
	case []any:
		out := make([]string, 0, len(v))
		for _, item := range v {
			if s, ok := item.(string); ok {
				if t := strings.TrimSpace(s); t != "" {
					out = append(out, t)
				}
			}
		}
		return out
	default:
		return nil
	}
}

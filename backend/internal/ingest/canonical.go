package ingest

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/ChangChunCheng/secra/internal/domain"
)

const (
	sourceSlugCISAKEV      = "cisa-kev"
	sourceSlugNVD          = "nvd"
	defaultSourcePriority  = 30
	secraRawPayloadMetaKey = "_secra"
)

// ExtractStoredCVEIDs reads preserved CVE IDs from an Advisory's RawPayload metadata.
// Used for pending_review or rejected Advisories before they are linked to Vulnerabilities.
func ExtractStoredCVEIDs(raw json.RawMessage) []string {
	meta := extractAdvisoryMetadataFromRaw(raw, "")
	if meta == nil || len(meta.CVEIDs) == 0 {
		return []string{}
	}
	return NormalizeCVEIDs(meta.CVEIDs, false)
}

// SelectCanonicalScoreAdvisory deterministically picks the winning published Advisory
// that provides the Canonical Score according to Source priority rank (lowest rank wins:
// Vendor/CNA=10 -> NVD=20 -> Regional CERT=30 -> Manual/Agent=40), tie-breaking by
// latest UpdatedAt, then latest PublishedAt, then Advisory ID.
func SelectCanonicalScoreAdvisory(advisories []*domain.Advisory) *domain.Advisory {
	var winner *domain.Advisory
	for _, adv := range advisories {
		if adv == nil || adv.ReviewStatus != domain.ReviewStatusPublished {
			continue
		}
		if !hasCanonicalScoreCandidate(adv) {
			continue
		}
		if winner == nil || isBetterScoreCandidate(adv, winner) {
			winner = adv
		}
	}
	return winner
}

// ComputeCanonicalState computes updated canonical fields for vuln from all linked Advisories.
// Non-published Advisories (pending_review / rejected) are strictly ignored.
func ComputeCanonicalState(vuln *domain.Vulnerability, linked []*domain.Advisory) RecomputeResult {
	prevSeverity := vuln.CanonicalSeverity
	prevIsKEV := vuln.IsKEV
	prevScore := copyFloatPtr(vuln.CanonicalCVSSScore)
	prevVector := vuln.CanonicalCVSSVector
	prevSourceID := copyUUIDPtr(vuln.CanonicalScoreSourceID)
	prevTitle := vuln.Title
	prevSummary := vuln.Summary
	prevCWEs := append([]string(nil), vuln.CWEs...)

	published := make([]*domain.Advisory, 0, len(linked))
	for _, adv := range linked {
		if adv != nil && adv.ReviewStatus == domain.ReviewStatusPublished {
			published = append(published, adv)
		}
	}

	// Reset canonical score & exploitation signal fields before deterministic recomputation.
	vuln.CanonicalSeverity = domain.SeverityUnknown
	vuln.CanonicalCVSSScore = nil
	vuln.CanonicalCVSSVector = ""
	vuln.CanonicalScoreSourceID = nil
	vuln.CanonicalScoreSourceSlug = ""
	vuln.IsKEV = false
	vuln.KEVAddedDate = nil
	vuln.KEVDueDate = nil
	vuln.KEVRansomwareUse = false
	vuln.KEVRequiredAction = ""
	vuln.KEVNotes = ""

	if len(published) == 0 {
		vuln.CWEs = []string{}
		changed := prevSeverity != vuln.CanonicalSeverity ||
			prevIsKEV != vuln.IsKEV ||
			!floatPtrEqual(prevScore, vuln.CanonicalCVSSScore) ||
			!uuidPtrEqual(prevSourceID, vuln.CanonicalScoreSourceID)
		return RecomputeResult{
			Vulnerability:   vuln,
			SeverityChanged: prevSeverity != vuln.CanonicalSeverity,
			KEVAdded:        false,
			Changed:         changed,
		}
	}

	// 1. Canonical Score selection (Vendor/CNA -> NVD -> Regional CERT -> Manual/Agent).
	if winner := SelectCanonicalScoreAdvisory(published); winner != nil {
		sev := winner.Severity
		if !sev.IsValid() || sev == domain.SeverityUnknown {
			if winner.CVSSScore != nil {
				sev = SeverityFromCVSS(*winner.CVSSScore)
			} else {
				sev = domain.SeverityUnknown
			}
		}
		vuln.CanonicalSeverity = sev
		vuln.CanonicalCVSSScore = copyFloatPtr(winner.CVSSScore)
		vuln.CanonicalCVSSVector = strings.TrimSpace(winner.CVSSVector)
		sid := winner.SourceID
		vuln.CanonicalScoreSourceID = &sid
		vuln.CanonicalScoreSourceSlug = winner.SourceSlug
	}

	// 2. Exploitation Signal override (CISA KEV + EPSS) regardless of CVSS or priority rank.
	var kevWinner *domain.Advisory
	var kevWinnerMeta *KEVMetadata
	var epssWinner *domain.Advisory
	var epssScore, epssPercentile *float64

	// 3. Title/Summary selection (prefer NVD, then highest-priority non-empty).
	var titleWinner, summaryWinner *domain.Advisory

	// 4. Timestamps (earliest PublishedAt, latest ModifiedAt) & CWE union.
	var earliestPub, latestMod *time.Time
	cweSet := make(map[string]struct{})

	for _, adv := range published {
		meta := extractAdvisoryMetadata(adv)

		// KEV check
		if adv.SourceSlug == sourceSlugCISAKEV || (meta != nil && meta.KEV != nil) {
			vuln.IsKEV = true
			var km *KEVMetadata
			if meta != nil && meta.KEV != nil {
				km = meta.KEV
			} else {
				km = &KEVMetadata{DateAdded: copyTimePtr(adv.PublishedAt)}
			}
			if km.RansomwareUse {
				vuln.KEVRansomwareUse = true
			}
			if kevWinner == nil || isBetterKEVCandidate(adv, kevWinner) {
				kevWinner = adv
				kevWinnerMeta = km
			}
		}

		// EPSS check
		if meta != nil && meta.EPSSScore != nil {
			if epssWinner == nil || adv.UpdatedAt.After(epssWinner.UpdatedAt) {
				epssWinner = adv
				epssScore = copyFloatPtr(meta.EPSSScore)
				epssPercentile = copyFloatPtr(meta.EPSSPercentile)
			}
		}

		// Title & summary preference: NVD first, otherwise lowest priority_rank.
		if strings.TrimSpace(adv.Title) != "" {
			if titleWinner == nil || isBetterDescriptionCandidate(adv, titleWinner) {
				titleWinner = adv
			}
		}
		if strings.TrimSpace(adv.Summary) != "" {
			if summaryWinner == nil || isBetterDescriptionCandidate(adv, summaryWinner) {
				summaryWinner = adv
			}
		}

		// Earliest published_at
		if adv.PublishedAt != nil && !adv.PublishedAt.IsZero() {
			t := adv.PublishedAt.UTC()
			if earliestPub == nil || t.Before(*earliestPub) {
				earliestPub = &t
			}
			if latestMod == nil || t.After(*latestMod) {
				latestMod = &t
			}
		}

		// Latest modified_at
		if !adv.UpdatedAt.IsZero() {
			t := adv.UpdatedAt.UTC()
			if latestMod == nil || t.After(*latestMod) {
				latestMod = &t
			}
		}

		// Merge CWEs from metadata and tags
		if meta != nil {
			for _, cwe := range meta.CWEs {
				cweSet[cwe] = struct{}{}
			}
		}
		for _, cwe := range NormalizeCWEIDs(adv.Tags...) {
			cweSet[cwe] = struct{}{}
		}
	}

	if kevWinnerMeta != nil {
		vuln.KEVAddedDate = copyTimePtr(kevWinnerMeta.DateAdded)
		vuln.KEVDueDate = copyTimePtr(kevWinnerMeta.DueDate)
		if kevWinnerMeta.RansomwareUse {
			vuln.KEVRansomwareUse = true
		}
		vuln.KEVRequiredAction = strings.TrimSpace(kevWinnerMeta.RequiredAction)
		vuln.KEVNotes = strings.TrimSpace(kevWinnerMeta.Notes)
	}

	if epssScore != nil {
		vuln.EPSSScore = epssScore
		vuln.EPSSPercentile = epssPercentile
	}

	if titleWinner != nil {
		vuln.Title = strings.TrimSpace(titleWinner.Title)
	}
	if summaryWinner != nil {
		vuln.Summary = strings.TrimSpace(summaryWinner.Summary)
	}
	if earliestPub != nil {
		vuln.PublishedAt = earliestPub
	}
	if latestMod != nil {
		vuln.ModifiedAt = latestMod
	}
	vuln.CWEs = sortedKeys(cweSet)

	changed := prevSeverity != vuln.CanonicalSeverity ||
		prevIsKEV != vuln.IsKEV ||
		!floatPtrEqual(prevScore, vuln.CanonicalCVSSScore) ||
		prevVector != vuln.CanonicalCVSSVector ||
		!uuidPtrEqual(prevSourceID, vuln.CanonicalScoreSourceID) ||
		prevTitle != vuln.Title ||
		prevSummary != vuln.Summary ||
		!stringSlicesEqual(prevCWEs, vuln.CWEs)

	return RecomputeResult{
		Vulnerability:   vuln,
		SeverityChanged: prevSeverity != vuln.CanonicalSeverity,
		KEVAdded:        !prevIsKEV && vuln.IsKEV,
		Changed:         changed,
	}
}

// RecomputeVulnerability loads the Vulnerability and all linked Advisories,
// recomputes the Canonical Score and Exploitation Signals deterministically,
// and persists the updated Vulnerability.
func (p *Pipeline) RecomputeVulnerability(ctx context.Context, vulnID uuid.UUID) (*RecomputeResult, error) {
	vuln, err := p.vulnerabilities.GetByID(ctx, vulnID)
	if err != nil {
		return nil, fmt.Errorf("load vulnerability %s for canonical recompute: %w", vulnID, err)
	}

	linked, err := p.advisories.ListByVulnerabilityID(ctx, vulnID)
	if err != nil {
		return nil, fmt.Errorf("list advisories for vulnerability %s: %w", vulnID, err)
	}

	res := ComputeCanonicalState(vuln, linked)
	if err := p.vulnerabilities.Update(ctx, res.Vulnerability); err != nil {
		return nil, fmt.Errorf("persist recomputed vulnerability %s: %w", vulnID, err)
	}
	return &res, nil
}

func hasCanonicalScoreCandidate(adv *domain.Advisory) bool {
	if adv.CVSSScore != nil {
		return true
	}
	return adv.Severity != "" && adv.Severity != domain.SeverityUnknown && adv.Severity.IsValid()
}

func effectivePriority(adv *domain.Advisory) int {
	if adv.SourcePriority <= 0 {
		return defaultSourcePriority
	}
	return adv.SourcePriority
}

func isBetterScoreCandidate(candidate, current *domain.Advisory) bool {
	cp := effectivePriority(candidate)
	curP := effectivePriority(current)
	if cp != curP {
		return cp < curP
	}
	if !candidate.UpdatedAt.Equal(current.UpdatedAt) {
		return candidate.UpdatedAt.After(current.UpdatedAt)
	}
	if cmp := compareTimePtr(candidate.PublishedAt, current.PublishedAt); cmp != 0 {
		return cmp > 0
	}
	return candidate.ID.String() < current.ID.String()
}

func isBetterDescriptionCandidate(candidate, current *domain.Advisory) bool {
	candNVD := candidate.SourceSlug == sourceSlugNVD
	currNVD := current.SourceSlug == sourceSlugNVD
	if candNVD != currNVD {
		return candNVD
	}
	cp := effectivePriority(candidate)
	curP := effectivePriority(current)
	if cp != curP {
		return cp < curP
	}
	if !candidate.UpdatedAt.Equal(current.UpdatedAt) {
		return candidate.UpdatedAt.After(current.UpdatedAt)
	}
	if cmp := compareTimePtr(candidate.PublishedAt, current.PublishedAt); cmp != 0 {
		return cmp > 0
	}
	return candidate.ID.String() < current.ID.String()
}

func isBetterKEVCandidate(candidate, current *domain.Advisory) bool {
	candCISA := candidate.SourceSlug == sourceSlugCISAKEV
	currCISA := current.SourceSlug == sourceSlugCISAKEV
	if candCISA != currCISA {
		return candCISA
	}
	if !candidate.UpdatedAt.Equal(current.UpdatedAt) {
		return candidate.UpdatedAt.After(current.UpdatedAt)
	}
	return candidate.ID.String() < current.ID.String()
}

func compareTimePtr(a, b *time.Time) int {
	switch {
	case a == nil && b == nil:
		return 0
	case a != nil && b == nil:
		return 1
	case a == nil && b != nil:
		return -1
	case a.After(*b):
		return 1
	case a.Before(*b):
		return -1
	default:
		return 0
	}
}

func extractAdvisoryMetadata(adv *domain.Advisory) *advisoryMeta {
	if adv == nil {
		return nil
	}
	return extractAdvisoryMetadataFromRaw(adv.RawPayload, adv.SourceSlug)
}

func extractAdvisoryMetadataFromRaw(raw json.RawMessage, sourceSlug string) *advisoryMeta {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "{}" || trimmed == "null" {
		return nil
	}

	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil {
		return nil
	}

	meta := &advisoryMeta{}

	// 1. Structured _secra metadata envelope written by Pipeline.
	if secraRaw, ok := obj[secraRawPayloadMetaKey]; ok {
		var embedded advisoryMeta
		if err := json.Unmarshal(secraRaw, &embedded); err == nil {
			*meta = embedded
		}
	}

	// 2. Fallback: raw CISA KEV fields if caller provided raw KEV JSON directly.
	if meta.KEV == nil && (sourceSlug == sourceSlugCISAKEV || obj["dateAdded"] != nil || obj["dueDate"] != nil) {
		var rawKEV struct {
			DateAdded                  string `json:"dateAdded"`
			DueDate                    string `json:"dueDate"`
			KnownRansomwareCampaignUse string `json:"knownRansomwareCampaignUse"`
			RequiredAction             string `json:"requiredAction"`
			Notes                      string `json:"notes"`
		}
		if err := json.Unmarshal(raw, &rawKEV); err == nil {
			if rawKEV.DateAdded != "" || rawKEV.DueDate != "" || rawKEV.RequiredAction != "" || rawKEV.Notes != "" || rawKEV.KnownRansomwareCampaignUse != "" {
				meta.KEV = &KEVMetadata{
					DateAdded:      parseFlexibleDate(rawKEV.DateAdded),
					DueDate:        parseFlexibleDate(rawKEV.DueDate),
					RansomwareUse:  strings.EqualFold(strings.TrimSpace(rawKEV.KnownRansomwareCampaignUse), "Known"),
					RequiredAction: strings.TrimSpace(rawKEV.RequiredAction),
					Notes:          strings.TrimSpace(rawKEV.Notes),
				}
			}
		}
	}

	// 3. Fallback: top-level cwes array in raw_payload.
	if len(meta.CWEs) == 0 && obj["cwes"] != nil {
		var rawCWEs []string
		if err := json.Unmarshal(obj["cwes"], &rawCWEs); err == nil && len(rawCWEs) > 0 {
			meta.CWEs = NormalizeCWEIDs(rawCWEs...)
		}
	} else if len(meta.CWEs) > 0 {
		meta.CWEs = NormalizeCWEIDs(meta.CWEs...)
	}

	if meta.isEmpty() {
		return nil
	}
	return meta
}

func enrichRawPayload(raw json.RawMessage, meta *advisoryMeta) json.RawMessage {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		trimmed = "{}"
	}
	if meta == nil || meta.isEmpty() {
		return json.RawMessage(trimmed)
	}

	var obj map[string]any
	if err := json.Unmarshal([]byte(trimmed), &obj); err == nil && obj != nil {
		obj[secraRawPayloadMetaKey] = meta
		if b, err := json.Marshal(obj); err == nil {
			return json.RawMessage(b)
		}
	}

	// Non-object raw payload (e.g., JSON array): wrap safely.
	wrapper := map[string]any{
		"_raw":                 json.RawMessage(trimmed),
		secraRawPayloadMetaKey: meta,
	}
	if b, err := json.Marshal(wrapper); err == nil {
		return json.RawMessage(b)
	}
	return json.RawMessage(trimmed)
}

func parseFlexibleDate(s string) *time.Time {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	for _, layout := range []string{time.RFC3339, "2006-01-02"} {
		if t, err := time.Parse(layout, s); err == nil {
			u := t.UTC()
			return &u
		}
	}
	return nil
}

func copyFloatPtr(v *float64) *float64 {
	if v == nil {
		return nil
	}
	c := *v
	return &c
}

func copyTimePtr(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	c := t.UTC()
	return &c
}

func copyUUIDPtr(id *uuid.UUID) *uuid.UUID {
	if id == nil {
		return nil
	}
	c := *id
	return &c
}

func floatPtrEqual(a, b *float64) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	return *a == *b
}

func uuidPtrEqual(a, b *uuid.UUID) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	return *a == *b
}

func stringSlicesEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	sa := append([]string(nil), a...)
	sb := append([]string(nil), b...)
	sort.Strings(sa)
	sort.Strings(sb)
	for i := range sa {
		if sa[i] != sb[i] {
			return false
		}
	}
	return true
}

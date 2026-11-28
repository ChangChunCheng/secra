package storage

import (
	"context"
	"fmt"

	"github.com/uptrace/bun"

	"github.com/ChangChunCheng/secra/internal/domain"
)

// DefaultSources returns the 11 built-in SECRA v2 Sources with canonical Canonical Score priority ranks:
// Vendor/CNA = 10, NVD = 20, Regional CERT / KEV = 30, Manual/Agent = 40.
func DefaultSources() []domain.Source {
	return []domain.Source{
		{
			Slug:         "cisco",
			Name:         "Cisco PSIRT",
			Category:     "vendor",
			Region:       "GLOBAL",
			Protocol:     "csaf_2_0",
			TrustTier:    domain.TrustTierOfficial,
			PriorityRank: 10,
			ScheduleCron: "0 */15 * * * *",
			Config:       map[string]any{},
			Enabled:      true,
			BuiltIn:      true,
			CursorState:  map[string]any{},
		},
		{
			Slug:         "fortinet",
			Name:         "Fortinet PSIRT",
			Category:     "vendor",
			Region:       "GLOBAL",
			Protocol:     "rss",
			TrustTier:    domain.TrustTierOfficial,
			PriorityRank: 10,
			ScheduleCron: "0 */30 * * * *",
			Config:       map[string]any{},
			Enabled:      true,
			BuiltIn:      true,
			CursorState:  map[string]any{},
		},
		{
			Slug:         "f5",
			Name:         "F5 Security Advisories",
			Category:     "vendor",
			Region:       "GLOBAL",
			Protocol:     "rss",
			TrustTier:    domain.TrustTierOfficial,
			PriorityRank: 10,
			ScheduleCron: "0 */30 * * * *",
			Config:       map[string]any{},
			Enabled:      true,
			BuiltIn:      true,
			CursorState:  map[string]any{},
		},
		{
			Slug:         "nvd",
			Name:         "NIST NVD v2",
			Category:     "nvd",
			Region:       "US",
			Protocol:     "nvd_api_v2",
			TrustTier:    domain.TrustTierOfficial,
			PriorityRank: 20,
			ScheduleCron: "0 */15 * * * *",
			Config:       map[string]any{},
			Enabled:      true,
			BuiltIn:      true,
			CursorState:  map[string]any{},
		},
		{
			Slug:         "cisa-kev",
			Name:         "CISA KEV Catalog",
			Category:     "kev",
			Region:       "US",
			Protocol:     "cisa_kev",
			TrustTier:    domain.TrustTierOfficial,
			PriorityRank: 30,
			ScheduleCron: "0 */30 * * * *",
			Config:       map[string]any{},
			Enabled:      true,
			BuiltIn:      true,
			CursorState:  map[string]any{},
		},
		{
			Slug:         "cisa-advisories",
			Name:         "CISA Cybersecurity Advisories",
			Category:     "cert",
			Region:       "US",
			Protocol:     "csaf_2_0",
			TrustTier:    domain.TrustTierOfficial,
			PriorityRank: 30,
			ScheduleCron: "0 */30 * * * *",
			Config:       map[string]any{},
			Enabled:      true,
			BuiltIn:      true,
			CursorState:  map[string]any{},
		},
		{
			Slug:         "enisa-euvd",
			Name:         "ENISA EUVD",
			Category:     "cert",
			Region:       "EU",
			Protocol:     "euvd_api",
			TrustTier:    domain.TrustTierOfficial,
			PriorityRank: 30,
			ScheduleCron: "0 */30 * * * *",
			Config:       map[string]any{},
			Enabled:      true,
			BuiltIn:      true,
			CursorState:  map[string]any{},
		},
		{
			Slug:         "jvn",
			Name:         "JVN / JVNDB",
			Category:     "cert",
			Region:       "JP",
			Protocol:     "jvn_api",
			TrustTier:    domain.TrustTierOfficial,
			PriorityRank: 30,
			ScheduleCron: "0 */30 * * * *",
			Config:       map[string]any{},
			Enabled:      true,
			BuiltIn:      true,
			CursorState:  map[string]any{},
		},
		{
			Slug:         "twcert",
			Name:         "TWCERT/CC",
			Category:     "cert",
			Region:       "TW",
			Protocol:     "rss",
			TrustTier:    domain.TrustTierOfficial,
			PriorityRank: 30,
			ScheduleCron: "0 */30 * * * *",
			Config:       map[string]any{},
			Enabled:      true,
			BuiltIn:      true,
			CursorState:  map[string]any{},
		},
		{
			Slug:         "manual",
			Name:         "Manual User Submissions",
			Category:     "manual",
			Region:       "GLOBAL",
			Protocol:     "manual",
			TrustTier:    domain.TrustTierTrusted,
			PriorityRank: 40,
			ScheduleCron: "",
			Config:       map[string]any{},
			Enabled:      true,
			BuiltIn:      true,
			CursorState:  map[string]any{},
		},
		{
			Slug:         "agent",
			Name:         "Agent Submissions",
			Category:     "agent",
			Region:       "GLOBAL",
			Protocol:     "agent",
			TrustTier:    domain.TrustTierReviewRequired,
			PriorityRank: 40,
			ScheduleCron: "",
			Config:       map[string]any{},
			Enabled:      true,
			BuiltIn:      true,
			CursorState:  map[string]any{},
		},
	}
}

// SeedDefaultSources idempotently inserts the 11 built-in Sources (ON CONFLICT (slug) DO NOTHING).
func SeedDefaultSources(ctx context.Context, db *bun.DB) error {
	sources := DefaultSources()
	_, err := db.NewInsert().
		Model(&sources).
		On("CONFLICT (slug) DO NOTHING").
		Exec(ctx)
	if err != nil {
		return fmt.Errorf("seed default sources: %w", err)
	}
	return nil
}

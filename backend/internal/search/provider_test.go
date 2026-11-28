package search_test

import (
	"context"
	"errors"
	"math"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ChangChunCheng/secra/internal/domain"
	"github.com/ChangChunCheng/secra/internal/search"
)

func TestClassifyQuery(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		wantKind search.QueryKind
		wantCJK  bool
		wantLike string
	}{
		{
			name:     "empty whitespace",
			input:    "   \t\n ",
			wantKind: search.QueryKindEmpty,
			wantCJK:  false,
		},
		{
			name:     "exact CVE ID uppercase",
			input:    "CVE-2026-12345",
			wantKind: search.QueryKindCVEID,
			wantCJK:  false,
			wantLike: "%CVE-2026-12345%",
		},
		{
			name:     "exact CVE ID lowercase with spaces",
			input:    "  cve-2024-3094  ",
			wantKind: search.QueryKindCVEID,
			wantCJK:  false,
			wantLike: "%cve-2024-3094%",
		},
		{
			name:     "CVE year prefix",
			input:    "CVE-2026-",
			wantKind: search.QueryKindCVEPrefix,
			wantCJK:  false,
			wantLike: "%CVE-2026-%",
		},
		{
			name:     "short Traditional Chinese 2 chars",
			input:    "漏洞",
			wantKind: search.QueryKindShortCJK,
			wantCJK:  true,
			wantLike: "%漏洞%",
		},
		{
			name:     "short Japanese 2 chars",
			input:    "権限",
			wantKind: search.QueryKindShortCJK,
			wantCJK:  true,
			wantLike: "%権限%",
		},
		{
			name:     "full Traditional Chinese phrase",
			input:    "微軟遠端程式碼執行漏洞",
			wantKind: search.QueryKindCJK,
			wantCJK:  true,
			wantLike: "%微軟遠端程式碼執行漏洞%",
		},
		{
			name:     "Japanese Katakana phrase",
			input:    "バッファオーバーフロー",
			wantKind: search.QueryKindCJK,
			wantCJK:  true,
			wantLike: "%バッファオーバーフロー%",
		},
		{
			name:     "mixed Latin and CJK terms",
			input:    "Cisco  遠端程式碼執行",
			wantKind: search.QueryKindCJK,
			wantCJK:  true,
			wantLike: "%Cisco 遠端程式碼執行%",
		},
		{
			name:     "English phrase with LIKE metacharacters",
			input:    "ios_xe 100%",
			wantKind: search.QueryKindGeneral,
			wantCJK:  false,
			wantLike: `%ios\_xe 100\%%`,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := search.ClassifyQuery(tc.input)
			assert.Equal(t, tc.wantKind, got.Kind)
			assert.Equal(t, tc.wantCJK, got.HasCJK)
			if tc.wantLike != "" {
				assert.Equal(t, tc.wantLike, got.LikePattern)
			}
		})
	}
}

func TestReciprocalRankFuse(t *testing.T) {
	idA := uuid.MustParse("00000000-0000-0000-0000-000000000001")
	idB := uuid.MustParse("00000000-0000-0000-0000-000000000002")
	idC := uuid.MustParse("00000000-0000-0000-0000-000000000003")
	idD := uuid.MustParse("00000000-0000-0000-0000-000000000004")

	t.Run("empty inputs", func(t *testing.T) {
		assert.Empty(t, search.ReciprocalRankFuse(nil, nil, 60))
	})

	t.Run("overlapping candidate boosted to top with exact RRF(k=60) math", func(t *testing.T) {
		fts := []search.RankedCandidate{
			{ID: idA, Rank: 1},
			{ID: idB, Rank: 2},
			{ID: idC, Rank: 3},
		}
		vec := []search.RankedCandidate{
			{ID: idB, Rank: 1},
			{ID: idD, Rank: 2},
			{ID: idA, Rank: 3},
		}

		fused := search.ReciprocalRankFuse(fts, vec, 60)
		require.Len(t, fused, 4)

		// B: 1/62 + 1/61, A: 1/61 + 1/63 -> B > A > D (1/62) > C (1/63)
		assert.Equal(t, idB, fused[0].ID)
		assert.Equal(t, 2, fused[0].FTSRank)
		assert.Equal(t, 1, fused[0].VectorRank)
		assert.InDelta(t, 1.0/62.0+1.0/61.0, fused[0].RRFScore, 1e-12)

		assert.Equal(t, idA, fused[1].ID)
		assert.Equal(t, 1, fused[1].FTSRank)
		assert.Equal(t, 3, fused[1].VectorRank)
		assert.InDelta(t, 1.0/61.0+1.0/63.0, fused[1].RRFScore, 1e-12)

		assert.Equal(t, idD, fused[2].ID)
		assert.Equal(t, 0, fused[2].FTSRank)
		assert.Equal(t, 2, fused[2].VectorRank)

		assert.Equal(t, idC, fused[3].ID)
		assert.Equal(t, 3, fused[3].FTSRank)
		assert.Equal(t, 0, fused[3].VectorRank)
	})

	t.Run("derives rank from position, deduplicates within list, and breaks ties deterministically", func(t *testing.T) {
		// Both idA (fts rank 1) and idB (vec rank 1) get exact same RRFScore = 1/61.
		// Tie-breaker prefers FTS presence over vector-only.
		fts := []search.RankedCandidate{
			{ID: idA},           // derived rank 1
			{ID: idA, Rank: 10}, // duplicate with worse rank -> ignored
			{ID: uuid.Nil},      // nil UUID -> ignored
		}
		vec := []search.RankedCandidate{
			{ID: idB}, // derived rank 1
		}

		fused := search.ReciprocalRankFuse(fts, vec, 0) // defaults k=60
		require.Len(t, fused, 2)
		assert.Equal(t, idA, fused[0].ID)
		assert.Equal(t, idB, fused[1].ID)
		assert.True(t, math.Abs(fused[0].RRFScore-fused[1].RRFScore) < 1e-12)
	})
}

type mockLexicalProvider struct {
	vulns       []*domain.Vulnerability
	vulnTotal   int64
	advs        []*domain.Advisory
	advTotal    int64
	byVulnID    map[uuid.UUID]*domain.Vulnerability
	byAdvID     map[uuid.UUID]*domain.Advisory
	vulnCalls   int
	advCalls    int
	lastFilter  domain.VulnerabilityFilter
	batchCalled bool
}

func (m *mockLexicalProvider) Name() string { return "mock-postgres" }

func (m *mockLexicalProvider) SearchVulnerabilities(_ context.Context, filter domain.VulnerabilityFilter) ([]*domain.Vulnerability, int64, error) {
	m.vulnCalls++
	m.lastFilter = filter
	return m.vulns, m.vulnTotal, nil
}

func (m *mockLexicalProvider) SearchAdvisories(_ context.Context, _ domain.AdvisoryFilter) ([]*domain.Advisory, int64, error) {
	m.advCalls++
	return m.advs, m.advTotal, nil
}

func (m *mockLexicalProvider) GetVulnerabilitiesByIDs(_ context.Context, ids []uuid.UUID, _ *uuid.UUID) (map[uuid.UUID]*domain.Vulnerability, error) {
	m.batchCalled = true
	out := make(map[uuid.UUID]*domain.Vulnerability)
	for _, id := range ids {
		if v, ok := m.byVulnID[id]; ok {
			out[id] = v
		}
	}
	return out, nil
}

func (m *mockLexicalProvider) GetAdvisoriesByIDs(_ context.Context, ids []uuid.UUID) (map[uuid.UUID]*domain.Advisory, error) {
	m.batchCalled = true
	out := make(map[uuid.UUID]*domain.Advisory)
	for _, id := range ids {
		if a, ok := m.byAdvID[id]; ok {
			out[id] = a
		}
	}
	return out, nil
}

type mockVectorHook struct {
	vulnHits []search.RankedCandidate
	advHits  []search.RankedCandidate
	err      error
	called   bool
}

func (m *mockVectorHook) SearchVulnerabilityVectors(_ context.Context, _ string, _ domain.VulnerabilityFilter, _ int) ([]search.RankedCandidate, error) {
	m.called = true
	if m.err != nil {
		return nil, m.err
	}
	return m.vulnHits, nil
}

func (m *mockVectorHook) SearchAdvisoryVectors(_ context.Context, _ string, _ domain.AdvisoryFilter, _ int) ([]search.RankedCandidate, error) {
	m.called = true
	if m.err != nil {
		return nil, m.err
	}
	return m.advHits, nil
}

func TestHybridSearchProvider(t *testing.T) {
	ctx := context.Background()
	v1 := &domain.Vulnerability{ID: uuid.New(), CVEID: "CVE-2026-0001", Title: "Lexical Top"}
	v2 := &domain.Vulnerability{ID: uuid.New(), CVEID: "CVE-2026-0002", Title: "Both Lexical and Vector"}
	v3 := &domain.Vulnerability{ID: uuid.New(), CVEID: "CVE-2026-0003", Title: "Vector-Only Semantic Hit"}

	a1 := &domain.Advisory{ID: uuid.New(), ExternalID: "ADV-1", Title: "Lexical Advisory"}
	a2 := &domain.Advisory{ID: uuid.New(), ExternalID: "ADV-2", Title: "Semantic Advisory"}

	t.Run("Phase 1 passthrough when VectorHook is nil", func(t *testing.T) {
		lex := &mockLexicalProvider{
			vulns:     []*domain.Vulnerability{v1, v2},
			vulnTotal: 2,
			advs:      []*domain.Advisory{a1},
			advTotal:  1,
		}
		hybrid := search.NewHybridSearchProvider(lex, nil, search.HybridSearchConfig{})
		assert.Equal(t, "mock-postgres", hybrid.Name())

		items, page, err := search.SearchVulnerabilitiesPage(ctx, hybrid, domain.VulnerabilityFilter{Query: "rce"})
		require.NoError(t, err)
		assert.Equal(t, int64(2), page.TotalCount)
		require.Len(t, items, 2)
		assert.Equal(t, v1.ID, items[0].ID)

		advs, advPage, err := search.SearchAdvisoriesPage(ctx, hybrid, domain.AdvisoryFilter{Query: "rce"})
		require.NoError(t, err)
		assert.Equal(t, int64(1), advPage.TotalCount)
		require.Len(t, advs, 1)
	})

	t.Run("Phase 2 RRF fusion re-ranks overlap and hydrates vector-only hits", func(t *testing.T) {
		lex := &mockLexicalProvider{
			vulns:     []*domain.Vulnerability{v1, v2},
			vulnTotal: 2,
			advs:      []*domain.Advisory{a1},
			advTotal:  1,
			byVulnID:  map[uuid.UUID]*domain.Vulnerability{v3.ID: v3},
			byAdvID:   map[uuid.UUID]*domain.Advisory{a2.ID: a2},
		}
		vec := &mockVectorHook{
			vulnHits: []search.RankedCandidate{
				{ID: v2.ID, Rank: 1, Score: 0.94},
				{ID: v3.ID, Rank: 2, Score: 0.89},
			},
			advHits: []search.RankedCandidate{
				{ID: a2.ID, Rank: 1, Score: 0.92},
				{ID: a1.ID, Rank: 2, Score: 0.85},
			},
		}

		hybrid := search.NewHybridSearchProvider(lex, vec, search.HybridSearchConfig{RRFK: 60})
		assert.Equal(t, "hybrid(mock-postgres+pgvector)", hybrid.Name())

		items, total, err := hybrid.SearchVulnerabilities(ctx, domain.VulnerabilityFilter{
			Query: "remote code execution",
			Page:  domain.PageRequest{Page: 1, PageSize: 10},
		})
		require.NoError(t, err)
		assert.True(t, vec.called)
		assert.True(t, lex.batchCalled)
		assert.Equal(t, int64(3), total)
		require.Len(t, items, 3)
		// v2 appears in both (fts #2 + vec #1) so it wins RRF; v1 (fts #1) > v3 (vec #2).
		assert.Equal(t, v2.ID, items[0].ID)
		assert.Equal(t, v1.ID, items[1].ID)
		assert.Equal(t, v3.ID, items[2].ID)

		// Advisory fusion: a1 (fts #1 + vec #2) beats a2 (vec #1 only)
		advs, advTotal, err := hybrid.SearchAdvisories(ctx, domain.AdvisoryFilter{
			Query: "remote code execution",
			Page:  domain.PageRequest{Page: 1, PageSize: 10},
		})
		require.NoError(t, err)
		assert.Equal(t, int64(2), advTotal)
		require.Len(t, advs, 2)
		assert.Equal(t, a1.ID, advs[0].ID)
		assert.Equal(t, a2.ID, advs[1].ID)
	})

	t.Run("empty query skips vector hook even when configured", func(t *testing.T) {
		lex := &mockLexicalProvider{vulns: []*domain.Vulnerability{v1}, vulnTotal: 1}
		vec := &mockVectorHook{vulnHits: []search.RankedCandidate{{ID: v2.ID, Rank: 1}}}
		hybrid := search.NewHybridSearchProvider(lex, vec, search.HybridSearchConfig{})

		items, total, err := hybrid.SearchVulnerabilities(ctx, domain.VulnerabilityFilter{Query: "   "})
		require.NoError(t, err)
		assert.False(t, vec.called)
		assert.Equal(t, int64(1), total)
		require.Len(t, items, 1)
	})

	t.Run("graceful fallback when vector hook errors", func(t *testing.T) {
		lex := &mockLexicalProvider{vulns: []*domain.Vulnerability{v1}, vulnTotal: 1}
		vec := &mockVectorHook{err: errors.New("embedding model timeout")}
		hybrid := search.NewHybridSearchProvider(lex, vec, search.HybridSearchConfig{FailOnVectorError: false})

		items, total, err := hybrid.SearchVulnerabilities(ctx, domain.VulnerabilityFilter{Query: "rce"})
		require.NoError(t, err)
		assert.Equal(t, int64(1), total)
		require.Len(t, items, 1)
		assert.Equal(t, v1.ID, items[0].ID)
	})

	t.Run("propagates error when FailOnVectorError is true", func(t *testing.T) {
		lex := &mockLexicalProvider{vulns: []*domain.Vulnerability{v1}, vulnTotal: 1}
		vec := &mockVectorHook{err: errors.New("embedding model timeout")}
		hybrid := search.NewHybridSearchProvider(lex, vec, search.HybridSearchConfig{FailOnVectorError: true})

		_, _, err := hybrid.SearchVulnerabilities(ctx, domain.VulnerabilityFilter{Query: "rce"})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "embedding model timeout")
	})
}

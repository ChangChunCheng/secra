package search

import (
	"context"
	"fmt"
	"math"
	"sort"
	"strings"

	"github.com/google/uuid"

	"github.com/ChangChunCheng/secra/internal/domain"
)

const (
	// DefaultRRFK is the standard Reciprocal Rank Fusion smoothing constant (k = 60).
	DefaultRRFK = 60

	// DefaultHybridPoolCap bounds the number of candidates fetched per retrieval stage
	// prior to Reciprocal Rank Fusion.
	DefaultHybridPoolCap = 200

	// rrfTieEpsilon prevents floating-point rounding jitter during RRF score comparison.
	rrfTieEpsilon = 1e-12
)

// SearchProvider defines the extensible search seam for canonical Vulnerabilities and Advisories.
// SearchVulnerabilities intentionally matches service.VulnerabilitySearcher so any SearchProvider
// plugs directly into VulnerabilityService.SetSearcher without an adapter.
type SearchProvider interface {
	Name() string
	SearchVulnerabilities(ctx context.Context, filter domain.VulnerabilityFilter) ([]*domain.Vulnerability, int64, error)
	SearchAdvisories(ctx context.Context, filter domain.AdvisoryFilter) ([]*domain.Advisory, int64, error)
}

// SearchVulnerabilitiesPage executes SearchVulnerabilities and wraps the total count in a domain.PageResult.
func SearchVulnerabilitiesPage(
	ctx context.Context,
	provider SearchProvider,
	filter domain.VulnerabilityFilter,
) ([]*domain.Vulnerability, domain.PageResult, error) {
	filter.Page = filter.Page.Normalize()
	items, total, err := provider.SearchVulnerabilities(ctx, filter)
	if err != nil {
		return nil, domain.PageResult{}, err
	}
	return items, domain.NewPageResult(filter.Page, total), nil
}

// SearchAdvisoriesPage executes SearchAdvisories and wraps the total count in a domain.PageResult.
func SearchAdvisoriesPage(
	ctx context.Context,
	provider SearchProvider,
	filter domain.AdvisoryFilter,
) ([]*domain.Advisory, domain.PageResult, error) {
	filter.Page = filter.Page.Normalize()
	items, total, err := provider.SearchAdvisories(ctx, filter)
	if err != nil {
		return nil, domain.PageResult{}, err
	}
	return items, domain.NewPageResult(filter.Page, total), nil
}

// RankedCandidate represents an entity ranked by a single retrieval backend (FTS/trgm or pgvector).
// Rank is 1-based (1 = top hit). If Rank <= 0, ReciprocalRankFuse derives it from slice position.
type RankedCandidate struct {
	ID    uuid.UUID
	Rank  int
	Score float64
}

// FusedCandidate represents an entity after Reciprocal Rank Fusion across lexical and vector stages.
type FusedCandidate struct {
	ID         uuid.UUID
	RRFScore   float64
	FTSRank    int // 0 if absent from lexical results
	VectorRank int // 0 if absent from vector results
}

// VectorSearchHook is the Phase 2 pgvector RAG extension seam (see ADR-0003).
//
// In Phase 1 (Zero-LLM Core), VectorSearchHook is nil and HybridSearchProvider delegates
// directly to the lexical PostgresSearchProvider with zero overhead.
//
// In Phase 2, a pgvector implementation queries advisory_chunks.embedding (cosine similarity
// over an HNSW index) and returns ranked Vulnerability/Advisory IDs for deterministic
// Reciprocal Rank Fusion (RRF) with PostgreSQL FTS + pg_trgm results.
type VectorSearchHook interface {
	SearchVulnerabilityVectors(ctx context.Context, query string, filter domain.VulnerabilityFilter, limit int) ([]RankedCandidate, error)
	SearchAdvisoryVectors(ctx context.Context, query string, filter domain.AdvisoryFilter, limit int) ([]RankedCandidate, error)
}

// EntityBatchLoader is an optional interface implemented by SearchProviders (such as
// PostgresSearchProvider) so HybridSearchProvider can hydrate vector-only semantic hits
// that were not present in the lexical candidate pool.
type EntityBatchLoader interface {
	GetVulnerabilitiesByIDs(ctx context.Context, ids []uuid.UUID, teamID *uuid.UUID) (map[uuid.UUID]*domain.Vulnerability, error)
	GetAdvisoriesByIDs(ctx context.Context, ids []uuid.UUID) (map[uuid.UUID]*domain.Advisory, error)
}

// ReciprocalRankFuse deterministically combines lexical (FTS + pg_trgm) and vector (pgvector)
// candidate lists using Reciprocal Rank Fusion:
//
//	RRF(d) = sum_{r in {fts, vector}} 1 / (k + rank_r(d))
//
// If k <= 0, DefaultRRFK (60) is used. Duplicate IDs within a single input list keep their
// best (lowest) 1-based rank. Ties are broken deterministically by best single-stage rank,
// then FTS rank, then UUID string order.
func ReciprocalRankFuse(ftsResults, vectorResults []RankedCandidate, k int) []FusedCandidate {
	if k <= 0 {
		k = DefaultRRFK
	}
	if len(ftsResults) == 0 && len(vectorResults) == 0 {
		return []FusedCandidate{}
	}

	fusedMap := make(map[uuid.UUID]*FusedCandidate, len(ftsResults)+len(vectorResults))

	record := func(candidates []RankedCandidate, isVector bool) {
		seen := make(map[uuid.UUID]int, len(candidates))
		for i, c := range candidates {
			if c.ID == uuid.Nil {
				continue
			}
			rank := c.Rank
			if rank <= 0 {
				rank = i + 1
			}
			if prev, ok := seen[c.ID]; ok && prev <= rank {
				continue
			}
			seen[c.ID] = rank
		}

		for id, rank := range seen {
			entry, ok := fusedMap[id]
			if !ok {
				entry = &FusedCandidate{ID: id}
				fusedMap[id] = entry
			}
			if isVector {
				entry.VectorRank = rank
			} else {
				entry.FTSRank = rank
			}
			entry.RRFScore += 1.0 / float64(k+rank)
		}
	}

	record(ftsResults, false)
	record(vectorResults, true)

	out := make([]FusedCandidate, 0, len(fusedMap))
	for _, entry := range fusedMap {
		out = append(out, *entry)
	}

	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if math.Abs(a.RRFScore-b.RRFScore) > rrfTieEpsilon {
			return a.RRFScore > b.RRFScore
		}
		bestA := bestPositiveRank(a.FTSRank, a.VectorRank)
		bestB := bestPositiveRank(b.FTSRank, b.VectorRank)
		if bestA != bestB {
			return bestA < bestB
		}
		if a.FTSRank != b.FTSRank {
			if a.FTSRank == 0 {
				return false
			}
			if b.FTSRank == 0 {
				return true
			}
			return a.FTSRank < b.FTSRank
		}
		return a.ID.String() < b.ID.String()
	})

	return out
}

func bestPositiveRank(a, b int) int {
	switch {
	case a > 0 && b > 0:
		if a < b {
			return a
		}
		return b
	case a > 0:
		return a
	case b > 0:
		return b
	default:
		return math.MaxInt
	}
}

// HybridSearchConfig configures HybridSearchProvider fusion and fallback behavior.
type HybridSearchConfig struct {
	// RRFK is the Reciprocal Rank Fusion smoothing constant (defaults to DefaultRRFK = 60).
	RRFK int
	// CandidatePoolCap caps the candidate window requested from each stage before fusion
	// (defaults to DefaultHybridPoolCap = 200).
	CandidatePoolCap int
	// FailOnVectorError when true surfaces VectorSearchHook errors instead of degrading
	// gracefully to lexical search results.
	FailOnVectorError bool
	// BatchLoader optionally overrides EntityBatchLoader detection on the lexical provider.
	BatchLoader EntityBatchLoader
}

// HybridSearchProvider wraps a lexical SearchProvider (e.g., PostgresSearchProvider) with an
// optional Phase 2 VectorSearchHook. When VectorHook is nil (Phase 1 Zero-LLM Core) or the
// query string is empty, it delegates straight to the lexical provider without overhead.
type HybridSearchProvider struct {
	lexical           SearchProvider
	vectorHook        VectorSearchHook
	batchLoader       EntityBatchLoader
	rrfK              int
	candidatePoolCap  int
	failOnVectorError bool
}

// NewHybridSearchProvider constructs a HybridSearchProvider.
// Passing vectorHook == nil operates in Phase 1 lexical-only mode.
func NewHybridSearchProvider(
	lexical SearchProvider,
	vectorHook VectorSearchHook,
	cfg HybridSearchConfig,
) *HybridSearchProvider {
	rrfK := cfg.RRFK
	if rrfK <= 0 {
		rrfK = DefaultRRFK
	}
	poolCap := cfg.CandidatePoolCap
	if poolCap <= 0 {
		poolCap = DefaultHybridPoolCap
	}
	loader := cfg.BatchLoader
	if loader == nil {
		if l, ok := lexical.(EntityBatchLoader); ok {
			loader = l
		}
	}
	return &HybridSearchProvider{
		lexical:           lexical,
		vectorHook:        vectorHook,
		batchLoader:       loader,
		rrfK:              rrfK,
		candidatePoolCap:  poolCap,
		failOnVectorError: cfg.FailOnVectorError,
	}
}

// Name returns the active provider mode identifier.
func (h *HybridSearchProvider) Name() string {
	base := "lexical"
	if h.lexical != nil {
		base = h.lexical.Name()
	}
	if h.vectorHook == nil {
		return base
	}
	return fmt.Sprintf("hybrid(%s+pgvector)", base)
}

// SearchVulnerabilities executes lexical search in Phase 1 (VectorHook == nil or empty query)
// and transparent RRF hybrid search in Phase 2 (when VectorHook is attached).
func (h *HybridSearchProvider) SearchVulnerabilities(
	ctx context.Context,
	filter domain.VulnerabilityFilter,
) ([]*domain.Vulnerability, int64, error) {
	if h.lexical == nil {
		return nil, 0, fmt.Errorf("%w: lexical search provider is required", domain.ErrInvalidInput)
	}
	if h.vectorHook == nil || strings.TrimSpace(filter.Query) == "" {
		return h.lexical.SearchVulnerabilities(ctx, filter)
	}

	page := filter.Page.Normalize()
	poolSize := h.computePoolSize(page)

	lexicalFilter := filter
	lexicalFilter.Page = domain.PageRequest{
		Page:     1,
		PageSize: minInt(poolSize, domain.MaxPageSize),
	}

	lexItems, lexTotal, err := h.lexical.SearchVulnerabilities(ctx, lexicalFilter)
	if err != nil {
		return nil, 0, err
	}

	vecCandidates, err := h.vectorHook.SearchVulnerabilityVectors(ctx, strings.TrimSpace(filter.Query), filter, poolSize)
	if err != nil {
		if h.failOnVectorError {
			return nil, 0, fmt.Errorf("vector vulnerability search: %w", err)
		}
		return h.lexical.SearchVulnerabilities(ctx, filter)
	}
	if len(vecCandidates) == 0 {
		return sliceVulnerabilities(lexItems, page), lexTotal, nil
	}

	ftsCandidates := make([]RankedCandidate, 0, len(lexItems))
	byID := make(map[uuid.UUID]*domain.Vulnerability, len(lexItems))
	for i, item := range lexItems {
		if item == nil {
			continue
		}
		byID[item.ID] = item
		ftsCandidates = append(ftsCandidates, RankedCandidate{ID: item.ID, Rank: i + 1})
	}

	fused := ReciprocalRankFuse(ftsCandidates, vecCandidates, h.rrfK)

	// Hydrate vector-only semantic hits via EntityBatchLoader when available.
	var missingIDs []uuid.UUID
	for _, f := range fused {
		if _, ok := byID[f.ID]; !ok {
			missingIDs = append(missingIDs, f.ID)
		}
	}
	addedVectorOnly := 0
	if len(missingIDs) > 0 && h.batchLoader != nil {
		loaded, loadErr := h.batchLoader.GetVulnerabilitiesByIDs(ctx, missingIDs, filter.TeamID)
		if loadErr != nil {
			if h.failOnVectorError {
				return nil, 0, fmt.Errorf("hydrate vector vulnerability hits: %w", loadErr)
			}
		} else {
			for id, v := range loaded {
				if v != nil {
					byID[id] = v
					addedVectorOnly++
				}
			}
		}
	}

	ordered := make([]*domain.Vulnerability, 0, len(fused))
	for _, f := range fused {
		if v, ok := byID[f.ID]; ok {
			ordered = append(ordered, v)
		}
	}

	total := lexTotal + int64(addedVectorOnly)
	if int64(len(ordered)) > total {
		total = int64(len(ordered))
	}
	return sliceVulnerabilities(ordered, page), total, nil
}

// SearchAdvisories executes lexical search in Phase 1 (VectorHook == nil or empty query)
// and transparent RRF hybrid search in Phase 2 (when VectorHook is attached).
func (h *HybridSearchProvider) SearchAdvisories(
	ctx context.Context,
	filter domain.AdvisoryFilter,
) ([]*domain.Advisory, int64, error) {
	if h.lexical == nil {
		return nil, 0, fmt.Errorf("%w: lexical search provider is required", domain.ErrInvalidInput)
	}
	if h.vectorHook == nil || strings.TrimSpace(filter.Query) == "" {
		return h.lexical.SearchAdvisories(ctx, filter)
	}

	page := filter.Page.Normalize()
	poolSize := h.computePoolSize(page)

	lexicalFilter := filter
	lexicalFilter.Page = domain.PageRequest{
		Page:     1,
		PageSize: minInt(poolSize, domain.MaxPageSize),
	}

	lexItems, lexTotal, err := h.lexical.SearchAdvisories(ctx, lexicalFilter)
	if err != nil {
		return nil, 0, err
	}

	vecCandidates, err := h.vectorHook.SearchAdvisoryVectors(ctx, strings.TrimSpace(filter.Query), filter, poolSize)
	if err != nil {
		if h.failOnVectorError {
			return nil, 0, fmt.Errorf("vector advisory search: %w", err)
		}
		return h.lexical.SearchAdvisories(ctx, filter)
	}
	if len(vecCandidates) == 0 {
		return sliceAdvisories(lexItems, page), lexTotal, nil
	}

	ftsCandidates := make([]RankedCandidate, 0, len(lexItems))
	byID := make(map[uuid.UUID]*domain.Advisory, len(lexItems))
	for i, item := range lexItems {
		if item == nil {
			continue
		}
		byID[item.ID] = item
		ftsCandidates = append(ftsCandidates, RankedCandidate{ID: item.ID, Rank: i + 1})
	}

	fused := ReciprocalRankFuse(ftsCandidates, vecCandidates, h.rrfK)

	var missingIDs []uuid.UUID
	for _, f := range fused {
		if _, ok := byID[f.ID]; !ok {
			missingIDs = append(missingIDs, f.ID)
		}
	}
	addedVectorOnly := 0
	if len(missingIDs) > 0 && h.batchLoader != nil {
		loaded, loadErr := h.batchLoader.GetAdvisoriesByIDs(ctx, missingIDs)
		if loadErr != nil {
			if h.failOnVectorError {
				return nil, 0, fmt.Errorf("hydrate vector advisory hits: %w", loadErr)
			}
		} else {
			for id, adv := range loaded {
				if adv != nil {
					byID[id] = adv
					addedVectorOnly++
				}
			}
		}
	}

	ordered := make([]*domain.Advisory, 0, len(fused))
	for _, f := range fused {
		if adv, ok := byID[f.ID]; ok {
			ordered = append(ordered, adv)
		}
	}

	total := lexTotal + int64(addedVectorOnly)
	if int64(len(ordered)) > total {
		total = int64(len(ordered))
	}
	return sliceAdvisories(ordered, page), total, nil
}

func (h *HybridSearchProvider) computePoolSize(page domain.PageRequest) int {
	needed := page.Offset() + page.Limit()*3
	if needed < page.Limit()*2 {
		needed = page.Limit() * 2
	}
	if needed > h.candidatePoolCap {
		needed = h.candidatePoolCap
	}
	if needed < 1 {
		needed = domain.DefaultPageSize
	}
	return needed
}

func sliceVulnerabilities(items []*domain.Vulnerability, page domain.PageRequest) []*domain.Vulnerability {
	offset := page.Offset()
	if offset >= len(items) {
		return []*domain.Vulnerability{}
	}
	end := minInt(offset+page.Limit(), len(items))
	return items[offset:end]
}

func sliceAdvisories(items []*domain.Advisory, page domain.PageRequest) []*domain.Advisory {
	offset := page.Offset()
	if offset >= len(items) {
		return []*domain.Advisory{}
	}
	end := minInt(offset+page.Limit(), len(items))
	return items[offset:end]
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

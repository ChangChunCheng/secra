package matching

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/ChangChunCheng/secra/internal/domain"
)

// ExposuresDetectedCallback is invoked whenever the matching Engine detects exposures
// during asset or advisory evaluation (e.g., to notify the M3-2 Alert Engine).
type ExposuresDetectedCallback func(ctx context.Context, exposures []*domain.Exposure) error

// EngineDeps wires repositories and optional hooks for the Exposure Matching Engine.
type EngineDeps struct {
	Assets              domain.AssetRepository
	Advisories          domain.AdvisoryRepository
	Vulnerabilities     domain.VulnerabilityRepository
	Exposures           domain.ExposureRepository
	OnExposuresDetected ExposuresDetectedCallback
}

// AdHocAssetQuery specifies identifiers for evaluating exposure without registering a persistent Asset.
type AdHocAssetQuery struct {
	Vendor        string
	Product       string
	Version       string
	CPE           string
	PURL          string
	Keywords      []string
	MinSeverity   domain.Severity
	IncludePreCVE bool
}

// ExposureCandidate represents an evaluated exposure match prior to persistence
// (used directly by EvaluateAdHoc and converted to domain.Exposure for Team Assets).
type ExposureCandidate struct {
	VulnerabilityID *uuid.UUID
	CVEID           string
	AdvisoryID      *uuid.UUID
	AdvisoryTitle   string
	Severity        domain.Severity
	CVSSScore       *float64
	IsKEV           bool
	MatchConfidence domain.MatchConfidence
	MatchedReason   string
	EvaluatedAt     time.Time
}

// Engine evaluates Team Assets and ad-hoc queries against published Advisories,
// AffectedPackages, and canonical Vulnerabilities to produce deterministic Exposures.
type Engine struct {
	assets          domain.AssetRepository
	advisories      domain.AdvisoryRepository
	vulnerabilities domain.VulnerabilityRepository
	exposures       domain.ExposureRepository

	mu                  sync.Mutex
	onExposuresDetected ExposuresDetectedCallback
	lastEvalTime        time.Time
}

// NewEngine constructs an Exposure Matching Engine.
func NewEngine(deps EngineDeps) *Engine {
	return &Engine{
		assets:              deps.Assets,
		advisories:          deps.Advisories,
		vulnerabilities:     deps.Vulnerabilities,
		exposures:           deps.Exposures,
		onExposuresDetected: deps.OnExposuresDetected,
	}
}

// SetOnExposuresDetected registers or replaces the callback invoked when Exposures are detected.
// This allows downstream components (such as the M3-2 Alert Engine) to subscribe cleanly after wiring.
func (e *Engine) SetOnExposuresDetected(cb ExposuresDetectedCallback) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.onExposuresDetected = cb
}

// RegisterEventHandlers subscribes the matching Engine to canonical in-process DomainEvents
// so Exposures stay continuously synchronized with published Advisories, Vulnerability updates,
// and Team Asset inventory mutations.
func (e *Engine) RegisterEventHandlers(bus domain.EventBus) {
	if bus == nil {
		return
	}

	bus.Subscribe(domain.EventAdvisoryPublished, func(ctx context.Context, event domain.DomainEvent) error {
		ev, ok := event.(domain.AdvisoryPublishedEvent)
		if !ok || ev.AdvisoryID == uuid.Nil {
			return nil
		}
		_, err := e.EvaluateAdvisory(ctx, ev.AdvisoryID)
		return err
	})

	bus.Subscribe(domain.EventVulnerabilityUpdated, func(ctx context.Context, event domain.DomainEvent) error {
		ev, ok := event.(domain.VulnerabilityUpdatedEvent)
		if !ok || ev.VulnerabilityID == uuid.Nil {
			return nil
		}
		_, err := e.EvaluateVulnerability(ctx, ev.VulnerabilityID)
		return err
	})

	bus.Subscribe(domain.EventAssetChanged, func(ctx context.Context, event domain.DomainEvent) error {
		ev, ok := event.(domain.AssetChangedEvent)
		if !ok {
			return nil
		}
		switch ev.Operation {
		case "deleted":
			if ev.AssetID != uuid.Nil && e.exposures != nil {
				return e.exposures.DeleteByAsset(ctx, ev.AssetID)
			}
			return nil
		case "imported":
			if ev.TeamID != uuid.Nil {
				_, err := e.EvaluateTeam(ctx, ev.TeamID)
				return err
			}
			return nil
		default:
			if ev.TeamID != uuid.Nil && ev.AssetID != uuid.Nil && e.assets != nil {
				asset, err := e.assets.GetByID(ctx, ev.TeamID, ev.AssetID)
				if err != nil {
					if errors.Is(err, domain.ErrNotFound) {
						return nil
					}
					return err
				}
				_, err = e.EvaluateAsset(ctx, asset)
				return err
			}
			return nil
		}
	})
}

// EvaluateAdHoc evaluates an ad-hoc (vendor, product, version, cpe, purl, keywords) query
// against all published affected_packages and Pre-CVE Advisories without mutating exposures.
func (e *Engine) EvaluateAdHoc(ctx context.Context, query AdHocAssetQuery) ([]ExposureCandidate, error) {
	spec := buildAssetSpec(
		query.Vendor,
		query.Product,
		query.Version,
		query.CPE,
		query.PURL,
		query.Keywords,
	)
	if spec.isEmpty() {
		return nil, fmt.Errorf("%w: at least one identifier (vendor, product, cpe, purl, or keywords) is required", domain.ErrInvalidInput)
	}

	bundles, err := e.loadPublishedCorpus(ctx)
	if err != nil {
		return nil, err
	}

	evalTime := e.nextEvalTime()
	raw := matchAssetAgainstBundles(spec, bundles, evalTime)

	filtered := make([]ExposureCandidate, 0, len(raw))
	for _, cand := range raw {
		if !query.IncludePreCVE && cand.VulnerabilityID == nil {
			continue
		}
		if query.MinSeverity.IsValid() && cand.Severity.Rank() < query.MinSeverity.Rank() {
			continue
		}
		filtered = append(filtered, cand)
	}
	return filtered, nil
}

// EvaluateAsset evaluates a single Team Asset against all published Advisories & AffectedPackages,
// upserts matched Exposures, and prunes stale Exposures (e.g., after patching to a safe version).
func (e *Engine) EvaluateAsset(ctx context.Context, asset *domain.Asset) ([]*domain.Exposure, error) {
	if asset == nil {
		return nil, fmt.Errorf("%w: asset is required", domain.ErrInvalidInput)
	}
	return e.EvaluateAssets(ctx, []*domain.Asset{asset})
}

// EvaluateAssets evaluates a batch of Assets against the published corpus in a single pass,
// upserting active Exposures and pruning stale Exposures for each Asset.
func (e *Engine) EvaluateAssets(ctx context.Context, assets []*domain.Asset) ([]*domain.Exposure, error) {
	if len(assets) == 0 {
		return []*domain.Exposure{}, nil
	}

	bundles, err := e.loadPublishedCorpus(ctx)
	if err != nil {
		return nil, err
	}

	evalTime := e.nextEvalTime()
	detected := make([]*domain.Exposure, 0)

	for _, asset := range assets {
		if asset == nil || asset.ID == uuid.Nil {
			continue
		}
		spec := buildAssetSpec(asset.VendorNorm, asset.ProductNorm, asset.Version, asset.CPE, asset.PURL, asset.Keywords)
		cands := matchAssetAgainstBundles(spec, bundles, evalTime)

		if len(cands) == 0 {
			if e.exposures != nil {
				if err := e.exposures.DeleteByAsset(ctx, asset.ID); err != nil {
					return nil, fmt.Errorf("prune exposures for asset %s: %w", asset.ID, err)
				}
			}
			continue
		}

		for _, cand := range cands {
			exp := candidateToExposure(asset, cand, evalTime)
			if e.exposures != nil {
				if err := e.exposures.Upsert(ctx, exp); err != nil {
					return nil, fmt.Errorf("upsert exposure for asset %s: %w", asset.ID, err)
				}
			}
			detected = append(detected, exp)
		}

		if e.exposures != nil {
			if err := e.exposures.DeleteStaleForAsset(ctx, asset.ID, evalTime); err != nil {
				return nil, fmt.Errorf("delete stale exposures for asset %s: %w", asset.ID, err)
			}
		}
	}

	if err := e.invokeCallback(ctx, detected); err != nil {
		return detected, err
	}
	return detected, nil
}

// EvaluateTeam evaluates all Assets belonging to teamID against all published Advisories.
func (e *Engine) EvaluateTeam(ctx context.Context, teamID uuid.UUID) ([]*domain.Exposure, error) {
	if teamID == uuid.Nil {
		return nil, fmt.Errorf("%w: team_id is required", domain.ErrInvalidInput)
	}
	if e.assets == nil {
		return []*domain.Exposure{}, nil
	}
	assets, err := e.assets.ListAllByTeam(ctx, teamID)
	if err != nil {
		return nil, fmt.Errorf("list team %s assets: %w", teamID, err)
	}
	return e.EvaluateAssets(ctx, assets)
}

// EvaluateAdvisory evaluates a single newly published or updated Advisory (CVE-linked or Pre-CVE)
// against all Team Assets, upserts detected Exposures, and invokes OnExposuresDetected if configured.
func (e *Engine) EvaluateAdvisory(ctx context.Context, advisoryID uuid.UUID) ([]*domain.Exposure, error) {
	if advisoryID == uuid.Nil {
		return nil, fmt.Errorf("%w: advisory_id is required", domain.ErrInvalidInput)
	}
	if e.advisories == nil || e.assets == nil {
		return []*domain.Exposure{}, nil
	}

	bundle, err := e.loadAdvisoryBundle(ctx, advisoryID)
	if err != nil {
		return nil, err
	}
	if bundle == nil {
		// Unpublished / pending_review / rejected advisories never generate exposures.
		return []*domain.Exposure{}, nil
	}

	assets, err := e.assets.ListAll(ctx)
	if err != nil {
		return nil, fmt.Errorf("list all assets for advisory %s: %w", advisoryID, err)
	}
	if len(assets) == 0 {
		return []*domain.Exposure{}, nil
	}

	evalTime := e.nextEvalTime()
	bundles := []*advisoryBundle{bundle}
	detected := make([]*domain.Exposure, 0)

	for _, asset := range assets {
		if asset == nil || asset.ID == uuid.Nil {
			continue
		}
		spec := buildAssetSpec(asset.VendorNorm, asset.ProductNorm, asset.Version, asset.CPE, asset.PURL, asset.Keywords)
		cands := matchAssetAgainstBundles(spec, bundles, evalTime)
		for _, cand := range cands {
			exp := candidateToExposure(asset, cand, evalTime)
			if e.exposures != nil {
				if err := e.exposures.Upsert(ctx, exp); err != nil {
					return nil, fmt.Errorf("upsert exposure for advisory %s asset %s: %w", advisoryID, asset.ID, err)
				}
			}
			detected = append(detected, exp)
		}
	}

	if err := e.invokeCallback(ctx, detected); err != nil {
		return detected, err
	}
	return detected, nil
}

// EvaluateVulnerability re-evaluates all published Advisories linked to vulnerabilityID
// against all Team Assets, upserting Exposures and invoking OnExposuresDetected.
func (e *Engine) EvaluateVulnerability(ctx context.Context, vulnerabilityID uuid.UUID) ([]*domain.Exposure, error) {
	if vulnerabilityID == uuid.Nil {
		return nil, fmt.Errorf("%w: vulnerability_id is required", domain.ErrInvalidInput)
	}
	if e.advisories == nil || e.assets == nil || e.vulnerabilities == nil {
		return []*domain.Exposure{}, nil
	}

	vuln, err := e.vulnerabilities.GetByID(ctx, vulnerabilityID)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return []*domain.Exposure{}, nil
		}
		return nil, fmt.Errorf("load vulnerability %s: %w", vulnerabilityID, err)
	}

	linkedAdvs, err := e.advisories.ListByVulnerabilityID(ctx, vulnerabilityID)
	if err != nil {
		return nil, fmt.Errorf("list advisories for vulnerability %s: %w", vulnerabilityID, err)
	}

	bundles := make([]*advisoryBundle, 0, len(linkedAdvs))
	for _, adv := range linkedAdvs {
		if adv == nil || adv.ReviewStatus != domain.ReviewStatusPublished {
			continue
		}
		pkgs, err := e.advisories.ListAffectedPackagesByAdvisoryID(ctx, adv.ID)
		if err != nil {
			return nil, fmt.Errorf("list affected packages for advisory %s: %w", adv.ID, err)
		}
		bundles = append(bundles, &advisoryBundle{
			advisory: adv,
			packages: pkgs,
			vulns:    []*domain.Vulnerability{vuln},
			vulnByID: map[uuid.UUID]*domain.Vulnerability{vuln.ID: vuln},
		})
	}
	if len(bundles) == 0 {
		return []*domain.Exposure{}, nil
	}

	assets, err := e.assets.ListAll(ctx)
	if err != nil {
		return nil, fmt.Errorf("list all assets for vulnerability %s: %w", vulnerabilityID, err)
	}
	if len(assets) == 0 {
		return []*domain.Exposure{}, nil
	}

	evalTime := e.nextEvalTime()
	detected := make([]*domain.Exposure, 0)

	for _, asset := range assets {
		if asset == nil || asset.ID == uuid.Nil {
			continue
		}
		spec := buildAssetSpec(asset.VendorNorm, asset.ProductNorm, asset.Version, asset.CPE, asset.PURL, asset.Keywords)
		cands := matchAssetAgainstBundles(spec, bundles, evalTime)
		for _, cand := range cands {
			if cand.VulnerabilityID == nil || *cand.VulnerabilityID != vulnerabilityID {
				continue
			}
			exp := candidateToExposure(asset, cand, evalTime)
			if e.exposures != nil {
				if err := e.exposures.Upsert(ctx, exp); err != nil {
					return nil, fmt.Errorf("upsert exposure for vulnerability %s asset %s: %w", vulnerabilityID, asset.ID, err)
				}
			}
			detected = append(detected, exp)
		}
	}

	if err := e.invokeCallback(ctx, detected); err != nil {
		return detected, err
	}
	return detected, nil
}

func (e *Engine) invokeCallback(ctx context.Context, exposures []*domain.Exposure) error {
	if len(exposures) == 0 {
		return nil
	}
	e.mu.Lock()
	cb := e.onExposuresDetected
	e.mu.Unlock()
	if cb == nil {
		return nil
	}
	return cb(ctx, exposures)
}

func (e *Engine) nextEvalTime() time.Time {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := time.Now().UTC().Truncate(time.Microsecond)
	if !now.After(e.lastEvalTime) {
		now = e.lastEvalTime.Add(time.Microsecond)
	}
	e.lastEvalTime = now
	return now
}

// --- Corpus loading helpers ---

type advisoryBundle struct {
	advisory *domain.Advisory
	packages []*domain.AffectedPackage
	vulns    []*domain.Vulnerability
	vulnByID map[uuid.UUID]*domain.Vulnerability
}

func (e *Engine) loadPublishedCorpus(ctx context.Context) ([]*advisoryBundle, error) {
	if e.advisories == nil {
		return nil, nil
	}

	vulnByCVE := make(map[string]*domain.Vulnerability)
	vulnByID := make(map[uuid.UUID]*domain.Vulnerability)
	var bundles []*advisoryBundle

	page := 1
	for {
		advs, total, err := e.advisories.List(ctx, domain.AdvisoryFilter{
			ReviewStatus: domain.ReviewStatusPublished,
			Page: domain.PageRequest{
				Page:     page,
				PageSize: domain.MaxPageSize,
			},
		})
		if err != nil {
			return nil, fmt.Errorf("list published advisories page %d: %w", page, err)
		}
		for _, adv := range advs {
			bundle, err := e.hydrateBundle(ctx, adv, vulnByCVE, vulnByID)
			if err != nil {
				return nil, err
			}
			if bundle != nil {
				bundles = append(bundles, bundle)
			}
		}
		if len(advs) == 0 || int64(page*domain.MaxPageSize) >= total {
			break
		}
		page++
	}

	return bundles, nil
}

func (e *Engine) loadAdvisoryBundle(ctx context.Context, advisoryID uuid.UUID) (*advisoryBundle, error) {
	adv, err := e.advisories.GetByID(ctx, advisoryID)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return nil, nil
		}
		return nil, fmt.Errorf("load advisory %s: %w", advisoryID, err)
	}
	if adv.ReviewStatus != domain.ReviewStatusPublished {
		return nil, nil
	}
	return e.hydrateBundle(ctx, adv, make(map[string]*domain.Vulnerability), make(map[uuid.UUID]*domain.Vulnerability))
}

func (e *Engine) hydrateBundle(
	ctx context.Context,
	adv *domain.Advisory,
	vulnByCVE map[string]*domain.Vulnerability,
	vulnByID map[uuid.UUID]*domain.Vulnerability,
) (*advisoryBundle, error) {
	if adv == nil || adv.ReviewStatus != domain.ReviewStatusPublished {
		return nil, nil
	}

	pkgs, err := e.advisories.ListAffectedPackagesByAdvisoryID(ctx, adv.ID)
	if err != nil {
		return nil, fmt.Errorf("list affected packages for advisory %s: %w", adv.ID, err)
	}

	localVulns := make([]*domain.Vulnerability, 0, len(adv.CVEIDs))
	localByID := make(map[uuid.UUID]*domain.Vulnerability, len(adv.CVEIDs))

	if e.vulnerabilities != nil {
		for _, cveID := range adv.CVEIDs {
			key := strings.ToUpper(strings.TrimSpace(cveID))
			if key == "" {
				continue
			}
			v, ok := vulnByCVE[key]
			if !ok {
				fetched, err := e.vulnerabilities.GetByCVEID(ctx, key)
				if err != nil {
					if errors.Is(err, domain.ErrNotFound) {
						continue
					}
					return nil, fmt.Errorf("load vulnerability %s: %w", key, err)
				}
				v = fetched
				vulnByCVE[key] = v
				vulnByID[v.ID] = v
			}
			if _, dup := localByID[v.ID]; !dup {
				localVulns = append(localVulns, v)
				localByID[v.ID] = v
			}
		}

		// Also resolve any pkg.VulnerabilityID not yet in localByID.
		for _, pkg := range pkgs {
			if pkg == nil || pkg.VulnerabilityID == nil || *pkg.VulnerabilityID == uuid.Nil {
				continue
			}
			vid := *pkg.VulnerabilityID
			if _, ok := localByID[vid]; ok {
				continue
			}
			v, ok := vulnByID[vid]
			if !ok {
				fetched, err := e.vulnerabilities.GetByID(ctx, vid)
				if err != nil {
					if errors.Is(err, domain.ErrNotFound) {
						continue
					}
					return nil, fmt.Errorf("load vulnerability %s: %w", vid, err)
				}
				v = fetched
				vulnByID[v.ID] = v
				if v.CVEID != "" {
					vulnByCVE[strings.ToUpper(v.CVEID)] = v
				}
			}
			localVulns = append(localVulns, v)
			localByID[v.ID] = v
		}
	}

	return &advisoryBundle{
		advisory: adv,
		packages: pkgs,
		vulns:    localVulns,
		vulnByID: localByID,
	}, nil
}

// --- Pure deterministic matching pipeline ---

type assetSpec struct {
	VendorNorm       string
	ProductNorm      string
	EffectiveVersion string
	CPE              *ParsedCPE
	PURL             *ParsedPURL
	Keywords         []string
}

func (s assetSpec) isEmpty() bool {
	return s.VendorNorm == "" && s.ProductNorm == "" && s.CPE == nil && s.PURL == nil && len(s.Keywords) == 0
}

func buildAssetSpec(vendor, product, version, cpeStr, purlStr string, keywords []string) assetSpec {
	var parsedCPE *ParsedCPE
	if strings.TrimSpace(cpeStr) != "" {
		if c, err := ParseCPE(cpeStr); err == nil {
			parsedCPE = c
		}
	}

	var parsedPURL *ParsedPURL
	if strings.TrimSpace(purlStr) != "" {
		if p, err := ParsePURL(purlStr); err == nil {
			parsedPURL = p
		}
	}

	// Explicit asset.Version ALWAYS takes precedence over version embedded in CPE or PURL
	// (so patching an SBOM-imported Asset via UpdateAsset clears exposures cleanly).
	vNorm, pNorm, effVer := DeriveIdentifiers(vendor, product, version, cpeStr, purlStr)

	return assetSpec{
		VendorNorm:       vNorm,
		ProductNorm:      pNorm,
		EffectiveVersion: effVer,
		CPE:              parsedCPE,
		PURL:             parsedPURL,
		Keywords:         cleanKeywordsSlice(keywords),
	}
}

type targetKey struct {
	isVuln bool
	id     uuid.UUID
}

type targetAccum struct {
	hasConfirmed      bool
	hasDecisiveReject bool
	hasPotential      bool
	confirmedCand     ExposureCandidate
	potentialCand     ExposureCandidate
}

func matchAssetAgainstBundles(spec assetSpec, bundles []*advisoryBundle, evalTime time.Time) []ExposureCandidate {
	if spec.isEmpty() || len(bundles) == 0 {
		return []ExposureCandidate{}
	}

	accum := make(map[targetKey]*targetAccum)

	recordOutcome := func(key targetKey, cand ExposureCandidate, affected, decisive bool) {
		entry, ok := accum[key]
		if !ok {
			entry = &targetAccum{}
			accum[key] = entry
		}
		switch {
		case affected && decisive:
			if !entry.hasConfirmed {
				entry.hasConfirmed = true
				entry.confirmedCand = cand
			}
		case !affected && decisive:
			entry.hasDecisiveReject = true
		case affected && !decisive:
			if !entry.hasPotential {
				entry.hasPotential = true
				entry.potentialCand = cand
			}
		}
	}

	for _, bundle := range bundles {
		if bundle == nil || bundle.advisory == nil {
			continue
		}
		adv := bundle.advisory

		structuredMatched := false
		structuredConfirmed := false
		structuredDecisiveReject := false

		// Stage 1 + Stage 2: evaluate structured affected_packages.
		for _, pkg := range bundle.packages {
			if pkg == nil {
				continue
			}
			matchedVia := matchStage1Identifier(spec, pkg)
			if matchedVia == "" {
				continue
			}

			structuredMatched = true
			affected, decisive := IsVersionInRange(spec.EffectiveVersion, *pkg)

			var conf domain.MatchConfidence
			var reason string
			switch {
			case affected && decisive:
				structuredConfirmed = true
				conf = domain.MatchConfidenceConfirmedAffected
				reason = fmt.Sprintf("%s; version %s matches affected range (%s)",
					matchedVia, spec.EffectiveVersion, DescribeVersionRange(*pkg))
			case !affected && decisive:
				structuredDecisiveReject = true
			default:
				conf = domain.MatchConfidencePotential
				reason = fmt.Sprintf("%s; %s", matchedVia, buildPotentialReason(spec.EffectiveVersion, *pkg))
			}

			targets := resolvePackageTargets(bundle, pkg)
			for _, tgt := range targets {
				cand := buildCandidate(tgt.vuln, adv, conf, reason, evalTime)
				recordOutcome(tgt.key, cand, affected, decisive)
			}
		}

		// Stage 1 fallback: keyword matching against Advisory title / summary / content_markdown.
		// Never override a decisive structured non-affected evaluation for the same Advisory.
		if len(spec.Keywords) > 0 && !structuredConfirmed && !(structuredMatched && structuredDecisiveReject) {
			if kw := matchAdvisoryKeywords(spec.Keywords, adv); kw != "" {
				reason := fmt.Sprintf("keyword match (%q) in advisory %s", kw, firstNonEmpty(adv.ExternalID, adv.ID.String()))
				targets := resolveAdvisoryTargets(bundle)
				for _, tgt := range targets {
					cand := buildCandidate(tgt.vuln, adv, domain.MatchConfidencePotential, reason, evalTime)
					recordOutcome(tgt.key, cand, true, false)
				}
			}
		}
	}

	results := make([]ExposureCandidate, 0, len(accum))
	for _, entry := range accum {
		if entry.hasConfirmed {
			results = append(results, entry.confirmedCand)
		} else if entry.hasPotential && !entry.hasDecisiveReject {
			results = append(results, entry.potentialCand)
		}
	}

	sort.Slice(results, func(i, j int) bool {
		a, b := results[i], results[j]
		if a.IsKEV != b.IsKEV {
			return a.IsKEV
		}
		if a.MatchConfidence != b.MatchConfidence {
			return a.MatchConfidence == domain.MatchConfidenceConfirmedAffected
		}
		if a.Severity.Rank() != b.Severity.Rank() {
			return a.Severity.Rank() > b.Severity.Rank()
		}
		if a.CVEID != b.CVEID {
			return a.CVEID < b.CVEID
		}
		return a.AdvisoryTitle < b.AdvisoryTitle
	})

	return results
}

func matchStage1Identifier(spec assetSpec, pkg *domain.AffectedPackage) string {
	// 1. CPE 2.3 match (exact or vendor+product prefix).
	var pkgCPE *ParsedCPE
	if strings.TrimSpace(pkg.CPE) != "" {
		if parsed, err := ParseCPE(pkg.CPE); err == nil {
			pkgCPE = parsed
		}
	}
	if spec.CPE != nil && pkgCPE != nil && MatchCPE(spec.CPE, pkgCPE) {
		return fmt.Sprintf("cpe match (%s:%s)", pkgCPE.Vendor, pkgCPE.Product)
	}

	// 2. PURL match (type + namespace + name).
	var pkgPURL *ParsedPURL
	if strings.TrimSpace(pkg.PURL) != "" {
		if parsed, err := ParsePURL(pkg.PURL); err == nil {
			pkgPURL = parsed
		}
	}
	if spec.PURL != nil && pkgPURL != nil && MatchPURL(spec.PURL, pkgPURL) {
		return fmt.Sprintf("purl match (pkg:%s/%s)", pkgPURL.Type, pkgPURL.CanonicalName())
	}

	// 3. Normalized (vendor_norm, product_norm) match (with cross-derivation from CPE/PURL).
	pkgVendor, pkgProduct, _ := DeriveIdentifiers(pkg.VendorNorm, pkg.ProductNorm, "", pkg.CPE, pkg.PURL)
	if spec.ProductNorm != "" && pkgProduct != "" && spec.ProductNorm == pkgProduct {
		if spec.VendorNorm != "" && pkgVendor != "" {
			if spec.VendorNorm == pkgVendor {
				return fmt.Sprintf("vendor/product match (%s/%s)", pkgVendor, pkgProduct)
			}
			return ""
		}
		// Product-only match when vendor is empty on either side.
		return fmt.Sprintf("product match (%s)", pkgProduct)
	}

	return ""
}

func matchAdvisoryKeywords(keywords []string, adv *domain.Advisory) string {
	for _, kw := range keywords {
		if ContainsKeyword(adv.Title, kw) ||
			ContainsKeyword(adv.Summary, kw) ||
			ContainsKeyword(adv.ContentMarkdown, kw) {
			return kw
		}
	}
	return ""
}

func buildPotentialReason(assetVersion string, pkg domain.AffectedPackage) string {
	hasAssetVer := !isUnparseableVersionSentinel(assetVersion)
	hasBounds := cleanBound(pkg.VersionStart) != "" ||
		cleanBound(pkg.VersionEnd) != "" ||
		cleanBound(pkg.FixedVersion) != "" ||
		extractPinnedPackageVersion(pkg) != ""

	switch {
	case !hasAssetVer && !hasBounds:
		return "asset version and advisory version range unspecified"
	case !hasAssetVer:
		return fmt.Sprintf("asset version unspecified (advisory range: %s)", DescribeVersionRange(pkg))
	case !hasBounds:
		return fmt.Sprintf("advisory lacks version range bounds (asset version: %s)", assetVersion)
	default:
		return fmt.Sprintf("version %q could not be decisively compared against %s", assetVersion, DescribeVersionRange(pkg))
	}
}

type resolvedTarget struct {
	key  targetKey
	vuln *domain.Vulnerability
}

func resolvePackageTargets(bundle *advisoryBundle, pkg *domain.AffectedPackage) []resolvedTarget {
	if pkg.VulnerabilityID != nil && *pkg.VulnerabilityID != uuid.Nil {
		if v, ok := bundle.vulnByID[*pkg.VulnerabilityID]; ok {
			return []resolvedTarget{{
				key:  targetKey{isVuln: true, id: v.ID},
				vuln: v,
			}}
		}
	}
	return resolveAdvisoryTargets(bundle)
}

func resolveAdvisoryTargets(bundle *advisoryBundle) []resolvedTarget {
	if len(bundle.vulns) > 0 {
		out := make([]resolvedTarget, 0, len(bundle.vulns))
		for _, v := range bundle.vulns {
			out = append(out, resolvedTarget{
				key:  targetKey{isVuln: true, id: v.ID},
				vuln: v,
			})
		}
		return out
	}
	return []resolvedTarget{{
		key:  targetKey{isVuln: false, id: bundle.advisory.ID},
		vuln: nil,
	}}
}

func buildCandidate(
	vuln *domain.Vulnerability,
	adv *domain.Advisory,
	conf domain.MatchConfidence,
	reason string,
	evalTime time.Time,
) ExposureCandidate {
	advID := adv.ID
	cand := ExposureCandidate{
		AdvisoryID:      &advID,
		AdvisoryTitle:   adv.Title,
		Severity:        adv.Severity,
		CVSSScore:       copyFloatPtr(adv.CVSSScore),
		MatchConfidence: conf,
		MatchedReason:   reason,
		EvaluatedAt:     evalTime,
	}
	if vuln != nil {
		vid := vuln.ID
		cand.VulnerabilityID = &vid
		cand.CVEID = vuln.CVEID
		if vuln.Title != "" && cand.AdvisoryTitle == "" {
			cand.AdvisoryTitle = vuln.Title
		}
		if vuln.CanonicalSeverity.IsValid() {
			cand.Severity = vuln.CanonicalSeverity
		}
		if vuln.CanonicalCVSSScore != nil {
			cand.CVSSScore = copyFloatPtr(vuln.CanonicalCVSSScore)
		}
		cand.IsKEV = vuln.IsKEV
	}
	if !cand.Severity.IsValid() {
		cand.Severity = domain.SeverityUnknown
	}
	return cand
}

func candidateToExposure(asset *domain.Asset, cand ExposureCandidate, evalTime time.Time) *domain.Exposure {
	return &domain.Exposure{
		TeamID:          asset.TeamID,
		AssetID:         asset.ID,
		VulnerabilityID: copyUUIDPtr(cand.VulnerabilityID),
		AdvisoryID:      copyUUIDPtr(cand.AdvisoryID),
		MatchConfidence: cand.MatchConfidence,
		MatchedReason:   cand.MatchedReason,
		FirstDetectedAt: evalTime,
		LastEvaluatedAt: evalTime,
	}
}

func copyFloatPtr(v *float64) *float64 {
	if v == nil {
		return nil
	}
	c := *v
	return &c
}

func copyUUIDPtr(id *uuid.UUID) *uuid.UUID {
	if id == nil || *id == uuid.Nil {
		return nil
	}
	c := *id
	return &c
}

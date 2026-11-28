package matching

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/ChangChunCheng/secra/internal/domain"
)

// Supported batch import formats.
const (
	ImportFormatCycloneDXJSON = "cyclonedx_json"
	ImportFormatCSV           = "csv"
	ImportFormatJSON          = "json"
)

// ImportedAsset is a normalized Asset record produced by batch SBOM/CSV/JSON parsers.
type ImportedAsset struct {
	Name         string
	AssetType    string
	VendorNorm   string
	ProductNorm  string
	Version      string
	CPE          string
	PURL         string
	Keywords     []string
	SourceFormat string
	Metadata     map[string]any
}

// ImportRowError describes a non-fatal per-row or per-component warning/error during batch import.
type ImportRowError struct {
	RowIndex   int
	Identifier string
	Message    string
	Skipped    bool
}

func (e ImportRowError) String() string {
	if e.Identifier != "" {
		return fmt.Sprintf("row %d (%s): %s", e.RowIndex, e.Identifier, e.Message)
	}
	return fmt.Sprintf("row %d: %s", e.RowIndex, e.Message)
}

// ParseAssets parses a batch asset payload in cyclonedx_json, csv, or json format.
// Returns normalized ImportedAssets, non-fatal per-row warnings, and a fatal error if the
// format is unsupported or the top-level document cannot be parsed.
func ParseAssets(format string, payload []byte) ([]ImportedAsset, []string, error) {
	assets, rowErrs, err := ParseAssetsDetailed(format, payload)
	if err != nil {
		return nil, nil, err
	}
	warnings := make([]string, 0, len(rowErrs))
	for _, re := range rowErrs {
		warnings = append(warnings, re.String())
	}
	return assets, warnings, nil
}

// ParseAssetsDetailed parses a batch asset payload and returns structured per-row errors
// alongside normalized ImportedAssets.
func ParseAssetsDetailed(format string, payload []byte) ([]ImportedAsset, []ImportRowError, error) {
	trimmed := bytes.TrimPrefix(payload, []byte{0xEF, 0xBB, 0xBF}) // Strip UTF-8 BOM if present.
	if len(bytes.TrimSpace(trimmed)) == 0 {
		return nil, nil, fmt.Errorf("%w: import payload is empty", domain.ErrInvalidInput)
	}

	switch normalizeImportFormat(format) {
	case ImportFormatCycloneDXJSON:
		return parseCycloneDXJSON(trimmed)
	case ImportFormatCSV:
		return parseCSVAssets(trimmed)
	case ImportFormatJSON:
		return parseJSONAssets(trimmed)
	default:
		return nil, nil, fmt.Errorf("%w: unsupported import format %q (supported: cyclonedx_json, csv, json)", domain.ErrInvalidInput, format)
	}
}

func normalizeImportFormat(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "cyclonedx_json", "cyclonedx", "cdx", "cdx_json", "sbom":
		return ImportFormatCycloneDXJSON
	case "csv":
		return ImportFormatCSV
	case "json":
		return ImportFormatJSON
	default:
		return ""
	}
}

// --- CycloneDX 1.4 / 1.5 JSON SBOM parser ---

type cycloneDXBOM struct {
	BOMFormat   string               `json:"bomFormat"`
	SpecVersion string               `json:"specVersion"`
	Components  []cycloneDXComponent `json:"components"`
}

type cycloneDXComponent struct {
	Type       string               `json:"type"`
	BOMRef     string               `json:"bom-ref"`
	Group      string               `json:"group"`
	Name       string               `json:"name"`
	Version    string               `json:"version"`
	Publisher  string               `json:"publisher"`
	Author     string               `json:"author"`
	Supplier   *cycloneDXOrg        `json:"supplier"`
	CPE        string               `json:"cpe"`
	PURL       string               `json:"purl"`
	Components []cycloneDXComponent `json:"components"`
}

type cycloneDXOrg struct {
	Name string `json:"name"`
}

func parseCycloneDXJSON(payload []byte) ([]ImportedAsset, []ImportRowError, error) {
	var bom cycloneDXBOM
	if err := json.Unmarshal(payload, &bom); err != nil {
		return nil, nil, fmt.Errorf("%w: invalid CycloneDX JSON: %v", domain.ErrInvalidInput, err)
	}
	if bom.BOMFormat != "" && !strings.EqualFold(strings.TrimSpace(bom.BOMFormat), "CycloneDX") {
		return nil, nil, fmt.Errorf("%w: unexpected bomFormat %q, expected CycloneDX", domain.ErrInvalidInput, bom.BOMFormat)
	}

	var flat []cycloneDXComponent
	var flatten func(comps []cycloneDXComponent)
	flatten = func(comps []cycloneDXComponent) {
		for _, c := range comps {
			flat = append(flat, c)
			if len(c.Components) > 0 {
				flatten(c.Components)
			}
		}
	}
	flatten(bom.Components)

	assets := make([]ImportedAsset, 0, len(flat))
	var rowErrs []ImportRowError

	for idx, comp := range flat {
		rowNum := idx + 1
		name := strings.TrimSpace(comp.Name)
		cpeStr := strings.TrimSpace(comp.CPE)
		purlStr := strings.TrimSpace(comp.PURL)
		version := strings.TrimSpace(comp.Version)

		// Extract vendor preference: group -> publisher -> supplier.name -> author.
		vendor := strings.TrimSpace(comp.Group)
		if vendor == "" {
			vendor = strings.TrimSpace(comp.Publisher)
		}
		if vendor == "" && comp.Supplier != nil {
			vendor = strings.TrimSpace(comp.Supplier.Name)
		}
		if vendor == "" {
			vendor = strings.TrimSpace(comp.Author)
		}

		// Validate CPE/PURL if supplied, recording non-fatal warnings and ignoring invalid strings.
		if cpeStr != "" {
			if _, err := ParseCPE(cpeStr); err != nil {
				rowErrs = append(rowErrs, ImportRowError{
					RowIndex:   rowNum,
					Identifier: firstNonEmpty(name, cpeStr),
					Message:    fmt.Sprintf("ignoring invalid CPE %q: %v", cpeStr, err),
				})
				cpeStr = ""
			}
		}
		if purlStr != "" {
			if _, err := ParsePURL(purlStr); err != nil {
				rowErrs = append(rowErrs, ImportRowError{
					RowIndex:   rowNum,
					Identifier: firstNonEmpty(name, purlStr),
					Message:    fmt.Sprintf("ignoring invalid PURL %q: %v", purlStr, err),
				})
				purlStr = ""
			}
		}

		vendorNorm, productNorm, effVersion := DeriveIdentifiers(vendor, name, version, cpeStr, purlStr)
		if name == "" {
			name = firstNonEmpty(productNorm, purlStr, cpeStr)
		}
		if name == "" && productNorm == "" && cpeStr == "" && purlStr == "" {
			rowErrs = append(rowErrs, ImportRowError{
				RowIndex:   rowNum,
				Identifier: comp.BOMRef,
				Message:    "skipped component with empty name, cpe, and purl",
				Skipped:    true,
			})
			continue
		}

		meta := map[string]any{}
		if bom.SpecVersion != "" {
			meta["cyclonedx_spec_version"] = bom.SpecVersion
		}
		if comp.BOMRef != "" {
			meta["bom_ref"] = comp.BOMRef
		}
		if comp.Group != "" {
			meta["group"] = comp.Group
		}
		if comp.Publisher != "" {
			meta["publisher"] = comp.Publisher
		}

		assets = append(assets, ImportedAsset{
			Name:         name,
			AssetType:    normalizeAssetType(comp.Type, "library"),
			VendorNorm:   vendorNorm,
			ProductNorm:  productNorm,
			Version:      effVersion,
			CPE:          cpeStr,
			PURL:         purlStr,
			Keywords:     []string{},
			SourceFormat: ImportFormatCycloneDXJSON,
			Metadata:     meta,
		})
	}

	return assets, rowErrs, nil
}

// --- Header-aware CSV parser ---

func parseCSVAssets(payload []byte) ([]ImportedAsset, []ImportRowError, error) {
	reader := csv.NewReader(bytes.NewReader(payload))
	reader.FieldsPerRecord = -1 // Allow variable trailing columns; report cleanly per row.
	reader.TrimLeadingSpace = true

	headerRow, err := reader.Read()
	if err != nil {
		return nil, nil, fmt.Errorf("%w: failed to read CSV header: %v", domain.ErrInvalidInput, err)
	}

	colIndex := make(map[string]int, len(headerRow))
	for i, rawHeader := range headerRow {
		canon := canonicalCSVHeader(rawHeader)
		if canon != "" {
			if _, exists := colIndex[canon]; !exists {
				colIndex[canon] = i
			}
		}
	}
	if len(colIndex) == 0 {
		return nil, nil, fmt.Errorf("%w: CSV header contains no recognized asset columns", domain.ErrInvalidInput)
	}

	getField := func(row []string, key string) string {
		idx, ok := colIndex[key]
		if !ok || idx < 0 || idx >= len(row) {
			return ""
		}
		return strings.TrimSpace(row[idx])
	}

	var assets []ImportedAsset
	var rowErrs []ImportRowError
	rowNum := 1 // header is row 1; first data row is row 2

	for {
		row, err := reader.Read()
		if err == io.EOF {
			break
		}
		rowNum++
		if err != nil {
			rowErrs = append(rowErrs, ImportRowError{
				RowIndex: rowNum,
				Message:  fmt.Sprintf("malformed CSV row: %v", err),
				Skipped:  true,
			})
			continue
		}
		if isBlankCSVRow(row) {
			continue
		}

		name := getField(row, "name")
		assetType := getField(row, "asset_type")
		vendor := getField(row, "vendor")
		product := getField(row, "product")
		version := getField(row, "version")
		cpeStr := getField(row, "cpe")
		purlStr := getField(row, "purl")
		keywords := splitKeywords(getField(row, "keywords"))

		if cpeStr != "" {
			if _, parseErr := ParseCPE(cpeStr); parseErr != nil {
				rowErrs = append(rowErrs, ImportRowError{
					RowIndex:   rowNum,
					Identifier: firstNonEmpty(name, product, cpeStr),
					Message:    fmt.Sprintf("invalid CPE %q: %v", cpeStr, parseErr),
				})
				cpeStr = ""
			}
		}
		if purlStr != "" {
			if _, parseErr := ParsePURL(purlStr); parseErr != nil {
				rowErrs = append(rowErrs, ImportRowError{
					RowIndex:   rowNum,
					Identifier: firstNonEmpty(name, product, purlStr),
					Message:    fmt.Sprintf("invalid PURL %q: %v", purlStr, parseErr),
				})
				purlStr = ""
			}
		}

		vendorNorm, productNorm, effVersion := DeriveIdentifiers(vendor, product, version, cpeStr, purlStr)
		if name == "" {
			switch {
			case vendorNorm != "" && productNorm != "":
				name = vendorNorm + " " + productNorm
			default:
				name = firstNonEmpty(productNorm, purlStr, cpeStr)
			}
		}

		if name == "" && productNorm == "" && cpeStr == "" && purlStr == "" && len(keywords) == 0 {
			rowErrs = append(rowErrs, ImportRowError{
				RowIndex: rowNum,
				Message:  "skipped row missing asset identifiers (name, product, cpe, purl, or keywords)",
				Skipped:  true,
			})
			continue
		}
		if name == "" && len(keywords) > 0 {
			name = keywords[0]
		}

		assets = append(assets, ImportedAsset{
			Name:         name,
			AssetType:    normalizeAssetType(assetType, "software"),
			VendorNorm:   vendorNorm,
			ProductNorm:  productNorm,
			Version:      effVersion,
			CPE:          cpeStr,
			PURL:         purlStr,
			Keywords:     keywords,
			SourceFormat: ImportFormatCSV,
			Metadata:     map[string]any{},
		})
	}

	return assets, rowErrs, nil
}

func canonicalCSVHeader(raw string) string {
	key := strings.ToLower(strings.TrimSpace(raw))
	key = strings.ReplaceAll(key, " ", "_")
	key = strings.ReplaceAll(key, "-", "_")
	switch key {
	case "name", "asset_name", "component", "title":
		return "name"
	case "asset_type", "type", "kind", "category":
		return "asset_type"
	case "vendor", "vendor_norm", "publisher", "manufacturer", "group", "org":
		return "vendor"
	case "product", "product_norm", "package", "software", "artifact":
		return "product"
	case "version", "ver", "release":
		return "version"
	case "cpe", "cpe23", "cpe_23", "cpe_uri":
		return "cpe"
	case "purl", "package_url":
		return "purl"
	case "keywords", "tags":
		return "keywords"
	default:
		return ""
	}
}

func isBlankCSVRow(row []string) bool {
	for _, cell := range row {
		if strings.TrimSpace(cell) != "" {
			return false
		}
	}
	return true
}

// --- Structured JSON parser (array or {"assets": [...]}) ---

type jsonAssetItem struct {
	Name        string         `json:"name"`
	AssetType   string         `json:"asset_type"`
	Type        string         `json:"type"`
	Vendor      string         `json:"vendor"`
	VendorNorm  string         `json:"vendor_norm"`
	Product     string         `json:"product"`
	ProductNorm string         `json:"product_norm"`
	Version     string         `json:"version"`
	CPE         string         `json:"cpe"`
	PURL        string         `json:"purl"`
	Keywords    []string       `json:"keywords"`
	Metadata    map[string]any `json:"metadata"`
}

type jsonAssetEnvelope struct {
	Assets []jsonAssetItem `json:"assets"`
}

func parseJSONAssets(payload []byte) ([]ImportedAsset, []ImportRowError, error) {
	trimmed := bytes.TrimSpace(payload)
	var items []jsonAssetItem

	switch trimmed[0] {
	case '[':
		if err := json.Unmarshal(trimmed, &items); err != nil {
			return nil, nil, fmt.Errorf("%w: invalid JSON asset array: %v", domain.ErrInvalidInput, err)
		}
	case '{':
		var env jsonAssetEnvelope
		if err := json.Unmarshal(trimmed, &env); err != nil {
			return nil, nil, fmt.Errorf("%w: invalid JSON asset object: %v", domain.ErrInvalidInput, err)
		}
		if env.Assets == nil {
			return nil, nil, fmt.Errorf("%w: JSON object must contain an \"assets\" array", domain.ErrInvalidInput)
		}
		items = env.Assets
	default:
		return nil, nil, fmt.Errorf("%w: JSON import payload must be an array or {\"assets\": [...]}", domain.ErrInvalidInput)
	}

	assets := make([]ImportedAsset, 0, len(items))
	var rowErrs []ImportRowError

	for idx, item := range items {
		rowNum := idx + 1
		name := strings.TrimSpace(item.Name)
		assetType := firstNonEmpty(item.AssetType, item.Type)
		vendor := firstNonEmpty(item.VendorNorm, item.Vendor)
		product := firstNonEmpty(item.ProductNorm, item.Product)
		version := strings.TrimSpace(item.Version)
		cpeStr := strings.TrimSpace(item.CPE)
		purlStr := strings.TrimSpace(item.PURL)
		keywords := cleanKeywordsSlice(item.Keywords)

		if cpeStr != "" {
			if _, parseErr := ParseCPE(cpeStr); parseErr != nil {
				rowErrs = append(rowErrs, ImportRowError{
					RowIndex:   rowNum,
					Identifier: firstNonEmpty(name, product, cpeStr),
					Message:    fmt.Sprintf("invalid CPE %q: %v", cpeStr, parseErr),
				})
				cpeStr = ""
			}
		}
		if purlStr != "" {
			if _, parseErr := ParsePURL(purlStr); parseErr != nil {
				rowErrs = append(rowErrs, ImportRowError{
					RowIndex:   rowNum,
					Identifier: firstNonEmpty(name, product, purlStr),
					Message:    fmt.Sprintf("invalid PURL %q: %v", purlStr, parseErr),
				})
				purlStr = ""
			}
		}

		vendorNorm, productNorm, effVersion := DeriveIdentifiers(vendor, product, version, cpeStr, purlStr)
		if name == "" {
			switch {
			case vendorNorm != "" && productNorm != "":
				name = vendorNorm + " " + productNorm
			default:
				name = firstNonEmpty(productNorm, purlStr, cpeStr)
			}
		}
		if name == "" && productNorm == "" && cpeStr == "" && purlStr == "" && len(keywords) == 0 {
			rowErrs = append(rowErrs, ImportRowError{
				RowIndex: rowNum,
				Message:  "skipped JSON entry missing asset identifiers (name, product, cpe, purl, or keywords)",
				Skipped:  true,
			})
			continue
		}
		if name == "" && len(keywords) > 0 {
			name = keywords[0]
		}

		meta := item.Metadata
		if meta == nil {
			meta = map[string]any{}
		}

		assets = append(assets, ImportedAsset{
			Name:         name,
			AssetType:    normalizeAssetType(assetType, "software"),
			VendorNorm:   vendorNorm,
			ProductNorm:  productNorm,
			Version:      effVersion,
			CPE:          cpeStr,
			PURL:         purlStr,
			Keywords:     keywords,
			SourceFormat: ImportFormatJSON,
			Metadata:     meta,
		})
	}

	return assets, rowErrs, nil
}

func normalizeAssetType(raw, fallback string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "":
		return fallback
	case "operating-system", "operating_system", "os":
		return "os"
	case "device", "hardware", "appliance":
		return "hardware"
	case "library", "application", "framework", "firmware", "container", "service", "platform", "software":
		return strings.ToLower(strings.TrimSpace(raw))
	default:
		return strings.ToLower(strings.TrimSpace(raw))
	}
}

func splitKeywords(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return []string{}
	}
	parts := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ';' || r == '|' || r == ','
	})
	return cleanKeywordsSlice(parts)
}

func cleanKeywordsSlice(in []string) []string {
	if len(in) == 0 {
		return []string{}
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, k := range in {
		trimmed := strings.TrimSpace(k)
		if trimmed == "" {
			continue
		}
		low := strings.ToLower(trimmed)
		if _, dup := seen[low]; dup {
			continue
		}
		seen[low] = struct{}{}
		out = append(out, trimmed)
	}
	return out
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if trimmed := strings.TrimSpace(v); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

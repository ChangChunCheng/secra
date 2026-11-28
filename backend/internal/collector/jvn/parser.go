package jvn

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/ChangChunCheng/secra/internal/collector"
	"github.com/ChangChunCheng/secra/internal/domain"
	"github.com/ChangChunCheng/secra/internal/ingest"
)

var (
	jvnIDRegex = regexp.MustCompile(`(?i)\b(?:JVNDB-\d{4}-\d{4,8}|JVNVU#\d{6,10}|JVN#\d{6,10})\b`)
)

type rdfDocument struct {
	Items  []rdfItem
	Status *myJVNStatus
}

type myJVNStatus struct {
	Version     string `json:"version,omitempty"`
	Method      string `json:"method,omitempty"`
	Lang        string `json:"lang,omitempty"`
	RetCd       string `json:"ret_cd,omitempty"`
	ErrCd       string `json:"err_cd,omitempty"`
	ErrMsg      string `json:"err_msg,omitempty"`
	TotalRes    int    `json:"total_res,omitempty"`
	TotalResRet int    `json:"total_res_ret,omitempty"`
	FirstRes    int    `json:"first_res,omitempty"`
	Feed        string `json:"feed,omitempty"`
}

type rdfItem struct {
	About       string    `json:"about,omitempty"`
	Title       string    `json:"title,omitempty"`
	Link        string    `json:"link,omitempty"`
	Description string    `json:"description,omitempty"`
	Identifier  string    `json:"identifier,omitempty"`
	Date        string    `json:"dc_date,omitempty"`
	Issued      string    `json:"issued,omitempty"`
	Modified    string    `json:"modified,omitempty"`
	References  []secRef  `json:"references,omitempty"`
	CVSSList    []secCVSS `json:"cvss,omitempty"`
	CPEList     []secCPE  `json:"cpe,omitempty"`
}

type secRef struct {
	Source string `json:"source,omitempty"`
	ID     string `json:"id,omitempty"`
	Title  string `json:"title,omitempty"`
	URL    string `json:"url,omitempty"`
}

type secCVSS struct {
	Version  string `json:"version,omitempty"`
	Type     string `json:"type,omitempty"`
	Score    string `json:"score,omitempty"`
	Severity string `json:"severity,omitempty"`
	Vector   string `json:"vector,omitempty"`
}

type secCPE struct {
	Version string `json:"version,omitempty"`
	Vendor  string `json:"vendor,omitempty"`
	Product string `json:"product,omitempty"`
	Value   string `json:"value,omitempty"`
}

func parseRDF(data []byte) (*rdfDocument, error) {
	dec := xml.NewDecoder(bytes.NewReader(data))
	doc := &rdfDocument{}

	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("xml decode error: %w", err)
		}

		start, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}

		switch start.Name.Local {
		case "item":
			item, err := decodeRDFItem(dec, start)
			if err != nil {
				return nil, err
			}
			doc.Items = append(doc.Items, item)
		case "Status":
			doc.Status = decodeStatus(start)
			if err := dec.Skip(); err != nil {
				return nil, err
			}
		}
	}

	return doc, nil
}

func decodeRDFItem(dec *xml.Decoder, start xml.StartElement) (rdfItem, error) {
	var item rdfItem
	for _, attr := range start.Attr {
		if attr.Name.Local == "about" {
			item.About = strings.TrimSpace(attr.Value)
		}
	}

	for {
		tok, err := dec.Token()
		if err != nil {
			return item, err
		}

		switch t := tok.(type) {
		case xml.EndElement:
			if t.Name.Local == "item" {
				return item, nil
			}
		case xml.StartElement:
			switch t.Name.Local {
			case "title":
				val, err := readElementText(dec)
				if err != nil {
					return item, err
				}
				item.Title = strings.TrimSpace(val)
			case "link":
				val, err := readElementText(dec)
				if err != nil {
					return item, err
				}
				item.Link = strings.TrimSpace(val)
			case "description":
				val, err := readElementText(dec)
				if err != nil {
					return item, err
				}
				item.Description = strings.TrimSpace(val)
			case "identifier":
				val, err := readElementText(dec)
				if err != nil {
					return item, err
				}
				val = strings.TrimSpace(val)
				if val != "" && item.Identifier == "" {
					item.Identifier = val
				}
			case "date":
				val, err := readElementText(dec)
				if err != nil {
					return item, err
				}
				item.Date = strings.TrimSpace(val)
			case "issued":
				val, err := readElementText(dec)
				if err != nil {
					return item, err
				}
				item.Issued = strings.TrimSpace(val)
			case "modified":
				val, err := readElementText(dec)
				if err != nil {
					return item, err
				}
				item.Modified = strings.TrimSpace(val)
			case "references":
				ref := secRef{}
				for _, attr := range t.Attr {
					switch attr.Name.Local {
					case "source":
						ref.Source = strings.TrimSpace(attr.Value)
					case "id":
						ref.ID = strings.TrimSpace(attr.Value)
					case "title":
						ref.Title = strings.TrimSpace(attr.Value)
					}
				}
				val, err := readElementText(dec)
				if err != nil {
					return item, err
				}
				ref.URL = strings.TrimSpace(val)
				item.References = append(item.References, ref)
			case "cvss":
				cv := secCVSS{}
				for _, attr := range t.Attr {
					switch attr.Name.Local {
					case "version":
						cv.Version = strings.TrimSpace(attr.Value)
					case "type":
						cv.Type = strings.TrimSpace(attr.Value)
					case "score":
						cv.Score = strings.TrimSpace(attr.Value)
					case "severity":
						cv.Severity = strings.TrimSpace(attr.Value)
					case "vector":
						cv.Vector = strings.TrimSpace(attr.Value)
					}
				}
				if err := dec.Skip(); err != nil {
					return item, err
				}
				item.CVSSList = append(item.CVSSList, cv)
			case "cpe":
				cp := secCPE{}
				for _, attr := range t.Attr {
					switch attr.Name.Local {
					case "version":
						cp.Version = strings.TrimSpace(attr.Value)
					case "vendor":
						cp.Vendor = strings.TrimSpace(attr.Value)
					case "product":
						cp.Product = strings.TrimSpace(attr.Value)
					}
				}
				val, err := readElementText(dec)
				if err != nil {
					return item, err
				}
				cp.Value = strings.TrimSpace(val)
				item.CPEList = append(item.CPEList, cp)
			default:
				if err := dec.Skip(); err != nil {
					return item, err
				}
			}
		}
	}
}

func decodeStatus(start xml.StartElement) *myJVNStatus {
	st := &myJVNStatus{}
	for _, attr := range start.Attr {
		switch attr.Name.Local {
		case "version":
			st.Version = strings.TrimSpace(attr.Value)
		case "method":
			st.Method = strings.TrimSpace(attr.Value)
		case "lang":
			st.Lang = strings.TrimSpace(attr.Value)
		case "retCd":
			st.RetCd = strings.TrimSpace(attr.Value)
		case "errCd":
			st.ErrCd = strings.TrimSpace(attr.Value)
		case "errMsg":
			st.ErrMsg = strings.TrimSpace(attr.Value)
		case "feed":
			st.Feed = strings.TrimSpace(attr.Value)
		case "totalRes":
			st.TotalRes, _ = strconv.Atoi(strings.TrimSpace(attr.Value))
		case "totalResRet":
			st.TotalResRet, _ = strconv.Atoi(strings.TrimSpace(attr.Value))
		case "firstRes":
			st.FirstRes, _ = strconv.Atoi(strings.TrimSpace(attr.Value))
		}
	}
	return st
}

func readElementText(dec *xml.Decoder) (string, error) {
	var b strings.Builder
	depth := 1
	for depth > 0 {
		tok, err := dec.Token()
		if err != nil {
			return "", err
		}
		switch t := tok.(type) {
		case xml.CharData:
			b.Write(t)
		case xml.StartElement:
			depth++
		case xml.EndElement:
			depth--
		}
	}
	return b.String(), nil
}

func normalizeItem(item rdfItem) (collector.NormalizedAdvisory, bool) {
	externalID := resolveExternalID(item)
	if externalID == "" {
		return collector.NormalizedAdvisory{}, false
	}

	sourceURL := strings.TrimSpace(item.Link)
	if sourceURL == "" {
		sourceURL = strings.TrimSpace(item.About)
	}

	publishedAt := firstValidTime(item.Issued, item.Date, item.Modified)
	updatedAt := firstValidTime(item.Modified, item.Date, item.Issued)
	if updatedAt.IsZero() {
		updatedAt = publishedAt
	}
	if publishedAt.IsZero() {
		publishedAt = updatedAt
	}

	cveIDs, cwes, refs, extraTags := extractReferencesAndIDs(item, sourceURL)
	cvssScore, cvssVector, severity := selectPrimaryCVSS(item.CVSSList)
	affected := extractAffectedPackages(item.CPEList)

	title := strings.TrimSpace(item.Title)
	if title == "" {
		title = externalID
	}
	summary := strings.TrimSpace(item.Description)
	if summary == "" {
		summary = title
	}

	markdown := buildMarkdown(externalID, title, summary, sourceURL, cveIDs, cwes, cvssScore, cvssVector, severity, affected, refs)
	rawPayload, _ := json.Marshal(item)

	tags := append([]string{"lang:ja"}, extraTags...)
	tags = ingest.NormalizeTags(tags)

	adv := collector.NormalizedAdvisory{
		ExternalID:       externalID,
		Region:           "JP",
		Title:            title,
		Summary:          summary,
		ContentMarkdown:  markdown,
		SourceURL:        sourceURL,
		Severity:         severity,
		CVSSScore:        cvssScore,
		CVSSVector:       cvssVector,
		Tags:             tags,
		CWEs:             cwes,
		CVEIDs:           cveIDs,
		ExtractCVEs:      false,
		AffectedPackages: affected,
		References:       refs,
		PublishedAt:      publishedAt,
		UpdatedAt:        updatedAt,
		RawPayload:       rawPayload,
	}

	return adv, true
}

func resolveExternalID(item rdfItem) string {
	if id := strings.TrimSpace(item.Identifier); id != "" {
		return id
	}
	for _, ref := range item.References {
		if strings.EqualFold(ref.Source, "JVNDB") || strings.EqualFold(ref.Source, "JVNVU") || strings.EqualFold(ref.Source, "JVN") {
			if id := strings.TrimSpace(ref.ID); id != "" {
				return id
			}
		}
	}
	for _, candidate := range []string{item.Link, item.About, item.Title} {
		if m := jvnIDRegex.FindString(candidate); m != "" {
			return strings.ToUpper(m)
		}
	}
	if link := strings.TrimSpace(item.Link); link != "" {
		return link
	}
	return strings.TrimSpace(item.About)
}

func extractReferencesAndIDs(item rdfItem, sourceURL string) (cveIDs []string, cwes []string, refs []collector.NormalizedReference, extraTags []string) {
	cveSet := make(map[string]struct{})
	cweInputs := make([]string, 0)
	seenRef := make(map[string]struct{})

	addRef := func(rawURL, refType, label string, tags []string) {
		rawURL = strings.TrimSpace(rawURL)
		if rawURL == "" {
			return
		}
		parsed, err := url.Parse(rawURL)
		if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") {
			return
		}
		if _, dup := seenRef[rawURL]; dup {
			return
		}
		seenRef[rawURL] = struct{}{}
		refs = append(refs, collector.NormalizedReference{
			URL:     rawURL,
			RefType: refType,
			Label:   strings.TrimSpace(label),
			Tags:    tags,
		})
	}

	// Check sec:identifier in case a CVE ID appears there directly.
	for _, id := range ingest.ExtractCVEIDs(item.Identifier) {
		cveSet[id] = struct{}{}
	}

	for _, r := range item.References {
		srcUpper := strings.ToUpper(strings.TrimSpace(r.Source))
		if srcUpper == "CVE" || ingest.IsValidCVEID(r.ID) {
			for _, id := range ingest.ExtractCVEIDs(r.ID, r.URL) {
				cveSet[id] = struct{}{}
			}
		} else {
			// Also extract CVE IDs if explicitly embedded in ref ID.
			for _, id := range ingest.ExtractCVEIDs(r.ID) {
				cveSet[id] = struct{}{}
			}
		}

		if srcUpper == "CWE" || strings.HasPrefix(strings.ToUpper(r.ID), "CWE-") {
			cweInputs = append(cweInputs, r.ID)
		}

		if srcUpper == "JVN" || srcUpper == "JVNVU" {
			if r.ID != "" {
				extraTags = append(extraTags, r.ID)
			}
		}

		label := r.Title
		if label == "" {
			label = r.ID
		}
		addRef(r.URL, mapSecRefType(srcUpper), label, nil)
	}

	// Also extract any CVE IDs mentioned in title or description.
	for _, id := range ingest.ExtractCVEIDs(item.Title, item.Description) {
		cveSet[id] = struct{}{}
	}

	if sourceURL != "" {
		addRef(sourceURL, "advisory", item.Identifier, nil)
	}

	if len(cveSet) > 0 {
		cveIDs = make([]string, 0, len(cveSet))
		for id := range cveSet {
			cveIDs = append(cveIDs, id)
		}
		sort.Strings(cveIDs)
	}

	cwes = ingest.NormalizeCWEIDs(cweInputs...)
	return cveIDs, cwes, refs, extraTags
}

func mapSecRefType(sourceUpper string) string {
	switch sourceUpper {
	case "CVE":
		return "cve"
	case "CWE":
		return "cwe"
	case "JVN", "JVNDB", "JVNVU", "NVD", "CERT/CC", "US-CERT", "CISA":
		return "advisory"
	case "VENDOR":
		return "vendor"
	default:
		return "reference"
	}
}

func selectPrimaryCVSS(list []secCVSS) (*float64, string, string) {
	if len(list) == 0 {
		return nil, "", string(domain.SeverityUnknown)
	}

	bestIdx := -1
	bestRank := -1

	for i, c := range list {
		rank := cvssVersionRank(c.Version, c.Type)
		if rank > bestRank {
			bestRank = rank
			bestIdx = i
		}
	}

	if bestIdx < 0 {
		return nil, "", string(domain.SeverityUnknown)
	}

	chosen := list[bestIdx]
	var scorePtr *float64
	if s, err := strconv.ParseFloat(strings.TrimSpace(chosen.Score), 64); err == nil && s >= 0 && s <= 10.0 {
		scorePtr = &s
	}

	sev := normalizeSeverity(chosen.Severity)
	if sev == string(domain.SeverityUnknown) && scorePtr != nil {
		sev = string(ingest.SeverityFromCVSS(*scorePtr))
	}

	return scorePtr, strings.TrimSpace(chosen.Vector), sev
}

func cvssVersionRank(version, cvssType string) int {
	v := strings.TrimSpace(version)
	rank := 0
	switch {
	case strings.HasPrefix(v, "4"):
		rank = 400
	case strings.HasPrefix(v, "3.1"):
		rank = 310
	case strings.HasPrefix(v, "3.0"), v == "3":
		rank = 300
	case strings.HasPrefix(v, "2"):
		rank = 200
	default:
		rank = 100
	}

	t := strings.ToLower(strings.TrimSpace(cvssType))
	if t == "" || t == "base" {
		rank += 10
	}
	return rank
}

func normalizeSeverity(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "critical", "緊急":
		return string(domain.SeverityCritical)
	case "high", "重要", "高":
		return string(domain.SeverityHigh)
	case "medium", "警告", "中":
		return string(domain.SeverityMedium)
	case "low", "注意", "低":
		return string(domain.SeverityLow)
	case "none", "info", "informational":
		return string(domain.SeverityInfo)
	default:
		return string(domain.SeverityUnknown)
	}
}

func extractAffectedPackages(cpeList []secCPE) []collector.NormalizedAffectedPackage {
	if len(cpeList) == 0 {
		return nil
	}

	var pkgs []collector.NormalizedAffectedPackage
	seen := make(map[string]struct{})

	for _, entry := range cpeList {
		cpeVal := strings.TrimSpace(entry.Value)
		vendor := normalizeCPEComponent(entry.Vendor)
		product := normalizeCPEComponent(entry.Product)
		version := ""

		parsedVendor, parsedProduct, parsedVersion := parseCPEFields(cpeVal)
		if vendor == "" {
			vendor = parsedVendor
		}
		if product == "" {
			product = parsedProduct
		}
		version = parsedVersion

		if vendor == "" && product == "" && cpeVal == "" {
			continue
		}

		pkg := collector.NormalizedAffectedPackage{
			VendorNorm:    vendor,
			ProductNorm:   product,
			CPE:           cpeVal,
			VersionScheme: domain.VersionSchemeUnknown,
		}
		if version != "" {
			pkg.VersionScheme = domain.VersionSchemeExact
			pkg.VersionStart = version
			pkg.VersionStartInclusive = true
			pkg.VersionEnd = version
			pkg.VersionEndInclusive = true
		}

		key := fmt.Sprintf("%s|%s|%s|%s", pkg.VendorNorm, pkg.ProductNorm, pkg.CPE, pkg.VersionStart)
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		pkgs = append(pkgs, pkg)
	}

	return pkgs
}

func parseCPEFields(cpe string) (vendor, product, version string) {
	s := strings.TrimSpace(cpe)
	if s == "" {
		return "", "", ""
	}

	// CPE 2.3 format: cpe:2.3:part:vendor:product:version:...
	if strings.HasPrefix(strings.ToLower(s), "cpe:2.3:") {
		parts := strings.Split(s, ":")
		if len(parts) >= 5 {
			vendor = normalizeCPEComponent(parts[3])
			product = normalizeCPEComponent(parts[4])
		}
		if len(parts) >= 6 {
			version = normalizeCPEVersion(parts[5])
		}
		return vendor, product, version
	}

	// CPE 2.2 URI format: cpe:/part:vendor:product:version:...
	if strings.HasPrefix(strings.ToLower(s), "cpe:/") {
		rest := s[len("cpe:/"):]
		parts := strings.Split(rest, ":")
		if len(parts) >= 3 {
			vendor = normalizeCPEComponent(parts[1])
			product = normalizeCPEComponent(parts[2])
		}
		if len(parts) >= 4 {
			version = normalizeCPEVersion(parts[3])
		}
		return vendor, product, version
	}

	return "", "", ""
}

func normalizeCPEComponent(s string) string {
	v := strings.ToLower(strings.TrimSpace(s))
	if v == "" || v == "*" || v == "-" || v == "n/a" {
		return ""
	}
	return v
}

func normalizeCPEVersion(s string) string {
	v := strings.TrimSpace(s)
	if v == "" || v == "*" || v == "-" {
		return ""
	}
	return v
}

func buildMarkdown(
	externalID string,
	title string,
	summary string,
	sourceURL string,
	cveIDs []string,
	cwes []string,
	cvssScore *float64,
	cvssVector string,
	severity string,
	affected []collector.NormalizedAffectedPackage,
	refs []collector.NormalizedReference,
) string {
	var b strings.Builder

	fmt.Fprintf(&b, "# %s (%s)\n\n", title, externalID)

	if summary != "" {
		b.WriteString("## 概要\n\n")
		b.WriteString(summary)
		b.WriteString("\n\n")
	}

	b.WriteString("## 脆弱性情報\n\n")
	fmt.Fprintf(&b, "- **JVNDB ID**: %s\n", externalID)
	if len(cveIDs) > 0 {
		fmt.Fprintf(&b, "- **CVE**: %s\n", strings.Join(cveIDs, ", "))
	} else {
		b.WriteString("- **CVE**: 未採番 (Pre-CVE Advisory)\n")
	}
	if len(cwes) > 0 {
		fmt.Fprintf(&b, "- **CWE**: %s\n", strings.Join(cwes, ", "))
	}
	if cvssScore != nil {
		fmt.Fprintf(&b, "- **CVSS スコア**: %.1f (%s)\n", *cvssScore, severity)
	}
	if cvssVector != "" {
		fmt.Fprintf(&b, "- **CVSS ベクトル**: `%s`\n", cvssVector)
	}
	if sourceURL != "" {
		fmt.Fprintf(&b, "- **参照URL**: %s\n", sourceURL)
	}

	if len(affected) > 0 {
		b.WriteString("\n## 影響を受けるシステム\n\n")
		for _, p := range affected {
			label := strings.TrimSpace(strings.Join([]string{p.VendorNorm, p.ProductNorm}, " / "))
			if p.CPE != "" {
				if label != "" {
					fmt.Fprintf(&b, "- %s (`%s`)\n", label, p.CPE)
				} else {
					fmt.Fprintf(&b, "- `%s`\n", p.CPE)
				}
			} else if label != "" {
				fmt.Fprintf(&b, "- %s\n", label)
			}
		}
	}

	if len(refs) > 0 {
		b.WriteString("\n## 参考情報\n\n")
		for _, r := range refs {
			if r.Label != "" {
				fmt.Fprintf(&b, "- [%s](%s)\n", r.Label, r.URL)
			} else {
				fmt.Fprintf(&b, "- %s\n", r.URL)
			}
		}
	}

	return strings.TrimSpace(b.String())
}

func firstValidTime(candidates ...string) time.Time {
	for _, c := range candidates {
		if t, ok := parseJVNTime(c); ok {
			return t
		}
	}
	return time.Time{}
}

func parseJVNTime(raw string) (time.Time, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}, false
	}

	layouts := []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02T15:04:05-07:00",
		"2006-01-02T15:04-07:00",
		"2006-01-02T15:04:05",
		"2006-01-02 15:04:05",
		"2006-01-02",
	}
	for _, layout := range layouts {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}

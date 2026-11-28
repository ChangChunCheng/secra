package twcert

import (
	"bytes"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"golang.org/x/net/html"

	"github.com/ChangChunCheng/secra/internal/collector"
	"github.com/ChangChunCheng/secra/internal/domain"
	"github.com/ChangChunCheng/secra/internal/ingest"
)

var (
	cvssVectorRegex         = regexp.MustCompile(`CVSS:(?:3\.[01]|4\.0)/[A-Za-z0-9:/._-]+`)
	cvssVersionedScoreRegex = regexp.MustCompile(`(?i)CVSS\s*v?(?:2\.0|3\.[01]|4\.0)\s*(?:(?:base\s*)?score|分數|評分)?\s*[:：=\s]\s*(10\.0|[0-9]\.[0-9])(?:\s|$|[()（）,，;；])`)
	cvssGenericScoreRegex   = regexp.MustCompile(`(?i)CVSS\s*(?:(?:base\s*)?score|分數|評分)?\s*[:：=]\s*(10\.0|[0-9]\.[0-9])(?:\s|$|[()（）,，;；])`)
	versionRangeRegex       = regexp.MustCompile(`(<=|>=|<|>)\s*v?(\d+(?:\.\d+){1,3}(?:[-+][0-9A-Za-z.-]+)?)`)
	zhBeforeVerRegex        = regexp.MustCompile(`v?(\d+(?:\.\d+){1,3}(?:[-+][0-9A-Za-z.-]+)?)\s*(?:(以前|之前|含|以下|及以前|及以下))`)
	multiBlankLineReg       = regexp.MustCompile(`\n{3,}`)
	multiSpaceReg           = regexp.MustCompile(`[ \t\f\r]+`)
)

type parsedDetail struct {
	Title            string
	Summary          string
	TVNID            string
	BodyMarkdown     string
	Remediation      string
	CVSSScore        *float64
	CVSSVector       string
	Severity         string
	CVEIDs           []string
	CWEs             []string
	AffectedPackages []collector.NormalizedAffectedPackage
	References       []collector.NormalizedReference
}

type sectionEntry struct {
	Heading string
	Lines   []string
	Links   []extractedLink
}

type extractedLink struct {
	URL   string
	Label string
}

func parseDetailHTML(raw []byte, pageURL string) (*parsedDetail, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("empty HTML response")
	}
	if !utf8.Valid(trimmed) {
		return nil, fmt.Errorf("invalid UTF-8 HTML payload")
	}
	// Require basic HTML structure markers so corrupt/truncated/non-HTML responses trigger fallback.
	if !bytes.Contains(trimmed, []byte("<")) || !bytes.Contains(trimmed, []byte(">")) {
		return nil, fmt.Errorf("malformed HTML: missing element tags")
	}
	if bytes.Contains(bytes.ToLower(trimmed), []byte("<html")) &&
		!bytes.Contains(bytes.ToLower(trimmed), []byte("</html>")) &&
		!bytes.Contains(bytes.ToLower(trimmed), []byte("</body>")) {
		return nil, fmt.Errorf("malformed HTML: truncated document without closing tags")
	}

	doc, err := html.Parse(bytes.NewReader(trimmed))
	if err != nil {
		return nil, fmt.Errorf("html parse: %w", err)
	}

	root := findContentContainer(doc)
	if root == nil {
		return nil, fmt.Errorf("no HTML content container found")
	}

	bodyMarkdown := renderMarkdown(root, pageURL)
	plainText := normalizeWhitespace(extractPlainText(root))
	if plainText == "" {
		return nil, fmt.Errorf("empty text content in HTML detail page")
	}

	title := extractDocumentTitle(doc, root)
	sections := extractSections(root, pageURL)

	detail := &parsedDetail{
		Title:        title,
		Summary:      extractLeadSummary(sections, plainText),
		TVNID:        extractTVNID(title, plainText),
		BodyMarkdown: bodyMarkdown,
		CVEIDs:       ingest.ExtractCVEIDs(title, plainText),
		CWEs:         ingest.NormalizeCWEIDs(plainText),
		Severity:     string(domain.SeverityUnknown),
	}

	// Extract CVSS vector, score, and severity.
	if vec := cvssVectorRegex.FindString(plainText); vec != "" {
		detail.CVSSVector = vec
	}
	if score, ok := extractCVSSScore(plainText); ok {
		detail.CVSSScore = &score
		detail.Severity = string(ingest.SeverityFromCVSS(score))
	}
	if detail.Severity == string(domain.SeverityUnknown) {
		detail.Severity = detectChineseSeverity(plainText)
	}

	// Extract structured sections: affected products, remediation, references.
	var (
		remediationParts []string
		refLinks         []extractedLink
	)
	for _, sec := range sections {
		headingLower := strings.ToLower(strings.TrimSpace(sec.Heading))
		switch {
		case isAffectedHeading(headingLower):
			detail.AffectedPackages = append(detail.AffectedPackages, parseAffectedLines(sec.Lines)...)
		case isRemediationHeading(headingLower):
			for _, line := range sec.Lines {
				if line != "" {
					remediationParts = append(remediationParts, line)
				}
			}
		case isReferenceHeading(headingLower):
			refLinks = append(refLinks, sec.Links...)
			for _, line := range sec.Lines {
				for _, tok := range strings.Fields(line) {
					if strings.HasPrefix(tok, "http://") || strings.HasPrefix(tok, "https://") {
						refLinks = append(refLinks, extractedLink{URL: strings.TrimRight(tok, ".,;)")})
					}
				}
			}
		}
	}

	// Also collect external links from anywhere in the main content container.
	refLinks = append(refLinks, collectLinks(root, pageURL)...)

	detail.Remediation = strings.TrimSpace(strings.Join(remediationParts, "\n"))
	detail.AffectedPackages = deduplicatePackages(detail.AffectedPackages)
	detail.References = buildReferences(refLinks, pageURL)

	return detail, nil
}

func findContentContainer(doc *html.Node) *html.Node {
	var (
		articleNode *html.Node
		cpNode      *html.Node
		mainNode    *html.Node
		bodyNode    *html.Node
	)

	var walk func(*html.Node)
	walk = func(n *html.Node) {
		if n.Type == html.ElementNode {
			tag := strings.ToLower(n.Data)
			cls := strings.ToLower(getAttr(n, "class"))
			id := strings.ToLower(getAttr(n, "id"))

			switch {
			case (tag == "section" || tag == "div") && (hasToken(cls, "cp") || hasToken(cls, "article-content") || hasToken(cls, "advisory-content") || id == "cp"):
				if cpNode == nil {
					cpNode = n
				}
			case tag == "article":
				if articleNode == nil {
					articleNode = n
				}
			case tag == "main":
				if mainNode == nil {
					mainNode = n
				}
			case tag == "body":
				if bodyNode == nil {
					bodyNode = n
				}
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(doc)

	switch {
	case cpNode != nil:
		return cpNode
	case articleNode != nil:
		return articleNode
	case mainNode != nil:
		return mainNode
	case bodyNode != nil:
		return bodyNode
	default:
		return nil
	}
}

func extractDocumentTitle(doc, root *html.Node) string {
	if h := findFirstElement(root, "h1", "h2"); h != nil {
		if t := normalizeWhitespace(extractPlainText(h)); t != "" {
			return t
		}
	}
	if tNode := findFirstElement(doc, "title"); tNode != nil {
		return normalizeWhitespace(extractPlainText(tNode))
	}
	return ""
}

func findFirstElement(root *html.Node, tags ...string) *html.Node {
	if root == nil {
		return nil
	}
	tagSet := make(map[string]struct{}, len(tags))
	for _, t := range tags {
		tagSet[t] = struct{}{}
	}
	var found *html.Node
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		if found != nil {
			return
		}
		if n.Type == html.ElementNode {
			if _, ok := tagSet[strings.ToLower(n.Data)]; ok {
				found = n
				return
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(root)
	return found
}

// extractSections splits content into logical labeled sections from headings (h2-h4),
// definition lists (dt/dd), and two-column HTML tables (th/td).
func extractSections(root *html.Node, pageURL string) []sectionEntry {
	var sections []sectionEntry
	current := sectionEntry{}

	flushCurrent := func() {
		if current.Heading != "" || len(current.Lines) > 0 || len(current.Links) > 0 {
			sections = append(sections, current)
		}
		current = sectionEntry{}
	}

	var walk func(*html.Node)
	walk = func(n *html.Node) {
		if isIgnoredTag(n) {
			return
		}
		if n.Type == html.ElementNode {
			tag := strings.ToLower(n.Data)
			switch tag {
			case "h2", "h3", "h4":
				flushCurrent()
				current.Heading = normalizeWhitespace(extractPlainText(n))
				return
			case "tr":
				cells := directChildElements(n, "th", "td")
				if len(cells) >= 2 {
					label := normalizeWhitespace(extractPlainText(cells[0]))
					valLines := extractLinesFromNode(cells[1])
					valLinks := collectLinks(cells[1], pageURL)
					if label != "" && (len(valLines) > 0 || len(valLinks) > 0) {
						sections = append(sections, sectionEntry{
							Heading: label,
							Lines:   valLines,
							Links:   valLinks,
						})
						return
					}
				}
			case "li":
				line := normalizeWhitespace(extractPlainText(n))
				if line != "" {
					current.Lines = append(current.Lines, line)
				}
				current.Links = append(current.Links, collectLinks(n, pageURL)...)
				return
			case "p":
				line := normalizeWhitespace(extractPlainText(n))
				if line != "" {
					current.Lines = append(current.Lines, line)
				}
				current.Links = append(current.Links, collectLinks(n, pageURL)...)
				return
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(root)
	flushCurrent()
	return sections
}

func extractLinesFromNode(n *html.Node) []string {
	var lines []string
	var walk func(*html.Node)
	walk = func(cur *html.Node) {
		if isIgnoredTag(cur) {
			return
		}
		if cur.Type == html.ElementNode {
			switch strings.ToLower(cur.Data) {
			case "li", "p", "div":
				if hasBlockChild(cur) {
					for c := cur.FirstChild; c != nil; c = c.NextSibling {
						walk(c)
					}
					return
				}
				if txt := normalizeWhitespace(extractPlainText(cur)); txt != "" {
					lines = append(lines, txt)
				}
				return
			}
		}
		for c := cur.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(n)
	if len(lines) == 0 {
		if txt := normalizeWhitespace(extractPlainText(n)); txt != "" {
			for _, part := range strings.Split(txt, "\n") {
				if p := strings.TrimSpace(part); p != "" {
					lines = append(lines, p)
				}
			}
		}
	}
	return lines
}

func hasBlockChild(n *html.Node) bool {
	for c := n.FirstChild; c != nil; c = c.NextSibling {
		if c.Type == html.ElementNode {
			switch strings.ToLower(c.Data) {
			case "p", "div", "ul", "ol", "li", "table", "section", "article":
				return true
			}
		}
	}
	return false
}

func renderMarkdown(root *html.Node, pageURL string) string {
	var b strings.Builder

	var writeNode func(*html.Node, int)
	writeNode = func(n *html.Node, listDepth int) {
		if isIgnoredTag(n) {
			return
		}

		switch n.Type {
		case html.TextNode:
			txt := multiSpaceReg.ReplaceAllString(n.Data, " ")
			b.WriteString(txt)
		case html.ElementNode:
			tag := strings.ToLower(n.Data)
			switch tag {
			case "h1", "h2", "h3", "h4", "h5", "h6":
				level, _ := strconv.Atoi(tag[1:])
				if level < 2 {
					level = 2
				}
				headingText := normalizeWhitespace(extractPlainText(n))
				if headingText != "" {
					b.WriteString("\n\n")
					b.WriteString(strings.Repeat("#", level))
					b.WriteString(" ")
					b.WriteString(headingText)
					b.WriteString("\n\n")
				}
			case "p":
				b.WriteString("\n\n")
				for c := n.FirstChild; c != nil; c = c.NextSibling {
					writeNode(c, listDepth)
				}
				b.WriteString("\n\n")
			case "br":
				b.WriteString("\n")
			case "strong", "b":
				txt := normalizeWhitespace(extractPlainText(n))
				if txt != "" {
					b.WriteString("**")
					b.WriteString(txt)
					b.WriteString("**")
				}
			case "code":
				txt := strings.TrimSpace(extractPlainText(n))
				if txt != "" {
					b.WriteString("`")
					b.WriteString(txt)
					b.WriteString("`")
				}
			case "pre":
				txt := strings.TrimSpace(extractPlainText(n))
				if txt != "" {
					b.WriteString("\n\n```\n")
					b.WriteString(txt)
					b.WriteString("\n```\n\n")
				}
			case "a":
				href := resolveURL(pageURL, getAttr(n, "href"))
				label := normalizeWhitespace(extractPlainText(n))
				switch {
				case href != "" && label != "" && label != href:
					fmt.Fprintf(&b, "[%s](%s)", label, href)
				case href != "":
					b.WriteString(href)
				case label != "":
					b.WriteString(label)
				}
			case "ul", "ol":
				b.WriteString("\n")
				for c := n.FirstChild; c != nil; c = c.NextSibling {
					writeNode(c, listDepth+1)
				}
				b.WriteString("\n")
			case "li":
				indent := strings.Repeat("  ", max(0, listDepth-1))
				b.WriteString("\n" + indent + "- ")
				for c := n.FirstChild; c != nil; c = c.NextSibling {
					writeNode(c, listDepth)
				}
			case "table":
				renderMarkdownTable(&b, n, pageURL)
			default:
				for c := n.FirstChild; c != nil; c = c.NextSibling {
					writeNode(c, listDepth)
				}
			}
		default:
			for c := n.FirstChild; c != nil; c = c.NextSibling {
				writeNode(c, listDepth)
			}
		}
	}

	writeNode(root, 0)

	lines := strings.Split(b.String(), "\n")
	cleaned := make([]string, 0, len(lines))
	for _, line := range lines {
		cleaned = append(cleaned, strings.TrimRight(line, " \t"))
	}
	joined := strings.Join(cleaned, "\n")
	joined = multiBlankLineReg.ReplaceAllString(joined, "\n\n")
	return strings.TrimSpace(joined)
}

func renderMarkdownTable(b *strings.Builder, table *html.Node, pageURL string) {
	var rows []*html.Node
	var collectRows func(*html.Node)
	collectRows = func(n *html.Node) {
		if n.Type == html.ElementNode && strings.ToLower(n.Data) == "tr" {
			rows = append(rows, n)
			return
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			collectRows(c)
		}
	}
	collectRows(table)
	if len(rows) == 0 {
		return
	}

	b.WriteString("\n\n")
	for _, row := range rows {
		cells := directChildElements(row, "th", "td")
		if len(cells) == 0 {
			continue
		}
		if len(cells) == 2 {
			k := normalizeWhitespace(extractPlainText(cells[0]))
			v := normalizeWhitespace(renderInlineCell(cells[1], pageURL))
			if k != "" && v != "" {
				fmt.Fprintf(b, "- **%s**: %s\n", k, v)
				continue
			}
		}
		vals := make([]string, 0, len(cells))
		for _, cell := range cells {
			vals = append(vals, normalizeWhitespace(renderInlineCell(cell, pageURL)))
		}
		fmt.Fprintf(b, "| %s |\n", strings.Join(vals, " | "))
	}
	b.WriteString("\n")
}

func renderInlineCell(cell *html.Node, pageURL string) string {
	var b strings.Builder
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		if isIgnoredTag(n) {
			return
		}
		if n.Type == html.TextNode {
			b.WriteString(n.Data)
			return
		}
		if n.Type == html.ElementNode {
			switch strings.ToLower(n.Data) {
			case "br":
				b.WriteString(" ")
				return
			case "a":
				href := resolveURL(pageURL, getAttr(n, "href"))
				label := normalizeWhitespace(extractPlainText(n))
				if href != "" && label != "" && label != href {
					fmt.Fprintf(&b, "[%s](%s)", label, href)
					return
				}
				if href != "" {
					b.WriteString(href)
					return
				}
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(cell)
	return b.String()
}

func parseAffectedLines(lines []string) []collector.NormalizedAffectedPackage {
	var pkgs []collector.NormalizedAffectedPackage
	for _, rawLine := range lines {
		line := strings.TrimSpace(strings.TrimLeft(rawLine, "•・-*● "))
		if line == "" {
			continue
		}
		pkg := parseAffectedLine(line)
		if pkg.VendorNorm != "" || pkg.ProductNorm != "" {
			pkgs = append(pkgs, pkg)
		}
	}
	return pkgs
}

func parseAffectedLine(line string) collector.NormalizedAffectedPackage {
	pkg := collector.NormalizedAffectedPackage{
		VersionScheme: domain.VersionSchemeUnknown,
	}

	productPart := line

	// Check explicit range operators like "< 4.2.1" or "<= 2.0.3".
	if loc := versionRangeRegex.FindStringSubmatchIndex(line); len(loc) == 6 {
		op := line[loc[2]:loc[3]]
		ver := line[loc[4]:loc[5]]
		productPart = strings.TrimSpace(line[:loc[0]])
		switch op {
		case "<":
			pkg.VersionEnd = ver
			pkg.VersionEndInclusive = false
			pkg.FixedVersion = ver
			pkg.VersionScheme = domain.VersionSchemeSemver
		case "<=":
			pkg.VersionEnd = ver
			pkg.VersionEndInclusive = true
			pkg.VersionScheme = domain.VersionSchemeSemver
		case ">":
			pkg.VersionStart = ver
			pkg.VersionStartInclusive = false
			pkg.VersionScheme = domain.VersionSchemeSemver
		case ">=":
			pkg.VersionStart = ver
			pkg.VersionStartInclusive = true
			pkg.VersionScheme = domain.VersionSchemeSemver
		}
	} else if loc := zhBeforeVerRegex.FindStringSubmatchIndex(line); len(loc) == 6 {
		ver := line[loc[2]:loc[3]]
		qualifier := line[loc[4]:loc[5]]
		productPart = strings.TrimSpace(line[:loc[0]])
		pkg.VersionEnd = ver
		pkg.VersionScheme = domain.VersionSchemeSemver
		switch qualifier {
		case "以前", "之前":
			pkg.VersionEndInclusive = false
			pkg.FixedVersion = ver
		default:
			pkg.VersionEndInclusive = true
		}
	}

	productPart = strings.TrimSpace(strings.TrimRight(productPart, ":：-－,，(（版本"))
	vendor, product := splitVendorProduct(productPart)
	pkg.VendorNorm = strings.ToLower(strings.TrimSpace(vendor))
	pkg.ProductNorm = strings.ToLower(strings.TrimSpace(product))
	return pkg
}

func splitVendorProduct(raw string) (vendor, product string) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", ""
	}
	// If formatted as "Vendor - Product" or "Vendor / Product".
	for _, sep := range []string{" - ", " / ", "：", ":"} {
		if idx := strings.Index(s, sep); idx > 0 {
			return strings.TrimSpace(s[:idx]), strings.TrimSpace(s[idx+len(sep):])
		}
	}
	fields := strings.Fields(s)
	if len(fields) >= 2 {
		return fields[0], strings.Join(fields[1:], " ")
	}
	return "", s
}

func deduplicatePackages(in []collector.NormalizedAffectedPackage) []collector.NormalizedAffectedPackage {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]collector.NormalizedAffectedPackage, 0, len(in))
	for _, p := range in {
		key := fmt.Sprintf("%s|%s|%s|%t|%s|%t|%s",
			p.VendorNorm, p.ProductNorm,
			p.VersionStart, p.VersionStartInclusive,
			p.VersionEnd, p.VersionEndInclusive,
			p.FixedVersion,
		)
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, p)
	}
	return out
}

func buildReferences(links []extractedLink, pageURL string) []collector.NormalizedReference {
	seen := make(map[string]struct{})
	var refs []collector.NormalizedReference

	pageHost := ""
	if u, err := url.Parse(pageURL); err == nil {
		pageHost = strings.ToLower(u.Host)
	}

	for _, l := range links {
		u := strings.TrimSpace(l.URL)
		if u == "" || u == pageURL {
			continue
		}
		parsed, err := url.Parse(u)
		if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") {
			continue
		}
		// Skip TWCERT site navigation/footer links if same host and not an advisory page.
		if pageHost != "" && strings.EqualFold(parsed.Host, pageHost) && !strings.Contains(parsed.Path, "/cp-") {
			continue
		}
		if _, dup := seen[u]; dup {
			continue
		}
		seen[u] = struct{}{}

		refType := "reference"
		lower := strings.ToLower(u)
		switch {
		case strings.Contains(lower, "cve.org"), strings.Contains(lower, "nvd.nist.gov"):
			refType = "cve"
		case strings.Contains(lower, "advisory"), strings.Contains(lower, "security"), strings.Contains(lower, "twcert.org.tw"):
			refType = "advisory"
		}

		refs = append(refs, collector.NormalizedReference{
			URL:     u,
			RefType: refType,
			Label:   strings.TrimSpace(l.Label),
		})
	}
	return refs
}

func collectLinks(root *html.Node, pageURL string) []extractedLink {
	var links []extractedLink
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		if isIgnoredTag(n) {
			return
		}
		if n.Type == html.ElementNode && strings.ToLower(n.Data) == "a" {
			if href := resolveURL(pageURL, getAttr(n, "href")); href != "" {
				links = append(links, extractedLink{
					URL:   href,
					Label: normalizeWhitespace(extractPlainText(n)),
				})
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(root)
	return links
}

func extractLeadSummary(sections []sectionEntry, fallbackPlain string) string {
	for _, sec := range sections {
		h := strings.ToLower(sec.Heading)
		if strings.Contains(h, "漏洞說明") || strings.Contains(h, "摘要") || strings.Contains(h, "內容說明") || strings.Contains(h, "description") {
			if len(sec.Lines) > 0 {
				return strings.Join(sec.Lines, " ")
			}
		}
	}
	return truncateRunes(fallbackPlain, 300)
}

func extractCVSSScore(text string) (float64, bool) {
	// Strip vector strings like "CVSS:3.1/AV:N/..." before extracting numeric scores.
	cleaned := cvssVectorRegex.ReplaceAllString(text, " ")
	for _, re := range []*regexp.Regexp{cvssVersionedScoreRegex, cvssGenericScoreRegex} {
		if m := re.FindStringSubmatch(cleaned); len(m) == 2 {
			if score, err := strconv.ParseFloat(m[1], 64); err == nil && score >= 0 && score <= 10.0 {
				return score, true
			}
		}
	}
	return 0, false
}

func detectChineseSeverity(text string) string {
	switch {
	case strings.Contains(text, "嚴重") || strings.Contains(strings.ToLower(text), "critical"):
		return string(domain.SeverityCritical)
	case strings.Contains(text, "高風險") || strings.Contains(text, "高危"):
		return string(domain.SeverityHigh)
	case strings.Contains(text, "中風險") || strings.Contains(text, "中危"):
		return string(domain.SeverityMedium)
	case strings.Contains(text, "低風險") || strings.Contains(text, "低危"):
		return string(domain.SeverityLow)
	default:
		return string(domain.SeverityUnknown)
	}
}

func isAffectedHeading(h string) bool {
	return strings.Contains(h, "影響產品") ||
		strings.Contains(h, "受影響") ||
		strings.Contains(h, "影響版本") ||
		strings.Contains(h, "影響範圍") ||
		strings.Contains(h, "affected product") ||
		strings.Contains(h, "affected version")
}

func isRemediationHeading(h string) bool {
	return strings.Contains(h, "解決方案") ||
		strings.Contains(h, "修補建議") ||
		strings.Contains(h, "建議措施") ||
		strings.Contains(h, "緩解措施") ||
		strings.Contains(h, "remediation") ||
		strings.Contains(h, "solution")
}

func isReferenceHeading(h string) bool {
	return strings.Contains(h, "參考資料") ||
		strings.Contains(h, "參考連結") ||
		strings.Contains(h, "相關連結") ||
		strings.Contains(h, "reference")
}

func isIgnoredTag(n *html.Node) bool {
	if n == nil || n.Type != html.ElementNode {
		return false
	}
	switch strings.ToLower(n.Data) {
	case "script", "style", "noscript", "nav", "header", "footer", "aside", "form", "button", "iframe", "svg":
		return true
	default:
		return false
	}
}

func directChildElements(n *html.Node, tags ...string) []*html.Node {
	tagSet := make(map[string]struct{}, len(tags))
	for _, t := range tags {
		tagSet[t] = struct{}{}
	}
	var out []*html.Node
	for c := n.FirstChild; c != nil; c = c.NextSibling {
		if c.Type == html.ElementNode {
			if _, ok := tagSet[strings.ToLower(c.Data)]; ok {
				out = append(out, c)
			}
		}
	}
	return out
}

func getAttr(n *html.Node, key string) string {
	for _, a := range n.Attr {
		if strings.EqualFold(a.Key, key) {
			return a.Val
		}
	}
	return ""
}

func hasToken(attrVal, token string) bool {
	for _, f := range strings.Fields(attrVal) {
		if f == token {
			return true
		}
	}
	return false
}

func extractPlainText(n *html.Node) string {
	if n == nil {
		return ""
	}
	var b strings.Builder
	var walk func(*html.Node)
	walk = func(cur *html.Node) {
		if isIgnoredTag(cur) {
			return
		}
		if cur.Type == html.TextNode {
			b.WriteString(cur.Data)
			return
		}
		if cur.Type == html.ElementNode {
			switch strings.ToLower(cur.Data) {
			case "br", "p", "div", "li", "tr", "h1", "h2", "h3", "h4", "h5", "h6":
				b.WriteString(" ")
			}
		}
		for c := cur.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(n)
	return b.String()
}

func normalizeWhitespace(s string) string {
	s = strings.ReplaceAll(s, "\u00a0", " ")
	s = multiSpaceReg.ReplaceAllString(s, " ")
	return strings.TrimSpace(s)
}

package cisa

import (
	"html"
	"net/url"
	"regexp"
	"strings"
	"time"
)

var (
	scriptStyleRegex = regexp.MustCompile(`(?is)<(script|style)[^>]*>.*?</(script|style)>`)
	anchorTagRegex   = regexp.MustCompile(`(?is)<a\b[^>]*href\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))[^>]*>(.*?)</a>`)
	hrefAttrRegex    = regexp.MustCompile(`(?is)href\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))`)
	headingTagRegex  = regexp.MustCompile(`(?is)<h([1-6])\b[^>]*>(.*?)</h[1-6]>`)
	strongTagRegex   = regexp.MustCompile(`(?is)<(?:strong|b)\b[^>]*>(.*?)</(?:strong|b)>`)
	emTagRegex       = regexp.MustCompile(`(?is)<(?:em|i)\b[^>]*>(.*?)</(?:em|i)>`)
	codeTagRegex     = regexp.MustCompile(`(?is)<code\b[^>]*>(.*?)</code>`)
	liTagRegex       = regexp.MustCompile(`(?is)<li\b[^>]*>(.*?)</li>`)
	brTagRegex       = regexp.MustCompile(`(?is)<br\s*/?>`)
	blockCloseRegex  = regexp.MustCompile(`(?is)</(?:p|div|section|article|ul|ol|table|tr|blockquote|pre)>`)
	blockOpenRegex   = regexp.MustCompile(`(?is)<(?:p|div|section|article|ul|ol|table|tr|blockquote|pre)\b[^>]*>`)
	anyTagRegex      = regexp.MustCompile(`(?s)<[^>]+>`)
	rawURLRegex      = regexp.MustCompile(`https?://[^\s<>"'\)\]]+`)
	multiSpaceRegex  = regexp.MustCompile(`[ \t]{2,}`)
	multiBlankRegex  = regexp.MustCompile(`\n{3,}`)
	identNormRegex   = regexp.MustCompile(`[^a-z0-9._+-]+`)
)

// htmlToMarkdown converts common advisory HTML markup into clean, RAG-ready Markdown
// using only the Go standard library.
func htmlToMarkdown(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}

	s = scriptStyleRegex.ReplaceAllString(s, "")

	// Convert headings h1..h6
	s = headingTagRegex.ReplaceAllStringFunc(s, func(match string) string {
		parts := headingTagRegex.FindStringSubmatch(match)
		if len(parts) < 3 {
			return match
		}
		level := int(parts[1][0] - '0')
		if level < 1 {
			level = 1
		}
		if level > 6 {
			level = 6
		}
		inner := strings.TrimSpace(stripTags(parts[2]))
		if inner == "" {
			return ""
		}
		return "\n\n" + strings.Repeat("#", level) + " " + inner + "\n\n"
	})

	// Convert anchors <a href="url">label</a> -> [label](url)
	s = anchorTagRegex.ReplaceAllStringFunc(s, func(match string) string {
		parts := anchorTagRegex.FindStringSubmatch(match)
		if len(parts) < 5 {
			return match
		}
		href := firstNonEmpty(parts[1], parts[2], parts[3])
		href = strings.TrimSpace(html.UnescapeString(href))
		label := strings.TrimSpace(stripTags(parts[4]))
		if href == "" {
			return label
		}
		if label == "" || label == href {
			return href
		}
		return "[" + label + "](" + href + ")"
	})

	// Convert inline formatting
	s = strongTagRegex.ReplaceAllStringFunc(s, func(match string) string {
		parts := strongTagRegex.FindStringSubmatch(match)
		if len(parts) < 2 {
			return match
		}
		inner := strings.TrimSpace(stripTags(parts[1]))
		if inner == "" {
			return ""
		}
		return "**" + inner + "**"
	})

	s = emTagRegex.ReplaceAllStringFunc(s, func(match string) string {
		parts := emTagRegex.FindStringSubmatch(match)
		if len(parts) < 2 {
			return match
		}
		inner := strings.TrimSpace(stripTags(parts[1]))
		if inner == "" {
			return ""
		}
		return "*" + inner + "*"
	})

	s = codeTagRegex.ReplaceAllStringFunc(s, func(match string) string {
		parts := codeTagRegex.FindStringSubmatch(match)
		if len(parts) < 2 {
			return match
		}
		inner := strings.TrimSpace(stripTags(parts[1]))
		if inner == "" {
			return ""
		}
		return "`" + inner + "`"
	})

	// Convert list items
	s = liTagRegex.ReplaceAllStringFunc(s, func(match string) string {
		parts := liTagRegex.FindStringSubmatch(match)
		if len(parts) < 2 {
			return match
		}
		inner := strings.TrimSpace(anyTagRegex.ReplaceAllString(parts[1], ""))
		inner = strings.Join(strings.Fields(inner), " ")
		if inner == "" {
			return ""
		}
		return "\n- " + inner
	})

	// Convert breaks and block separators
	s = brTagRegex.ReplaceAllString(s, "\n")
	s = blockCloseRegex.ReplaceAllString(s, "\n\n")
	s = blockOpenRegex.ReplaceAllString(s, "\n")

	// Remove remaining HTML tags and unescape entities
	s = anyTagRegex.ReplaceAllString(s, "")
	s = html.UnescapeString(s)
	s = strings.ReplaceAll(s, "\u00a0", " ")
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")

	// Trim trailing/leading spaces per line and normalize blank lines
	lines := strings.Split(s, "\n")
	cleaned := make([]string, 0, len(lines))
	for _, line := range lines {
		line = strings.TrimSpace(multiSpaceRegex.ReplaceAllString(line, " "))
		cleaned = append(cleaned, line)
	}
	out := strings.Join(cleaned, "\n")
	out = multiBlankRegex.ReplaceAllString(out, "\n\n")
	return strings.TrimSpace(out)
}

func stripTags(raw string) string {
	s := anyTagRegex.ReplaceAllString(raw, " ")
	s = html.UnescapeString(s)
	s = strings.ReplaceAll(s, "\u00a0", " ")
	return strings.Join(strings.Fields(s), " ")
}

// extractHTMLLinks extracts all href URLs from HTML markup, resolving relative URLs against baseURL.
func extractHTMLLinks(rawHTML, baseURL string) []string {
	if strings.TrimSpace(rawHTML) == "" {
		return nil
	}
	var base *url.URL
	if baseURL != "" {
		base, _ = url.Parse(baseURL)
	}

	seen := make(map[string]struct{})
	var links []string

	matches := hrefAttrRegex.FindAllStringSubmatch(rawHTML, -1)
	for _, m := range matches {
		if len(m) < 4 {
			continue
		}
		href := strings.TrimSpace(html.UnescapeString(firstNonEmpty(m[1], m[2], m[3])))
		resolved := resolveHTTPURL(href, base)
		if resolved == "" {
			continue
		}
		if _, dup := seen[resolved]; dup {
			continue
		}
		seen[resolved] = struct{}{}
		links = append(links, resolved)
	}
	return links
}

// extractRawURLs extracts deduplicated HTTP(S) URLs from plain text (such as KEV notes).
func extractRawURLs(text string) []string {
	if strings.TrimSpace(text) == "" {
		return nil
	}
	matches := rawURLRegex.FindAllString(text, -1)
	seen := make(map[string]struct{}, len(matches))
	out := make([]string, 0, len(matches))
	for _, raw := range matches {
		cleaned := strings.TrimRight(strings.TrimSpace(raw), ".,;:!?)")
		if cleaned == "" {
			continue
		}
		u, err := url.Parse(cleaned)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			continue
		}
		if _, dup := seen[cleaned]; dup {
			continue
		}
		seen[cleaned] = struct{}{}
		out = append(out, cleaned)
	}
	return out
}

func resolveHTTPURL(raw string, base *url.URL) string {
	raw = strings.TrimSpace(raw)
	if raw == "" || strings.HasPrefix(raw, "#") || strings.HasPrefix(strings.ToLower(raw), "mailto:") || strings.HasPrefix(strings.ToLower(raw), "javascript:") {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	if !u.IsAbs() {
		if base == nil {
			return ""
		}
		u = base.ResolveReference(u)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return ""
	}
	if u.Host == "" {
		return ""
	}
	return u.String()
}

func normalizeIdentifier(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return ""
	}
	s = identNormRegex.ReplaceAllString(s, "_")
	return strings.Trim(s, "_")
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if t := strings.TrimSpace(v); t != "" {
			return t
		}
	}
	return ""
}

func cloneCursor(in map[string]any) map[string]any {
	out := make(map[string]any, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func getConfigString(cfg map[string]any, keys ...string) string {
	if cfg == nil {
		return ""
	}
	for _, k := range keys {
		if raw, ok := cfg[k]; ok {
			if s, ok := raw.(string); ok {
				if trimmed := strings.TrimSpace(s); trimmed != "" {
					return trimmed
				}
			}
		}
	}
	return ""
}

func getConfigBool(cfg map[string]any, defaultVal bool, keys ...string) bool {
	if cfg == nil {
		return defaultVal
	}
	for _, k := range keys {
		raw, ok := cfg[k]
		if !ok || raw == nil {
			continue
		}
		switch v := raw.(type) {
		case bool:
			return v
		case string:
			lower := strings.ToLower(strings.TrimSpace(v))
			if lower == "true" || lower == "1" || lower == "yes" {
				return true
			}
			if lower == "false" || lower == "0" || lower == "no" {
				return false
			}
		}
	}
	return defaultVal
}

func parseFlexibleTimestamp(raw string) time.Time {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}
	}
	layouts := []string{
		time.RFC3339Nano,
		time.RFC3339,
		time.RFC1123Z,
		time.RFC1123,
		time.RFC822Z,
		time.RFC822,
		"Mon, 2 Jan 2006 15:04:05 -0700",
		"Mon, 2 Jan 2006 15:04:05 MST",
		"Mon, 02 Jan 2006 15:04:05 +0000",
		"Mon, 2 Jan 06 15:04:05 -0700",
		"2006-01-02T15:04:05.999999999",
		"2006-01-02T15:04:05",
		"2006-01-02",
	}
	for _, layout := range layouts {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}

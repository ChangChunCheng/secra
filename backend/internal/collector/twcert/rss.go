package twcert

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"net/url"
	"path"
	"regexp"
	"strings"
	"time"

	"golang.org/x/net/html"
)

var (
	tvnIDRegex      = regexp.MustCompile(`(?i)\bTVN-\d{6,12}\b`)
	slugSanitizeReg = regexp.MustCompile(`[^a-zA-Z0-9._-]+`)
)

type rssFeed struct {
	Channel rssChannel `xml:"channel"`
}

type rssChannel struct {
	Title string    `xml:"title"`
	Items []rssItem `xml:"item"`
}

type rssItem struct {
	Title       string   `xml:"title"`
	Link        string   `xml:"link"`
	GUID        string   `xml:"guid"`
	Description string   `xml:"description"`
	PubDate     string   `xml:"pubDate"`
	DCDate      string   `xml:"http://purl.org/dc/elements/1.1/ date"`
	Categories  []string `xml:"category"`
}

func parseRSS(data []byte) ([]rssItem, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("empty RSS payload")
	}

	var feed rssFeed
	if err := xml.Unmarshal(trimmed, &feed); err != nil {
		return nil, fmt.Errorf("decode RSS XML: %w", err)
	}
	return feed.Channel.Items, nil
}

func parseRSSTime(candidates ...string) time.Time {
	layouts := []string{
		time.RFC1123Z,
		time.RFC1123,
		time.RFC822Z,
		time.RFC822,
		time.RFC3339Nano,
		time.RFC3339,
		"Mon, 2 Jan 2006 15:04:05 -0700",
		"Mon, 2 Jan 2006 15:04:05 MST",
		"2006/01/02 15:04:05",
		"2006-01-02 15:04:05",
		"2006/01/02",
		"2006-01-02",
	}

	twLoc := time.FixedZone("CST", 8*60*60)

	for _, raw := range candidates {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		for _, layout := range layouts {
			if t, err := time.Parse(layout, s); err == nil {
				// If parsed layout has no timezone offset, treat TWCERT timestamps as Asia/Taipei (+08:00).
				if !strings.ContainsAny(layout, "Z-") && !strings.Contains(layout, "MST") {
					if localT, lErr := time.ParseInLocation(layout, s, twLoc); lErr == nil {
						return localT.UTC()
					}
				}
				return t.UTC()
			}
		}
	}
	return time.Time{}
}

func extractTVNID(texts ...string) string {
	for _, txt := range texts {
		if m := tvnIDRegex.FindString(txt); m != "" {
			return strings.ToUpper(m)
		}
	}
	return ""
}

func fallbackExternalIDFromLink(link, guid string) string {
	for _, candidate := range []string{link, guid} {
		raw := strings.TrimSpace(candidate)
		if raw == "" {
			continue
		}
		if u, err := url.Parse(raw); err == nil && u.Path != "" {
			base := path.Base(strings.TrimRight(u.Path, "/"))
			base = strings.TrimSuffix(base, path.Ext(base))
			base = strings.Trim(slugSanitizeReg.ReplaceAllString(base, "-"), "-")
			if base != "" && base != "." && base != "/" {
				return "twcert-" + strings.ToLower(base)
			}
		}
		cleaned := strings.Trim(slugSanitizeReg.ReplaceAllString(raw, "-"), "-")
		if cleaned != "" {
			return "twcert-" + strings.ToLower(cleaned)
		}
	}
	return ""
}

func cleanRSSDescription(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if !strings.Contains(s, "<") {
		return normalizeWhitespace(s)
	}
	doc, err := html.Parse(strings.NewReader(s))
	if err != nil {
		return normalizeWhitespace(s)
	}
	return normalizeWhitespace(extractPlainText(doc))
}

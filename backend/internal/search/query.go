package search

import (
	"regexp"
	"strings"
	"unicode"
)

// QueryKind classifies user search input to select the optimal PostgreSQL
// index path (B-tree exact CVE lookup, GIN FTS + pg_trgm, or short-CJK ILIKE).
type QueryKind string

const (
	QueryKindEmpty     QueryKind = "empty"
	QueryKindCVEID     QueryKind = "cve_id"
	QueryKindCVEPrefix QueryKind = "cve_prefix"
	QueryKindShortCJK  QueryKind = "short_cjk"
	QueryKindCJK       QueryKind = "cjk"
	QueryKindGeneral   QueryKind = "general"
)

var (
	exactCVEPattern  = regexp.MustCompile(`(?i)^CVE-\d{4}-\d{4,}$`)
	prefixCVEPattern = regexp.MustCompile(`(?i)^CVE-\d{4}(?:-\d*)?$`)
)

// QueryProfile holds normalized query text, classification, and pre-escaped LIKE patterns.
type QueryProfile struct {
	Raw              string
	Normalized       string
	Upper            string
	Kind             QueryKind
	Terms            []string
	HasCJK           bool
	RuneCount        int
	NonSpaceRunes    int
	LikePattern      string
	PrefixPattern    string
	TermLikePatterns []string
}

// ClassifyQuery analyzes raw user input and produces a deterministic QueryProfile
// supporting English, Traditional Chinese (zh-TW), Japanese (ja), and CVE identifiers.
func ClassifyQuery(raw string) QueryProfile {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return QueryProfile{
			Raw:  raw,
			Kind: QueryKindEmpty,
		}
	}

	// Collapse internal whitespace runs to single spaces while preserving CJK characters.
	terms := strings.Fields(trimmed)
	normalized := strings.Join(terms, " ")
	upper := strings.ToUpper(normalized)

	hasCJK := containsCJK(normalized)
	runeCount := len([]rune(normalized))
	nonSpaceRunes := 0
	for _, r := range normalized {
		if !unicode.IsSpace(r) {
			nonSpaceRunes++
		}
	}

	termLikes := make([]string, len(terms))
	for i, term := range terms {
		termLikes[i] = "%" + escapeLike(term) + "%"
	}

	profile := QueryProfile{
		Raw:              raw,
		Normalized:       normalized,
		Upper:            upper,
		Terms:            terms,
		HasCJK:           hasCJK,
		RuneCount:        runeCount,
		NonSpaceRunes:    nonSpaceRunes,
		LikePattern:      "%" + escapeLike(normalized) + "%",
		PrefixPattern:    escapeLike(upper) + "%",
		TermLikePatterns: termLikes,
	}

	switch {
	case exactCVEPattern.MatchString(normalized):
		profile.Kind = QueryKindCVEID
	case prefixCVEPattern.MatchString(normalized):
		profile.Kind = QueryKindCVEPrefix
	case hasCJK && nonSpaceRunes < 3:
		// 1-2 character CJK queries cannot produce pg_trgm trigrams for substring matching;
		// route through ILIKE fallback alongside simple FTS.
		profile.Kind = QueryKindShortCJK
	case hasCJK:
		profile.Kind = QueryKindCJK
	default:
		profile.Kind = QueryKindGeneral
	}

	return profile
}

// containsCJK reports whether s contains any Han (zh-TW/zh/Kanji), Hiragana, Katakana,
// Hangul, or CJK symbol runes.
func containsCJK(s string) bool {
	for _, r := range s {
		if unicode.In(r, unicode.Han, unicode.Hiragana, unicode.Katakana, unicode.Hangul) {
			return true
		}
	}
	return false
}

// escapeLike escapes PostgreSQL LIKE/ILIKE metacharacters ('\', '%', '_') using the
// default backslash escape character.
func escapeLike(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `%`, `\%`)
	s = strings.ReplaceAll(s, `_`, `\_`)
	return s
}

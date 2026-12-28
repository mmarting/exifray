package sources

import "strings"

// pageKeywords are words that show up in the address of pages that link to
// documents.
var pageKeywords = []string{
	"report", "annual", "policy", "policies", "publication", "document",
	"download", "resource", "investor", "governance", "compliance", "legal",
	"press", "news", "media", "about", "corporate", "sustainability", "esg",
	"careers", "hr", "tender", "procurement", "finance", "board", "regulatory",
	// The same words in German, French, Spanish and Dutch.
	"formular", "statisti", "bericht", "ausschreibung", "vergabe", "unterlagen",
	"telecharg", "rapport", "marche", "descarga", "informe",
	"licitacion", "estadistic", "publica", "openbaar", "open-data", "opendata",
	"vendor", "supplier", "budget", "grant", "dataset", "spreadsheet",
}

// PageScore ranks a page by how likely it is to link to documents.
func PageScore(rawURL string) int {
	lower := strings.ToLower(rawURL)
	score := 0
	for _, kw := range pageKeywords {
		if len(kw) < 4 {
			// "hr" is also in the middle of many German words.
			if hasWord(lower, kw) {
				score += 10
			}
		} else if strings.Contains(lower, kw) {
			score += 10
		}
	}
	if strings.Contains(lower, ".js") {
		score -= 20 // code last, the pages have the links in most sites
	}
	// A shallow path is usually a section index, which links onward.
	depth := strings.Count(strings.TrimSuffix(lower, "/"), "/")
	if depth <= 4 {
		score += 4
	} else if depth >= 7 {
		score -= 3
	}
	return score
}

// hasWord reports whether word appears in s between separators.
func hasWord(s, word string) bool {
	for _, w := range strings.FieldsFunc(s, func(r rune) bool { return (r < 'a' || r > 'z') && (r < '0' || r > '9') }) {
		if w == word {
			return true
		}
	}
	return false
}

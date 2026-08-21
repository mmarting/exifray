package main

import (
	"path"
	"sort"
	"strings"

	"github.com/mmarting/exifray/sources"
)

// Deciding what to fetch, and in what order.
//
// A large domain yields far more URLs than anyone wants to fetch, and they are
// not equally worth fetching. Measured on one site: of 5,040 archive URLs
// matching the default extensions, 4,243 were JPEGs and 39 were PDFs. Taking
// the first N — which is what a plain --limit did — can easily return not one
// document. The signal was in 0.8% of the queue.
//
// Two things happen here. Captures the archive already told us about are
// dropped when they cannot possibly yield anything, and what remains is
// ordered by how likely it is to carry metadata worth having.

// emptyDigest is the SHA-1 the archive records for a zero-length response.
// It appears repeatedly in any large CDX result.
const emptyDigest = "3I42H3S6NNFQ2MSVX7XZKYAYSCX5QBYJ"

// minUsefulSize is below the size of any real document or photograph; a file
// this small is a spacer, an icon, or an error page.
const minUsefulSize = 1024

// docExtensions carry authored metadata — a person, an organisation, a
// template, a revision history.
var docExtensions = map[string]int{
	".pdf": 100, ".docx": 100, ".doc": 95, ".xlsx": 95, ".xls": 90,
	".pptx": 90, ".ppt": 85, ".odt": 85, ".ods": 80, ".odp": 80,
	".rtf": 70, ".eml": 70, ".msg": 70,
	".exe": 60, ".dll": 55, ".msi": 55,
}

// mediaExtensions carry device and location metadata, which is valuable but
// far more repetitive: a site has one staff handbook and four thousand
// product photographs.
var mediaExtensions = map[string]int{
	".jpg": 20, ".jpeg": 20, ".tiff": 25, ".tif": 25, ".heic": 25,
	".mp4": 22, ".mov": 22, ".mp3": 12,
	".png": 8, ".webp": 8, ".gif": 5, ".bmp": 5, ".svg": 6,
}

// interestingPath are path fragments that suggest a document written for
// internal use rather than for the website.
var interestingPath = []string{
	"internal", "confidential", "private", "restricted", "staff", "employee",
	"hr", "payroll", "finance", "invoice", "contract", "policy", "policies",
	"procedure", "handbook", "manual", "report", "annual", "board", "minutes",
	"audit", "compliance", "legal", "tender", "proposal", "budget", "plan",
	"strategy", "presentation", "template", "form", "backup", "archive",
	"admin", "intranet", "supplier", "vendor", "onboarding", "training",
}

// boringPath are fragments that mark generated or decorative assets.
var boringPath = []string{
	"thumb", "thumbnail", "icon", "sprite", "avatar", "placeholder",
	"banner", "logo", "background", "/theme/", "/skin/", "/emoji/",
	"favicon", "spacer", "pixel", "-150x", "-300x", "-768x", "-1024x",
}

// prioritized is the fetch queue after filtering, with the reasons recorded so
// the operator can be told what was dropped rather than left to wonder.
type prioritized struct {
	URLs          []string
	DroppedStatus int // the archive captured an error or a redirect
	DroppedDup    int // byte-identical to another queued URL
	DroppedEmpty  int // zero-length or too small to hold anything
	Documents     int // how many of the survivors are document types
}

// prioritize filters and orders the fetch queue.
//
// URLs with no archive record — from the crawler, a search engine, a bucket
// listing — are never dropped, because nothing is known about them. Only a
// capture the archive positively told us about can be ruled out.
func prioritize(urls []string, cfg *Config) prioritized {
	out := prioritized{}
	seenDigest := make(map[string]bool)
	kept := make([]string, 0, len(urls))

	for _, u := range urls {
		c, known := sources.CaptureFor(u)
		if known {
			// A capture that served a redirect or an error has no bytes worth
			// fetching; the archive already tried.
			if c.Status != "" && c.Status != "-" && c.Status != "200" {
				out.DroppedStatus++
				continue
			}
			if c.Digest == emptyDigest || (c.Length > 0 && c.Length < minUsefulSize) {
				out.DroppedEmpty++
				continue
			}
			// Identical bytes under another URL: fetching it again cannot
			// produce a finding that the first copy will not.
			if c.Digest != "" {
				if seenDigest[c.Digest] {
					out.DroppedDup++
					continue
				}
				seenDigest[c.Digest] = true
			}
		}
		kept = append(kept, u)
	}

	// Stable sort so equal scores keep discovery order, which keeps runs
	// reproducible.
	scores := make(map[string]int, len(kept))
	for _, u := range kept {
		scores[u] = scoreURL(u)
	}
	sort.SliceStable(kept, func(i, j int) bool {
		return scores[kept[i]] > scores[kept[j]]
	})

	for _, u := range kept {
		if docExtensions[strings.ToLower(path.Ext(urlPath(u)))] > 0 {
			out.Documents++
		}
	}
	out.URLs = kept
	return out
}

// scoreURL ranks a URL by how likely it is to carry metadata worth having.
func scoreURL(rawURL string) int {
	lower := strings.ToLower(rawURL)
	ext := strings.ToLower(path.Ext(urlPath(rawURL)))

	score := 0
	switch {
	case docExtensions[ext] > 0:
		score += docExtensions[ext]
	case mediaExtensions[ext] > 0:
		score += mediaExtensions[ext]
	default:
		score += 10
	}

	for _, kw := range interestingPath {
		if strings.Contains(lower, kw) {
			score += 25
			break
		}
	}
	for _, kw := range boringPath {
		if strings.Contains(lower, kw) {
			score -= 15
			break
		}
	}

	// A bigger capture is more likely to be a real document than a fragment.
	if c, ok := sources.CaptureFor(rawURL); ok {
		switch {
		case c.Length > 1<<20:
			score += 12
		case c.Length > 100<<10:
			score += 8
		case c.Length > 10<<10:
			score += 3
		}
		// The archive's recorded type beats guessing from the extension.
		mt := strings.ToLower(c.MimeType)
		switch {
		case strings.Contains(mt, "pdf"),
			strings.Contains(mt, "officedocument"),
			strings.Contains(mt, "msword"),
			strings.Contains(mt, "ms-excel"),
			strings.Contains(mt, "ms-powerpoint"),
			strings.Contains(mt, "opendocument"):
			score += 30
		case strings.Contains(mt, "text/html"), mt == "unk", strings.Contains(mt, "revisit"):
			// An extension that promised a document but was served as HTML is
			// usually an error page wearing a .pdf suffix.
			score -= 20
		}
	}

	// Prefer a path that looks authored over one that looks generated.
	if strings.Count(rawURL, "/") <= 4 {
		score += 2
	}
	return score
}

package main

import (
	"strings"
	"testing"

	"github.com/mmarting/exifray/sources"
)

func TestPrioritizeDropsWhatTheArchiveAlreadyAnswered(t *testing.T) {
	t.Cleanup(sources.ResetSnapshotsForTest)
	sources.ResetSnapshotsForTest()

	redirect := "https://a.com/moved.pdf"
	empty := "https://a.com/zero.pdf"
	tiny := "https://a.com/spacer.gif"
	dupA := "https://a.com/copy-one.pdf"
	dupB := "https://a.com/copy-two.pdf"
	good := "https://a.com/report.pdf"
	unknown := "https://a.com/from-the-crawler.pdf" // no archive record

	sources.RecordCapture(redirect, sources.Capture{Timestamp: "2020", Status: "301", Length: 400})
	sources.RecordCapture(empty, sources.Capture{Timestamp: "2020", Status: "200", Digest: emptyDigest})
	sources.RecordCapture(tiny, sources.Capture{Timestamp: "2020", Status: "200", Digest: "T", Length: 43})
	sources.RecordCapture(dupA, sources.Capture{Timestamp: "2020", Status: "200", Digest: "SAME", Length: 500000})
	sources.RecordCapture(dupB, sources.Capture{Timestamp: "2020", Status: "200", Digest: "SAME", Length: 500000})
	sources.RecordCapture(good, sources.Capture{Timestamp: "2020", Status: "200", Digest: "G", Length: 500000})

	got := prioritize([]string{redirect, empty, tiny, dupA, dupB, good, unknown}, testConfig())

	if got.DroppedStatus != 1 {
		t.Errorf("DroppedStatus = %d, want 1 (the 301)", got.DroppedStatus)
	}
	if got.DroppedEmpty != 2 {
		t.Errorf("DroppedEmpty = %d, want 2 (zero-length and sub-1KB)", got.DroppedEmpty)
	}
	if got.DroppedDup != 1 {
		t.Errorf("DroppedDup = %d, want 1 (the second copy of identical bytes)", got.DroppedDup)
	}

	kept := strings.Join(got.URLs, " ")
	for _, u := range []string{redirect, empty, tiny} {
		if strings.Contains(kept, u) {
			t.Errorf("%s survived; the archive already showed it has nothing", u)
		}
	}
	// A URL nothing is known about must never be dropped on speculation.
	if !strings.Contains(kept, unknown) {
		t.Error("a URL with no archive record was dropped; only a positive capture can rule one out")
	}
	if !strings.Contains(kept, good) {
		t.Error("the real document was dropped")
	}
}

func TestPrioritizePutsDocumentsAboveStockPhotography(t *testing.T) {
	t.Cleanup(sources.ResetSnapshotsForTest)
	sources.ResetSnapshotsForTest()

	// The shape measured on a real target: a few documents buried in
	// thousands of images. Taking the first N must not miss the documents.
	var urls []string
	for i := 0; i < 500; i++ {
		urls = append(urls, "https://a.com/media/product-"+string(rune('a'+i%26))+"-photo.jpg")
	}
	urls = append(urls,
		"https://a.com/hr/employee-handbook.pdf",
		"https://a.com/finance/annual-report.xlsx",
		"https://a.com/about/brochure.pdf",
	)

	got := prioritize(urls, testConfig())
	if got.Documents != 3 {
		t.Fatalf("Documents = %d, want 3", got.Documents)
	}

	top := got.URLs[:10]
	found := 0
	for _, u := range top {
		if strings.HasSuffix(u, ".pdf") || strings.HasSuffix(u, ".xlsx") {
			found++
		}
	}
	if found != 3 {
		t.Errorf("only %d of 3 documents made the top 10 of %d URLs: %v", found, len(got.URLs), top)
	}
	// The internal-sounding paths should outrank the public brochure.
	if !strings.Contains(got.URLs[0], "hr/") && !strings.Contains(got.URLs[0], "finance/") {
		t.Errorf("top URL = %q, want an internal-looking document first", got.URLs[0])
	}
}

func TestScoreURLPrefersRealTypeOverExtension(t *testing.T) {
	t.Cleanup(sources.ResetSnapshotsForTest)
	sources.ResetSnapshotsForTest()

	liar := "https://a.com/report.pdf"  // .pdf that the archive served as HTML
	real := "https://a.com/report2.pdf" // genuinely a PDF
	sources.RecordCapture(liar, sources.Capture{Timestamp: "2020", Status: "200", MimeType: "text/html", Length: 5000})
	sources.RecordCapture(real, sources.Capture{Timestamp: "2020", Status: "200", MimeType: "application/pdf", Length: 500000})

	if scoreURL(real) <= scoreURL(liar) {
		t.Errorf("a .pdf served as text/html scored %d, not below a real PDF at %d — the archive told us what it is",
			scoreURL(liar), scoreURL(real))
	}
}

func TestPrioritizeIsDeterministic(t *testing.T) {
	t.Cleanup(sources.ResetSnapshotsForTest)
	sources.ResetSnapshotsForTest()

	urls := []string{
		"https://a.com/one.jpg", "https://a.com/two.jpg",
		"https://a.com/doc.pdf", "https://a.com/three.jpg",
	}
	first := prioritize(urls, testConfig()).URLs
	for i := 0; i < 5; i++ {
		again := prioritize(urls, testConfig()).URLs
		for j := range first {
			if first[j] != again[j] {
				t.Fatalf("ordering is not stable: run 1 %v vs run %d %v", first, i+2, again)
			}
		}
	}
}

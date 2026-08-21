package main

import (
	"archive/zip"
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"reflect"
	"strings"
	"testing"

	"github.com/mmarting/exifray/sources"
)

// --- URL handling ------------------------------------------------------------

func TestDedupNormalisesVariants(t *testing.T) {
	// http/https, host case and a fragment all describe the same file, and
	// each variant used to be downloaded separately.
	in := []string{
		"https://example.com/a.pdf",
		"http://example.com/a.pdf",
		"https://EXAMPLE.com/a.pdf",
		"https://example.com/a.pdf#page=2",
		"https://example.com/a.pdf?v=2",
		"https://example.com/b.pdf",
	}
	got := dedup(in)
	if len(got) != 3 {
		t.Errorf("dedup returned %d URLs (%v), want 3 (a.pdf, a.pdf?v=2, b.pdf)", len(got), got)
	}
}

func TestCleanDomain(t *testing.T) {
	cases := map[string]string{
		"example.com":         "example.com",
		"HTTPS://EXAMPLE.COM": "example.com",
		"https://user:pw@sub.example.com:8443/p?q=1#f": "sub.example.com",
		"*.example.com": "example.com",
		"example.com.":  "example.com",
	}
	for in, want := range cases {
		if got := cleanDomain(in); got != want {
			t.Errorf("cleanDomain(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestFilterByExtension(t *testing.T) {
	urls := []string{
		"https://a.com/x.PDF",
		"https://a.com/y.docx?download=1",
		"https://a.com/",
		"https://a.com/page",
		"https://a.com/z.exe",
	}
	got := filterByExtension(urls, []string{".pdf", "docx"})
	want := []string{"https://a.com/x.PDF", "https://a.com/y.docx?download=1"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("filterByExtension = %v, want %v", got, want)
	}
}

// --- severity ----------------------------------------------------------------

func TestFilterBySeverity(t *testing.T) {
	findings := []Finding{
		{Category: CategorySoftware, Severity: SeverityInfo},
		{Category: CategoryUser, Severity: SeverityInteresting},
		{Category: CategoryGPS, Severity: SeverityNotable},
	}
	if got := filterBySeverity(findings, SeverityInfo); len(got) != 3 {
		t.Errorf("info threshold kept %d, want all 3", len(got))
	}
	if got := filterBySeverity(findings, SeverityInteresting); len(got) != 2 {
		t.Errorf("interesting threshold kept %d, want 2", len(got))
	}
	if got := filterBySeverity(findings, SeverityNotable); len(got) != 1 {
		t.Errorf("notable threshold kept %d, want 1", len(got))
	}
}

// --- classification ----------------------------------------------------------

func TestSoftwareVersusPerson(t *testing.T) {
	software := []string{
		"Macromedia Fireworks 8", // no dotted version: previously a "user"
		"Adobe Acrobat 7",
		"Microsoft Word 2010",
		"TCPDF",
		"Adobe Photoshop 22.2 (Macintosh)",
	}
	for _, s := range software {
		if !looksLikeSoftware(s) {
			t.Errorf("looksLikeSoftware(%q) = false, want true", s)
		}
	}
	people := []string{"Daniel Example", "Nicola Asuni", "Ana María Ruiz"}
	for _, p := range people {
		if looksLikeSoftware(p) {
			t.Errorf("looksLikeSoftware(%q) = true, want false", p)
		}
	}
}

func TestDetectSecrets(t *testing.T) {
	r := MetadataResult{Fields: map[string]string{
		"Comment":          "deploy with password=Sup3rSecret! then restart",
		"CustomProperties": "aws=AKIAIOSFODNN7EXAMPLE",
		"Title":            "Quarterly report",
	}}
	got := detectSecrets(r, "a.com/x.pdf")
	if len(got) != 2 {
		t.Fatalf("detectSecrets returned %d findings, want 2: %+v", len(got), got)
	}
	for _, f := range got {
		if f.Severity != SeverityNotable {
			t.Errorf("secret finding severity = %q, want notable", f.Severity)
		}
	}
}

func TestDetectClassification(t *testing.T) {
	r := MetadataResult{Fields: map[string]string{
		"Subject": "INTERNAL USE ONLY — do not circulate",
	}}
	got := detectClassification(r, "a.com/x.docx")
	if len(got) != 1 {
		t.Fatalf("detectClassification returned %d findings, want 1", len(got))
	}
	if !strings.EqualFold(got[0].Details["Value"], "INTERNAL USE ONLY") {
		t.Errorf("value = %q", got[0].Details["Value"])
	}
}

// --- intelligence ------------------------------------------------------------

func TestIdentityClustering(t *testing.T) {
	findings := []Finding{
		{Category: CategoryUser, File: "f1", Details: map[string]string{"Value": "John Smith"}},
		{Category: CategoryUser, File: "f2", Details: map[string]string{"Value": "SMITH, JOHN"}},
		{Category: CategoryUser, File: "f3", Details: map[string]string{"Value": "jsmith"}},
		{Category: CategoryUser, File: "f4", Details: map[string]string{"Value": "Ana Ruiz"}},
	}
	got := clusterIdentities(nil, findings)
	if len(got) != 2 {
		t.Fatalf("clusterIdentities produced %d identities, want 2: %+v", len(got), got)
	}
	if got[0].Name != "John Smith" {
		t.Errorf("top identity = %q, want the most human-readable spelling", got[0].Name)
	}
	if got[0].Files != 3 {
		t.Errorf("John Smith seen in %d files, want 3", got[0].Files)
	}
}

func TestEmailPatternInferenceAndProjection(t *testing.T) {
	identities := []Identity{
		{Name: "John Smith"},
		{Name: "Ana Ruiz"},
		{Name: "Peter Jones"},
	}
	emails := []string{"john.smith@corp.com", "ana.ruiz@corp.com"}

	pattern := inferEmailPattern("corp.com", emails, identities)
	if pattern == nil {
		t.Fatal("inferEmailPattern returned nil")
	}
	if pattern.Pattern != "{first}.{last}@corp.com" {
		t.Errorf("pattern = %q, want {first}.{last}@corp.com", pattern.Pattern)
	}

	candidates := projectEmails(pattern, identities, emails)
	if len(candidates) != 1 || candidates[0] != "peter.jones@corp.com" {
		t.Errorf("candidates = %v, want [peter.jones@corp.com]", candidates)
	}
}

func TestActivityProfileParsesBothDateForms(t *testing.T) {
	results := []MetadataResult{
		{Fields: map[string]string{"CreationDate": "D:20211013113017+02'00'"}},
		{Fields: map[string]string{"ModDate": "D:20220511100917+02'00'"}},
		{Fields: map[string]string{"Created": "2019-03-04T09:15:00Z"}},
	}
	prof := activityProfile(results)
	if prof == nil || prof.Samples != 3 {
		t.Fatalf("activityProfile = %+v, want 3 samples", prof)
	}
	if prof.Timezones["+02:00"] != 2 {
		t.Errorf("timezones = %v, want two samples at +02:00", prof.Timezones)
	}
	if prof.EarliestDate != "2019-03-04" || prof.LatestDate != "2022-05-11" {
		t.Errorf("date range = %s..%s", prof.EarliestDate, prof.LatestDate)
	}
}

func TestGPSClustering(t *testing.T) {
	findings := []Finding{
		{Category: CategoryGPS, Details: map[string]string{"Latitude": "40.416800", "Longitude": "-3.703800"}},
		{Category: CategoryGPS, Details: map[string]string{"Latitude": "40.416900", "Longitude": "-3.703900"}},
		{Category: CategoryGPS, Details: map[string]string{"Latitude": "51.507400", "Longitude": "-0.127800"}},
	}
	got := clusterGPS(findings)
	if len(got) != 2 {
		t.Fatalf("clusterGPS produced %d clusters, want 2: %+v", len(got), got)
	}
	if got[0].Count != 2 {
		t.Errorf("largest cluster count = %d, want 2", got[0].Count)
	}
}

// --- PNG ---------------------------------------------------------------------

func buildPNG(t *testing.T, chunks ...[]byte) []byte {
	t.Helper()
	out := []byte{137, 80, 78, 71, 13, 10, 26, 10}
	for _, c := range chunks {
		out = append(out, c...)
	}
	return out
}

func pngChunk(typ string, payload []byte) []byte {
	buf := make([]byte, 0, len(payload)+12)
	length := make([]byte, 4)
	binary.BigEndian.PutUint32(length, uint32(len(payload)))
	buf = append(buf, length...)
	buf = append(buf, []byte(typ)...)
	buf = append(buf, payload...)
	sum := make([]byte, 4)
	binary.BigEndian.PutUint32(sum, crc32.ChecksumIEEE(append([]byte(typ), payload...)))
	return append(buf, sum...)
}

func TestPNGCompressedTextChunks(t *testing.T) {
	// zTXt was documented as supported but never implemented, and the iTXt
	// compression flag was ignored — which is where large XMP packets live.
	var zbuf bytes.Buffer
	zw := zlib.NewWriter(&zbuf)
	zw.Write([]byte("Jane Photographer"))
	zw.Close()

	zTXt := pngChunk("zTXt", append(append([]byte("Author"), 0, 0), zbuf.Bytes()...))

	var ibuf bytes.Buffer
	iw := zlib.NewWriter(&ibuf)
	iw.Write([]byte("Internal Draft"))
	iw.Close()
	// keyword \0 compressionFlag compressionMethod language \0 translated \0 text
	iTXtPayload := append([]byte("Description"), 0, 1, 0)
	iTXtPayload = append(iTXtPayload, 0) // empty language
	iTXtPayload = append(iTXtPayload, 0) // empty translated keyword
	iTXtPayload = append(iTXtPayload, ibuf.Bytes()...)
	iTXt := pngChunk("iTXt", iTXtPayload)

	res := &MetadataResult{Fields: map[string]string{}}
	extractPNG(buildPNG(t, zTXt, iTXt, pngChunk("IEND", nil)), res)

	if res.Fields["Author"] != "Jane Photographer" {
		t.Errorf("zTXt Author = %q, want %q", res.Fields["Author"], "Jane Photographer")
	}
	if res.Fields["Description"] != "Internal Draft" {
		t.Errorf("compressed iTXt Description = %q, want %q", res.Fields["Description"], "Internal Draft")
	}
}

// --- OOXML -------------------------------------------------------------------

func buildZip(t *testing.T, parts map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, content := range parts {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		w.Write([]byte(content))
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestOOXMLDeepParts(t *testing.T) {
	data := buildZip(t, map[string]string{
		"docProps/core.xml": `<?xml version="1.0"?><cp:coreProperties xmlns:cp="x" xmlns:dc="y">` +
			`<dc:creator>Alice Author</dc:creator><cp:lastModifiedBy>Bob Editor</cp:lastModifiedBy></cp:coreProperties>`,
		"word/comments.xml": `<w:comments><w:comment w:author="Carol Reviewer" w:initials="CR"/>` +
			`<w:comment w:author="Dan Legal" w:initials="DL"/></w:comments>`,
		"word/document.xml":                  `<w:document><w:ins w:author="Erin Drafter" w:date="2024-01-01"/></w:document>`,
		"word/settings.xml":                  `<w:settings><w:attachedTemplate r:id="rId1" Target="\\FS01\Templates\corp.dotx"/></w:settings>`,
		"xl/externalLinks/externalLink1.xml": `<externalLink><externalBook Target="\\FS02\Finance\budget_FY26.xlsx"/></externalLink>`,
		"docProps/custom.xml":                `<Properties><property name="Classification"><vt:lpwstr>Internal Only</vt:lpwstr></property></Properties>`,
	})

	res := &MetadataResult{Fields: map[string]string{}}
	extractOOXML(data, res)
	cleanFields(res)

	checks := map[string]string{
		"Creator":          "Alice Author",
		"LastModifiedBy":   "Bob Editor",
		"AttachedTemplate": `\\FS01\Templates\corp.dotx`,
	}
	for k, want := range checks {
		if res.Fields[k] != want {
			t.Errorf("%s = %q, want %q", k, res.Fields[k], want)
		}
	}
	if !strings.Contains(res.Fields["CommentAuthors"], "Carol Reviewer") ||
		!strings.Contains(res.Fields["CommentAuthors"], "Dan Legal") {
		t.Errorf("CommentAuthors = %q, want both reviewers", res.Fields["CommentAuthors"])
	}
	if !strings.Contains(res.Fields["RevisionAuthors"], "Erin Drafter") {
		t.Errorf("RevisionAuthors = %q, want the tracked-change author", res.Fields["RevisionAuthors"])
	}
	if !strings.Contains(res.Fields["ExternalLinks"], "FS02") {
		t.Errorf("ExternalLinks = %q, want the UNC path to the file server", res.Fields["ExternalLinks"])
	}
	if !strings.Contains(res.Fields["CustomProperties"], "Internal Only") {
		t.Errorf("CustomProperties = %q, want the classification label", res.Fields["CustomProperties"])
	}

	// And the analyzer should surface those as findings.
	findings := analyzeFindings([]MetadataResult{{URL: "https://a.com/x.docx", Fields: res.Fields}})
	var users, paths, classes int
	for _, f := range findings {
		switch f.Category {
		case CategoryUser:
			users++
		case CategoryPath:
			paths++
		case CategoryClassification:
			classes++
		}
	}
	if users < 5 {
		t.Errorf("got %d user findings, want at least 5 (core + comments + revisions)", users)
	}
	if paths < 2 {
		t.Errorf("got %d path findings, want the template and the external link", paths)
	}
	if classes < 1 {
		t.Errorf("got %d classification findings, want 1", classes)
	}
}

// --- decoding ----------------------------------------------------------------

func TestDecodeBytesEncodings(t *testing.T) {
	cases := []struct {
		name string
		in   []byte
		want string
	}{
		{"utf16be bom", append([]byte{0xFE, 0xFF}, 0, 'H', 0, 'i'), "Hi"},
		{"utf16le bom", append([]byte{0xFF, 0xFE}, 'H', 0, 'i', 0), "Hi"},
		{"utf8", []byte("café"), "café"},
		// Latin-1 bytes are not valid UTF-8; widening them keeps the character
		// instead of letting cleanString drop it.
		{"latin1", []byte{'(', 0xA9, ')'}, "(©)"},
	}
	for _, tc := range cases {
		if got := decodeBytes(tc.in); got != tc.want {
			t.Errorf("%s: decodeBytes = %q, want %q", tc.name, got, tc.want)
		}
	}
}

// --- fuzz --------------------------------------------------------------------

// These parsers do arithmetic on length fields taken straight from the input.

func FuzzExtractPNG(f *testing.F) {
	f.Add([]byte{137, 80, 78, 71, 13, 10, 26, 10})
	f.Fuzz(func(t *testing.T, data []byte) {
		res := &MetadataResult{Fields: map[string]string{}}
		extractPNG(data, res)
	})
}

func FuzzExtractPDF(f *testing.F) {
	f.Add([]byte("%PDF-1.4\n1 0 obj\n<< /Author (x) >>\nendobj\ntrailer\n<< /Info 1 0 R >>"))
	f.Fuzz(func(t *testing.T, data []byte) {
		res := &MetadataResult{Fields: map[string]string{}}
		extractPDF(data, res)
	})
}

func FuzzExtractMP4(f *testing.F) {
	f.Add([]byte("\x00\x00\x00\x14ftypmp42\x00\x00\x00\x00mp42isom"))
	f.Fuzz(func(t *testing.T, data []byte) {
		res := &MetadataResult{Fields: map[string]string{}}
		extractMP4(data, res)
	})
}

func FuzzExtractOLE(f *testing.F) {
	f.Add(append([]byte{0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1}, bytes.Repeat([]byte{0}, 600)...))
	f.Fuzz(func(t *testing.T, data []byte) {
		res := &MetadataResult{Fields: map[string]string{}}
		extractOLE(data, res)
	})
}

func FuzzExtractGIF(f *testing.F) {
	f.Add([]byte("GIF89a\x01\x00\x01\x00\x00\x00\x00"))
	f.Fuzz(func(t *testing.T, data []byte) {
		res := &MetadataResult{Fields: map[string]string{}}
		extractGIF(data, res)
	})
}

func TestOptInSourcesExcludedFromAll(t *testing.T) {
	// Bucket probing sends name-guessing traffic to third-party cloud
	// infrastructure. Upgrading the tool must not switch that on.
	all := sources.FilterByName([]string{"all"})
	for _, s := range all {
		if sources.IsOptIn(s.Name()) {
			t.Errorf("%q runs under \"all\" despite being opt-in", s.Name())
		}
	}
	if len(all) == 0 {
		t.Fatal("\"all\" selected no sources")
	}

	// Naming it explicitly still works.
	named := sources.FilterByName([]string{"buckets"})
	if len(named) != 1 || named[0].Name() != "buckets" {
		t.Errorf("explicit selection returned %v, want just buckets", named)
	}
}

func TestPartialDiscoveryIsDistinguishableFromSuccess(t *testing.T) {
	// The bug this branch set out to fix was Wayback silently yielding zero
	// URLs on a large domain. Yielding 4,600 of 31,600 with no signal is the
	// same failure in better disguise: nothing downstream can tell a small
	// domain from a truncated one.
	partial := &sources.ErrPartial{Got: 4632, Cause: errors.New("HTTP 429")}

	var target *sources.ErrPartial
	if !errors.As(error(partial), &target) {
		t.Fatal("ErrPartial is not detectable with errors.As")
	}
	if target.Got != 4632 {
		t.Errorf("Got = %d, want the count collected before truncation", target.Got)
	}
	if !errors.Is(partial, target.Cause) {
		t.Error("the underlying cause is not reachable through Unwrap")
	}
	if !strings.Contains(partial.Error(), "4632") || !strings.Contains(partial.Error(), "429") {
		t.Errorf("Error() = %q, want both the count and the cause", partial.Error())
	}
}

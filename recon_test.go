package main

import (
	"encoding/binary"
	"strings"
	"sync"
	"testing"

	"context"
	"fmt"
	"github.com/mmarting/exifray/sources"
	"net"
	"net/http"
	"net/http/httptest"
)

// --- prior revisions ---------------------------------------------------------

// incrementalPDF builds a document saved twice: the first generation names an
// author, the second replaces it. Both generations remain in the file, which
// is what an incremental save means and why the first one is recoverable.
func incrementalPDF() []byte {
	gen1 := "%PDF-1.4\n" +
		"1 0 obj\n<< /Author (Original Author) /Title (Q3 Board Pack DRAFT) >>\nendobj\n" +
		"trailer\n<< /Info 1 0 R >>\n%%EOF\n"
	gen2 := "2 0 obj\n<< /Author (Comms Team) /Title (Q3 Board Pack) >>\nendobj\n" +
		"trailer\n<< /Info 2 0 R /Prev 0 >>\n%%EOF\n"
	return []byte(gen1 + gen2)
}

func TestPriorRevisionRecoversSupersededMetadata(t *testing.T) {
	fields := extractFieldsFromPDF(t, incrementalPDF())

	// The current revision is what the document claims to be.
	if got := fields["Author"]; got != "Comms Team" {
		t.Errorf("Author = %q, want the current revision %q", got, "Comms Team")
	}
	if fields["IncrementalUpdates"] != "2" {
		t.Errorf("IncrementalUpdates = %q, want 2", fields["IncrementalUpdates"])
	}

	// And the earlier generation is still in the file.
	prior := fields["PriorRevisionMetadata"]
	if !strings.Contains(prior, "Original Author") {
		t.Errorf("PriorRevisionMetadata = %q, want the superseded author", prior)
	}
	if !strings.Contains(prior, "DRAFT") {
		t.Errorf("PriorRevisionMetadata = %q, want the superseded title", prior)
	}
	if !strings.Contains(fields["PriorRevisionAuthors"], "Original Author") {
		t.Errorf("PriorRevisionAuthors = %q; a name removed by a later save must still be reported",
			fields["PriorRevisionAuthors"])
	}
}

func TestPriorRevisionSurfacesAsAUserFinding(t *testing.T) {
	// Recovering the name is only useful if the analyzer reports it.
	res := MetadataResult{URL: "https://a.com/pack.pdf", Fields: map[string]string{}}
	extractPDF(incrementalPDF(), &res)
	cleanFields(&res)

	findings := analyzeFindings([]MetadataResult{res})
	var names []string
	for _, f := range findings {
		if f.Category == CategoryUser {
			names = append(names, f.Details["Value"])
		}
	}
	joined := strings.Join(names, ", ")
	if !strings.Contains(joined, "Original Author") {
		t.Errorf("user findings = %v, want the superseded author among them", names)
	}
}

func TestSingleRevisionPDFHasNoPriorMetadata(t *testing.T) {
	fields := extractFieldsFromPDF(t, []byte(
		"%PDF-1.4\n1 0 obj\n<< /Author (Only Author) >>\nendobj\ntrailer\n<< /Info 1 0 R >>\n%%EOF\n"))
	if fields["PriorRevisionMetadata"] != "" {
		t.Errorf("PriorRevisionMetadata = %q on a file saved once", fields["PriorRevisionMetadata"])
	}
}

func TestRevisionPrefixesBounded(t *testing.T) {
	// A file with many markers must not be walked without limit.
	var b strings.Builder
	b.WriteString("%PDF-1.4\n")
	for i := 0; i < 200; i++ {
		b.WriteString("trailer\n<< >>\n%%EOF\n")
	}
	if got := len(revisionPrefixes([]byte(b.String()))); got > maxRevisionsExamined {
		t.Errorf("revisionPrefixes returned %d, want at most %d", got, maxRevisionsExamined)
	}
}

// --- document text -----------------------------------------------------------

func TestPDFTextIsMinedAndSearched(t *testing.T) {
	// The structural metadata says who saved the file. The text says who
	// signed it and where they work.
	body := "BT /F1 12 Tf (Prepared by Ana Ruiz, ana.ruiz@corp.example) Tj " +
		"(Filed at \\\\\\\\FS01\\\\Finance\\\\Q3 for review) Tj ET"
	pdf := "%PDF-1.4\n" +
		"1 0 obj\n<< /Author (System) >>\nendobj\n" +
		"4 0 obj\n<< /Length " + itoa(len(body)) + " >>\nstream\n" + body + "\nendstream\nendobj\n" +
		"trailer\n<< /Info 1 0 R >>\n%%EOF\n"

	res := MetadataResult{URL: "https://a.com/report.pdf", Fields: map[string]string{}}
	extractPDF([]byte(pdf), &res)
	cleanFields(&res)

	text := res.Fields["DocumentText"]
	if !strings.Contains(text, "Ana Ruiz") {
		t.Fatalf("DocumentText = %q, want the page text", text)
	}

	// And the existing detectors must see it.
	findings := analyzeFindings([]MetadataResult{res})
	var emails, paths int
	for _, f := range findings {
		switch f.Category {
		case CategoryEmail:
			if f.Details["Value"] == "ana.ruiz@corp.example" {
				emails++
			}
		case CategoryPath:
			paths++
		}
	}
	if emails == 0 {
		t.Error("the address in the page text was not reported; text mining adds nothing if the detectors skip it")
	}
	if paths == 0 {
		t.Error("the UNC path in the page text was not reported")
	}
}

// --- thumbnails --------------------------------------------------------------

// jpegWithSize builds the smallest byte sequence jpegSize can read.
func jpegWithSize(w, h int) []byte {
	out := []byte{0xFF, 0xD8, 0xFF, 0xC0, 0x00, 0x11, 0x08}
	hb := make([]byte, 2)
	wb := make([]byte, 2)
	binary.BigEndian.PutUint16(hb, uint16(h))
	binary.BigEndian.PutUint16(wb, uint16(w))
	out = append(out, hb...)
	out = append(out, wb...)
	out = append(out, make([]byte, 200)...)
	return out
}

func TestJPEGSize(t *testing.T) {
	w, h, ok := jpegSize(jpegWithSize(1920, 1080))
	if !ok || w != 1920 || h != 1080 {
		t.Errorf("jpegSize = %d x %d (ok=%v), want 1920 x 1080", w, h, ok)
	}
	if _, _, ok := jpegSize([]byte{0x00, 0x01}); ok {
		t.Error("jpegSize accepted something that is not a JPEG")
	}
}

func TestThumbnailCropMismatchDetected(t *testing.T) {
	// A 4:3 thumbnail against a 16:9 image means the published frame was
	// changed after the thumbnail was made, the thumbnail may still show
	// what the crop removed.
	res := &MetadataResult{Fields: map[string]string{}}
	recordThumbnail(jpegWithSize(160, 120), 1920, 1080, res)

	if res.Fields["ThumbnailSize"] != "160x120" {
		t.Errorf("ThumbnailSize = %q", res.Fields["ThumbnailSize"])
	}
	if res.Fields["ThumbnailCropMismatch"] == "" {
		t.Error("no crop mismatch reported for a 4:3 thumbnail on a 16:9 image")
	}
}

func TestThumbnailMatchingAspectIsNotFlagged(t *testing.T) {
	res := &MetadataResult{Fields: map[string]string{}}
	recordThumbnail(jpegWithSize(160, 90), 1920, 1080, res)
	if res.Fields["ThumbnailCropMismatch"] != "" {
		t.Errorf("a matching 16:9 thumbnail was flagged: %q", res.Fields["ThumbnailCropMismatch"])
	}

	// Scaling rounding must not trip it either.
	res = &MetadataResult{Fields: map[string]string{}}
	recordThumbnail(jpegWithSize(159, 90), 1920, 1080, res)
	if res.Fields["ThumbnailCropMismatch"] != "" {
		t.Errorf("rounding in a scaled thumbnail was reported as a crop: %q", res.Fields["ThumbnailCropMismatch"])
	}
}

func TestMinedTextIsMarkedLowerConfidence(t *testing.T) {
	// A shallow text extractor splits words across operators, so a value from
	// page text is not as reliable as one from a defined metadata slot. The
	// output has to let an operator tell them apart.
	r := MetadataResult{Fields: map[string]string{
		"Author":       "ana.ruiz@corp.example",
		"DocumentText": "contact bob.jones@corp.example or call 10.1.2.3",
	}}
	got := detectEmails(r, "a.com/x.pdf")

	byValue := map[string]Finding{}
	for _, f := range got {
		byValue[f.Details["Value"]] = f
	}
	if c := byValue["ana.ruiz@corp.example"].Confidence; c != "high" {
		t.Errorf("address from the Author field has confidence %q, want high", c)
	}
	if c := byValue["bob.jones@corp.example"].Confidence; c != "low" {
		t.Errorf("address mined from page text has confidence %q, want low", c)
	}
	if f := byValue["bob.jones@corp.example"]; f.Details["Field"] != "DocumentText" {
		t.Errorf("provenance not recorded: Field = %q", f.Details["Field"])
	}
}

func TestTextExtractionFragmentsRejected(t *testing.T) {
	// These are the shapes kerning artifacts actually produced on a real
	// corpus, not hypotheticals.
	for _, bad := range []string{
		".hax@gmail.com", // leading dot from a split token
		"x@y.",           // trailing dot
		"@nolocal.com",
		"nodomain@",
		"a@b..com",
	} {
		r := MetadataResult{Fields: map[string]string{"DocumentText": bad}}
		for _, f := range detectEmails(r, "f") {
			if f.Details["Value"] == bad {
				t.Errorf("fragment %q was reported as an address", bad)
			}
		}
	}

	// And a real address must still survive.
	r := MetadataResult{Fields: map[string]string{"DocumentText": "ana.ruiz@corp.example"}}
	if len(detectEmails(r, "f")) != 1 {
		t.Error("a valid address mined from text was rejected")
	}

	// Not everything can be filtered by shape. "a@antifork.or" is a truncated
	// ".org" but is indistinguishable from a real two-letter ccTLD without a
	// TLD list, and rejecting all two-letter TLDs would discard .es, .no and
	// .uk. The low-confidence tag on text-derived values is the honest
	// mitigation, not a shape rule that cannot exist.
	r = MetadataResult{Fields: map[string]string{"DocumentText": "a@antifork.or"}}
	got := detectEmails(r, "f")
	if len(got) != 1 || got[0].Confidence != "low" {
		t.Errorf("an ambiguous mined address should be reported at low confidence, got %+v", got)
	}
}

func TestLinearizedPDFIsNotCountedAsARevision(t *testing.T) {
	// A linearized ("fast web view") PDF writes a second xref section and a
	// second %%EOF during a single save. Counting markers alone reported a
	// revision that never happened, on nearly every document in a real corpus.
	linear := "%PDF-1.4\n" +
		"1 0 obj\n<< /Linearized 1 /L 12345 /O 4 >>\nendobj\n" +
		"trailer\n<< >>\n%%EOF\n" +
		"2 0 obj\n<< /Author (Only Author) >>\nendobj\n" +
		"trailer\n<< /Info 2 0 R >>\n%%EOF\n"

	fields := extractFieldsFromPDF(t, []byte(linear))
	if got := fields["IncrementalUpdates"]; got != "" {
		t.Errorf("IncrementalUpdates = %q on a linearized single-save file, want none", got)
	}
	if got := fields["PriorRevisionMetadata"]; got != "" {
		t.Errorf("PriorRevisionMetadata = %q, want none, the extra marker is the linearized header", got)
	}
}

func TestLinearizedPDFWithARealRevisionStillReports(t *testing.T) {
	// Three markers on a linearized file: header, first save, second save.
	// One genuine earlier generation remains.
	doc := "%PDF-1.4\n" +
		"1 0 obj\n<< /Linearized 1 >>\nendobj\ntrailer\n<< >>\n%%EOF\n" +
		"2 0 obj\n<< /Author (Draft Author) >>\nendobj\ntrailer\n<< /Info 2 0 R >>\n%%EOF\n" +
		"3 0 obj\n<< /Author (Final Author) >>\nendobj\ntrailer\n<< /Info 3 0 R >>\n%%EOF\n"

	fields := extractFieldsFromPDF(t, []byte(doc))
	if fields["Author"] != "Final Author" {
		t.Errorf("Author = %q, want the current revision", fields["Author"])
	}
	if !strings.Contains(fields["PriorRevisionMetadata"], "Draft Author") {
		t.Errorf("PriorRevisionMetadata = %q, want the superseded author despite linearization",
			fields["PriorRevisionMetadata"])
	}
}

func TestBareRevisionCountIsInfoLevel(t *testing.T) {
	// An incremental save is common and on its own says only that earlier
	// bytes exist. It must not compete for attention with a recovered value.
	r := MetadataResult{Fields: map[string]string{"IncrementalUpdates": "2"}}
	got := detectSupersededContent(r, "f")
	if len(got) != 1 {
		t.Fatalf("got %d findings, want 1", len(got))
	}
	if got[0].Severity != SeverityInfo {
		t.Errorf("severity = %q, want info so --min-severity filters it", got[0].Severity)
	}

	// Recovered content is the one worth surfacing.
	r = MetadataResult{Fields: map[string]string{
		"IncrementalUpdates":    "2",
		"PriorRevisionMetadata": "rev-1 Author=Removed Person",
	}}
	got = detectSupersededContent(r, "f")
	if len(got) != 1 || got[0].Severity != SeverityNotable {
		t.Errorf("recovered content should be notable, got %+v", got)
	}
}

func TestPhotoCreditsAreNotStaff(t *testing.T) {
	// Every one of these is of a kind seen on a real site, whose images are
	// client and press photography. None of them names anyone who works there,
	// and all of them were landing in the Users list.
	cases := []struct {
		field, value string
		wantUser     bool
		why          string
	}{
		{"Copyright", "Info", false, "boilerplate, not a name"},
		{"Copyright", "©Photo Some Person Studio up Taken", false, "a studio credit"},
		{"Copyright", "Sample Person Photogrphy Ltd", false, "a photography company"},
		{"Copyright", "Example Party", false, "an organisation"},
		{"Creator", "Example Party", false, "an organisation"},
		{"Copyright", "Copyright: Pablo Inventado", true, "a real name behind a prefix"},
		{"Author", "laurasample", true, "a genuine document author"},
		{"Company", "Example Holdings Ltd", true, "the document's own organisation is worth reporting"},
	}

	for _, tc := range cases {
		r := MetadataResult{Fields: map[string]string{tc.field: tc.value}}
		var got []string
		for _, f := range detectUsers(r, "f") {
			got = append(got, f.Details["Value"])
		}
		found := len(got) > 0
		if found != tc.wantUser {
			t.Errorf("%s=%q -> users %v, want present=%v (%s)", tc.field, tc.value, got, tc.wantUser, tc.why)
		}
	}
}

func TestCopyrightPrefixIsStripped(t *testing.T) {
	r := MetadataResult{Fields: map[string]string{"Copyright": "Copyright: Pablo Inventado"}}
	got := detectUsers(r, "f")
	if len(got) != 1 {
		t.Fatalf("got %d user findings, want 1", len(got))
	}
	if v := got[0].Details["Value"]; v != "Pablo Inventado" {
		t.Errorf("Value = %q, want the name without the prefix", v)
	}
	if got[0].Confidence != "low" {
		t.Errorf("confidence = %q; a photo credit names the photographer, not an employee", got[0].Confidence)
	}
}

func TestAuthorFieldOutranksCopyright(t *testing.T) {
	// An operator needs to see at a glance which names are staff and which are
	// suppliers.
	author := MetadataResult{Fields: map[string]string{"Author": "Ana Ruiz"}}
	credit := MetadataResult{Fields: map[string]string{"Copyright": "Ana Ruiz"}}

	a := detectUsers(author, "f")
	c := detectUsers(credit, "f")
	if len(a) != 1 || len(c) != 1 {
		t.Fatalf("expected one finding each, got %d and %d", len(a), len(c))
	}
	if a[0].Confidence != "high" || c[0].Confidence != "low" {
		t.Errorf("Author confidence %q, Copyright confidence %q, the authoring field must rank higher",
			a[0].Confidence, c[0].Confidence)
	}
}

func TestLooksLikeOrganisation(t *testing.T) {
	orgs := []string{"Sample Person Photogrphy Ltd", "Example Party", "Getty Images",
		"Acme GmbH", "Foo Studios", "Reuters", "Some Foundation"}
	for _, o := range orgs {
		if !looksLikeOrganisation(o) {
			t.Errorf("looksLikeOrganisation(%q) = false", o)
		}
	}
	people := []string{"Pablo Inventado", "laurasample", "Ana María Ruiz", "Laura Ejemplo"}
	for _, p := range people {
		if looksLikeOrganisation(p) {
			t.Errorf("looksLikeOrganisation(%q) = true", p)
		}
	}
}

func TestEmailIsNotAttributedByCoOccurrence(t *testing.T) {
	// A press release names its author in the metadata and the press contact
	// in the footer. They are different people. On one site all twelve
	// co-occurrence guesses were wrong, including pairings that would have
	// aimed a targeted mail at the wrong employee.
	findings := []Finding{
		{Category: CategoryUser, File: "pr.pdf", Details: map[string]string{"Value": "Jorge Supuesto"}},
		{Category: CategoryEmail, File: "pr.pdf", Details: map[string]string{"Value": "laura.sample@firm.example"}},
		{Category: CategoryUser, File: "b.pdf", Details: map[string]string{"Value": "Ana Ruiz"}},
		{Category: CategoryEmail, File: "b.pdf", Details: map[string]string{"Value": "ana.ruiz@corp.com"}},
	}
	got := clusterIdentities(nil, findings)

	byName := map[string]Identity{}
	for _, id := range got {
		byName[id.Name] = id
	}

	if em := byName["Jorge Supuesto"].Emails; len(em) != 0 {
		t.Errorf("Jorge Supuesto was given %v; the address names someone else", em)
	}
	if sw := byName["Jorge Supuesto"].SeenWith; len(sw) != 1 {
		t.Errorf("SeenWith = %v, want the co-occurring address kept but not claimed", sw)
	}
	// A matching address must still attach.
	if em := byName["Ana Ruiz"].Emails; len(em) != 1 || em[0] != "ana.ruiz@corp.com" {
		t.Errorf("Ana Ruiz emails = %v, want her own address attributed", em)
	}
}

func TestEmailMatchesName(t *testing.T) {
	tok := nameTokens("John Smith")
	yes := []string{"john.smith@x.com", "jsmith@x.com", "johnsmith@x.com",
		"smith@x.com", "john_smith@x.com", "smithj@x.com"}
	for _, a := range yes {
		if !emailMatchesName(a, tok) {
			t.Errorf("emailMatchesName(%q, John Smith) = false", a)
		}
	}
	no := []string{"laura.sample@x.com", "lisbon@x.com", "hello@x.com", "info@x.com"}
	for _, a := range no {
		if emailMatchesName(a, tok) {
			t.Errorf("emailMatchesName(%q, John Smith) = true", a)
		}
	}
}

func TestEmailPatternInferredFromShapeAlone(t *testing.T) {
	// A set like the real ones: obviously first.last, but none of these
	// people are named in any document's metadata, so a cross-match finds
	// nothing and the format would be missed entirely.
	emails := []string{
		"laura.sample@firm.example", "marta.madeup@firm.example",
		"karen.invented@firm.example", "nora.fictional@firm.example",
		"peter.nobody@firm.example", "rita.example@firm.example",
		"lisbon@firm.example", "hello@firm.example", "deskteam@firm.example",
	}
	got := inferEmailPattern("firm.example", emails, []Identity{{Name: "Jorge Supuesto"}})
	if got == nil {
		t.Fatal("no pattern inferred from six first.last addresses")
	}
	if got.Pattern != "{first}.{last}@firm.example" {
		t.Errorf("Pattern = %q", got.Pattern)
	}
	if got.Confidence != "high" {
		t.Errorf("Confidence = %q with six examples, want high", got.Confidence)
	}
	// The functional mailboxes must not be counted as people.
	if got.Samples > 6 {
		t.Errorf("Samples = %d; functional mailboxes were counted as name-shaped", got.Samples)
	}
}

func TestOrganisationsAreNotIdentities(t *testing.T) {
	findings := []Finding{
		{Category: CategoryUser, File: "a", Details: map[string]string{"Value": "Madeup Works Ltd"}},
		{Category: CategoryUser, File: "a", Details: map[string]string{"Value": "Ana Ruiz"}},
	}
	got := clusterIdentities(nil, findings)
	for _, id := range got {
		if id.Name == "Madeup Works Ltd" {
			t.Error("an organisation was listed as a person")
		}
	}
	if len(got) != 1 {
		t.Errorf("got %d identities, want just the person", len(got))
	}
}

// --- provenance --------------------------------------------------------------

func xmpWith(inner string) []byte {
	return []byte(`<x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF>` + inner + `</rdf:RDF></x:xmpmeta>`)
}

func TestXMPProvenanceIdentifiers(t *testing.T) {
	data := xmpWith(`<rdf:Description
		xmpMM:DocumentID="xmp.did:1A2B3C4D5E6F7788"
		xmpMM:InstanceID="xmp.iid:99887766"
		xmpMM:OriginalDocumentID="xmp.did:ORIGINAL0001">
		<xmpMM:DerivedFrom><stRef:documentID>xmp.did:PARENT0002</stRef:documentID></xmpMM:DerivedFrom>
		<xmpMM:History><rdf:Seq><rdf:li>
		  <stEvt:softwareAgent>Adobe Photoshop 25.0</stEvt:softwareAgent>
		  <stEvt:when>2024-03-04T09:15:00Z</stEvt:when>
		</rdf:li></rdf:Seq></xmpMM:History>
		</rdf:Description>`)

	res := &MetadataResult{Fields: map[string]string{}}
	extractProvenance(data, res)

	want := map[string]string{
		"XMPDocumentID":         "xmp.did:1A2B3C4D5E6F7788",
		"XMPInstanceID":         "xmp.iid:99887766",
		"XMPOriginalDocumentID": "xmp.did:ORIGINAL0001",
		"XMPDerivedFrom":        "xmp.did:PARENT0002",
	}
	for k, v := range want {
		if res.Fields[k] != v {
			t.Errorf("%s = %q, want %q", k, res.Fields[k], v)
		}
	}
	if !strings.Contains(res.Fields["XMPHistory"], "Adobe Photoshop 25.0") {
		t.Errorf("XMPHistory = %q, want the editing tool", res.Fields["XMPHistory"])
	}
}

func TestDocumentAncestorsCounted(t *testing.T) {
	// Photoshop records every document that fed into this one. A long list
	// means a composite built from a working library, and each identifier is
	// a join key to whatever else that library produced.
	var b strings.Builder
	b.WriteString(`<rdf:Description><photoshop:DocumentAncestors><rdf:Bag>`)
	for i := 0; i < 40; i++ {
		b.WriteString(`<rdf:li>xmp.did:ANCESTOR` + itoa(i) + `0000000</rdf:li>`)
	}
	b.WriteString(`</rdf:Bag></photoshop:DocumentAncestors></rdf:Description>`)

	res := &MetadataResult{Fields: map[string]string{}}
	extractProvenance(xmpWith(b.String()), res)

	if res.Fields["XMPAncestorCount"] != "40" {
		t.Errorf("XMPAncestorCount = %q, want 40", res.Fields["XMPAncestorCount"])
	}
	if n := len(strings.Fields(res.Fields["XMPAncestors"])); n > 25 {
		t.Errorf("stored %d ancestors, want the list capped", n)
	}
}

func TestSharedOriginLinksFilesFromOneSource(t *testing.T) {
	// Two files published on unrelated pages that carry the same DocumentID
	// were produced from a single original. Nothing in the filename or the
	// author field shows that link.
	results := []MetadataResult{
		{URL: "https://a.com/press/launch.pdf", Fields: map[string]string{"XMPDocumentID": "xmp.did:SHARED01"}},
		{URL: "https://a.com/investors/deck.pdf", Fields: map[string]string{"XMPDocumentID": "xmp.did:SHARED01"}},
		{URL: "https://a.com/about/other.pdf", Fields: map[string]string{"XMPDocumentID": "xmp.did:LONELY99"}},
	}
	got := linkBySharedOrigin(results)

	if len(got) != 1 {
		t.Fatalf("got %d groups, want 1, a lone identifier says nothing: %+v", len(got), got)
	}
	if got[0].ID != "SHARED01" {
		t.Errorf("group ID = %q, want the prefix stripped", got[0].ID)
	}
	if len(got[0].Files) != 2 {
		t.Errorf("group has %d files, want both", len(got[0].Files))
	}
}

func TestC2PARequiresCorroboration(t *testing.T) {
	// A stray four-byte match inside image data is not a manifest.
	res := &MetadataResult{Fields: map[string]string{}}
	extractC2PA([]byte("some jpeg bytes c2pa and nothing else here"), res)
	if res.Fields["ContentCredentials"] != "" {
		t.Error("a lone marker was reported as content credentials")
	}

	// A real manifest carries several.
	res = &MetadataResult{Fields: map[string]string{}}
	manifest := []byte("....jumb....c2pa.assertions c2pa.actions urn:uuid:1234 " +
		"c2pa.trainedAlgorithmicMedia CN=Adobe Inc., O=Adobe")
	extractC2PA(manifest, res)
	if res.Fields["ContentCredentials"] != "present" {
		t.Error("a corroborated manifest was not reported")
	}
	if res.Fields["C2PAGenerativeAI"] != "yes" {
		t.Errorf("generative-AI assertion missed: %q", res.Fields["C2PAAssertions"])
	}
}

func TestSharedOriginIgnoresCMSRenditions(t *testing.T) {
	// WordPress publishes one image at several sizes and every rendition
	// inherits the identifier. That they share an origin is arithmetic.
	renditions := []MetadataResult{
		{URL: "https://a.com/up/photo-for-collage-2.jpg", Fields: map[string]string{"XMPDocumentID": "SHAREDID01"}},
		{URL: "https://a.com/up/photo-for-collage-2-1110x740.jpg", Fields: map[string]string{"XMPDocumentID": "SHAREDID01"}},
		{URL: "https://a.com/up/photo-for-collage-2-1536x1023.jpg", Fields: map[string]string{"XMPDocumentID": "SHAREDID01"}},
	}
	if got := linkBySharedOrigin(renditions); len(got) != 0 {
		t.Errorf("got %d groups from one image's renditions, want none: %+v", len(got), got)
	}

	// Two genuinely different assets sharing an identifier is the finding:
	// they came out of the same working file.
	real := []MetadataResult{
		{URL: "https://a.com/Uploads/Studio_SampleOne_2013.jpg", Fields: map[string]string{"XMPDocumentID": "SHAREDID01"}},
		{URL: "https://a.com/Uploads/Studio_SampleTwo_2013.jpg", Fields: map[string]string{"XMPDocumentID": "SHAREDID01"}},
	}
	got := linkBySharedOrigin(real)
	if len(got) != 1 {
		t.Fatalf("got %d groups for two distinct assets, want 1", len(got))
	}
}

func TestAssetKeyStripsRenditions(t *testing.T) {
	same := []string{
		"a.com/up/photo.jpg", "a.com/up/photo-1110x740.jpg",
		"a.com/up/photo-1536x1023.jpg", "a.com/up/photo@2x.jpg",
		"a.com/up/photo-scaled.jpg", "a.com/up/photo-1110x740-scaled.jpg",
	}
	want := assetKey(same[0])
	for _, s := range same {
		if got := assetKey(s); got != want {
			t.Errorf("assetKey(%q) = %q, want %q", s, got, want)
		}
	}
	if assetKey("a.com/up/other.jpg") == want {
		t.Error("two different assets collapsed to one key")
	}
}

func TestTimezoneOffsetsAreRealOffsets(t *testing.T) {
	// A run reported "Z00:00" as a timezone. The offset
	// group also matches the digits after the Z, so testing for a bare "Z"
	// left "Z00" and appending minutes produced something that does not exist.
	cases := map[string]string{
		"D:20231120142857Z":         "+00:00",
		"D:20231120142857Z00'00'":   "+00:00",
		"D:20220505182424+01'00'":   "+01:00",
		"D:20220505182424-05'00'":   "-05:00",
		"D:20220505182424+05'30'":   "+05:30",
		"D:20220505182424":          "",
		"2019-03-04T09:15:00Z":      "+00:00",
		"2019-03-04T09:15:00+02:00": "+02:00",
	}
	for in, want := range cases {
		_, tz, _, ok := parseMetadataDate(in)
		if !ok {
			t.Errorf("parseMetadataDate(%q) failed", in)
			continue
		}
		if tz != want {
			t.Errorf("parseMetadataDate(%q) tz = %q, want %q", in, tz, want)
		}
		if tz != "" && tz[0] != '+' && tz[0] != '-' {
			t.Errorf("parseMetadataDate(%q) produced %q, which is not an offset", in, tz)
		}
	}
}

// --- image metadata gaps -----------------------------------------------------

func TestPNGExifChunkIsRead(t *testing.T) {
	// exiftool reads EXIF out of a PNG eXIf chunk and this did not: the PNG
	// reader only ever looked at the text chunks, so a PNG carrying GPS went
	// unnoticed.
	exif := buildMinimalEXIF(t)
	png := buildPNG(t, pngChunk("eXIf", exif), pngChunk("IEND", nil))

	res := &MetadataResult{Fields: map[string]string{}}
	extractPNGExif(png, res)
	if res.Fields["Make"] == "" {
		t.Errorf("no EXIF read from the eXIf chunk; fields = %v", res.Fields)
	}
}

// buildMinimalEXIF produces a little-endian TIFF block with one ASCII Make tag.
func buildMinimalEXIF(t *testing.T) []byte {
	t.Helper()
	var b []byte
	b = append(b, 'I', 'I', 42, 0)            // little-endian, magic
	b = append(b, 8, 0, 0, 0)                 // offset to IFD0
	b = append(b, 1, 0)                       // one entry
	b = append(b, 0x0F, 0x01)                 // tag 0x010F = Make
	b = append(b, 2, 0)                       // ASCII
	b = append(b, 6, 0, 0, 0)                 // count
	b = append(b, 26, 0, 0, 0)                // value offset
	b = append(b, 0, 0, 0, 0)                 // next IFD
	b = append(b, 'C', 'a', 'n', 'o', 'n', 0) // the value
	return b
}

func TestIPTCByLineAndCredit(t *testing.T) {
	// IIM records: 0x1C, record 2, dataset, big-endian length, value.
	rec := func(dataset byte, val string) []byte {
		out := []byte{0x1C, 0x02, dataset, byte(len(val) >> 8), byte(len(val))}
		return append(out, []byte(val)...)
	}
	var blob []byte
	blob = append(blob, []byte("Photoshop 3.0\x00")...)
	blob = append(blob, rec(0x50, "FG Trade")...)     // By-line
	blob = append(blob, rec(0x6E, "Getty Images")...) // Credit
	blob = append(blob, rec(0x74, "© 2023 Colin Madeup")...)

	res := &MetadataResult{Fields: map[string]string{}}
	extractIPTC(blob, res)

	if res.Fields["Author"] != "FG Trade" {
		t.Errorf("Author = %q, want the by-line", res.Fields["Author"])
	}
	if res.Fields["Credit"] != "Getty Images" {
		t.Errorf("Credit = %q", res.Fields["Credit"])
	}
}

func TestStockImagePhotographersAreNotStaff(t *testing.T) {
	// The credit names the agency, so the photographer works for them. This is
	// the mistake an operator is most likely to act on.
	res := &MetadataResult{Fields: map[string]string{
		"Credit":    "Getty Images",
		"Author":    "FG Trade",
		"Copyright": "© 2023 Colin Madeup",
	}}
	detectStockImage(res)
	if res.Fields["StockImage"] == "" {
		t.Fatal("a Getty credit was not recognised as stock")
	}

	if got := detectUsers(*res, "f"); len(got) != 0 {
		var names []string
		for _, f := range got {
			names = append(names, f.Details["Value"])
		}
		t.Errorf("stock image produced user findings %v", names)
	}

	// An in-house photograph must still yield its author.
	own := MetadataResult{Fields: map[string]string{"Author": "Ana Ruiz"}}
	if len(detectUsers(own, "f")) != 1 {
		t.Error("an in-house author was dropped")
	}
}

func TestRSIDLinksDocumentsFromOneOriginal(t *testing.T) {
	// Word stamps rsidRoot when a document is created and it survives every
	// later save, so two files sharing one were the same document before
	// somebody saved a copy under a new name.
	results := []MetadataResult{
		{URL: "https://a.com/board-pack.docx", Fields: map[string]string{"RSIDRoot": "00AB12CD"}},
		{URL: "https://a.com/press-release.docx", Fields: map[string]string{"RSIDRoot": "00AB12CD"}},
		{URL: "https://a.com/unrelated.docx", Fields: map[string]string{"RSIDRoot": "00FF9911"}},
	}
	got := linkBySharedOrigin(results)
	if len(got) != 1 || len(got[0].Files) != 2 {
		t.Fatalf("got %+v, want the two documents from one original linked", got)
	}
}

// --- correlation additions ---------------------------------------------------

func TestActivityWindowMarksWhoIsStillThere(t *testing.T) {
	// A name alone does not say whether the person is still at the company.
	// Somebody whose last document is nine years old is a dead end; somebody
	// authoring last month is not.
	findings := []Finding{
		{Category: CategoryUser, File: "old.docx", Details: map[string]string{"Value": "Clara Example"}},
		{Category: CategoryUser, File: "new.docx", Details: map[string]string{"Value": "Hugo Sample"}},
	}
	dates := map[string][]string{
		"old.docx": {"2015-06-01", "2017-02-10"},
		"new.docx": {"2023-01-04", "2024-11-20"},
	}
	ids := []Identity{{Name: "Clara Example"}, {Name: "Hugo Sample"}}
	applyActivityWindows(ids, findings, dates)

	byName := map[string]Identity{}
	for _, id := range ids {
		byName[id.Name] = id
	}
	if got := byName["Clara Example"]; got.Status != "dormant" || got.LastSeen != "2017-02-10" {
		t.Errorf("Clara Example = %+v, want dormant with a 2017 last trace", got)
	}
	if got := byName["Hugo Sample"]; got.Status != "current" || got.FirstSeen != "2023-01-04" {
		t.Errorf("Hugo Sample = %+v, want current", got)
	}
}

func TestHygieneDistinguishesCarelessFromLeaky(t *testing.T) {
	mk := func(n int, named bool, prefix string) []MetadataResult {
		var out []MetadataResult
		for i := 0; i < n; i++ {
			f := map[string]string{"Title": "x"}
			if named {
				f["Author"] = "Ana Ruiz"
			}
			out = append(out, MetadataResult{URL: "https://a.com/" + prefix + itoa(i) + ".pdf", Fields: f})
		}
		return out
	}

	// An organisation that strips nothing is simply open.
	open := assessHygiene(mk(20, true, "o"))
	if open == nil || open.StrippedPct != 0 {
		t.Fatalf("open target = %+v, want 0%% stripped", open)
	}
	if len(open.Leaks) != 0 {
		t.Error("every file listed as a leak where nothing is stripped; that is just the corpus")
	}

	// One that strips consistently is telling you something, and the files
	// that escaped are the interesting ones.
	tidy := append(mk(38, false, "c"), mk(2, true, "leak")...)
	got := assessHygiene(tidy)
	if got == nil || got.StrippedPct < 90 {
		t.Fatalf("tidy target = %+v, want >=90%% stripped", got)
	}
	if len(got.Leaks) != 2 {
		t.Errorf("Leaks = %v, want exactly the two files that escaped", got.Leaks)
	}

	// Too small a corpus says nothing about a process.
	if assessHygiene(mk(4, false, "s")) != nil {
		t.Error("a four-document corpus produced a hygiene assessment")
	}
}

func TestSharedTemplateIgnoresWordDefault(t *testing.T) {
	results := []MetadataResult{
		{URL: "https://a.com/1.docx", Fields: map[string]string{"AttachedTemplate": "Normal.dotm"}},
		{URL: "https://a.com/2.docx", Fields: map[string]string{"AttachedTemplate": "Normal.dotm"}},
		{URL: "https://a.com/3.docx", Fields: map[string]string{"AttachedTemplate": `\\FS01\Legal\contract.dotx`}},
		{URL: "https://a.com/4.docx", Fields: map[string]string{"AttachedTemplate": `\\FS01\Legal\contract.dotx`}},
	}
	got := linkByTemplate(results)
	if len(got) != 1 {
		t.Fatalf("got %d groups, want 1, Normal.dotm is Word's default and says nothing: %+v", len(got), got)
	}
	if !strings.Contains(got[0].Template, "Legal") {
		t.Errorf("template = %q", got[0].Template)
	}
}

func TestCollectorAttributesConcurrently(t *testing.T) {
	// Attribution used a count of the map taken before a source ran, which was
	// already approximate given Go's map ordering and is meaningless once
	// sources run at the same time.
	t.Cleanup(func() { sources.DiscoveredHosts(); sources.ResetSnapshotsForTest() })
	sources.ResetSnapshotsForTest()
	sources.DiscoveredHosts()

	var wg sync.WaitGroup
	results := make([][]string, 4)
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			c := sources.BeginCollect()
			sources.RecordHost("host" + itoa(n) + ".example.com")
			hosts, _ := c.End()
			results[n] = hosts
		}(i)
	}
	wg.Wait()

	for n, hosts := range results {
		mine := "host" + itoa(n) + ".example.com"
		found := false
		for _, h := range hosts {
			if h == mine {
				found = true
			}
		}
		if !found {
			t.Errorf("session %d did not capture its own host: %v", n, hosts)
		}
	}
}

// --- content sniffing --------------------------------------------------------

func TestSniffFormatIdentifiesByContent(t *testing.T) {
	// A modern site serves images through a resizing endpoint with no
	// extension, so the name cannot decide which parser runs.
	cases := map[string][]byte{
		".jpg":  {0xFF, 0xD8, 0xFF, 0xE0, 0, 0},
		".png":  {0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A},
		".gif":  []byte("GIF89a...."),
		".pdf":  []byte("%PDF-1.7\n..."),
		".doc":  {0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1},
		".webp": append([]byte("RIFF\x00\x00\x00\x00WEBP"), 0, 0),
		".rtf":  []byte(`{\rtf1\ansi`),
	}
	for want, data := range cases {
		if got := sniffFormat(data); got != want {
			t.Errorf("sniffFormat(%x…) = %q, want %q", data[:4], got, want)
		}
	}
	if got := sniffFormat([]byte("<html><body>hi")); got != "" {
		t.Errorf("sniffFormat(html) = %q, want none", got)
	}
}

func TestExtensionlessURLIsParsedByContent(t *testing.T) {
	// /_next/image?url=… names no format at all.
	res := &MetadataResult{Fields: map[string]string{}}
	dispatchExtractor("", minimalPDF("Hidden Author"), res)
	cleanFields(res)
	if res.Fields["Author"] != "Hidden Author" {
		t.Errorf("Author = %q; a PDF served without an extension was not parsed", res.Fields["Author"])
	}
}

func TestFormatMismatchIsRecorded(t *testing.T) {
	// A .pdf that is really HTML is an error page wearing a document's name.
	res := &MetadataResult{Fields: map[string]string{}}
	dispatchExtractor(".jpg", minimalPDF("Really A PDF"), res)
	cleanFields(res)
	if res.Fields["FormatMismatch"] == "" {
		t.Error("a .jpg containing a PDF was not flagged as mismatched")
	}
	if res.Fields["Author"] != "Really A PDF" {
		t.Errorf("Author = %q; the real format's parser should still have run", res.Fields["Author"])
	}

	// An equivalent naming must not be flagged.
	res = &MetadataResult{Fields: map[string]string{}}
	dispatchExtractor(".jpeg", []byte{0xFF, 0xD8, 0xFF, 0xE0, 0, 0}, res)
	if res.Fields["FormatMismatch"] != "" {
		t.Errorf(".jpeg holding a JPEG was flagged: %q", res.Fields["FormatMismatch"])
	}
}

func TestMimeToExt(t *testing.T) {
	cases := map[string]string{
		"image/jpeg":             ".jpg",
		"image/png":              ".png",
		"application/pdf":        ".pdf",
		"text/html":              "",
		"application/javascript": "",
		"application/vnd.openxmlformats-officedocument.wordprocessingml.document": ".docx",
	}
	for in, want := range cases {
		if got := mimeToExt(in); got != want {
			t.Errorf("mimeToExt(%q) = %q, want %q", in, got, want)
		}
	}
}

// Content managers link to documents that have no file extension.
func TestLinksWithoutExtension(t *testing.T) {
	page := `<a href="/-/media/1a2b3c4d.ashx?rev=1">Results</a> <a href="/-/media/1a2b3c4d.ashx?rev=2">Results again</a>
		<a href="/report/2025">Annual report <span>(PDF, 2.3 MB)</span></a>
		<a href="/get/17" download>Price list</a> <a href="/get/data.zip" download>Data</a> <a href="/notes.ipynb" download>Notebook</a> <a href="/view.aspx?DocumentID=9">Manual</a>
		<a href="/products/pdf-editor">Our PDF editor</a> <a href="/downloads-policy">Policy</a> <a href="/about">About us`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		if r.URL.Path != "/" && r.URL.Path != "" {
			http.NotFound(w, r)
			return
		}
		fmt.Fprint(w, page)
	}))
	defer srv.Close()

	sources.SetExtensions([]string{".pdf"})
	defer sources.SetExtensions(nil)
	links := sources.ExtractFileLinks(context.Background(), srv.Client(), srv.URL+"/", "127.0.0.1")
	got := map[string]bool{}
	for _, u := range dedup(filterByExtension(links, []string{".pdf"})) {
		got[strings.TrimPrefix(u, srv.URL)] = true
	}
	for _, want := range []string{"/-/media/1a2b3c4d.ashx?rev=1", "/report/2025", "/get/17", "/view.aspx?DocumentID=9"} {
		if !got[want] {
			t.Errorf("%s was not found", want)
		}
	}
	if len(got) != 4 {
		t.Errorf("got %v", got)
	}

	exts := []string{".pdf", ".xlsx"}
	for ext, want := range map[string]bool{".pdf": true, ".docx": true, ".mp4": false, "": false, ".jpg": false} {
		if wanted(ext, exts) != want {
			t.Errorf("wanted(%q) = %v", ext, !want)
		}
	}
}

// Sites that draw their menus with JavaScript have the links as data.
func TestLinksInPageData(t *testing.T) {
	page := `<div data-props="{&quot;links&quot;:[{&quot;href&quot;:&quot;/en/reports&quot;},{&quot;href&quot;:&quot;\/docs\/guide.pdf&quot;}]}"></div>
		<button data-href="/files/prices.xlsx">Prices</button><img src="/logo.png" data-src="/logo2.png">
		<script type="application/json">{"url":"https:\/\/127.0.0.1\/en\/investors","pdf":"/a/b.pdf?v=1"}</script>
		<script>var a="/api/not-a-page"; load("/static/terms.docx"); push([1,"{\"u\":\"/deep/form.pdf\"}"])</script>
		<a href="/about">About</a>`
	asked := make(chan string, 50)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked <- r.URL.Path
		w.Header().Set("Content-Type", "text/html")
		if r.URL.Path == "/" {
			fmt.Fprint(w, page)
		}
	}))
	defer srv.Close()
	sources.SetExtensions([]string{".pdf", ".xlsx", ".docx"})
	defer sources.SetExtensions(nil)

	got := strings.Join(sources.ExtractFileLinks(context.Background(), srv.Client(), srv.URL+"/", "127.0.0.1"), " ")
	for _, want := range []string{"/docs/guide.pdf", "/files/prices.xlsx", "/a/b.pdf?v=1", "/static/terms.docx", "/deep/form.pdf"} {
		if !strings.Contains(got, want) {
			t.Errorf("%s is not in %s", want, got)
		}
	}
	for u, want := range map[string]bool{"https://a.org/logo.png": true, "https://a.org/main.css?v=2": true, "https://a.org/en/v2.0": false, "https://a.org/reports": false} {
		if sources.IsStatic(u) != want {
			t.Errorf("IsStatic(%s) = %v", u, !want)
		}
	}
}

func TestLinkedHostsGoFirst(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<a href="https://investor.site.example.com/">Investors</a> <a href="https://other.org/">Other</a>`)
	}))
	defer srv.Close()
	// The page is served from the test server under the name of the target.
	client := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
	}}}
	sources.SetExtensions([]string{".pdf"})
	defer sources.SetExtensions(nil)
	sources.ExtractFileLinks(context.Background(), client, "http://site.example.com/", "site.example.com")
	if !sources.IsLinkedHost("investor.site.example.com") || sources.IsLinkedHost("other.org") {
		t.Error("the linked subdomain should be kept, and only that one")
	}
	if hostInterest("investor.site.example.com") <= hostInterest("static-web.site.example.com") {
		t.Error("the host that the site links to should go first")
	}
}

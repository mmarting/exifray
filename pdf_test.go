package main

import (
	"bytes"
	"compress/zlib"
	"fmt"
	"strings"
	"testing"
)

// The PDF parser is where the tool's yield lives, so these cover the four
// shapes that previously produced wrong or empty answers.

func extractFieldsFromPDF(t *testing.T, data []byte) map[string]string {
	t.Helper()
	res := &MetadataResult{Fields: map[string]string{}}
	extractPDF(data, res)
	cleanFields(res)
	return res.Fields
}

func TestPDFLiteralStringEscapes(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		// UTF-16BE with a byte-order mark, written as octal escapes. This is
		// how pdfTeX and Word store non-trivial names; copying the byte after
		// each backslash verbatim turned them into digit soup.
		{"utf16 octal", `(\376\377\000D\000a\000v\000e)`, "Dave"},
		{"latin1 octal", `(Copyright \251 1998)`, "Copyright © 1998"},
		{"escaped parens", `(Smith \(Jr\))`, "Smith (Jr)"},
		{"escaped backslash", `(a\\b)`, `a\b`},
		{"line continuation", "(one\\\ntwo)", "onetwo"},
		{"newline escape", `(a\nb)`, "a b"}, // \n is normalised to a space by cleanString
		{"nested parens", `(outer (inner) end)`, "outer (inner) end"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pdf := fmt.Sprintf("%%PDF-1.4\n1 0 obj\n<< /Author %s /Producer (t) >>\nendobj\ntrailer\n<< /Info 1 0 R >>\n%%%%EOF\n", tc.in)
			got := extractFieldsFromPDF(t, []byte(pdf))["Author"]
			if got != tc.want {
				t.Errorf("Author = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestPDFHexString(t *testing.T) {
	// <FEFF...> is UTF-16BE; the odd-length case is padded with a zero nibble.
	pdf := "%PDF-1.4\n1 0 obj\n<< /Author <FEFF00440061007600650001> /Title <41> >>\nendobj\ntrailer\n<< /Info 1 0 R >>\n%%EOF\n"
	fields := extractFieldsFromPDF(t, []byte(pdf))
	if got := fields["Author"]; !strings.HasPrefix(got, "Dave") {
		t.Errorf("Author = %q, want prefix %q", got, "Dave")
	}
	if got := fields["Title"]; got != "A" {
		t.Errorf("Title = %q, want %q", got, "A")
	}
}

func TestPDFIndirectInfoReferences(t *testing.T) {
	// Word on macOS and Quartz write /Author as a reference to another object.
	// The old parser accepted only "(" or "<" as the next token and so
	// returned nothing at all for these files.
	pdf := `%PDF-1.4
456 0 obj
(SET_User_Manual)
endobj
458 0 obj
(Dave)
endobj
1 0 obj
<< /Title 456 0 R /Author 458 0 R >>
endobj
trailer
<< /Info 1 0 R >>
%%EOF
`
	fields := extractFieldsFromPDF(t, []byte(pdf))
	if fields["Author"] != "Dave" {
		t.Errorf("Author = %q, want %q", fields["Author"], "Dave")
	}
	if fields["Title"] != "SET_User_Manual" {
		t.Errorf("Title = %q, want %q", fields["Title"], "SET_User_Manual")
	}
}

func TestPDFPrefersTrailerInfoOverOutlines(t *testing.T) {
	// A bookmark carries its own /Title. Taking the first match anywhere in
	// the file reported the first chapter heading as the document title.
	pdf := `%PDF-1.4
5 0 obj
<< /Type /Outlines /Title (1. Introduction) >>
endobj
9 0 obj
<< /Producer (pdfTeX-1.40.9) /Title (Dvipdfm User's Manual) /Creator (Nicola Asuni) >>
endobj
trailer
<< /Info 9 0 R /Root 2 0 R >>
%%EOF
`
	fields := extractFieldsFromPDF(t, []byte(pdf))
	if fields["Title"] != "Dvipdfm User's Manual" {
		t.Errorf("Title = %q, want the document title, not an outline entry", fields["Title"])
	}
	if fields["Creator"] != "Nicola Asuni" {
		t.Errorf("Creator = %q, want %q", fields["Creator"], "Nicola Asuni")
	}
}

func TestPDFCompressedObjectStream(t *testing.T) {
	// PDF 1.5+ packs the object tree, /Info included, into a Flate-compressed
	// /ObjStm. A substring scan cannot see it: "/Producer" is not present in
	// the raw bytes at all.
	inner := "<< /Author (Compressed Author) /Producer (xdvipdfmx (0.7.8)) >>" + strings.Repeat(" ", 200)
	header := "4 0 "
	payload := header + inner
	first := len(header)

	var buf bytes.Buffer
	zw := zlib.NewWriter(&buf)
	zw.Write([]byte(payload))
	zw.Close()
	compressed := buf.Bytes()

	pdf := fmt.Sprintf(`%%PDF-1.5
3 0 obj
<< /Type /ObjStm /N 1 /First %d /Length %d /Filter /FlateDecode >>
stream
%s
endstream
endobj
trailer
<< /Info 4 0 R >>
%%%%EOF
`, first, len(compressed), compressed)

	if bytes.Contains([]byte(pdf), []byte("/Producer")) {
		t.Fatal("fixture is not actually compressed")
	}

	fields := extractFieldsFromPDF(t, []byte(pdf))
	if fields["Author"] != "Compressed Author" {
		t.Errorf("Author = %q, want %q", fields["Author"], "Compressed Author")
	}
	if fields["Producer"] != "xdvipdfmx (0.7.8)" {
		t.Errorf("Producer = %q, want %q", fields["Producer"], "xdvipdfmx (0.7.8)")
	}
}

func TestPDFIncrementalUpdatesFlagged(t *testing.T) {
	pdf := `%PDF-1.4
1 0 obj
<< /Author (A) >>
endobj
trailer
<< /Info 1 0 R >>
%%EOF
2 0 obj
<< /Author (A) >>
endobj
trailer
<< /Info 2 0 R >>
%%EOF
`
	fields := extractFieldsFromPDF(t, []byte(pdf))
	if fields["IncrementalUpdates"] != "2" {
		t.Errorf("IncrementalUpdates = %q, want %q — prior revisions may be recoverable",
			fields["IncrementalUpdates"], "2")
	}
}

func TestPDFAnnotationLinksCollected(t *testing.T) {
	pdf := `%PDF-1.4
1 0 obj
<< /Author (A) >>
endobj
7 0 obj
<< /Type /Annot /Subtype /Link /A << /URI (https://intranet.corp/hr) >> >>
endobj
trailer
<< /Info 1 0 R >>
%%EOF
`
	fields := extractFieldsFromPDF(t, []byte(pdf))
	if !strings.Contains(fields["PDFLinks"], "intranet.corp") {
		t.Errorf("PDFLinks = %q, want it to contain the annotation target", fields["PDFLinks"])
	}
}

func TestPDFMalformedInputDoesNotPanic(t *testing.T) {
	inputs := [][]byte{
		{},
		[]byte("%PDF-1.4"),
		[]byte("%PDF-1.4\n1 0 obj\n<< /Author ("),
		[]byte("%PDF-1.5\n1 0 obj\n<< /Type /ObjStm /N 99999 /First 3 /Filter /FlateDecode >>\nstream\n\x00\x01\x02\nendstream"),
		bytes.Repeat([]byte("1 0 obj << >> endobj\n"), 500),
		[]byte("%PDF\ntrailer << /Info 999999 0 R >>"),
	}
	for i, in := range inputs {
		res := &MetadataResult{Fields: map[string]string{}}
		extractPDF(in, res) // must not panic
		_ = i
	}
}

func TestPDFDocEncodingAvoidsControlBytes(t *testing.T) {
	// 0x9A is a C1 control in Latin-1. Widening it as Latin-1 leaked an
	// unprintable byte straight into users.txt on a real scan.
	pdf := "%PDF-1.4\n1 0 obj\n<< /Author (Nina K\x9arnung) /Producer (QuarkXPress) >>\nendobj\ntrailer\n<< /Info 1 0 R >>\n%%EOF\n"
	got := extractFieldsFromPDF(t, []byte(pdf))["Author"]
	for _, r := range got {
		if r >= 0x80 && r <= 0x9F {
			t.Errorf("Author = %q contains C1 control U+%04X", got, r)
		}
	}
	if !strings.HasPrefix(got, "Nina K") || !strings.HasSuffix(got, "rnung") {
		t.Errorf("Author = %q, want the surrounding text preserved", got)
	}
}

func TestPDFUTF8AuthorSurvives(t *testing.T) {
	// A producer that simply wrote UTF-8 must not be mangled by the
	// PDFDocEncoding path.
	pdf := "%PDF-1.4\n1 0 obj\n<< /Author (José Martínez) >>\nendobj\ntrailer\n<< /Info 1 0 R >>\n%%EOF\n"
	if got := extractFieldsFromPDF(t, []byte(pdf))["Author"]; got != "José Martínez" {
		t.Errorf("Author = %q, want %q", got, "José Martínez")
	}
}

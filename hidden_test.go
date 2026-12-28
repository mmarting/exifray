package main

import (
	"archive/zip"
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

// All the people, addresses and accounts in these tests are made up.

func zipOf(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var b bytes.Buffer
	w := zip.NewWriter(&b)
	for name, body := range files {
		f, err := w.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func hiddenOf(data []byte) []HiddenItem {
	r := MetadataResult{Fields: map[string]string{}}
	extractHidden(data, &r)
	return r.Hidden
}

func kinds(items []HiddenItem) string {
	var s []string
	for _, i := range items {
		s = append(s, i.Kind+":"+string(i.Severity))
	}
	return strings.Join(s, " ")
}

func row(n int, attrs string, cells ...string) string {
	var b strings.Builder
	fmt.Fprintf(&b, `<row r="%d"%s>`, n, attrs)
	for i, c := range cells {
		fmt.Fprintf(&b, `<c r="%c%d" t="inlineStr"><is><t>%s</t></is></c>`, 'A'+i, n, c)
	}
	return b.String() + `</row>`
}

func workbook(second, state string, sheets ...string) map[string]string {
	st := ""
	if state != "" {
		st = ` state="` + state + `"`
	}
	f := map[string]string{
		"xl/workbook.xml": `<workbook xmlns:r="r"><sheets><sheet name="Summary" sheetId="1" r:id="rId1"/><sheet name="` + second + `" sheetId="2"` + st + ` r:id="rId2"/></sheets></workbook>`,
		"xl/_rels/workbook.xml.rels": `<Relationships><Relationship Id="rId1" Type="x/worksheet" Target="worksheets/sheet1.xml"/>` +
			`<Relationship Id="rId2" Type="x/worksheet" Target="worksheets/sheet2.xml"/></Relationships>`,
	}
	for i, s := range sheets {
		f[fmt.Sprintf("xl/worksheets/sheet%d.xml", i+1)] = "<worksheet>" + s + "</worksheet>"
	}
	return f
}

func staff() string {
	return "<sheetData>" + row(1, "", "Surname", "Email", "Salary") +
		row(2, "", "Example", "laura@example.org", "41200") +
		row(3, "", "Sample", "pedro@example.org", "38500") +
		row(4, "", "Madeup", "ana@example.net", "52100") + "</sheetData>"
}

func TestHiddenSheet(t *testing.T) {
	visible := "<sheetData>" + row(1, "", "Department", "People") + row(2, "", "Sales", "3") + "</sheetData>"
	for _, state := range []string{"hidden", "veryHidden"} {
		got := hiddenOf(zipOf(t, workbook("Staff", state, visible, staff())))
		if len(got) != 1 || got[0].Kind != hiddenSheet || got[0].Severity != SeverityNotable {
			t.Fatalf("%s: got %s", state, kinds(got))
		}
		if c := strings.Join(got[0].Columns, ","); c != "Surname,Email,Salary" {
			t.Errorf("columns = %q", c)
		}
		for _, s := range got[0].Sample {
			if strings.Contains(s, "laura") || strings.Contains(s, "41200") {
				t.Errorf("the sample is not masked: %q", s)
			}
		}
	}
	if got := hiddenOf(zipOf(t, workbook("Staff", "", visible, staff()))); len(got) != 0 {
		t.Errorf("nothing is hidden, got %s", kinds(got))
	}
	// The same data is on the visible sheet too.
	if got := hiddenOf(zipOf(t, workbook("Copy", "hidden", staff(), staff()))); len(got) != 0 {
		t.Errorf("the reader already sees it, got %s", kinds(got))
	}
}

func TestHiddenSheetOfDropDownList(t *testing.T) {
	form := "<sheetData>" + row(1, "", "Country") + "</sheetData>" +
		`<dataValidations><dataValidation type="list" sqref="B1"><formula1>Lists!$A$1:$A$3</formula1></dataValidation></dataValidations>`
	lists := "<sheetData>" + row(1, "", "Spain") + row(2, "", "France") + row(3, "", "Italy") + "</sheetData>"
	for _, i := range hiddenOf(zipOf(t, workbook("Lists", "hidden", form, lists))) {
		if i.Severity != SeverityInfo {
			t.Errorf("a list of options is not a finding: %+v", i)
		}
	}
}

func TestHiddenRowsAndColumns(t *testing.T) {
	sheet := `<cols><col min="3" max="3" hidden="1"/></cols><sheetData>` +
		row(1, "", "Product", "Price", "Cost") + row(2, "", "Chair", "100", "61") +
		row(3, ` hidden="1"`, "Secret table", "900", "310") + "</sheetData>"
	got := hiddenOf(zipOf(t, workbook("Other", "", sheet, "<sheetData/>")))
	var k []string
	for _, i := range got {
		k = append(k, i.Kind)
	}
	if s := strings.Join(k, " "); !strings.Contains(s, hiddenRows) || !strings.Contains(s, hiddenColumns) {
		t.Errorf("got %q", s)
	}
}

func TestMaskValue(t *testing.T) {
	for in, want := range map[string]string{
		"laura@example.org": "l••••@e••••••.o••", "41200": "•••••", "Laura  Example": "L•••• E••••••", "S A M P L E": "S • • • • •",
	} {
		if got := maskValue(in); got != want {
			t.Errorf("maskValue(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestHiddenPivotData(t *testing.T) {
	f := workbook("Other", "", "<sheetData>"+row(1, "", "Total", "3")+"</sheetData>", "<sheetData/>")
	f["xl/pivotCache/pivotCacheDefinition1.xml"] = `<pivotCacheDefinition xmlns:r="r" r:id="rId1"><cacheSource type="worksheet"><worksheetSource ref="A1:B4" sheet="Deleted"/></cacheSource>` +
		`<cacheFields count="2"><cacheField name="Surname"/><cacheField name="Email"/></cacheFields></pivotCacheDefinition>`
	f["xl/pivotCache/_rels/pivotCacheDefinition1.xml.rels"] = `<Relationships><Relationship Id="rId1" Type="x/pivotCacheRecords" Target="pivotCacheRecords1.xml"/></Relationships>`
	f["xl/pivotCache/pivotCacheRecords1.xml"] = `<pivotCacheRecords><r><s v="Example"/><s v="laura@example.org"/></r><r><s v="Sample"/><s v="pedro@example.org"/></r><r><s v="Madeup"/><s v="ana@example.net"/></r></pivotCacheRecords>`
	got := hiddenOf(zipOf(t, f))
	if len(got) != 1 || got[0].Kind != hiddenPivot || got[0].Severity != SeverityNotable || !strings.Contains(got[0].Has, `"Deleted"`) {
		t.Fatalf("got %+v", got)
	}
}

func TestHiddenWordText(t *testing.T) {
	doc := func(inner string) []byte {
		return zipOf(t, map[string]string{"word/document.xml": `<w:document><w:body><w:p><w:r><w:t>The final version.</w:t></w:r>` + inner + `</w:p></w:body></w:document>`})
	}
	if got := hiddenOf(doc(`<w:del><w:r><w:delText>We should not mention the outage of last week to them</w:delText></w:r></w:del>`)); len(got) != 1 || got[0].Kind != hiddenDeleted {
		t.Errorf("deleted text: %s", kinds(got))
	}
	if got := hiddenOf(doc(`<w:r><w:rPr><w:vanish/></w:rPr><w:t>Internal note, the discount can go up to 40 percent</w:t></w:r>`)); len(got) != 1 || got[0].Kind != hiddenVanish {
		t.Errorf("hidden text: %s", kinds(got))
	}
	if got := hiddenOf(doc("")); len(got) != 0 {
		t.Errorf("clean document: %s", kinds(got))
	}
}

func TestHiddenSlide(t *testing.T) {
	got := hiddenOf(zipOf(t, map[string]string{
		"ppt/presentation.xml":            `<p:presentation xmlns:p="p" xmlns:r="r"><p:sldIdLst><p:sldId id="256" r:id="rId1"/><p:sldId id="257" r:id="rId2"/></p:sldIdLst></p:presentation>`,
		"ppt/_rels/presentation.xml.rels": `<Relationships><Relationship Id="rId1" Type="x/slide" Target="slides/slide1.xml"/><Relationship Id="rId2" Type="x/slide" Target="slides/slide2.xml"/></Relationships>`,
		"ppt/slides/slide1.xml":           `<p:sld><a:p><a:r><a:t>Results of the year</a:t></a:r></a:p></p:sld>`,
		"ppt/slides/slide2.xml":           `<p:sld show="0"><a:p><a:r><a:t>Close the Sample office in March and tell nobody yet</a:t></a:r></a:p></p:sld>`,
	}))
	if len(got) != 1 || got[0].Kind != hiddenSlide {
		t.Fatalf("got %s", kinds(got))
	}
}

// pagePDF makes a PDF of one page with the given drawing instructions.
func pagePDF(content, annots string) []byte {
	return []byte(fmt.Sprintf(`%%PDF-1.4
1 0 obj
<< /Type /Catalog /Pages 2 0 R >>
endobj
2 0 obj
<< /Type /Pages /Kids [3 0 R] /Count 1 /MediaBox [0 0 600 800] >>
endobj
3 0 obj
<< /Type /Page /Parent 2 0 R /Contents 5 0 R /Annots [%s] /Resources << /Font << /F1 4 0 R >> /ExtGState << /Soft << /ca 0.3 >> /Full << /ca 1 /BM /Normal /SMask /None >> /Mask << /SMask << /S /Luminosity >> >> >> /XObject << /Fm 8 0 R >> >> >>
endobj
4 0 obj
<< /Type /Font /Subtype /Type1 /BaseFont /Courier /FirstChar 32 /LastChar 32 /Widths [600] >>
endobj
5 0 obj
<< /Length %d >>
stream
%s
endstream
endobj
%s
trailer
<< /Root 1 0 R >>
%%%%EOF
`, annots, len(content), content, `6 0 obj
<< /Type /Annot /Subtype /Square /Rect [95 695 400 715] /IC [0 0 0] >>
endobj
7 0 obj
<< /Type /Annot /Subtype /Redact /Rect [95 695 400 715] >>
endobj
8 0 obj
<< /Type /XObject /Subtype /Form /BBox [0 0 600 800] /Length 34 >>
stream
/Full gs 0 g 95 695 305 20 re f   
endstream
endobj`))
}

func TestCoveredText(t *testing.T) {
	const text = "BT /F1 12 Tf 100 700 Td (Laura Example, Sample Street) Tj ET\n"
	for name, c := range map[string]struct {
		content, annots string
		want            bool
	}{
		"box over the text":         {text + "0 g 95 695 305 20 re f", "", true},
		"dark gray box":             {text + "0.1 0.1 0.1 rg 95 695 305 20 re f", "", true},
		"box drawn with lines":      {text + "0 g 95 695 m 400 695 l 400 715 l 95 715 l h f", "", true},
		"black marker as in Word":   {"0 g 95 695 305 20 re f\n" + text, "", true},
		"thick line":                {text + "0 G 20 w 95 705 m 400 705 l S", "", true},
		"annotation of an editor":   {text, "6 0 R", true},
		"redaction never applied":   {text, "7 0 R", true},
		"no box":                    {text, "", false},
		"underline":                 {text + "0 g 95 698 305 1 re f", "", false},
		"translucent box":           {text + "q /Soft gs 0 g 95 695 305 20 re f Q", "", false},
		"white box":                 {text + "1 g 95 695 305 20 re f", "", false},
		"box somewhere else":        {text + "0 g 95 495 305 20 re f", "", false},
		"white text on a dark band": {"0 g 95 695 305 20 re f 1 g\n" + text, "", false},
		"box clipped out":           {text + "q 0 0 50 50 re W n 0 g 95 695 305 20 re f Q", "", false},
		"thin slanted line":         {text + "0 g 95 700 m 400 700.4 l 400 700.9 l 95 700.5 l h f 95 690 m 400 712 l 399.9 712.5 l 94.9 690.5 l h f", "", false},
		"frame of two rectangles":   {text + "0 g 95 695 m 400 695 l 400 715 l 95 715 l h 96 696 m 96 714 l 399 714 l 399 696 l h f", "", false},
		"frame, even-odd":           {text + "0 g 95 695 305 20 re 96 696 303 18 re f*", "", false},
		"two boxes in one shape":    {text + "0 g 95 695 305 20 re 95 495 305 20 re f", "", true},
		"box in a form":             {text + "/Fm Do", "", true},
		"box in a transparent form": {text + "q /Soft gs /Fm Do Q", "", false},
		"box behind a soft mask":    {text + "q /Mask gs 0 g 95 695 305 20 re f Q", "", false},
		"mask taken away again":     {text + "/Mask gs /Full gs 0 g 95 695 305 20 re f", "", true},
		"box under an image":        {text + "0 g 95 695 305 20 re f 1 g 95 695 305 20 re f", "", false},
		"gradient over a black box": {"0 g 95 695 305 20 re f 0.8 g 95 695 305 4 re f 95 699 305 4 re f 95 703 305 4 re f 95 707 305 8 re f 0 g\n" + text, "", false},
		"dark blue cover":           {text + "0 0.1 0.4 rg 95 695 305 20 re f", "", false},
		"black page":                {text + "0 g 0 0 600 800 re f", "", false},
		"also in the next line":     {text + "0 g 95 695 305 20 re f BT /F1 12 Tf 100 600 Td (Laura Example, Sample Street) Tj ET", "", false},
		"title with a shadow":       {text + "0 g 95 695 305 20 re f 1 g\n" + text, "", false},
	} {
		got := hiddenOf(pagePDF(c.content, c.annots))
		if (len(got) == 1) != c.want {
			t.Errorf("%s: got %s, want a finding: %v", name, kinds(got), c.want)
		}
		if len(got) == 1 && got[0].Count < 20 {
			t.Errorf("%s: only %d characters", name, got[0].Count)
		}
	}
}

func TestHiddenSurvivesBrokenFiles(t *testing.T) {
	book := zipOf(t, workbook("Staff", "hidden", "<sheetData/>", staff()))
	page := pagePDF("BT /F1 12 Tf (x) Tj ET 0 g 0 0 9 9 re f [ ( < << /", "3 0 R")
	ole := append([]byte{0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1}, bytes.Repeat([]byte{0xFF, 0, 9}, 700)...)
	for _, file := range [][]byte{book, page, ole} {
		for i := 0; i < len(file); i += 7 {
			hiddenOf(file[:i])
			c := append([]byte(nil), file...)
			c[i] ^= 0x55
			hiddenOf(c)
		}
	}
}

func TestHiddenFindingsAreKeptPerFile(t *testing.T) {
	item := HiddenItem{Kind: hiddenRows, Severity: SeverityInteresting, Sees: "a", Has: "1 hidden row"}
	f := analyzeFindings([]MetadataResult{
		{URL: "https://example.com/a.xlsx", Hidden: []HiddenItem{item}},
		{URL: "https://example.com/b.xlsx", Hidden: []HiddenItem{item}},
	})
	if n := len(dedupFindingsGlobal(f)); n != 2 {
		t.Errorf("got %d findings, want one per file", n)
	}
}

func TestCacheKnowsAboutHidden(t *testing.T) {
	c, err := newCache(t.TempDir(), 0)
	if err != nil {
		t.Fatal(err)
	}
	res := MetadataResult{URL: "https://example.com/a.xlsx", Fields: map[string]string{"Title": "x"}}
	c.Put(res)
	c.SetHidden(true, false)
	if _, ok := c.Get(res.URL); ok {
		t.Error("an entry without the hidden content must not answer")
	}
	res.Hidden = []HiddenItem{{Kind: hiddenRows}}
	c.Put(res)
	if got, ok := c.Get(res.URL); !ok || len(got.Hidden) != 1 {
		t.Error("the hidden content is lost in the cache")
	}
	c.SetHidden(true, true)
	if _, ok := c.Get(res.URL); ok {
		t.Error("the cache only has masked values")
	}
}

func TestTargetTransport(t *testing.T) {
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		got = append(got, r.Host+" "+r.Header.Get("X-Bug-Bounty"))
	}))
	defer srv.Close()
	to, _ := url.Parse(srv.URL)
	tr := &targetTransport{
		base:    &http.Transport{Proxy: http.ProxyURL(to)},
		domains: []string{"example.com"}, headers: []header{{"X-Bug-Bounty", "me"}}, exclude: []string{"*.dev.example.com"},
	}
	for u, blocked := range map[string]bool{
		"http://www.example.com/": false, "http://archive.example.org/": false, "http://a.dev.example.com/": true,
	} {
		req, _ := http.NewRequest(http.MethodGet, u, nil)
		resp, err := tr.RoundTrip(req)
		if (err != nil) != blocked {
			t.Errorf("%s: err = %v", u, err)
		}
		if resp != nil {
			resp.Body.Close()
		}
	}
	all := strings.Join(got, "|")
	if len(got) != 2 || !strings.Contains(all, "www.example.com me") || strings.Contains(all, "example.org me") {
		t.Errorf("the header must reach the target only: %q", got)
	}
}

func TestHeaderFlag(t *testing.T) {
	var h headerFlag
	if err := h.Set("X-Bug-Bounty: me"); err != nil || h[0] != (header{"X-Bug-Bounty", "me"}) {
		t.Errorf("got %v, %v", h, err)
	}
	for _, bad := range []string{"no colon", ": x", "A: b\r\nC: d"} {
		if h.Set(bad) == nil {
			t.Errorf("%q must be refused", bad)
		}
	}
}

func TestStopsWhenTheSiteRefuses(t *testing.T) {
	asked := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked++
		if r.Host == "shield.example.com" {
			w.Header().Set("Cf-Mitigated", "challenge")
		}
		w.WriteHeader(http.StatusForbidden)
	}))
	defer srv.Close()
	to, _ := url.Parse(srv.URL)
	tr := &targetTransport{base: &http.Transport{Proxy: http.ProxyURL(to)}, domains: []string{"example.com"}}
	for host, want := range map[string]int{"shield.example.com": 1, "strict.example.com": maxRefusals} {
		asked = 0
		for i := 0; i < 30; i++ {
			req, _ := http.NewRequest(http.MethodGet, "http://"+host+"/", nil)
			if resp, err := tr.RoundTrip(req); err == nil {
				resp.Body.Close()
			}
		}
		if asked != want {
			t.Errorf("%s was asked %d times, want %d", host, asked, want)
		}
	}
	if got := strings.Join(refusedHosts(), " "); got != "shield.example.com strict.example.com" {
		t.Errorf("refused hosts = %q", got)
	}

	// One gateway in front of every host: a few requests to each of them.
	tr.domains = []string{"example.net"}
	asked = 0
	for i := 0; i < 60; i++ {
		req, _ := http.NewRequest(http.MethodGet, fmt.Sprintf("http://h%d.example.net/", i), nil)
		if resp, err := tr.RoundTrip(req); err == nil {
			resp.Body.Close()
		}
	}
	if asked != maxDomainRefusals {
		t.Errorf("the domain was asked %d times, want %d", asked, maxDomainRefusals)
	}
}

func TestOnlyTitlesAreShownInClear(t *testing.T) {
	for _, c := range []struct{ in, want []string }{
		{[]string{"Surname", "Email", "Salary", "Zone 3"}, []string{"Surname", "Email", "Salary", "Zone 3"}},
		{[]string{"Laura Example", "12 Sample Street", "Springfield"}, []string{"L•••• E••••••", "•• S••••• S•••••", "S••••••••••"}},
		// A form: the labels are shown and the values are not.
		{[]string{"Supplier name:", "Madeup Ltd", "Part number:", "48073232", "Made in", "Springfield", "L Example"},
			[]string{"Supplier name:", "M••••• L••", "Part number:", "••••••••", "M••• i•", "S••••••••••", "L E••••••"}},
	} {
		if got := cleanColumns(c.in); strings.Join(got, "|") != strings.Join(c.want, "|") {
			t.Errorf("got %q, want %q", got, c.want)
		}
	}
}

func TestExclude(t *testing.T) {
	p := parseExcludes("https://*/arcgis/*, *.dev.example.com,shop.example.com, https://data.example.com/files/*")
	for raw, want := range map[string]bool{
		"https://www.example.com/arcgis/rest/a.pdf":     true,
		"https://www.example.com/public/ARCGIS/x":       true,
		"https://www.example.com/arcgis":                true,
		"https://a.b.dev.example.com/":                  true,
		"https://SHOP.example.com/a.pdf":                true,
		"https://data.example.com/files/2026/a.xlsx":    true,
		"https://data.example.com/other/a.xlsx":         false,
		"https://www.example.com/about-arcgis.pdf":      false,
		"https://dev.example.com/":                      false,
		"https://www.example.com/a.pdf?next=/arcgis/x/": false,
	} {
		u, _ := url.Parse(raw)
		if got := excluded(u, p); got != want {
			t.Errorf("excluded(%s) = %v", raw, got)
		}
	}
}

func TestCrawlBudgetFollowsRateLimit(t *testing.T) {
	cfg := &Config{Timeout: 15 * time.Second, CrawlPages: 60}
	if got := crawlBudget(cfg, 10); got != time.Minute {
		t.Errorf("without a limit = %v", got)
	}
	// Ten hosts of 90 requests at 3 a second need five minutes.
	cfg.RateLimit = 3
	if got := crawlBudget(cfg, 10); got < 5*time.Minute {
		t.Errorf("with a limit = %v", got)
	}
}

func TestListKeepsToTheDomain(t *testing.T) {
	got := inDomains([]string{"https://search.example.com/get?id=1", "https://example.org/a.xlsx", "https://example.com/b.pdf"}, []string{"example.com"})
	if strings.Join(got, " ") != "https://search.example.com/get?id=1 https://example.com/b.pdf" {
		t.Errorf("kept %q", got)
	}
}

// The rows behind a pivot table are often in another sheet of the same file,
// for everyone to read. Then nothing is hidden.
func TestPivotOfAVisibleTable(t *testing.T) {
	f := workbook("Orders", "", "<sheetData>"+row(1, "", "Total", "3")+"</sheetData>",
		`<sheetData>`+row(1, "", "Vendor", "Date")+row(2, "", "Madeup Ltd", "43647")+row(3, "", "Sample Inc", "43648")+`</sheetData>`)
	f["xl/worksheets/_rels/sheet2.xml.rels"] = `<Relationships><Relationship Id="rId1" Type="x/table" Target="../tables/table1.xml"/></Relationships>`
	f["xl/tables/table1.xml"] = `<table name="Table1" displayName="Table1" ref="A1:B3"/>`
	f["xl/pivotCache/pivotCacheDefinition1.xml"] = `<pivotCacheDefinition xmlns:r="r" r:id="rId1" recordCount="9"><cacheSource type="worksheet"><worksheetSource name="Table1"/></cacheSource>` +
		`<cacheFields count="2"><cacheField name="Vendor"/><cacheField name="Date"/></cacheFields></pivotCacheDefinition>`
	f["xl/pivotCache/_rels/pivotCacheDefinition1.xml.rels"] = `<Relationships><Relationship Id="rId1" Type="x/pivotCacheRecords" Target="pivotCacheRecords1.xml"/></Relationships>`
	records := func(extra string) string {
		return `<pivotCacheRecords><r><s v="Madeup Ltd"/><d v="2019-07-01T00:00:00"/></r><r><s v="Sample Inc"/><d v="2019-07-02T00:00:00"/></r>` + extra + `</pivotCacheRecords>`
	}
	f["xl/pivotCache/pivotCacheRecords1.xml"] = records("")
	if got := hiddenOf(zipOf(t, f)); len(got) != 0 {
		t.Errorf("everything is visible, got %+v", got)
	}
	f["xl/pivotCache/pivotCacheRecords1.xml"] = records(`<r><s v="Madeup_x000a_Ltd"/><d v="2019-07-02T00:00:00"/></r><r><s v="Deleted Vendor"/><d v="2019-07-02T00:00:00"/></r>`)
	got := hiddenOf(zipOf(t, f))
	if len(got) != 1 || got[0].Count != 1 || !strings.Contains(got[0].Has, `9 rows of source data, from sheet "Orders"`) {
		t.Errorf("one row was deleted from the sheet, got %+v", got)
	}
}

func TestNothingSaidOfAPartialWorkbook(t *testing.T) {
	b := &book{partial: true, sheets: []*bookSheet{{name: "A"}}, pivots: []bookTable{{source: "A", rows: 2, values: []string{"Madeup Ltd", "Sample Inc"}}}}
	if got := b.hiddenItems(); len(got) != 0 {
		t.Errorf("got %+v", got)
	}
}

func TestValidIBAN(t *testing.T) {
	for in, want := range map[string]bool{
		"ES91 2100 0418 4502 0005 1332": true, "DE89370400440532013000": true,
		"ES9121000418450200051333": false, "DE8937040044053201300": false, "ZZ89370400440532013000": false,
	} {
		if validIBAN(in) != want {
			t.Errorf("validIBAN(%q) = %v", in, !want)
		}
	}
}

func TestFormFieldsAreNotHiddenText(t *testing.T) {
	run := `<w:r><w:rPr><w:vanish/></w:rPr><w:t>Click or tap here to enter some text</w:t></w:r>`
	doc := func(pr string) []byte {
		return zipOf(t, map[string]string{"word/document.xml": `<w:document><w:body><w:p><w:sdt><w:sdtPr>` + pr + `</w:sdtPr><w:sdtContent>` + run + `</w:sdtContent></w:sdt></w:p></w:body></w:document>`})
	}
	if got := hiddenOf(doc(`<w:showingPlcHdr/>`)); len(got) != 0 {
		t.Errorf("placeholder: %s", kinds(got))
	}
	if got := hiddenOf(doc("")); len(got) != 1 {
		t.Errorf("a filled field: %s", kinds(got))
	}
}

func TestDataKindsByTitle(t *testing.T) {
	for title, want := range map[string]string{"NUMERO DE IDENTIFICACION": dataIdentity, "FULL NAME": dataPeople, "Item number": ""} {
		if got := strings.Join(dataKinds([]string{title}, []string{"a", "b", "c"}, 3), ","); got != want {
			t.Errorf("%s = %q, want %q", title, got, want)
		}
	}
	if got := dataKinds([]string{"COUNTRY CODE LIST", "FULL NAME"}, []string{"a", "b", "c"}, 250); len(got) != 0 {
		t.Errorf("country list = %q", got)
	}
}

func TestNamesThatAreNotPeopleOrPrinters(t *testing.T) {
	r := MetadataResult{Fields: map[string]string{
		"CommentAuthors": "tc={B8B529F4-9174-4FE4-8A19-91EB5AD7460F}; Laura Example", "Creator": "openpyxl",
		"PrinterName": `\\print01\floor2`, "PrinterForm": "Letter",
		"ExternalLinks": `file:///C:\Users\lexample\a.xlsx; C:\Users\lexample\a.xlsx`,
	}}
	values := func(fs []Finding) string {
		var out []string
		for _, f := range fs {
			out = append(out, f.Details["Value"])
		}
		return strings.Join(out, "|")
	}
	if got := values(detectUsers(r, "a.xlsx")); got != "Laura Example" {
		t.Errorf("users = %q", got)
	}
	if got := values(detectPrinters(r, "a.xlsx")); got != `\\print01\floor2` {
		t.Errorf("printers = %q", got)
	}
	if got := values(detectPaths(r, "a.xlsx")); strings.Count(got, "lexample") != 1 {
		t.Errorf("paths = %q", got)
	}
	for form, paper := range map[string]bool{"A4": true, "Legal": true, "Letter 8.5x11in": true, "Badge 3rd floor": false, "Letterhead HR": false} {
		if paperSize.MatchString(form) != paper {
			t.Errorf("paper size %q = %v", form, !paper)
		}
	}
}

func TestCoveredDateIsMinor(t *testing.T) {
	line := func(y int, text string) string {
		return fmt.Sprintf("BT /F1 12 Tf 100 %d Td (%s) Tj ET 0 g 95 %d 305 20 re f\n", y, text, y-5)
	}
	got := hiddenOf(pagePDF(line(700, "9 March 2021")+line(600, "9 March 2021")+line(500, "9 March 2021"), ""))
	if len(got) != 1 || got[0].Severity != SeverityInfo || got[0].Count != 12 {
		t.Errorf("the date of a template: %+v", got)
	}
	got = hiddenOf(pagePDF(line(700, "2.1% 3.3% 4.7% 6.7%"), ""))
	if len(got) != 1 || got[0].Severity != SeverityInfo {
		t.Errorf("the labels of a chart: %+v", got)
	}
	got = hiddenOf(pagePDF(line(700, "Offer: 41,200 EUR, 12%"), ""))
	if len(got) != 1 || got[0].Severity != SeverityInteresting {
		t.Errorf("a figure that was covered: %+v", got)
	}
	got = hiddenOf(pagePDF(line(700, "Laura Example")+line(600, "Laura Example"), ""))
	if len(got) != 1 || got[0].Severity != SeverityInteresting {
		t.Errorf("a name on every page: %+v", got)
	}
	for text, want := range map[string]bool{"9 March 2021": true, "December 12, 2024": true, "12/03/2021": true, "Page 3 of 10": true, "17": true,
		"3 de marzo": false, "Laura 2021": false, "41200 EUR": false} {
		if plainDate.MatchString(text) != want {
			t.Errorf("date %q = %v", text, !want)
		}
	}
}

func TestHelperCellsAreMinor(t *testing.T) {
	// The hidden sheet feeds a formula of the visible one.
	form := `<sheetData><row r="1"><c r="A1"><f>VLOOKUP(B1,Tables!A1:B3,2)</f><v>7</v></c></row></sheetData>`
	var rows strings.Builder
	for i := 1; i <= 120; i++ {
		rows.WriteString(row(i, "", fmt.Sprintf("Alloy %d", i), fmt.Sprintf("%d.5", i)))
	}
	table := "<sheetData>" + rows.String() + "</sheetData>"
	got := hiddenOf(zipOf(t, workbook("Tables", "hidden", form, table)))
	if len(got) != 1 || got[0].Severity != SeverityInfo {
		t.Errorf("a table for a formula: %+v", got)
	}
	got = hiddenOf(zipOf(t, workbook("L", "hidden", strings.Replace(form, "Tables!", "Total!", 1), table)))
	if len(got) != 1 || got[0].Severity != SeverityInteresting {
		t.Errorf("another sheet is the one used: %+v", got)
	}
	// It feeds a formula and has salaries: that one does count.
	got = hiddenOf(zipOf(t, workbook("Staff", "hidden", strings.Replace(form, "Tables!", "Staff!", 1), staff())))
	if len(got) != 1 || got[0].Severity != SeverityNotable {
		t.Errorf("salaries behind a formula: %+v", got)
	}

	help := strings.Repeat("Fill in every field of the form and send it back. ", 4)
	if k := dataKinds(nil, []string{help + "a@example.org", help + "b@example.org", help + "c@example.org", "you@examplexxx.com"}, 4); len(k) != 0 {
		t.Errorf("help desk addresses: %v", k)
	}
}

func TestOldFiguresAreMinor(t *testing.T) {
	var b, c strings.Builder
	for i := 2; i <= 150; i++ {
		b.WriteString(row(i, "", fmt.Sprintf("Region %d", i), "10", fmt.Sprintf("%d.0999999", i)))
		c.WriteString(row(i, "", fmt.Sprintf("Region %d", i), "10", fmt.Sprintf("Client %d", i)))
	}
	cols := `<cols><col min="3" max="3" hidden="1"/></cols><sheetData>`
	for body, want := range map[string]Severity{b.String(): SeverityInfo, c.String(): SeverityInteresting} {
		got := hiddenOf(zipOf(t, workbook("Other", "", cols+row(1, "", "Region", "Sales", "2019")+body+"</sheetData>", "<sheetData/>")))
		if len(got) != 1 || got[0].Severity != want {
			t.Errorf("want one %s item, got %+v", want, got)
		}
	}
	one := "<sheetData>" + row(1, "", "Region", "Sales") + row(2, ` hidden="1"`, "thousands") + "</sheetData>"
	if got := hiddenOf(zipOf(t, workbook("Other", "", one, "<sheetData/>"))); len(got) != 0 {
		t.Errorf("one word is not a finding: %+v", got)
	}
}

package main

import (
	"archive/zip"
	"bytes"
	"encoding/xml"
	"fmt"
	"io"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Hidden content of .xlsx, .pptx and .docx packages.

const (
	hiddenPartLimit  = 96 * 1024 * 1024
	hiddenTotalLimit = 400 * 1024 * 1024
	maxEmbedDepth    = 3
	maxEmbedded      = 40
)

// ooxmlPackage reads the parts of a package within a common budget, so that a
// small file that expands to gigabytes does not take the scan with it.
type ooxmlPackage struct {
	files map[string]*zip.File
	names []string
	left  int64
}

func openPackage(data []byte) *ooxmlPackage {
	r, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil
	}
	p := &ooxmlPackage{files: map[string]*zip.File{}, left: hiddenTotalLimit}
	for _, f := range r.File {
		name := strings.TrimPrefix(f.Name, "/")
		if _, dup := p.files[name]; dup || len(p.names) > 20000 {
			continue
		}
		p.files[name] = f
		p.names = append(p.names, name)
	}
	sort.Slice(p.names, func(i, j int) bool { return naturalLess(p.names[i], p.names[j]) })
	return p
}

// naturalLess puts slide2.xml before slide10.xml.
func naturalLess(a, b string) bool {
	if len(a) != len(b) && strings.TrimRight(path.Dir(a), "/") == path.Dir(b) {
		na, nb := trailingNumber(a), trailingNumber(b)
		if na != nb && na >= 0 && nb >= 0 {
			return na < nb
		}
	}
	return a < b
}

var trailingNumberRe = regexp.MustCompile(`(\d+)\.[a-zA-Z]+$`)

func trailingNumber(s string) int {
	m := trailingNumberRe.FindStringSubmatch(s)
	if m == nil {
		return -1
	}
	n, err := strconv.Atoi(m[1])
	if err != nil {
		return -1
	}
	return n
}

func (p *ooxmlPackage) read(name string) []byte {
	f := p.files[name]
	if f == nil || p.left <= 0 {
		return nil
	}
	rc, err := f.Open()
	if err != nil {
		return nil
	}
	defer rc.Close()
	limit := int64(hiddenPartLimit)
	if limit > p.left {
		limit = p.left
	}
	data, _ := io.ReadAll(io.LimitReader(rc, limit))
	p.left -= int64(len(data))
	return data
}

type relation struct {
	kind, target string
	external     bool
}

// rels reads the relations of a part, with the targets as names in the package.
func (p *ooxmlPackage) rels(part string) map[string]relation {
	out := map[string]relation{}
	data := p.read(path.Join(path.Dir(part), "_rels", path.Base(part)+".rels"))
	walkXML(data, func(e xml.StartElement, _ *xml.Decoder) bool {
		if e.Name.Local != "Relationship" {
			return true
		}
		r := relation{kind: path.Base(attr(e, "Type")), target: attr(e, "Target"), external: strings.EqualFold(attr(e, "TargetMode"), "External")}
		if !r.external {
			if strings.HasPrefix(r.target, "/") {
				r.target = strings.TrimPrefix(path.Clean(r.target), "/")
			} else {
				r.target = path.Join(path.Dir(part), r.target)
			}
		}
		out[attr(e, "Id")] = r
		return true
	})
	return out
}

func attr(e xml.StartElement, name string) string {
	for _, a := range e.Attr {
		if a.Name.Local == name {
			return a.Value
		}
	}
	return ""
}

func attrTrue(e xml.StartElement, name string) bool {
	v := attr(e, name)
	return v == "1" || strings.EqualFold(v, "true")
}

func newXML(data []byte) *xml.Decoder {
	d := xml.NewDecoder(bytes.NewReader(data))
	d.Strict = false
	d.CharsetReader = func(_ string, in io.Reader) (io.Reader, error) { return in, nil }
	return d
}

// walkXML calls fn for every element until it returns false.
func walkXML(data []byte, fn func(xml.StartElement, *xml.Decoder) bool) {
	if len(data) == 0 {
		return
	}
	d := newXML(data)
	for {
		t, err := d.Token()
		if err != nil {
			return
		}
		if e, ok := t.(xml.StartElement); ok && !fn(e, d) {
			return
		}
	}
}

// elementText returns the text inside the element that was just opened. skip
// names an element whose text does not count.
func elementText(d *xml.Decoder, skip string) string {
	var b strings.Builder
	depth, skipping := 1, 0
	for depth > 0 {
		t, err := d.Token()
		if err != nil {
			break
		}
		switch v := t.(type) {
		case xml.StartElement:
			depth++
			if skipping > 0 || (skip != "" && v.Name.Local == skip) {
				skipping++
			}
		case xml.EndElement:
			depth--
			if skipping > 0 {
				skipping--
			}
		case xml.CharData:
			if skipping == 0 {
				b.Write(v)
			}
		}
	}
	return b.String()
}

// --- spreadsheets ----------------------------------------------------------------

var cellRefRe = regexp.MustCompile(`^\$?([A-Z]{1,3})\$?(\d{1,7})$`)

func parseCellRef(ref string) (row, col int, ok bool) {
	m := cellRefRe.FindStringSubmatch(ref)
	if m == nil {
		return 0, 0, false
	}
	for _, r := range m[1] {
		col = col*26 + int(r-'A') + 1
	}
	row, _ = strconv.Atoi(m[2])
	return row, col, true
}

func (p *ooxmlPackage) sharedStrings(rels map[string]relation) []string {
	name := "xl/sharedStrings.xml"
	for _, r := range rels {
		if r.kind == "sharedStrings" {
			name = r.target
		}
	}
	var out []string
	walkXML(p.read(name), func(e xml.StartElement, d *xml.Decoder) bool {
		if e.Name.Local == "si" {
			out = append(out, elementText(d, "rPh"))
		}
		return len(out) < 2000000
	})
	return out
}

// readSheet reads the cells of a sheet and what is hidden in it. The returned
// text holds the formulas of its drop-down lists.
func readSheet(data []byte, s *bookSheet, shared []string, budget *int) (lists string) {
	s.hiddenRows, s.hiddenCols = map[int]bool{}, map[int]bool{}
	row, col, typ, zeroHeight, calc := 0, 0, "", false, false
	var formulas strings.Builder
	perCol := map[int]int{}

	walkXML(data, func(e xml.StartElement, d *xml.Decoder) bool {
		switch e.Name.Local {
		case "sheetFormatPr":
			zeroHeight = attrTrue(e, "zeroHeight")
		case "col":
			if !attrTrue(e, "hidden") {
				break
			}
			lo, _ := strconv.Atoi(attr(e, "min"))
			hi, _ := strconv.Atoi(attr(e, "max"))
			for c := lo; c > 0 && c <= hi && c < lo+2000; c++ {
				s.hiddenCols[c] = true
			}
		case "row":
			if n, err := strconv.Atoi(attr(e, "r")); err == nil {
				row = n
			} else {
				row++
			}
			col = 0
			if attrTrue(e, "hidden") || (zeroHeight && attr(e, "ht") == "" && attr(e, "hidden") == "") {
				s.hiddenRows[row] = true
			}
		case "c":
			col++
			if r, c, ok := parseCellRef(attr(e, "r")); ok {
				row, col = r, c
			}
			typ, calc = attr(e, "t"), false
		case "v":
			v := elementText(d, "")
			if typ == "s" {
				i, err := strconv.Atoi(strings.TrimSpace(v))
				if err != nil || i < 0 || i >= len(shared) {
					break
				}
				v = shared[i]
			}
			if typ == "b" || typ == "e" || strings.TrimSpace(v) == "" {
				break
			}
			s.cells = append(s.cells, bookCell{row, col, v, calc})
			*budget--
		case "is":
			if v := elementText(d, "rPh"); strings.TrimSpace(v) != "" {
				s.cells = append(s.cells, bookCell{row, col, v, calc})
				*budget--
			}
		case "filterColumn":
			s.filtered = true
		case "formula1", "f":
			// Drop-down lists use formula1, or xm:f in newer files.
			t := elementText(d, "")
			if e.Name.Local == "f" && e.Name.Space != "xm" && !strings.Contains(e.Name.Space, "excel/2006/main") {
				calc = true
				// The formulas of a column are all alike, a few of each are enough.
				if !strings.Contains(t, "!") || col < 0 || perCol[col] >= 50 {
					break
				}
				perCol[col]++
			}
			formulas.WriteString(t)
			formulas.WriteByte('\n')
		}
		return *budget > 0
	})
	return formulas.String()
}

// readBook reads an .xlsx package.
func (p *ooxmlPackage) readBook() *book {
	const main = "xl/workbook.xml"
	data := p.read(main)
	if data == nil {
		return nil
	}
	rels := p.rels(main)
	b := &book{}
	ids := map[*bookSheet]string{}
	defined := map[string]string{}
	walkXML(data, func(e xml.StartElement, d *xml.Decoder) bool {
		switch e.Name.Local {
		case "sheet":
			if len(b.sheets) < maxBookSheets {
				s := &bookSheet{name: attr(e, "name"), state: attr(e, "state")}
				b.sheets = append(b.sheets, s)
				ids[s] = attr(e, "id")
			}
		case "definedName":
			n := strings.ToLower(attr(e, "name"))
			defined[n] = elementText(d, "")
		}
		return true
	})

	shared := p.sharedStrings(rels)
	budget := maxBookCells
	tables := map[string]string{}
	var lists strings.Builder
	for _, s := range b.sheets {
		r := rels[ids[s]]
		if r.kind != "worksheet" {
			continue
		}
		l := readSheet(p.read(r.target), s, shared, &budget)
		if s.visible() {
			lists.WriteString(l)
		}
		// A pivot table can name a table instead of its sheet.
		for _, t := range p.rels(r.target) {
			if t.kind != "table" {
				continue
			}
			walkXML(p.read(t.target), func(e xml.StartElement, _ *xml.Decoder) bool {
				if e.Name.Local == "table" {
					tables[strings.ToLower(attr(e, "displayName"))] = s.name
					tables[strings.ToLower(attr(e, "name"))] = s.name
				}
				return false
			})
		}
	}
	b.partial = budget <= 0
	b.markLookups(lists.String(), defined)

	for _, name := range p.names {
		switch {
		case strings.HasPrefix(name, "xl/pivotCache/pivotCacheDefinition"):
			if t := p.readPivot(name); t != nil {
				if s, ok := tables[strings.ToLower(t.source)]; ok && b.sheet(t.source) == nil {
					t.source = s
				}
				b.pivots = append(b.pivots, *t)
			}
		case strings.HasPrefix(name, "xl/externalLinks/externalLink"):
			if t := p.readExternal(name); t != nil {
				b.external = append(b.external, *t)
			}
		}
	}
	return b
}

// markLookups finds the hidden sheets that feed the drop-down lists and the
// formulas of the visible ones.
func (b *book) markLookups(formulas string, defined map[string]string) {
	if formulas == "" {
		return
	}
	text := strings.ToLower(formulas)
	for n, v := range defined {
		if strings.Contains(text, n) {
			text += "\n" + strings.ToLower(v)
		}
	}
	for _, s := range b.sheets {
		if s.visible() || s.name == "" {
			continue
		}
		n := strings.ToLower(s.name)
		s.lookup = strings.Contains(text, "'"+n+"'!")
		for rest := text; !s.lookup; {
			i := strings.Index(rest, n+"!")
			if i < 0 {
				break
			}
			// "Total!A1" does not name a sheet called "L".
			before, _ := utf8.DecodeLastRuneInString(rest[:i])
			s.lookup = i == 0 || !unicode.IsLetter(before) && !unicode.IsDigit(before) && before != '_' && before != '.'
			rest = rest[i+len(n)+1:]
		}
	}
}

// readPivot reads the copy of the source data that a pivot table keeps. It
// stays in the file after the source sheet is deleted.
func (p *ooxmlPackage) readPivot(name string) *bookTable {
	t := &bookTable{}
	var items [][]string
	inShared, total := false, 0
	d := newXML(p.read(name))
	for {
		tok, err := d.Token()
		if err != nil {
			break
		}
		switch e := tok.(type) {
		case xml.StartElement:
			switch e.Name.Local {
			case "pivotCacheDefinition":
				total, _ = strconv.Atoi(attr(e, "recordCount"))
			case "worksheetSource":
				t.source = attr(e, "sheet")
				if t.source == "" {
					t.source = attr(e, "name")
				}
			case "cacheField":
				t.columns = append(t.columns, attr(e, "name"))
				items = append(items, nil)
			case "sharedItems":
				inShared = true
			case "s", "n", "d", "b", "e", "m":
				if inShared && len(items) > 0 {
					items[len(items)-1] = append(items[len(items)-1], attr(e, "v"))
				}
			}
		case xml.EndElement:
			if e.Name.Local == "sharedItems" {
				inShared = false
			}
		}
	}

	records := ""
	for _, r := range p.rels(name) {
		if r.kind == "pivotCacheRecords" {
			records = r.target
		}
	}
	field := 0
	walkXML(p.read(records), func(e xml.StartElement, _ *xml.Decoder) bool {
		switch e.Name.Local {
		case "r":
			t.rows++
			field = 0
		case "x":
			if i, err := strconv.Atoi(attr(e, "v")); err == nil && field < len(items) && i >= 0 && i < len(items[field]) {
				t.values = append(t.values, items[field][i])
			}
			field++
		case "s", "n", "d", "b", "e", "m":
			if e.Name.Local == "s" || e.Name.Local == "n" || e.Name.Local == "d" {
				t.values = append(t.values, attr(e, "v"))
			}
			field++
		}
		return len(t.values) < maxTableCells
	})
	if t.rows == 0 {
		return nil
	}
	t.rows = max(t.rows, total)
	return t
}

// readExternal reads the cells that Excel copies from a linked workbook.
func (p *ooxmlPackage) readExternal(name string) *bookTable {
	t := &bookTable{}
	for _, r := range p.rels(name) {
		if r.external {
			t.source = r.target
			if i := strings.LastIndexAny(t.source, `/\`); i >= 0 {
				t.source = t.source[i+1:]
			}
			if name, err := url.PathUnescape(t.source); err == nil {
				t.source = name
			}
		}
	}
	var cells []bookCell
	row, n := 0, 0
	walkXML(p.read(name), func(e xml.StartElement, d *xml.Decoder) bool {
		switch e.Name.Local {
		case "sheetData":
			n++
		case "row":
			row, _ = strconv.Atoi(attr(e, "r"))
		case "v":
			if v := elementText(d, ""); strings.TrimSpace(v) != "" {
				cells = append(cells, bookCell{row: n*10000000 + row, text: v})
			}
		}
		return len(cells) < maxTableCells
	})
	if len(cells) == 0 {
		return nil
	}
	_, t.columns = headerRow(cells)
	t.values, t.rows = cellTexts(cells), countRows(cells)
	return t
}

// --- presentations and documents ---------------------------------------------------

// paragraphs returns the text of a drawing or document part by paragraph.
func paragraphs(data []byte) []string {
	var out []string
	walkXML(data, func(e xml.StartElement, d *xml.Decoder) bool {
		if e.Name.Local == "p" {
			if t := strings.TrimSpace(paragraphText(d)); t != "" {
				out = append(out, t)
			}
		}
		return len(out) < 50000
	})
	return out
}

// paragraphText reads the runs of the paragraph that was just opened.
func paragraphText(d *xml.Decoder) string {
	var b strings.Builder
	depth, inText := 1, false
	for depth > 0 {
		t, err := d.Token()
		if err != nil {
			break
		}
		switch v := t.(type) {
		case xml.StartElement:
			depth++
			inText = v.Name.Local == "t"
			if v.Name.Local == "tab" || v.Name.Local == "br" {
				b.WriteByte(' ')
			}
		case xml.EndElement:
			depth--
			inText = false
		case xml.CharData:
			if inText {
				b.Write(v)
			}
		}
	}
	return b.String()
}

// hiddenSlides reports the slides that a slide show skips.
func (p *ooxmlPackage) hiddenSlides() (items []HiddenItem, shown valueSet) {
	const main = "ppt/presentation.xml"
	rels := p.rels(main)
	shown = valueSet{}
	type slide struct {
		n    int
		text []string
	}
	var hidden []slide
	n, visible := 0, 0
	walkXML(p.read(main), func(e xml.StartElement, _ *xml.Decoder) bool {
		if e.Name.Local != "sldId" {
			return true
		}
		// The relation is r:id, and the element also has a plain id.
		id := ""
		for _, a := range e.Attr {
			if a.Name.Local == "id" && a.Name.Space != "" {
				id = a.Value
			}
		}
		n++
		data := p.read(rels[id].target)
		if data == nil {
			return true
		}
		off := false
		walkXML(data, func(s xml.StartElement, _ *xml.Decoder) bool {
			if s.Name.Local == "sld" {
				v := attr(s, "show")
				off = v == "0" || strings.EqualFold(v, "false")
			}
			return false
		})
		text := paragraphs(data)
		if off {
			hidden = append(hidden, slide{n, text})
			return true
		}
		visible++
		for _, t := range text {
			shown.add(t)
		}
		return true
	})
	for _, s := range hidden {
		left := shown.unseen(s.text)
		if it, ok := textItem(hiddenSlide, plural(visible, "slide", "slides"),
			fmt.Sprintf("hidden slide %d, %%d characters shown nowhere else", s.n), left); ok {
			items = append(items, it)
		}
	}
	return items, shown
}

// hiddenWords reports the text that Word keeps but does not print.
func hiddenWords(data []byte) []HiddenItem {
	var deleted, vanished []string
	d := newXML(data)
	var (
		run      strings.Builder
		vanish   bool
		inDel    bool
		inText   bool
		inRunPr  bool
		lastDel  int
		position int
		// The "Click here to enter text" of a form field. Each open field has
		// an entry, true while it still shows that text.
		fields []bool
	)
	placeholder := func() bool {
		for _, f := range fields {
			if f {
				return true
			}
		}
		return false
	}
	for {
		tok, err := d.Token()
		if err != nil {
			break
		}
		position++
		switch e := tok.(type) {
		case xml.StartElement:
			switch e.Name.Local {
			case "sdt":
				fields = append(fields, false)
			case "showingPlcHdr":
				if len(fields) > 0 {
					fields[len(fields)-1] = true
				}
			case "r":
				run.Reset()
				vanish = false
			case "rPr":
				inRunPr = true
			case "vanish":
				if v := attr(e, "val"); inRunPr && v != "0" && !strings.EqualFold(v, "false") {
					vanish = true
				}
			case "delText":
				inDel = true
			case "t":
				inText = true
			}
		case xml.EndElement:
			switch e.Name.Local {
			case "rPr":
				inRunPr = false
			case "delText":
				inDel = false
			case "t":
				inText = false
			case "sdt":
				if len(fields) > 0 {
					fields = fields[:len(fields)-1]
				}
			case "r":
				if vanish && !placeholder() && strings.TrimSpace(run.String()) != "" {
					vanished = append(vanished, run.String())
				}
			}
		case xml.CharData:
			switch {
			case inDel:
				// Word splits a deleted sentence into many runs, so the ones
				// that go together are joined again.
				if len(deleted) > 0 && position-lastDel < 25 {
					deleted[len(deleted)-1] += string(e)
				} else {
					deleted = append(deleted, string(e))
				}
				lastDel = position
			case inText:
				run.Write(e)
			}
		}
	}

	var out []HiddenItem
	if it, ok := textItem(hiddenDeleted, "the final text", "%d characters of deleted text, still in the tracked changes", deleted); ok && it.Count >= 15 {
		out = append(out, it)
	}
	if it, ok := textItem(hiddenVanish, "nothing", "%d characters formatted as hidden", vanished); ok && it.Count >= 15 {
		out = append(out, it)
	}
	return out
}

// hiddenCommentText reports review comments, which are often left in by mistake.
func (p *ooxmlPackage) hiddenCommentText() []HiddenItem {
	var parts []string
	for _, n := range p.names {
		switch {
		case n == "word/comments.xml":
			parts = append(parts, paragraphs(p.read(n))...)
		case strings.HasPrefix(n, "ppt/comments/") && strings.HasSuffix(n, ".xml"),
			strings.HasPrefix(n, "xl/threadedComments/") && strings.HasSuffix(n, ".xml"):
			walkXML(p.read(n), func(e xml.StartElement, d *xml.Decoder) bool {
				if l := e.Name.Local; l == "text" || l == "txBody" {
					if t := strings.TrimSpace(elementText(d, "")); t != "" {
						parts = append(parts, t)
					}
				}
				return true
			})
		}
	}
	it, ok := textItem(hiddenComments, "a mark next to the text", "review comments, %d characters", parts)
	if !ok {
		return nil
	}
	return []HiddenItem{it}
}

// croppedImages reports pictures that were cropped on the page and are whole
// in the file.
func (p *ooxmlPackage) croppedImages() []HiddenItem {
	type crop struct {
		part, media string
		share       float64
	}
	var best []crop
	seen := map[string]bool{}
	for _, n := range p.names {
		slide := strings.HasPrefix(n, "ppt/slides/slide")
		if !slide && n != "word/document.xml" {
			continue
		}
		rels := p.rels(n)
		embed := ""
		walkXML(p.read(n), func(e xml.StartElement, _ *xml.Decoder) bool {
			switch e.Name.Local {
			case "blip":
				embed = attr(e, "embed")
			case "srcRect":
				side := func(k string) float64 {
					v, _ := strconv.ParseFloat(strings.TrimSuffix(attr(e, k), "%"), 64)
					if v <= 0 {
						return 0
					}
					return v / 100000
				}
				w, h := 1-side("l")-side("r"), 1-side("t")-side("b")
				if w <= 0 || h <= 0 {
					break
				}
				share := 1 - w*h
				media := rels[embed].target
				if share < 0.3 || media == "" || seen[media] {
					break
				}
				switch strings.ToLower(path.Ext(media)) {
				case ".png", ".jpg", ".jpeg", ".tif", ".tiff", ".bmp", ".gif", ".webp":
				default:
					return true
				}
				seen[media] = true
				where := "the document"
				if slide {
					where = fmt.Sprintf("slide %d", trailingNumber(n))
				}
				best = append(best, crop{where, path.Base(media), share})
			}
			return true
		})
	}
	sort.SliceStable(best, func(i, j int) bool { return best[i].share > best[j].share })
	var out []HiddenItem
	for i, c := range best {
		if i >= 5 {
			break
		}
		out = append(out, HiddenItem{
			Kind: hiddenCrop, Severity: SeverityInfo,
			Sees:  fmt.Sprintf("%d%% of a picture on %s", int((1-c.share)*100+0.5), c.part),
			Has:   fmt.Sprintf("the whole picture, %s", c.media),
			Count: int(c.share*100 + 0.5),
		})
	}
	return out
}

// chartValues collects what the charts draw, since a reader can see that.
func (p *ooxmlPackage) chartValues(shown valueSet) {
	for _, n := range p.names {
		if !strings.Contains(n, "/charts/chart") || !strings.HasSuffix(n, ".xml") {
			continue
		}
		walkXML(p.read(n), func(e xml.StartElement, d *xml.Decoder) bool {
			if e.Name.Local == "v" || e.Name.Local == "t" {
				shown.add(elementText(d, ""))
			}
			return true
		})
	}
}

// embeddedBooks opens the workbooks inside another document. A chart or a
// table pasted from Excel brings the whole workbook along, with the sheets
// that nobody meant to share.
func (p *ooxmlPackage) embeddedBooks(shown valueSet, depth int) []HiddenItem {
	if depth >= maxEmbedDepth {
		return nil
	}
	p.chartValues(shown)
	var out []HiddenItem
	count := 0
	for _, n := range p.names {
		if !strings.Contains(n, "/embeddings/") || count >= maxEmbedded {
			continue
		}
		data := p.read(n)
		inner := openPackage(data)
		if inner == nil {
			// Older versions of Office wrap the file in an OLE container.
			if o := parseOLE(data); o != nil {
				inner = openPackage(o.stream("Package"))
			}
		}
		if inner == nil {
			continue
		}
		count++
		b := inner.readBook()
		if b == nil {
			out = append(out, inner.hiddenContent(depth+1)...)
			continue
		}

		var names []string
		var cells []bookCell
		for _, s := range b.sheets {
			if len(s.cells) > 0 {
				names = append(names, s.name)
				cells = append(cells, s.cells...)
			}
		}
		left := shown.unseen(cellTexts(cells))
		var columns []string
		for _, s := range b.sheets {
			if _, c := headerRow(s.cells); len(c) > len(columns) {
				columns = c
			}
		}
		if len(left) >= 10 {
			data := dataKinds(columns, left, countRows(cells))
			out = append(out, HiddenItem{
				Kind: hiddenEmbedded, Severity: severityOf(data, len(left)),
				Sees: "a chart or a table",
				Has: fmt.Sprintf("the whole workbook behind it, %s: %s, %s shown nowhere else",
					plural(len(names), "sheet", "sheets"), quoteNames(names, 5), plural(len(left), "value", "values")),
				Count: len(left), Columns: cleanColumns(columns), Data: data, Sample: sampleOf(left),
			})
		}
		// Pivot tables and linked workbooks inside it are hidden twice.
		b.sheets = nil
		out = append(out, b.hiddenItems()...)
	}
	return out
}

// hiddenContent runs every check that applies to the package.
func (p *ooxmlPackage) hiddenContent(depth int) []HiddenItem {
	var out []HiddenItem
	shown := valueSet{}
	switch {
	case p.files["xl/workbook.xml"] != nil:
		if b := p.readBook(); b != nil {
			out = append(out, b.hiddenItems()...)
			shown = b.shown()
		}
	case p.files["ppt/presentation.xml"] != nil:
		out, shown = p.hiddenSlides()
	case p.files["word/document.xml"] != nil:
		data := p.read("word/document.xml")
		out = hiddenWords(data)
		for _, t := range paragraphs(data) {
			shown.add(t)
		}
	default:
		return nil
	}
	out = append(out, p.embeddedBooks(shown, depth)...)
	out = append(out, p.hiddenCommentText()...)
	return append(out, p.croppedImages()...)
}

// extractHiddenOOXML adds the hidden content of an Office file to the result.
func extractHiddenOOXML(data []byte, result *MetadataResult) {
	if p := openPackage(data); p != nil {
		addHidden(result, p.hiddenContent(0)...)
	}
}

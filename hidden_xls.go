package main

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"encoding/xml"
	"io"
	"math"
	"strconv"
	"strings"
	"unicode/utf16"
)

// Hidden content of the older .xls format (BIFF8) and of OpenDocument files.

const (
	recEOF        = 0x000A
	recFilePass   = 0x002F
	recContinue   = 0x003C
	recColInfo    = 0x007D
	recBoundSheet = 0x0085
	recFilterMode = 0x009B
	recMulRK      = 0x00BD
	recSST        = 0x00FC
	recLabelSST   = 0x00FD
	recNumber     = 0x0203
	recLabel      = 0x0204
	recRow        = 0x0208
	recRK         = 0x027E
	recBOF        = 0x0809
)

type biffRecord struct {
	id   uint16
	data []byte
}

// biffNext reads the record at off and returns where the next one starts.
func biffNext(b []byte, off int) (biffRecord, int, bool) {
	if off < 0 || off+4 > len(b) {
		return biffRecord{}, 0, false
	}
	id := binary.LittleEndian.Uint16(b[off:])
	n := int(binary.LittleEndian.Uint16(b[off+2:]))
	if off+4+n > len(b) {
		return biffRecord{}, 0, false
	}
	return biffRecord{id, b[off+4 : off+4+n]}, off + 4 + n, true
}

func rkValue(rk uint32) float64 {
	var v float64
	if rk&2 != 0 {
		v = float64(int32(rk) >> 2)
	} else {
		v = math.Float64frombits(uint64(rk&^3) << 32)
	}
	if rk&1 != 0 {
		v /= 100
	}
	return v
}

func formatNumber(v float64) string { return strconv.FormatFloat(v, 'g', 15, 64) }

// sstReader reads the shared strings, which go on across CONTINUE records. A
// string that is cut starts again with its own flag byte in the next record.
type sstReader struct {
	parts [][]byte
	part  int
	off   int
}

func (r *sstReader) more() bool {
	for r.part < len(r.parts) && r.off >= len(r.parts[r.part]) {
		r.part++
		r.off = 0
	}
	return r.part < len(r.parts)
}

func (r *sstReader) byte() (byte, bool) {
	if !r.more() {
		return 0, false
	}
	b := r.parts[r.part][r.off]
	r.off++
	return b, true
}

func (r *sstReader) uint16() (int, bool) {
	a, ok1 := r.byte()
	b, ok2 := r.byte()
	return int(a) | int(b)<<8, ok1 && ok2
}

func (r *sstReader) uint32() (int, bool) {
	a, ok1 := r.uint16()
	b, ok2 := r.uint16()
	return a | b<<16, ok1 && ok2
}

func (r *sstReader) skip(n int) {
	for n > 0 && r.more() {
		k := len(r.parts[r.part]) - r.off
		if k > n {
			k = n
		}
		r.off += k
		n -= k
	}
}

func (r *sstReader) str() (string, bool) {
	n, ok := r.uint16()
	if !ok {
		return "", false
	}
	flags, ok := r.byte()
	if !ok {
		return "", false
	}
	runs, ext := 0, 0
	if flags&8 != 0 {
		runs, _ = r.uint16()
	}
	if flags&4 != 0 {
		ext, _ = r.uint32()
	}
	wide := flags&1 != 0
	units := make([]uint16, 0, n)
	for len(units) < n {
		if r.part < len(r.parts) && r.off >= len(r.parts[r.part]) {
			if !r.more() {
				return "", false
			}
			f, _ := r.byte()
			wide = f&1 != 0
		}
		lo, ok := r.byte()
		if !ok {
			return "", false
		}
		u := uint16(lo)
		if wide {
			hi, ok := r.byte()
			if !ok {
				return "", false
			}
			u |= uint16(hi) << 8
		}
		units = append(units, u)
	}
	r.skip(runs*4 + ext)
	return string(utf16.Decode(units)), true
}

// biffString reads a string with a one-byte length, as sheet names have.
func biffString(b []byte) string {
	if len(b) < 2 {
		return ""
	}
	n, wide := int(b[0]), b[1]&1 != 0
	b = b[2:]
	units := make([]uint16, 0, n)
	for i := 0; i < n; i++ {
		if wide {
			if 2*i+1 >= len(b) {
				break
			}
			units = append(units, binary.LittleEndian.Uint16(b[2*i:]))
		} else {
			if i >= len(b) {
				break
			}
			units = append(units, uint16(b[i]))
		}
	}
	return string(utf16.Decode(units))
}

// readXLS reads the sheets of an .xls workbook stream.
func readXLS(b []byte) *book {
	bk := &book{}
	var starts []int
	var shared []string

	for off := 0; ; {
		rec, next, ok := biffNext(b, off)
		if !ok || rec.id == recEOF {
			break
		}
		switch rec.id {
		case recBOF:
			// Only BIFF8, Excel 97 and later.
			if len(rec.data) < 2 || binary.LittleEndian.Uint16(rec.data) != 0x0600 {
				return nil
			}
		case recFilePass:
			return nil // encrypted
		case recBoundSheet:
			if len(rec.data) < 8 || len(bk.sheets) >= maxBookSheets {
				break
			}
			s := &bookSheet{name: biffString(rec.data[6:]), hiddenRows: map[int]bool{}, hiddenCols: map[int]bool{}}
			switch rec.data[4] & 3 {
			case 1:
				s.state = "hidden"
			case 2:
				s.state = "veryHidden"
			}
			start := int(binary.LittleEndian.Uint32(rec.data))
			if rec.data[5] != 0 {
				start = -1 // a chart or a macro sheet
			}
			bk.sheets = append(bk.sheets, s)
			starts = append(starts, start)
		case recSST:
			if len(rec.data) < 8 {
				break
			}
			r := &sstReader{parts: [][]byte{rec.data[8:]}}
			for {
				c, n, ok := biffNext(b, next)
				if !ok || c.id != recContinue {
					break
				}
				r.parts = append(r.parts, c.data)
				next = n
			}
			total := int(binary.LittleEndian.Uint32(rec.data[4:]))
			for i := 0; i < total && i < 2000000; i++ {
				s, ok := r.str()
				if !ok {
					break
				}
				shared = append(shared, s)
			}
		}
		off = next
	}

	budget := maxBookCells
	for i, s := range bk.sheets {
		if starts[i] >= 0 {
			readXLSSheet(b, starts[i], s, shared, &budget)
		}
	}
	bk.partial = budget <= 0
	return bk
}

func readXLSSheet(b []byte, off int, s *bookSheet, shared []string, budget *int) {
	u16 := func(d []byte, i int) int { return int(binary.LittleEndian.Uint16(d[i:])) }
	add := func(row, col int, v string) {
		if strings.TrimSpace(v) != "" {
			s.cells = append(s.cells, bookCell{row: row + 1, col: col + 1, text: v})
			*budget--
		}
	}
	depth := 0
	for *budget > 0 {
		rec, next, ok := biffNext(b, off)
		if !ok {
			return
		}
		off = next
		d := rec.data
		switch rec.id {
		case recBOF:
			depth++ // a chart inside the sheet has its own BOF and EOF
			continue
		case recEOF:
			if depth--; depth <= 0 {
				return
			}
			continue
		}
		if depth != 1 {
			continue
		}
		switch {
		case rec.id == recColInfo && len(d) >= 10 && d[8]&1 != 0:
			for c := u16(d, 0); c <= u16(d, 2) && c < 256; c++ {
				s.hiddenCols[c+1] = true
			}
		case rec.id == recRow && len(d) >= 16 && d[12]&0x20 != 0:
			s.hiddenRows[u16(d, 0)+1] = true
		case rec.id == recFilterMode:
			s.filtered = true
		case rec.id == recLabelSST && len(d) >= 10:
			if i := int(binary.LittleEndian.Uint32(d[6:])); i < len(shared) {
				add(u16(d, 0), u16(d, 2), shared[i])
			}
		case rec.id == recNumber && len(d) >= 14:
			add(u16(d, 0), u16(d, 2), formatNumber(math.Float64frombits(binary.LittleEndian.Uint64(d[6:]))))
		case rec.id == recRK && len(d) >= 10:
			add(u16(d, 0), u16(d, 2), formatNumber(rkValue(binary.LittleEndian.Uint32(d[6:]))))
		case rec.id == recMulRK && len(d) >= 12:
			for i, col := 4, u16(d, 2); i+6 <= len(d)-2; i, col = i+6, col+1 {
				add(u16(d, 0), col, formatNumber(rkValue(binary.LittleEndian.Uint32(d[i+2:]))))
			}
		case rec.id == recLabel && len(d) >= 9:
			n := u16(d, 6)
			if n > 255 {
				n = 255
			}
			add(u16(d, 0), u16(d, 2), biffString(append([]byte{byte(n)}, d[8:]...)))
		}
	}
}

// extractHiddenOLE adds the hidden content of an older Office file.
func extractHiddenOLE(data []byte, result *MetadataResult) {
	o := parseOLE(data)
	if o == nil {
		return
	}
	stream := o.stream("Workbook")
	if len(stream) == 0 {
		return
	}
	if b := readXLS(stream); b != nil {
		addHidden(result, b.hiddenItems()...)
	}
}

// --- OpenDocument ------------------------------------------------------------------

// extractHiddenODF adds the hidden content of .ods and .odt files.
func extractHiddenODF(data []byte, result *MetadataResult) {
	r, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return
	}
	var content []byte
	for _, f := range r.File {
		if f.Name != "content.xml" {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return
		}
		content, _ = io.ReadAll(io.LimitReader(rc, hiddenPartLimit))
		rc.Close()
		break
	}
	if b := readODS(content); len(b.sheets) > 0 {
		addHidden(result, b.hiddenItems()...)
		return
	}

	var deleted []string
	walkXML(content, func(e xml.StartElement, d *xml.Decoder) bool {
		switch e.Name.Local {
		case "deletion":
			// The author and the date of the change come first, in change-info.
			if t := strings.TrimSpace(elementText(d, "change-info")); t != "" {
				deleted = append(deleted, t)
			}
		}
		return true
	})
	if it, ok := textItem(hiddenDeleted, "the final text", "%d characters of deleted text, still in the tracked changes", deleted); ok && it.Count >= 15 {
		addHidden(result, it)
	}
}

func readODS(content []byte) *book {
	b := &book{}
	hiddenStyle := map[string]bool{}
	var (
		style    string
		s        *bookSheet
		row, col int
		budget   = maxBookCells
	)
	repeat := func(e xml.StartElement, name string) int {
		n, err := strconv.Atoi(attr(e, name))
		if err != nil || n < 1 {
			return 1
		}
		return n
	}
	gone := func(e xml.StartElement) bool {
		v := attr(e, "visibility")
		return v == "collapse" || v == "filter"
	}
	walkXML(content, func(e xml.StartElement, d *xml.Decoder) bool {
		switch e.Name.Local {
		case "style":
			style = attr(e, "name")
		case "table-properties":
			if attr(e, "display") == "false" {
				hiddenStyle[style] = true
			}
		case "table":
			s = &bookSheet{name: attr(e, "name"), hiddenRows: map[int]bool{}, hiddenCols: map[int]bool{}}
			if hiddenStyle[attr(e, "style-name")] {
				s.state = "hidden"
			}
			b.sheets = append(b.sheets, s)
			row, col = 0, 0
		case "table-column":
			if s == nil {
				break
			}
			n := repeat(e, "number-columns-repeated")
			for i := 0; i < n && gone(e) && i < 1100; i++ {
				s.hiddenCols[col+i+1] = true
			}
			col += n
		case "table-row":
			if s == nil {
				break
			}
			n := repeat(e, "number-rows-repeated")
			if gone(e) {
				for i := 1; i <= n && i < 5000; i++ {
					s.hiddenRows[row+i] = true
				}
				s.filtered = s.filtered || attr(e, "visibility") == "filter"
			}
			row += n
			col = 0
		case "table-cell", "covered-table-cell":
			if s == nil {
				break
			}
			n := repeat(e, "number-columns-repeated")
			col++
			t := strings.TrimSpace(elementText(d, "annotation"))
			if t != "" {
				s.cells = append(s.cells, bookCell{row: row, col: col, text: t})
				budget--
			}
			col += n - 1
		}
		return budget > 0 && len(b.sheets) < maxBookSheets
	})
	b.partial = budget <= 0
	return b
}

package main

import (
	"bytes"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf16"
)

// Text under a black box.
//
// Drawing a rectangle over a name does not remove the name. To find these, the
// page is drawn the way a viewer does it, in order, keeping only what is needed
// to know which text ends up under something dark. There are two ways to get
// it wrong: a box painted over the text, and black text on a black highlight,
// which is what Word leaves.

const (
	maxPDFPages     = 400
	maxPDFOps       = 4000000
	maxPDFGlyphs    = 1500000
	maxFormDepth    = 6
	darkLevel       = 0.25
	maxBoxShare     = 0.4 // of the page; anything bigger is a background
	unknownColor    = -1.0
	minCoveredRunes = 4
)

type pdfMatrix [6]float64

var pdfIdentity = pdfMatrix{1, 0, 0, 1, 0, 0}

func (m pdfMatrix) mul(n pdfMatrix) pdfMatrix {
	return pdfMatrix{
		m[0]*n[0] + m[1]*n[2], m[0]*n[1] + m[1]*n[3],
		m[2]*n[0] + m[3]*n[2], m[2]*n[1] + m[3]*n[3],
		m[4]*n[0] + m[5]*n[2] + n[4], m[4]*n[1] + m[5]*n[3] + n[5],
	}
}

func (m pdfMatrix) at(x, y float64) (float64, float64) {
	return m[0]*x + m[2]*y + m[4], m[1]*x + m[3]*y + m[5]
}

type pdfBox struct {
	x0, y0, x1, y1 float64
	order          int
	color          float64 // how light it is, or unknownColor
	redactMark     bool
}

func (b pdfBox) has(x, y float64) bool { return x >= b.x0 && x <= b.x1 && y >= b.y0 && y <= b.y1 }

func (b pdfBox) area() float64 { return (b.x1 - b.x0) * (b.y1 - b.y0) }

func boxAround(xs, ys []float64) pdfBox {
	b := pdfBox{x0: math.Inf(1), y0: math.Inf(1), x1: math.Inf(-1), y1: math.Inf(-1)}
	for i := range xs {
		b.x0, b.x1 = math.Min(b.x0, xs[i]), math.Max(b.x1, xs[i])
		b.y0, b.y1 = math.Min(b.y0, ys[i]), math.Max(b.y1, ys[i])
	}
	return b
}

func (b pdfBox) clip(c pdfBox) pdfBox {
	b.x0, b.y0 = math.Max(b.x0, c.x0), math.Max(b.y0, c.y0)
	b.x1, b.y1 = math.Min(b.x1, c.x1), math.Min(b.y1, c.y1)
	return b
}

type pdfGlyph struct {
	text   string
	x0, x1 float64 // along the line
	// Two points inside the body of the letter. Both have to be covered, so
	// that a rule or an underline does not count.
	lowX, lowY, highX, highY float64
	size                     float64
	order                    int
	color                    float64
}

// --- fonts -------------------------------------------------------------------

type pdfFont struct {
	wide     bool // two bytes per character
	toText   map[int]string
	widths   map[int]float64
	defWidth float64
	readable bool
}

// glyphNames covers the names that subset fonts use for plain text.
var glyphNames = map[string]string{
	"space": " ", "period": ".", "comma": ",", "hyphen": "-", "minus": "-", "slash": "/", "colon": ":",
	"semicolon": ";", "at": "@", "underscore": "_", "parenleft": "(", "parenright": ")", "quotesingle": "'",
	"quoteright": "’", "quoteleft": "‘", "quotedblleft": "“", "quotedblright": "”", "ampersand": "&",
	"zero": "0", "one": "1", "two": "2", "three": "3", "four": "4", "five": "5", "six": "6", "seven": "7",
	"eight": "8", "nine": "9", "plus": "+", "numbersign": "#", "percent": "%", "dollar": "$", "Euro": "€",
	"sterling": "£", "endash": "–", "emdash": "—", "bullet": "•", "fi": "fi", "fl": "fl", "ff": "ff",
	"aacute": "á", "eacute": "é", "iacute": "í", "oacute": "ó", "uacute": "ú", "ntilde": "ñ", "udieresis": "ü",
	"odieresis": "ö", "adieresis": "ä", "germandbls": "ß", "egrave": "è", "agrave": "à", "ccedilla": "ç",
}

func glyphText(name string) (string, bool) {
	if t, ok := glyphNames[name]; ok {
		return t, true
	}
	if len(name) == 1 {
		return name, true
	}
	if strings.HasPrefix(name, "uni") && len(name) >= 7 {
		if n, err := strconv.ParseUint(name[3:7], 16, 32); err == nil {
			return string(rune(n)), true
		}
	}
	return "", false
}

// deref follows references until it reaches a value.
func (d *pdfDoc) deref(raw []byte) []byte {
	for i := 0; i < 8; i++ {
		n, ok := pdfRefNum(raw)
		if !ok {
			break
		}
		raw = bytes.TrimSpace(d.objs[n])
	}
	return raw
}

// sub returns a dictionary inside another one, following references.
func (d *pdfDoc) sub(dict []byte, key string) []byte {
	v := d.deref(pdfRawValue(dict, key))
	if v == nil {
		return nil
	}
	if !bytes.HasPrefix(bytes.TrimSpace(v), []byte("<<")) {
		return nil
	}
	return pdfDictOf(v)
}

func (d *pdfDoc) stream(raw []byte) (dict, data []byte) {
	body := d.deref(raw)
	if body == nil {
		return nil, nil
	}
	dict = pdfDictOf(body)
	if dict == nil {
		return nil, nil
	}
	// The word "stream" can also be inside the dictionary.
	i := bytes.Index(body, dict)
	if i < 0 {
		return dict, nil
	}
	return dict, d.streamBytes(body[i+len(dict):], dict)
}

func (d *pdfDoc) numbers(raw []byte) []float64 {
	raw = bytes.Trim(bytes.TrimSpace(d.deref(raw)), "[]")
	var out []float64
	for _, f := range strings.Fields(string(raw)) {
		if v, err := strconv.ParseFloat(f, 64); err == nil {
			out = append(out, v)
		}
	}
	return out
}

func (d *pdfDoc) loadFont(dict []byte) *pdfFont {
	f := &pdfFont{widths: map[int]float64{}, defWidth: 0.5}
	if dict == nil {
		return f
	}
	sub := string(bytes.TrimSpace(pdfRawValue(dict, "Subtype")))
	f.wide = sub == "/Type0"

	if tu := pdfRawValue(dict, "ToUnicode"); tu != nil {
		if _, data := d.stream(tu); data != nil {
			f.toText = parseToUnicode(data)
			f.readable = len(f.toText) > 0
		}
	}
	if f.wide {
		f.defWidth = 1
		desc := bytes.Trim(bytes.TrimSpace(d.deref(pdfRawValue(dict, "DescendantFonts"))), "[]")
		if cid := d.deref(desc); cid != nil {
			cd := pdfDictOf(cid)
			if dw := d.numbers(pdfRawValue(cd, "DW")); len(dw) == 1 {
				f.defWidth = dw[0] / 1000
			}
			d.cidWidths(f, d.deref(pdfRawValue(cd, "W")))
		}
		return f
	}

	first := d.intFromDict(dict, "FirstChar")
	for i, w := range d.numbers(pdfRawValue(dict, "Widths")) {
		f.widths[first+i] = w / 1000
	}
	if sub == "/Type3" {
		// The units of these fonts depend on their own matrix.
		f.widths = map[int]float64{}
	}
	if f.readable {
		return f
	}

	// Without a map to Unicode, the encoding says what each code is.
	f.toText = map[int]string{}
	if enc := d.deref(pdfRawValue(dict, "Encoding")); bytes.HasPrefix(bytes.TrimSpace(enc), []byte("<<")) {
		code := 0
		diffs := bytes.Trim(bytes.TrimSpace(d.deref(pdfRawValue(pdfDictOf(enc), "Differences"))), "[]")
		for _, t := range strings.Fields(strings.ReplaceAll(string(diffs), "/", " /")) {
			if n, err := strconv.Atoi(t); err == nil {
				code = n
				continue
			}
			if s, ok := glyphText(strings.TrimPrefix(t, "/")); ok {
				f.toText[code] = s
			} else {
				f.toText[code] = "\uFFFD"
			}
			code++
		}
	}
	f.readable = true
	return f
}

func (d *pdfDoc) cidWidths(f *pdfFont, raw []byte) {
	raw = bytes.TrimSpace(raw)
	if len(raw) < 2 || raw[0] != '[' {
		return
	}
	s := string(raw[1 : len(raw)-1])
	s = strings.NewReplacer("[", " [ ", "]", " ] ").Replace(s)
	var nums []float64
	inList, code := false, 0
	for _, t := range strings.Fields(s) {
		switch t {
		case "[":
			inList = true
			if len(nums) > 0 {
				code = int(nums[len(nums)-1])
			}
			nums = nil
			continue
		case "]":
			inList = false
			nums = nil
			continue
		}
		v, err := strconv.ParseFloat(t, 64)
		if err != nil {
			continue
		}
		if inList {
			f.widths[code] = v / 1000
			code++
			continue
		}
		nums = append(nums, v)
		if len(nums) == 3 {
			for c := int(nums[0]); c <= int(nums[1]) && c < 65536; c++ {
				f.widths[c] = nums[2] / 1000
			}
			nums = nil
		}
	}
}

// parseToUnicode reads the bfchar and bfrange sections of a character map.
func parseToUnicode(data []byte) map[int]string {
	out := map[int]string{}
	text := func(b []byte) string {
		if len(b)%2 != 0 {
			return string(rune(b[0]))
		}
		u := make([]uint16, 0, len(b)/2)
		for i := 0; i+1 < len(b); i += 2 {
			u = append(u, uint16(b[i])<<8|uint16(b[i+1]))
		}
		return string(utf16.Decode(u))
	}
	code := func(b []byte) int {
		n := 0
		for _, c := range b {
			n = n<<8 | int(c)
		}
		return n
	}
	lx := &pdfLexer{b: data}
	var args []pdfToken
	for len(out) < 200000 {
		t, ok := lx.next()
		if !ok {
			break
		}
		if t.kind != tokOperator {
			args = append(args, t)
			if len(args) > 4000 {
				args = args[len(args)-1000:]
			}
			continue
		}
		switch t.text {
		case "endbfchar":
			for i := 0; i+1 < len(args); i += 2 {
				if len(args[i].bytes) > 0 && len(args[i+1].bytes) > 0 {
					out[code(args[i].bytes)] = text(args[i+1].bytes)
				}
			}
		case "endbfrange":
			for i := 0; i+2 < len(args); i += 3 {
				lo, hi := code(args[i].bytes), code(args[i+1].bytes)
				if args[i+2].kind == tokArray {
					for k, it := range args[i+2].items {
						if len(it.bytes) > 0 {
							out[lo+k] = text(it.bytes)
						}
					}
					continue
				}
				base := []rune(text(append([]byte(nil), args[i+2].bytes...)))
				if len(base) == 0 {
					continue
				}
				for c := lo; c <= hi && c-lo < 65536; c++ {
					r := append([]rune(nil), base...)
					r[len(r)-1] += rune(c - lo)
					out[c] = string(r)
				}
			}
		}
		args = nil
	}
	return out
}

// --- content streams -----------------------------------------------------------

type tokenKind int

const (
	tokNumber tokenKind = iota
	tokName
	tokString
	tokArray
	tokDict
	tokOperator
)

type pdfToken struct {
	kind  tokenKind
	num   float64
	text  string
	bytes []byte
	items []pdfToken
}

type pdfLexer struct {
	b []byte
	i int
}

func (l *pdfLexer) next() (pdfToken, bool) { return l.token(0) }

func (l *pdfLexer) token(depth int) (pdfToken, bool) {
	b := l.b
	for l.i < len(b) {
		c := b[l.i]
		if pdfIsSpace(c) || c == 0 {
			l.i++
			continue
		}
		if c == '%' {
			for l.i < len(b) && b[l.i] != '\n' && b[l.i] != '\r' {
				l.i++
			}
			continue
		}
		break
	}
	if l.i >= len(b) || depth > 20 {
		return pdfToken{}, false
	}
	switch c := b[l.i]; {
	case c == '(':
		s, next := pdfReadLiteralString(b, l.i)
		if next <= l.i {
			next = l.i + 1
		}
		l.i = next
		return pdfToken{kind: tokString, bytes: s}, true
	case c == '<' && l.i+1 < len(b) && b[l.i+1] == '<':
		start := l.i
		dict := pdfDictOf(b[l.i:])
		l.i = start + len(dict)
		if len(dict) == 0 {
			l.i = start + 2
		}
		return pdfToken{kind: tokDict, bytes: dict}, true
	case c == '<':
		end := bytes.IndexByte(b[l.i:], '>')
		if end < 0 {
			l.i = len(b)
			return pdfToken{}, false
		}
		var out []byte
		var hi byte
		half := false
		for _, h := range b[l.i+1 : l.i+end] {
			n, ok := hexNibble(h)
			if !ok {
				continue
			}
			if half {
				out = append(out, hi<<4|n)
			} else {
				hi = n
			}
			half = !half
		}
		if half {
			out = append(out, hi<<4)
		}
		l.i += end + 1
		return pdfToken{kind: tokString, bytes: out}, true
	case c == '[':
		l.i++
		t := pdfToken{kind: tokArray}
		for {
			it, ok := l.token(depth + 1)
			if !ok || (it.kind == tokOperator && it.text == "]") {
				return t, ok
			}
			t.items = append(t.items, it)
		}
	case c == ']' || c == '{' || c == '}' || c == ')' || c == '>':
		l.i++
		return pdfToken{kind: tokOperator, text: string(c)}, true
	case c == '/':
		start := l.i + 1
		l.i++
		for l.i < len(b) && !pdfIsSpace(b[l.i]) && !pdfIsDelim(b[l.i]) {
			l.i++
		}
		return pdfToken{kind: tokName, text: string(b[start:l.i])}, true
	}
	start := l.i
	for l.i < len(b) && b[l.i] != 0 && !pdfIsSpace(b[l.i]) && !pdfIsDelim(b[l.i]) {
		l.i++
	}
	if l.i == start {
		l.i++
		return pdfToken{kind: tokOperator}, true
	}
	w := string(b[start:l.i])
	if c := w[0]; c == '-' || c == '+' || c == '.' || (c >= '0' && c <= '9') {
		if v, err := strconv.ParseFloat(w, 64); err == nil {
			return pdfToken{kind: tokNumber, num: v}, true
		}
	}
	return pdfToken{kind: tokOperator, text: w}, true
}

type pdfState struct {
	ctm         pdfMatrix
	fill        float64
	stroke      float64
	fillSpace   string
	strokeSpace string
	opaque      bool // none of the three below
	seeThrough  bool
	blended     bool
	masked      bool
	inFaint     bool // inside a group that is itself not opaque
	lineWidth   float64
	clip        pdfBox
	clipOdd     bool // the clip is not a rectangle
	font        *pdfFont
	size        float64
	charSpace   float64
	wordSpace   float64
	scale       float64
	leading     float64
	rise        float64
	mode        int
}

type pdfPage struct {
	doc    *pdfDoc
	glyphs []pdfGlyph
	boxes  []pdfBox
	order  int
	ops    *int
	fonts  map[string]*pdfFont
}

// colorOf says how light a color is, from its strongest channel: black is 0,
// and a dark blue or a dark red cover is not black.
func colorOf(n []float64) float64 {
	switch len(n) {
	case 1:
		return n[0]
	case 3:
		return max(n[0], n[1], n[2])
	case 4:
		return (1 - min(n[0], n[1], n[2])) * (1 - n[3])
	}
	return unknownColor
}

// spaceColor does the same for the current color space, which can be an ink
// where 1 means full instead of white.
func (p *pdfPage) spaceColor(space string, res []byte, n []float64) float64 {
	switch space {
	case "", "DeviceGray", "DeviceRGB", "DeviceCMYK", "CalGray", "CalRGB", "G", "RGB", "CMYK":
		return colorOf(n)
	case "Pattern":
		return unknownColor
	}
	def := p.doc.deref(pdfRawValue(p.doc.sub(res, "ColorSpace"), space))
	switch {
	case bytes.Contains(def, []byte("/ICCBased")), bytes.Contains(def, []byte("/CalRGB")), bytes.Contains(def, []byte("/CalGray")):
		return colorOf(n)
	case bytes.Contains(def, []byte("/Separation")) && bytes.Contains(def, []byte("/Black")) && len(n) == 1:
		return 1 - n[0]
	}
	return unknownColor
}

type pdfPath struct {
	xs, ys []float64
	odd    bool // has curves
}

// rect says whether the path is a rectangle with sides along the page.
func (p pdfPath) rect() (pdfBox, bool) {
	if p.odd || len(p.xs) < 4 || len(p.xs) > 6 {
		return pdfBox{}, false
	}
	b := boxAround(p.xs, p.ys)
	const slack = 0.6
	corners := map[[2]bool]bool{}
	for i := range p.xs {
		nearX := math.Abs(p.xs[i]-b.x0) < slack || math.Abs(p.xs[i]-b.x1) < slack
		nearY := math.Abs(p.ys[i]-b.y0) < slack || math.Abs(p.ys[i]-b.y1) < slack
		if !nearX || !nearY {
			return pdfBox{}, false
		}
		corners[[2]bool{p.xs[i] > (b.x0+b.x1)/2, p.ys[i] > (b.y0+b.y1)/2}] = true
	}
	// A thin slanted line has all its points close to two of the corners.
	return b, len(corners) == 4
}

// turn is positive when the path goes one way around and negative the other.
func (p pdfPath) turn() float64 {
	sum := 0.0
	for i := range p.xs {
		j := (i + 1) % len(p.xs)
		sum += p.xs[i]*p.ys[j] - p.xs[j]*p.ys[i]
	}
	return sum
}

// maxFrameParts keeps the search for frames short in a drawing of thousands
// of parts, which is a map or a chart.
const maxFrameParts = 200

// holeIn reports whether q is a hole in p that takes most of it, as in a
// border drawn as two rectangles.
func (p pdfPath) holeIn(q pdfPath, evenOdd bool) bool {
	b, ok := p.rect()
	if !ok || len(q.xs) < 3 {
		return false
	}
	in := boxAround(q.xs, q.ys)
	return in.x0 >= b.x0 && in.x1 <= b.x1 && in.y0 >= b.y0 && in.y1 <= b.y1 &&
		in.area() > 0.5*b.area() && in.area() < b.area() && (evenOdd || p.turn()*q.turn() < 0)
}

func isFrame(paths []pdfPath, i int, evenOdd bool) bool {
	if len(paths) < 2 || len(paths) > maxFrameParts {
		return false
	}
	for j := range paths {
		if j != i && paths[i].holeIn(paths[j], evenOdd) {
			return true
		}
	}
	return false
}

func isHole(paths []pdfPath, i int, evenOdd bool) bool {
	if len(paths) < 2 || len(paths) > maxFrameParts {
		return false
	}
	for j := range paths {
		if j != i && paths[j].holeIn(paths[i], evenOdd) {
			return true
		}
	}
	return false
}

func (p *pdfPage) run(content, res []byte, st pdfState, depth int) {
	if depth > maxFormDepth {
		return
	}
	d := p.doc
	lx := &pdfLexer{b: content}
	var (
		args    []pdfToken
		stack   []pdfState
		paths   []pdfPath
		clipOp  bool
		tm, tlm = pdfIdentity, pdfIdentity
	)
	nums := func() []float64 {
		var out []float64
		for _, a := range args {
			if a.kind == tokNumber {
				out = append(out, a.num)
			}
		}
		return out
	}
	point := func(x, y float64) {
		if len(paths) == 0 {
			paths = append(paths, pdfPath{})
		}
		q := &paths[len(paths)-1]
		X, Y := st.ctm.at(x, y)
		q.xs, q.ys = append(q.xs, X), append(q.ys, Y)
	}
	paint := func(fill, stroke, evenOdd bool) {
		p.order++
		if fill && len(paths) > 0 {
			for i, q := range paths {
				// A frame does not cover what is inside, and its hole paints nothing.
				if len(q.xs) == 0 || isFrame(paths, i, evenOdd) || isHole(paths, i, evenOdd) {
					continue
				}
				b, ok := q.rect()
				color := st.fill
				if !ok {
					// Any other shape: its limits are known, its area is not.
					b, color = boxAround(q.xs, q.ys), unknownColor
				}
				if !st.opaque || st.clipOdd {
					if st.fill >= 0 && st.fill < darkLevel {
						color = unknownColor
					}
					if !st.opaque {
						continue
					}
				}
				b = b.clip(st.clip)
				if b.x1 > b.x0 && b.y1 > b.y0 {
					b.order, b.color = p.order, color
					p.boxes = append(p.boxes, b)
				}
			}
		}
		if stroke && st.opaque && !st.clipOdd {
			// A thick line works as a black box too.
			w := st.lineWidth * math.Sqrt(math.Abs(st.ctm[0]*st.ctm[3]-st.ctm[1]*st.ctm[2]))
			for _, q := range paths {
				if q.odd || len(q.xs) != 2 || w < 5 || math.Abs(q.ys[0]-q.ys[1]) > 1 {
					continue
				}
				b := boxAround(q.xs, q.ys)
				b.y0, b.y1 = b.y0-w/2, b.y1+w/2
				b = b.clip(st.clip)
				if b.x1 > b.x0 && b.y1 > b.y0 {
					b.order, b.color = p.order, st.stroke
					p.boxes = append(p.boxes, b)
				}
			}
		}
	}
	endPath := func() {
		if clipOp && len(paths) > 0 {
			var xs, ys []float64
			rect := len(paths) == 1
			for _, q := range paths {
				xs, ys = append(xs, q.xs...), append(ys, q.ys...)
				if _, ok := q.rect(); !ok {
					rect = false
				}
			}
			if len(xs) > 0 {
				st.clip = st.clip.clip(boxAround(xs, ys))
			}
			if !rect {
				st.clipOdd = true
			}
		}
		clipOp = false
		paths = nil
	}
	show := func(s []byte) {
		f := st.font
		if f == nil {
			f = &pdfFont{defWidth: 0.5, readable: true}
		}
		step := 1
		if f.wide {
			step = 2
		}
		for i := 0; i+step <= len(s); i += step {
			c := int(s[i])
			if f.wide {
				c = c<<8 | int(s[i+1])
			}
			w, ok := f.widths[c]
			if !ok {
				w = f.defWidth
			}
			t, known := f.toText[c]
			if !known {
				switch {
				case f.wide || f.toText != nil && len(f.toText) > 0 && c < 32:
					t = "\uFFFD"
				case c >= 32:
					t = pdfDocRune(byte(c))
				}
			}
			m := pdfMatrix{st.size * st.scale, 0, 0, st.size, 0, st.rise}.mul(tm).mul(st.ctm)
			if len(p.glyphs) < maxPDFGlyphs && st.mode != 7 {
				x0, _ := m.at(0, 0)
				x1, _ := m.at(w, 0)
				lx, ly := m.at(w/2, 0.12)
				hx, hy := m.at(w/2, 0.42)
				color := st.fill
				if st.mode == 3 {
					color = unknownColor // invisible text, as scanned pages have
				}
				p.glyphs = append(p.glyphs, pdfGlyph{
					text: t, x0: x0, x1: x1, lowX: lx, lowY: ly, highX: hx, highY: hy,
					size: math.Abs(hy-ly) / 0.3, order: p.order, color: color,
				})
			}
			adv := w*st.size + st.charSpace
			if c == 32 && !f.wide {
				adv += st.wordSpace
			}
			tm = pdfMatrix{1, 0, 0, 1, adv * st.scale, 0}.mul(tm)
		}
	}
	newLine := func(x, y float64) {
		tlm = pdfMatrix{1, 0, 0, 1, x, y}.mul(tlm)
		tm = tlm
	}

	for {
		t, ok := lx.next()
		if !ok {
			return
		}
		if t.kind != tokOperator {
			if len(args) < 200 {
				args = append(args, t)
			}
			continue
		}
		if *p.ops--; *p.ops <= 0 {
			return
		}
		n := nums()
		switch t.text {
		case "q":
			if len(stack) < 200 {
				stack = append(stack, st)
			}
		case "Q":
			if len(stack) > 0 {
				st = stack[len(stack)-1]
				stack = stack[:len(stack)-1]
			}
		case "cm":
			if len(n) == 6 {
				st.ctm = pdfMatrix{n[0], n[1], n[2], n[3], n[4], n[5]}.mul(st.ctm)
			}
		case "w":
			if len(n) == 1 {
				st.lineWidth = n[0]
			}
		case "gs":
			if len(args) > 0 {
				gs := d.sub(d.sub(res, "ExtGState"), args[0].text)
				if v := d.numbers(pdfRawValue(gs, "ca")); len(v) == 1 {
					st.seeThrough = v[0] <= 0.9
				}
				if bm := string(bytes.TrimSpace(pdfRawValue(gs, "BM"))); bm != "" {
					st.blended = bm != "/Normal" && bm != "/Compatible"
				}
				if m := string(bytes.TrimSpace(pdfRawValue(gs, "SMask"))); m != "" {
					st.masked = m != "/None"
				}
				st.opaque = !st.seeThrough && !st.blended && !st.masked && !st.inFaint
			}

		case "g", "rg", "k":
			st.fill, st.fillSpace = colorOf(n), ""
		case "G", "RG", "K":
			st.stroke, st.strokeSpace = colorOf(n), ""
		case "cs":
			if len(args) > 0 {
				st.fillSpace, st.fill = args[0].text, 0
			}
		case "CS":
			if len(args) > 0 {
				st.strokeSpace, st.stroke = args[0].text, 0
			}
		case "sc", "scn":
			st.fill = p.spaceColor(st.fillSpace, res, n)
		case "SC", "SCN":
			st.stroke = p.spaceColor(st.strokeSpace, res, n)

		case "m":
			if len(n) == 2 {
				paths = append(paths, pdfPath{})
				point(n[0], n[1])
			}
		case "l":
			if len(n) == 2 {
				point(n[0], n[1])
			}
		case "c", "v", "y":
			for i := 0; i+1 < len(n); i += 2 {
				point(n[i], n[i+1])
			}
			if len(paths) > 0 {
				paths[len(paths)-1].odd = true
			}
		case "re":
			if len(n) == 4 {
				paths = append(paths, pdfPath{})
				point(n[0], n[1])
				point(n[0]+n[2], n[1])
				point(n[0]+n[2], n[1]+n[3])
				point(n[0], n[1]+n[3])
			}
		case "W", "W*":
			clipOp = true
		case "f", "F", "f*":
			paint(true, false, t.text == "f*")
			endPath()
		case "B", "B*", "b", "b*":
			paint(true, true, strings.HasSuffix(t.text, "*"))
			endPath()
		case "S", "s":
			paint(false, true, false)
			endPath()
		case "n":
			endPath()
		case "sh":
			p.order++
			b := st.clip
			b.order, b.color = p.order, unknownColor
			p.boxes = append(p.boxes, b)

		case "BT":
			tm, tlm = pdfIdentity, pdfIdentity
		case "Tf":
			if len(args) == 2 {
				st.font, st.size = p.font(res, args[0].text), args[1].num
			}
		case "Tc":
			if len(n) == 1 {
				st.charSpace = n[0]
			}
		case "Tw":
			if len(n) == 1 {
				st.wordSpace = n[0]
			}
		case "Tz":
			if len(n) == 1 {
				st.scale = n[0] / 100
			}
		case "TL":
			if len(n) == 1 {
				st.leading = n[0]
			}
		case "Ts":
			if len(n) == 1 {
				st.rise = n[0]
			}
		case "Tr":
			if len(n) == 1 {
				st.mode = int(n[0])
			}
		case "Td":
			if len(n) == 2 {
				newLine(n[0], n[1])
			}
		case "TD":
			if len(n) == 2 {
				st.leading = -n[1]
				newLine(n[0], n[1])
			}
		case "Tm":
			if len(n) == 6 {
				tlm = pdfMatrix{n[0], n[1], n[2], n[3], n[4], n[5]}
				tm = tlm
			}
		case "T*":
			newLine(0, -st.leading)
		case "Tj", "'", "\"":
			p.order++
			if t.text != "Tj" {
				if t.text == "\"" && len(n) == 2 {
					st.wordSpace, st.charSpace = n[0], n[1]
				}
				newLine(0, -st.leading)
			}
			if len(args) > 0 {
				show(args[len(args)-1].bytes)
			}
		case "TJ":
			p.order++
			if len(args) > 0 {
				for _, it := range args[0].items {
					if it.kind == tokNumber {
						tm = pdfMatrix{1, 0, 0, 1, -it.num / 1000 * st.size * st.scale, 0}.mul(tm)
					} else {
						show(it.bytes)
					}
				}
			}

		case "Do":
			if len(args) == 0 {
				break
			}
			dict, data := d.stream(pdfRawValue(d.sub(res, "XObject"), args[0].text))
			switch string(bytes.TrimSpace(pdfRawValue(dict, "Subtype"))) {
			case "/Image":
				p.order++
				x0, y0 := st.ctm.at(0, 0)
				x1, y1 := st.ctm.at(1, 1)
				b := boxAround([]float64{x0, x1}, []float64{y0, y1}).clip(st.clip)
				b.order, b.color = p.order, unknownColor
				p.boxes = append(p.boxes, b)
			case "/Form":
				in := st
				// What a transparent group paints is transparent too, even
				// when the group sets its own opacity to full.
				in.inFaint = !st.opaque
				if m := d.numbers(pdfRawValue(dict, "Matrix")); len(m) == 6 {
					in.ctm = pdfMatrix{m[0], m[1], m[2], m[3], m[4], m[5]}.mul(in.ctm)
				}
				inner := d.sub(dict, "Resources")
				if inner == nil {
					inner = res
				}
				p.run(data, inner, in, depth+1)
			}
		case "BI":
			// Inline image: skip its bytes.
			p.order++
			rest := content[lx.i:]
			end := bytes.Index(rest, []byte("\nEI"))
			if end < 0 {
				end = bytes.Index(rest, []byte(" EI"))
			}
			if end < 0 {
				return
			}
			lx.i += end + 3
		}
		args = args[:0]
	}
}

func (p *pdfPage) font(res []byte, name string) *pdfFont {
	raw := pdfRawValue(p.doc.sub(res, "Font"), name)
	key := string(bytes.TrimSpace(raw))
	if f, ok := p.fonts[key]; ok {
		return f
	}
	v := p.doc.deref(raw)
	var dict []byte
	if v != nil {
		dict = pdfDictOf(v)
	}
	f := p.doc.loadFont(dict)
	p.fonts[key] = f
	return f
}

// pdfDocRune decodes one byte the way Windows and PDF simple fonts do.
func pdfDocRune(c byte) string {
	switch c {
	case 0x91, 0x92:
		return "'"
	case 0x93, 0x94:
		return "\""
	case 0x95:
		return "•"
	case 0x96, 0x97:
		return "-"
	case 0x80:
		return "€"
	}
	return string(rune(c))
}

// --- pages ---------------------------------------------------------------------

type pdfPageRef struct {
	dict, res []byte
	media     []float64
}

// pages walks the page tree, where each page can take its resources and size
// from the nodes above.
func (d *pdfDoc) pages() []pdfPageRef {
	var root []byte
	rootNum := -1
	for num, body := range d.objs {
		if !bytes.Contains(body, []byte("/Catalog")) {
			continue
		}
		dict := pdfDictOf(body)
		if string(bytes.TrimSpace(pdfRawValue(dict, "Type"))) == "/Catalog" && num > rootNum {
			root, rootNum = dict, num
		}
	}
	var out []pdfPageRef
	seen := map[int]bool{}
	var walk func(raw, res []byte, media []float64, depth int)
	walk = func(raw, res []byte, media []float64, depth int) {
		if depth > 40 || len(out) >= maxPDFPages {
			return
		}
		if n, ok := pdfRefNum(raw); ok {
			if seen[n] {
				return
			}
			seen[n] = true
		}
		body := d.deref(raw)
		if body == nil {
			return
		}
		dict := pdfDictOf(body)
		if r := d.sub(dict, "Resources"); r != nil {
			res = r
		}
		if m := d.numbers(pdfRawValue(dict, "MediaBox")); len(m) == 4 {
			media = m
		}
		kids := pdfRawValue(dict, "Kids")
		if kids == nil {
			out = append(out, pdfPageRef{dict, res, media})
			return
		}
		for _, k := range pdfRefs(d.deref(kids)) {
			walk(k, res, media, depth+1)
		}
	}
	if root != nil {
		walk(pdfRawValue(root, "Pages"), nil, nil, 0)
	}
	return out
}

// pdfRefs splits an array of references.
func pdfRefs(raw []byte) [][]byte {
	f := strings.Fields(strings.Trim(string(bytes.TrimSpace(raw)), "[]"))
	var out [][]byte
	for i := 0; i+2 < len(f); i += 3 {
		if f[i+2] != "R" {
			i -= 2
			continue
		}
		out = append(out, []byte(f[i]+" "+f[i+1]+" R"))
	}
	return out
}

// annotationBoxes returns the shapes that a PDF editor puts on top of a page.
func (d *pdfDoc) annotationBoxes(page []byte) []pdfBox {
	var out []pdfBox
	for _, ref := range pdfRefs(d.deref(pdfRawValue(page, "Annots"))) {
		body := d.deref(ref)
		if body == nil {
			continue
		}
		a := pdfDictOf(body)
		r := d.numbers(pdfRawValue(a, "Rect"))
		if len(r) != 4 {
			continue
		}
		if d.intFromDict(a, "F")&2 != 0 {
			continue // hidden annotation
		}
		if ca := d.numbers(pdfRawValue(a, "CA")); len(ca) == 1 && ca[0] < 0.9 {
			continue
		}
		b := boxAround([]float64{r[0], r[2]}, []float64{r[1], r[3]})
		b.order = math.MaxInt32
		switch string(bytes.TrimSpace(pdfRawValue(a, "Subtype"))) {
		case "/Square":
			b.color = colorOf(d.numbers(pdfRawValue(a, "IC")))
		case "/Highlight":
			b.color = colorOf(d.numbers(pdfRawValue(a, "C")))
		case "/Redact":
			// Marked for redaction, and never applied.
			b.color, b.redactMark = 0, true
		default:
			continue
		}
		if b.color >= 0 && b.color < darkLevel {
			out = append(out, b)
		}
	}
	return out
}

// --- what ends up covered --------------------------------------------------------

type coveredLine struct {
	text string
	mark bool
}

// covered returns the lines of text that a dark box hides, and how many boxes
// there are.
func (p *pdfPage) covered(top []pdfBox, page pdfBox) ([]coveredLine, int) {
	all := append(append([]pdfBox(nil), p.boxes...), top...)
	if area := page.area(); area > 0 && !math.IsInf(area, 0) {
		for i := range all {
			if all[i].area() > maxBoxShare*area {
				all[i].color = unknownColor
			}
		}
	}
	dark := func(c float64) bool { return c >= 0 && c < darkLevel }
	any := false
	for _, b := range all {
		if dark(b.color) {
			any = true
			break
		}
	}
	if !any {
		return nil, 0
	}
	// Boxes are looked up by horizontal bands, a page can have thousands.
	const band = 20.0
	bands := map[int][]int{}
	var tall []int
	for i, b := range all {
		lo, hi := int(math.Floor(b.y0/band)), int(math.Floor(b.y1/band))
		if hi-lo > 60 || math.IsInf(b.y0, 0) || math.IsInf(b.y1, 0) {
			tall = append(tall, i)
			continue
		}
		for k := lo; k <= hi; k++ {
			bands[k] = append(bands[k], i)
		}
	}

	hiddenBy := make([]int, len(p.glyphs))
	for gi, g := range p.glyphs {
		hiddenBy[gi] = -1
		over, under := -1, -1
		check := func(list []int) {
			for _, i := range list {
				b := &all[i]
				low, high := b.has(g.lowX, g.lowY), b.has(g.highX, g.highY)
				if !low && !high {
					continue
				}
				// A gradient is painted in thin strips, and one letter can
				// lie on several. Any of them is a background that is not black.
				strip := b.order < g.order && !dark(b.color)
				if !strip && (!low || !high) {
					continue
				}
				if b.order > g.order {
					// What counts is the last thing painted on top.
					if over < 0 || b.order > all[over].order {
						over = i
					}
				} else if under < 0 || b.order > all[under].order {
					under = i
				}
			}
		}
		check(bands[int(math.Floor(g.lowY/band))])
		check(tall)
		switch {
		case over >= 0 && dark(all[over].color):
			hiddenBy[gi] = over
		case over < 0 && under >= 0 && dark(all[under].color) && dark(g.color):
			hiddenBy[gi] = under
		}
	}

	// What the page does show, to leave out the text that can be read anyway:
	// the shadow of a title, or a name that is also in the next paragraph.
	var shown strings.Builder
	for gi, g := range p.glyphs {
		if hiddenBy[gi] < 0 {
			shown.WriteString(g.text)
		}
	}
	squash := func(s string) string { return strings.ReplaceAll(normValue(s), " ", "") }
	visible := squash(shown.String())

	type run struct {
		b    strings.Builder
		mark bool
		box  int
		last pdfGlyph
	}
	var runs []*run
	var cur *run
	for gi, g := range p.glyphs {
		i := hiddenBy[gi]
		if i < 0 {
			if strings.TrimSpace(g.text) != "" {
				cur = nil
			}
			continue
		}
		if cur != nil {
			gap := g.x0 - cur.last.x1
			sameLine := math.Abs(g.lowY-cur.last.lowY) < 0.5*math.Max(g.size, 1)
			switch {
			case !sameLine || math.Abs(gap) > 6*math.Max(g.size, 1):
				cur = nil
			case gap > 0.2*g.size && !strings.HasSuffix(cur.b.String(), " "):
				cur.b.WriteByte(' ')
			}
		}
		if cur == nil {
			cur = &run{box: i, mark: all[i].redactMark}
			runs = append(runs, cur)
		}
		cur.b.WriteString(g.text)
		cur.last = g
	}

	var out []coveredLine
	boxes := map[int]bool{}
	for _, r := range runs {
		text := strings.TrimSpace(strings.Join(strings.Fields(r.b.String()), " "))
		letters := 0
		for _, c := range text {
			if unicode.IsLetter(c) || unicode.IsDigit(c) {
				letters++
			}
		}
		if letters < 2 {
			continue
		}
		if strings.Contains(visible, squash(text)) {
			continue
		}
		boxes[r.box] = true
		out = append(out, coveredLine{text, r.mark})
	}
	return out, len(boxes)
}

// extractHiddenPDF finds the text that a document covers instead of removing.
func extractHiddenPDF(data []byte, result *MetadataResult) {
	doc := parsePDF(data)
	// The text of an encrypted file is not readable here.
	if i := bytes.LastIndex(data, []byte("/Encrypt")); i >= 0 {
		tail := data[i+len("/Encrypt"):]
		if f := strings.Fields(string(tail[:min(len(tail), 24)])); len(f) >= 3 && strings.HasPrefix(f[2], "R") {
			return
		}
	}

	ops := maxPDFOps
	fonts := map[string]*pdfFont{}
	var lines, marks []string
	var pagesHit []int
	boxes := 0
	for i, pg := range doc.pages() {
		if ops <= 0 {
			break
		}
		p := &pdfPage{doc: doc, ops: &ops, fonts: fonts}
		var content []byte
		raw := pdfRawValue(pg.dict, "Contents")
		if refs := pdfRefs(doc.deref(raw)); bytes.HasPrefix(bytes.TrimSpace(doc.deref(raw)), []byte("[")) {
			for _, r := range refs {
				_, s := doc.stream(r)
				content = append(append(content, s...), '\n')
			}
		} else {
			_, content = doc.stream(raw)
		}
		if len(content) == 0 {
			continue
		}
		clip := pdfBox{x0: math.Inf(-1), y0: math.Inf(-1), x1: math.Inf(1), y1: math.Inf(1)}
		if m := pg.media; len(m) == 4 {
			clip = boxAround([]float64{m[0], m[2]}, []float64{m[1], m[3]})
		}
		p.run(content, pg.res, pdfState{ctm: pdfIdentity, opaque: true, lineWidth: 1, scale: 1, clip: clip}, 0)
		found, n := p.covered(doc.annotationBoxes(pg.dict), clip)
		if len(found) == 0 {
			continue
		}
		pagesHit = append(pagesHit, i+1)
		boxes += n
		for _, l := range found {
			if l.mark {
				marks = append(marks, l.text)
			} else {
				lines = append(lines, l.text)
			}
		}
	}

	where := pageList(pagesHit)
	report := func(parts []string, sees, has string) {
		// The footer of a template is the same on every page and counts once.
		var once []string
		seen := map[string]bool{}
		total, telling := 0, 0
		for _, s := range parts {
			if seen[s] {
				continue
			}
			seen[s] = true
			once = append(once, s)
			total += len([]rune(s))
			if !plainDate.MatchString(s) && !onlyPercent.MatchString(s) {
				telling += len([]rune(s))
			}
		}
		if total < minCoveredRunes {
			return
		}
		it, ok := textItem(hiddenCovered, sees, has, once)
		if !ok {
			return
		}
		if it.Severity == SeverityInfo && telling >= 12 {
			it.Severity = SeverityInteresting
		}
		addHidden(result, it)
	}
	report(lines, plural(boxes, "black box", "black boxes")+" on "+where, "%d characters of text under it, not removed")
	report(marks, "text on "+where, "%d characters marked for redaction, and the redaction was never applied")
}

// plainDate matches a text that is only a date or a page number, which is what
// a template covers to write a new one on top.
var plainDate = regexp.MustCompile(`(?i)^(?:(?:page|p\.?)?\s*\d{1,4}(?:\s*(?:/|of)\s*\d{1,4})?|\d{1,4}[./-]\d{1,2}[./-]\d{1,4}|(?:\d{1,2}(?:st|nd|rd|th)?\s+)?(?:jan|ene|gen|f[eéè]b|mar|mär|a[pbv]r|ma[iygj]|mei|jun|juin|giu|jul|juil|lug|a[uog]|sep|set|o[ckt]t|out|nov|d[eéi][cz])\pL{0,7}\.?\s+(?:\d{1,2}(?:st|nd|rd|th)?,?\s+)?(?:19|20)\d{2})$`)

// onlyPercent matches the labels of a chart, which often end up on a bar of
// their own color.
var onlyPercent = regexp.MustCompile(`^(?:[-+]?\d{1,3}(?:[.,]\d+)?\s?%\s*)+$`)

func pageList(pages []int) string {
	sort.Ints(pages)
	if len(pages) == 1 {
		return fmt.Sprintf("page %d", pages[0])
	}
	var s []string
	for i, p := range pages {
		if i == 6 {
			s = append(s, fmt.Sprintf("and %d more", len(pages)-6))
			break
		}
		s = append(s, strconv.Itoa(p))
	}
	return "pages " + strings.Join(s, ", ")
}

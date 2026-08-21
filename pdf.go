package main

import (
	"bytes"
	"compress/flate"
	"compress/zlib"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

// This file implements a minimal but correct-enough PDF object reader.
//
// The previous implementation substring-scanned the raw bytes for "/Author"
// and friends, which produced three classes of wrong answers: it matched keys
// inside outlines and annotations (first hit wins), it could not follow
// indirect references (/Author 458 0 R), and it could not see anything inside
// a compressed object stream (PDF 1.5+). All three are handled here.

var pdfObjHeader = regexp.MustCompile(`(?s)(\d{1,10})\s+(\d{1,5})\s+obj\b`)

// pdfDoc is a lazily-resolved index of the objects in a PDF.
type pdfDoc struct {
	data []byte
	// objs maps object number to its raw body (everything between "obj" and
	// "endobj"). Later definitions win, which is what an incremental update
	// means.
	objs map[int][]byte
	// resolving guards against reference cycles.
	resolving map[int]bool
	// updates counts %%EOF markers; more than one means prior revisions of
	// the document are still present in the file.
	updates int
}

const (
	pdfMaxObjects      = 200000
	pdfMaxStreamOut    = 32 * 1024 * 1024
	pdfMaxObjStmParsed = 5000
)

// parsePDF builds an object index. It never returns nil; a PDF it cannot make
// sense of simply yields an empty index and callers fall back to heuristics.
func parsePDF(data []byte) *pdfDoc {
	updates := bytes.Count(data, []byte("%%EOF"))
	// A linearized ("fast web view") PDF writes a second xref section and a
	// second %%EOF as part of a single save, so counting markers alone reports
	// a revision that never happened. Measured on a real corpus this inflated
	// almost every document by one.
	head := data
	if len(head) > 4096 {
		head = head[:4096]
	}
	if bytes.Contains(head, []byte("/Linearized")) && updates > 1 {
		updates--
	}

	doc := &pdfDoc{
		data:      data,
		objs:      make(map[int][]byte),
		resolving: make(map[int]bool),
		updates:   updates,
	}

	// Index every "N G obj ... endobj" span. Scanning beats trusting the xref
	// table: real-world PDFs are routinely served with stale or broken xrefs,
	// and a scan degrades gracefully where an xref parse would abort.
	locs := pdfObjHeader.FindAllSubmatchIndex(data, pdfMaxObjects)
	for _, m := range locs {
		num, err := strconv.Atoi(string(data[m[2]:m[3]]))
		if err != nil {
			continue
		}
		start := m[1]
		end := bytes.Index(data[start:], []byte("endobj"))
		if end < 0 {
			// Truncated file: take the rest, capped, so a partial download
			// still yields whatever the object contains.
			end = len(data) - start
		}
		doc.objs[num] = data[start : start+end]
	}

	doc.expandObjectStreams()
	return doc
}

// expandObjectStreams inflates /ObjStm containers and adds the objects packed
// inside them to the index. Objects already present at top level win, since a
// later incremental update would have written them uncompressed.
func (d *pdfDoc) expandObjectStreams() {
	type pending struct {
		num  int
		body []byte
	}
	var streams []pending
	for num, body := range d.objs {
		if bytes.Contains(body, []byte("/ObjStm")) {
			streams = append(streams, pending{num, body})
		}
	}

	parsed := 0
	for _, s := range streams {
		if parsed >= pdfMaxObjStmParsed {
			break
		}
		dict := pdfDictOf(s.body)
		if dict == nil || !bytes.Contains(dict, []byte("/ObjStm")) {
			continue
		}
		payload := d.streamBytes(s.body, dict)
		if len(payload) == 0 {
			continue
		}
		n := d.intFromDict(dict, "N")
		first := d.intFromDict(dict, "First")
		if n <= 0 || first <= 0 || first > len(payload) {
			continue
		}
		// The header is N pairs of "objnum offset", then the objects
		// themselves starting at /First.
		header := payload[:first]
		fields := strings.Fields(string(header))
		for i := 0; i+1 < len(fields) && i/2 < n; i += 2 {
			objNum, err1 := strconv.Atoi(fields[i])
			off, err2 := strconv.Atoi(fields[i+1])
			if err1 != nil || err2 != nil {
				continue
			}
			start := first + off
			if start < 0 || start >= len(payload) {
				continue
			}
			end := len(payload)
			if i+3 < len(fields) && i/2+1 < n {
				if nextOff, err := strconv.Atoi(fields[i+3]); err == nil {
					if cand := first + nextOff; cand > start && cand <= len(payload) {
						end = cand
					}
				}
			}
			if _, exists := d.objs[objNum]; !exists {
				d.objs[objNum] = payload[start:end]
			}
		}
		parsed++
	}
}

// intFromDict reads a plain integer value for a key.
func (d *pdfDoc) intFromDict(dict []byte, key string) int {
	raw := pdfRawValue(dict, key)
	if raw == nil {
		return 0
	}
	if n, err := strconv.Atoi(strings.TrimSpace(string(raw))); err == nil {
		return n
	}
	// Could be an indirect reference.
	if num, ok := pdfRefNum(raw); ok {
		if body, ok := d.objs[num]; ok {
			if n, err := strconv.Atoi(strings.TrimSpace(string(pdfBodyAfterDict(body)))); err == nil {
				return n
			}
		}
	}
	return 0
}

// streamBytes returns the decoded contents of an object's stream.
func (d *pdfDoc) streamBytes(body, dict []byte) []byte {
	idx := bytes.Index(body, []byte("stream"))
	if idx < 0 {
		return nil
	}
	start := idx + len("stream")
	// A stream keyword is followed by CRLF or LF.
	if start < len(body) && body[start] == '\r' {
		start++
	}
	if start < len(body) && body[start] == '\n' {
		start++
	}
	end := bytes.Index(body[start:], []byte("endstream"))
	if end < 0 {
		end = len(body) - start
	}
	raw := body[start : start+end]

	// Length may be indirect; the endstream scan above already bounded it, so
	// Length is only used to trim trailing whitespace when it looks sane.
	if n := d.intFromDict(dict, "Length"); n > 0 && n <= len(raw) {
		raw = raw[:n]
	}

	filter := pdfRawValue(dict, "Filter")
	if filter == nil {
		return raw
	}
	if !bytes.Contains(filter, []byte("FlateDecode")) {
		// LZW/ASCII85/etc. are rare for object streams; skip rather than
		// return garbage.
		return nil
	}
	out := flateDecode(raw)
	if out == nil {
		return nil
	}
	if parms := pdfRawValue(dict, "DecodeParms"); parms != nil {
		if pred := d.intFromDict(parms, "Predictor"); pred >= 10 {
			cols := d.intFromDict(parms, "Columns")
			if cols <= 0 {
				cols = 1
			}
			colors := d.intFromDict(parms, "Colors")
			if colors <= 0 {
				colors = 1
			}
			bpc := d.intFromDict(parms, "BitsPerComponent")
			if bpc <= 0 {
				bpc = 8
			}
			out = pngPredictorDecode(out, colors*bpc/8, cols*colors*bpc/8)
		}
	}
	return out
}

// flateDecode inflates zlib or raw-deflate data, tolerating trailing garbage
// and a missing zlib header (both occur in the wild).
func flateDecode(raw []byte) []byte {
	raw = bytes.TrimLeft(raw, "\r\n")
	if len(raw) == 0 {
		return nil
	}
	var out []byte
	if zr, err := zlib.NewReader(bytes.NewReader(raw)); err == nil {
		out, _ = io.ReadAll(io.LimitReader(zr, pdfMaxStreamOut))
		zr.Close()
		if len(out) > 0 {
			return out
		}
	}
	fr := flate.NewReader(bytes.NewReader(raw))
	out, _ = io.ReadAll(io.LimitReader(fr, pdfMaxStreamOut))
	fr.Close()
	if len(out) > 0 {
		return out
	}
	return nil
}

// pngPredictorDecode reverses the PNG row predictors used by xref and object
// streams.
func pngPredictorDecode(data []byte, bpp, rowLen int) []byte {
	if rowLen <= 0 || bpp <= 0 {
		return data
	}
	var out []byte
	prev := make([]byte, rowLen)
	for pos := 0; pos+1 <= len(data); pos += rowLen + 1 {
		ft := data[pos]
		end := pos + 1 + rowLen
		if end > len(data) {
			end = len(data)
		}
		row := make([]byte, end-pos-1)
		copy(row, data[pos+1:end])
		for i := range row {
			var left, up, upLeft byte
			if i >= bpp {
				left = row[i-bpp]
				upLeft = prev[i-bpp]
			}
			if i < len(prev) {
				up = prev[i]
			}
			switch ft {
			case 1:
				row[i] += left
			case 2:
				row[i] += up
			case 3:
				row[i] += byte((int(left) + int(up)) / 2)
			case 4:
				row[i] += paeth(left, up, upLeft)
			}
		}
		out = append(out, row...)
		prev = row
		if len(row) < rowLen {
			break
		}
	}
	return out
}

func paeth(a, b, c byte) byte {
	p := int(a) + int(b) - int(c)
	pa, pb, pc := abs(p-int(a)), abs(p-int(b)), abs(p-int(c))
	if pa <= pb && pa <= pc {
		return a
	}
	if pb <= pc {
		return b
	}
	return c
}

func abs(v int) int {
	if v < 0 {
		return -v
	}
	return v
}

// --- dictionary and value helpers -------------------------------------------

// pdfDictOf returns the outermost << ... >> dictionary in an object body.
func pdfDictOf(body []byte) []byte {
	start := bytes.Index(body, []byte("<<"))
	if start < 0 {
		return nil
	}
	depth := 0
	for i := start; i+1 < len(body); i++ {
		if body[i] == '<' && body[i+1] == '<' {
			depth++
			i++
			continue
		}
		if body[i] == '>' && body[i+1] == '>' {
			depth--
			i++
			if depth == 0 {
				return body[start : i+1]
			}
			continue
		}
		// Skip literal strings so that a ">>" inside one does not close the
		// dictionary early.
		if body[i] == '(' {
			_, next := pdfReadLiteralString(body, i)
			i = next - 1
		}
	}
	return body[start:]
}

// pdfBodyAfterDict returns whatever follows the object's dictionary, used for
// objects whose whole value is a bare string or number.
func pdfBodyAfterDict(body []byte) []byte {
	if d := pdfDictOf(body); d != nil {
		if idx := bytes.Index(body, d); idx >= 0 {
			return body[idx+len(d):]
		}
	}
	return body
}

// pdfRawValue returns the raw bytes of the value for /key at the top level of
// dict, or nil. It understands nested dictionaries, arrays, strings and
// references, and does not match keys inside nested structures.
func pdfRawValue(dict []byte, key string) []byte {
	want := "/" + key
	i := 0
	depth := 0
	for i < len(dict) {
		switch {
		case dict[i] == '<' && i+1 < len(dict) && dict[i+1] == '<':
			depth++
			i += 2
			continue
		case dict[i] == '>' && i+1 < len(dict) && dict[i+1] == '>':
			depth--
			i += 2
			continue
		case dict[i] == '(':
			_, next := pdfReadLiteralString(dict, i)
			i = next
			continue
		case dict[i] == '[':
			i = pdfSkipArray(dict, i)
			continue
		case dict[i] == '%':
			for i < len(dict) && dict[i] != '\n' {
				i++
			}
			continue
		case dict[i] == '/':
			name, next := pdfReadName(dict, i)
			// Only accept a match at the dictionary's own level.
			if depth == 1 && name == want {
				return pdfReadValue(dict, next)
			}
			i = next
			continue
		default:
			i++
		}
	}
	return nil
}

func pdfSkipArray(b []byte, i int) int {
	depth := 0
	for i < len(b) {
		switch b[i] {
		case '[':
			depth++
		case ']':
			depth--
			if depth == 0 {
				return i + 1
			}
		case '(':
			_, next := pdfReadLiteralString(b, i)
			i = next
			continue
		}
		i++
	}
	return i
}

func pdfReadName(b []byte, i int) (string, int) {
	start := i
	i++ // leading '/'
	for i < len(b) && !pdfIsDelim(b[i]) && !pdfIsSpace(b[i]) {
		i++
	}
	return string(b[start:i]), i
}

func pdfIsSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\f' || c == 0
}

func pdfIsDelim(c byte) bool {
	switch c {
	case '(', ')', '<', '>', '[', ']', '{', '}', '/', '%':
		return true
	}
	return false
}

// pdfReadValue returns the raw bytes of the value token starting at or after i.
func pdfReadValue(b []byte, i int) []byte {
	for i < len(b) && pdfIsSpace(b[i]) {
		i++
	}
	if i >= len(b) {
		return nil
	}
	switch {
	case b[i] == '(':
		_, next := pdfReadLiteralString(b, i)
		return b[i:next]
	case b[i] == '<' && i+1 < len(b) && b[i+1] == '<':
		d := pdfDictOf(b[i:])
		return d
	case b[i] == '<':
		end := bytes.IndexByte(b[i:], '>')
		if end < 0 {
			return b[i:]
		}
		return b[i : i+end+1]
	case b[i] == '[':
		return b[i:pdfSkipArray(b, i)]
	case b[i] == '/':
		_, next := pdfReadName(b, i)
		return b[i:next]
	default:
		start := i
		for i < len(b) && !pdfIsDelim(b[i]) {
			i++
		}
		// Include a trailing "R" so indirect references survive as one token.
		return bytes.TrimSpace(b[start:i])
	}
}

// pdfFindValues returns the values for every occurrence of /key at any nesting
// depth within b.
func pdfFindValues(b []byte, key string, max int) [][]byte {
	want := []byte("/" + key)
	var out [][]byte
	for i := 0; i+len(want) <= len(b) && len(out) < max; {
		rel := bytes.Index(b[i:], want)
		if rel < 0 {
			break
		}
		pos := i + rel
		after := pos + len(want)
		// Guard against matching a longer name such as /URIAction.
		if after < len(b) && !pdfIsDelim(b[after]) && !pdfIsSpace(b[after]) {
			i = after
			continue
		}
		if v := pdfReadValue(b, after); v != nil {
			out = append(out, v)
		}
		i = after
	}
	return out
}

var pdfRefRe = regexp.MustCompile(`^\s*(\d{1,10})\s+(\d{1,5})\s+R\s*$`)

func pdfRefNum(raw []byte) (int, bool) {
	m := pdfRefRe.FindSubmatch(raw)
	if m == nil {
		return 0, false
	}
	n, err := strconv.Atoi(string(m[1]))
	if err != nil {
		return 0, false
	}
	return n, true
}

// --- string decoding ---------------------------------------------------------

// pdfReadLiteralString decodes a ( ... ) string starting at index i, applying
// the full escape grammar, and returns the decoded bytes plus the index just
// past the closing parenthesis.
//
// The old implementation copied the byte after a backslash verbatim, which
// turned the octal escapes that carry UTF-16 names (\376\377\000D...) into
// digit soup.
func pdfReadLiteralString(b []byte, i int) ([]byte, int) {
	if i >= len(b) || b[i] != '(' {
		return nil, i + 1
	}
	i++
	depth := 1
	var out []byte
	for i < len(b) {
		c := b[i]
		switch c {
		case '\\':
			i++
			if i >= len(b) {
				return out, i
			}
			e := b[i]
			switch e {
			case 'n':
				out = append(out, '\n')
			case 'r':
				out = append(out, '\r')
			case 't':
				out = append(out, '\t')
			case 'b':
				out = append(out, '\b')
			case 'f':
				out = append(out, '\f')
			case '(', ')', '\\':
				out = append(out, e)
			case '\r':
				// Line continuation: swallow the newline.
				if i+1 < len(b) && b[i+1] == '\n' {
					i++
				}
			case '\n':
				// Line continuation.
			default:
				if e >= '0' && e <= '7' {
					v := int(e - '0')
					for k := 0; k < 2 && i+1 < len(b) && b[i+1] >= '0' && b[i+1] <= '7'; k++ {
						i++
						v = v*8 + int(b[i]-'0')
					}
					out = append(out, byte(v&0xFF))
				} else {
					out = append(out, e)
				}
			}
			i++
		case '(':
			depth++
			out = append(out, c)
			i++
		case ')':
			depth--
			if depth == 0 {
				return out, i + 1
			}
			out = append(out, c)
			i++
		default:
			out = append(out, c)
			i++
		}
	}
	return out, i
}

// pdfDecodeString turns a raw PDF string token into UTF-8 text.
func pdfDecodeString(raw []byte) string {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 {
		return ""
	}
	if raw[0] == '(' {
		decoded, _ := pdfReadLiteralString(raw, 0)
		return decodePDFText(decoded)
	}
	if raw[0] == '<' && !(len(raw) > 1 && raw[1] == '<') {
		end := bytes.IndexByte(raw, '>')
		if end < 0 {
			end = len(raw)
		}
		return decodePDFHex(string(raw[1:end]))
	}
	if raw[0] == '/' {
		return pdfDecodeName(string(raw[1:]))
	}
	return strings.TrimSpace(string(raw))
}

// pdfDecodeName resolves #xx escapes in a name token.
func pdfDecodeName(s string) string {
	if !strings.Contains(s, "#") {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '#' && i+2 < len(s) {
			if v, err := strconv.ParseUint(s[i+1:i+3], 16, 8); err == nil {
				b.WriteByte(byte(v))
				i += 2
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// --- resolution --------------------------------------------------------------

// resolveString reads a value out of a dictionary, following one indirect
// reference if necessary, and decodes it to text.
func (d *pdfDoc) resolveString(dict []byte, key string) string {
	raw := pdfRawValue(dict, key)
	if raw == nil {
		return ""
	}
	if num, ok := pdfRefNum(raw); ok {
		body, exists := d.objs[num]
		if !exists || d.resolving[num] {
			return ""
		}
		d.resolving[num] = true
		defer delete(d.resolving, num)
		return pdfDecodeString(bytes.TrimSpace(pdfObjectValue(body)))
	}
	return pdfDecodeString(raw)
}

// pdfObjectValue strips a leading dictionary from an object body when the
// object is a bare string, otherwise returns the body as-is.
func pdfObjectValue(body []byte) []byte {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) > 0 && (trimmed[0] == '(' || trimmed[0] == '<') {
		if len(trimmed) > 1 && trimmed[0] == '<' && trimmed[1] == '<' {
			return trimmed
		}
		return trimmed
	}
	return trimmed
}

// infoDict locates the document information dictionary.
func (d *pdfDoc) infoDict() []byte {
	// Prefer the last trailer or xref stream that names /Info, since a later
	// incremental update supersedes earlier ones.
	if num, ok := d.infoRefFromTrailers(); ok {
		if body, exists := d.objs[num]; exists {
			if dict := pdfDictOf(body); dict != nil {
				return dict
			}
		}
	}
	// Fall back to whichever object looks most like an info dictionary.
	var best []byte
	bestScore := 0
	for _, body := range d.objs {
		dict := pdfDictOf(body)
		if dict == nil || bytes.Contains(dict, []byte("/Type")) {
			continue
		}
		score := 0
		for _, k := range []string{"/Producer", "/Creator", "/Author", "/CreationDate", "/ModDate", "/Title"} {
			if pdfRawValue(dict, strings.TrimPrefix(k, "/")) != nil {
				score++
			}
		}
		if score > bestScore {
			bestScore, best = score, dict
		}
	}
	if bestScore >= 2 {
		return best
	}
	return nil
}

var pdfInfoRefRe = regexp.MustCompile(`/Info\s+(\d{1,10})\s+\d{1,5}\s+R`)

func (d *pdfDoc) infoRefFromTrailers() (int, bool) {
	matches := pdfInfoRefRe.FindAllSubmatch(d.data, -1)
	if len(matches) == 0 {
		return 0, false
	}
	// Last one wins.
	n, err := strconv.Atoi(string(matches[len(matches)-1][1]))
	if err != nil {
		return 0, false
	}
	return n, true
}

// --- extraction --------------------------------------------------------------

var pdfInfoKeys = []string{"Author", "Creator", "Producer", "Title", "Subject", "CreationDate", "ModDate", "Keywords", "Company", "Manager", "SourceModified", "Category"}

// extractPDF pulls metadata out of a PDF using the object index, and falls
// back to the legacy substring scan for anything the index could not supply.
func extractPDF(data []byte, result *MetadataResult) {
	doc := parsePDF(data)

	found := 0
	if dict := doc.infoDict(); dict != nil {
		for _, key := range pdfInfoKeys {
			val := doc.resolveString(dict, key)
			if val = strings.TrimSpace(val); val != "" {
				result.Fields[key] = val
				found++
			}
		}
	}

	// Legacy heuristic as a safety net only — never overwriting a value the
	// structured parse produced.
	if found == 0 {
		content := string(data)
		for _, key := range []string{"Author", "Creator", "Producer", "Title", "Subject", "CreationDate", "ModDate", "Keywords"} {
			if _, exists := result.Fields[key]; exists {
				continue
			}
			if val := pdfExtractFieldLegacy(content, key); val != "" {
				result.Fields[key] = val
			}
		}
	}

	doc.extractExtras(result)

	// An incrementally-saved PDF still contains its earlier generations, and
	// that is where content removed by a later save survives.
	if doc.updates > 1 {
		extractPriorRevisions(data, result)
	}

	extractPDFText(doc, result)
}

// extractExtras pulls the high-value structures that live outside /Info:
// signature identities, link targets, embedded file names, and the presence of
// recoverable prior revisions.
func (d *pdfDoc) extractExtras(result *MetadataResult) {
	var links, embedded, signers []string
	seenLink := make(map[string]bool)
	seenFile := make(map[string]bool)
	seenSigner := make(map[string]bool)

	for _, body := range d.objs {
		dict := pdfDictOf(body)
		if dict == nil {
			continue
		}

		// Link annotations nest the target inside an action dictionary, so
		// this looks at any depth rather than only the object's own level.
		for _, raw := range pdfFindValues(body, "URI", 20) {
			if u := strings.TrimSpace(pdfDecodeString(raw)); u != "" && !seenLink[u] && len(links) < 200 {
				seenLink[u] = true
				links = append(links, u)
			}
		}

		if bytes.Contains(dict, []byte("/Filespec")) || pdfRawValue(dict, "EF") != nil {
			for _, k := range []string{"UF", "F"} {
				if name := strings.TrimSpace(d.resolveString(dict, k)); name != "" && !seenFile[name] && len(embedded) < 100 {
					seenFile[name] = true
					embedded = append(embedded, name)
					break
				}
			}
		}

		// Signature dictionaries carry a declared signer identity.
		if bytes.Contains(dict, []byte("/Type")) && bytes.Contains(dict, []byte("/Sig")) {
			for _, k := range []string{"Name", "ContactInfo", "Location", "Reason"} {
				val := strings.TrimSpace(d.resolveString(dict, k))
				if val == "" {
					continue
				}
				switch k {
				case "Name":
					if !seenSigner[val] {
						seenSigner[val] = true
						signers = append(signers, val)
					}
				case "ContactInfo":
					setIfFound(result, "SignerContact", val)
				case "Location":
					setIfFound(result, "SignerLocation", val)
				case "Reason":
					setIfFound(result, "SignatureReason", val)
				}
			}
		}
	}

	if len(links) > 0 {
		setIfFound(result, "PDFLinks", strings.Join(links, " | "))
	}
	if len(embedded) > 0 {
		setIfFound(result, "EmbeddedFiles", strings.Join(embedded, " | "))
	}
	if len(signers) > 0 {
		setIfFound(result, "SignerName", strings.Join(signers, "; "))
	}
	if d.updates > 1 {
		setIfFound(result, "IncrementalUpdates", fmt.Sprintf("%d", d.updates))
	}
}

// pdfExtractFieldLegacy is the original first-match scan, retained only as a
// fallback for files the object index cannot read at all.
func pdfExtractFieldLegacy(content, key string) string {
	search := "/" + key
	idx := strings.Index(content, search)
	if idx == -1 {
		return ""
	}
	rest := content[idx+len(search):]
	rest = strings.TrimLeft(rest, " \t\r\n")
	if len(rest) == 0 {
		return ""
	}
	if rest[0] == '(' {
		decoded, _ := pdfReadLiteralString([]byte(rest), 0)
		return decodeBytes(decoded)
	}
	if rest[0] == '<' && (len(rest) < 2 || rest[1] != '<') {
		end := strings.IndexByte(rest, '>')
		if end > 1 {
			return decodeHexString(rest[1:end])
		}
	}
	return ""
}

// --- text string decoding ----------------------------------------------------

// pdfDocEncoding maps the 0x80–0xA0 range of PDFDocEncoding, which is what a
// PDF text string uses when it carries no byte-order mark. Those bytes are C1
// control codes in Latin-1, so decoding them as Latin-1 leaks unprintable
// characters into names and into the output files.
var pdfDocEncoding = map[byte]rune{
	0x80: '\u2022', 0x81: '\u2020', 0x82: '\u2021', 0x83: '\u2026',
	0x84: '\u2014', 0x85: '\u2013', 0x86: '\u0192', 0x87: '\u2044',
	0x88: '\u2039', 0x89: '\u203A', 0x8A: '\u2212', 0x8B: '\u2030',
	0x8C: '\u201E', 0x8D: '\u201C', 0x8E: '\u201D', 0x8F: '\u2018',
	0x90: '\u2019', 0x91: '\u201A', 0x92: '\u2122', 0x93: '\uFB01',
	0x94: '\uFB02', 0x95: '\u0141', 0x96: '\u0152', 0x97: '\u0160',
	0x98: '\u0178', 0x99: '\u017D', 0x9A: '\u0131', 0x9B: '\u0142',
	0x9C: '\u0153', 0x9D: '\u0161', 0x9E: '\u017E', 0xA0: '\u20AC',
}

// decodePDFText decodes a PDF text string: UTF-16 when a BOM is present, and
// PDFDocEncoding otherwise.
//
// Producers do violate this — Mac applications have historically written
// MacRoman — so an accented character can still come out as the wrong letter.
// What it will not do is emit a control byte.
func decodePDFText(raw []byte) string {
	if len(raw) >= 2 && ((raw[0] == 0xFE && raw[1] == 0xFF) || (raw[0] == 0xFF && raw[1] == 0xFE)) {
		return decodeBytes(raw)
	}
	if utf8.Valid(raw) && !hasC1Control(raw) {
		return string(raw)
	}
	var b strings.Builder
	b.Grow(len(raw))
	for _, c := range raw {
		switch {
		case c == 0:
		case c < 0x80:
			b.WriteByte(c)
		default:
			if r, ok := pdfDocEncoding[c]; ok {
				b.WriteRune(r)
			} else {
				b.WriteRune(rune(c)) // Latin-1 range above 0xA0 agrees
			}
		}
	}
	return b.String()
}

// decodePDFHex decodes a <...> string using the same rules.
func decodePDFHex(hexStr string) string {
	if len(hexStr)%2 == 1 {
		hexStr += "0"
	}
	raw := make([]byte, 0, len(hexStr)/2)
	for i := 0; i+1 < len(hexStr); i += 2 {
		hi, ok1 := hexNibble(hexStr[i])
		lo, ok2 := hexNibble(hexStr[i+1])
		if !ok1 || !ok2 {
			continue
		}
		raw = append(raw, hi<<4|lo)
	}
	return decodePDFText(raw)
}

// hasC1Control reports whether a UTF-8 buffer decodes to any C1 control rune.
func hasC1Control(raw []byte) bool {
	for _, r := range string(raw) {
		if r >= 0x80 && r <= 0x9F {
			return true
		}
	}
	return false
}

// --- prior revisions ---------------------------------------------------------

// maxRevisionsExamined bounds how far back through a document's history to go.
const maxRevisionsExamined = 4

// revisionPrefixes returns the byte ranges that each constitute a complete
// earlier generation of the file, newest first, excluding the current one.
//
// A PDF saved incrementally is appended to rather than rewritten: each save
// ends with its own %%EOF, and everything before that marker is a valid,
// self-contained document. Truncating at an earlier %%EOF therefore reproduces
// the file as it was before the most recent edit — which is how a redaction
// applied by drawing a box and saving, rather than by removing the content,
// gets undone.
func revisionPrefixes(data []byte) [][]byte {
	marker := []byte("%%EOF")
	head := data
	if len(head) > 4096 {
		head = head[:4096]
	}
	linearized := bytes.Contains(head, []byte("/Linearized"))
	var ends []int
	for off := 0; ; {
		i := bytes.Index(data[off:], marker)
		if i < 0 {
			break
		}
		ends = append(ends, off+i+len(marker))
		off += i + len(marker)
		if len(ends) > 64 {
			break
		}
	}
	if len(ends) < 2 {
		return nil
	}

	// Drop the final marker: that is the current revision, already parsed.
	ends = ends[:len(ends)-1]
	// And drop the first, which belongs to the linearized header rather than
	// to an earlier save.
	if linearized && len(ends) > 0 {
		ends = ends[1:]
	}
	if len(ends) == 0 {
		return nil
	}

	var out [][]byte
	for i := len(ends) - 1; i >= 0 && len(out) < maxRevisionsExamined; i-- {
		out = append(out, data[:ends[i]])
	}
	return out
}

// extractPriorRevisions parses earlier generations of the document and reports
// any metadata value that the current revision no longer carries.
func extractPriorRevisions(data []byte, result *MetadataResult) {
	prefixes := revisionPrefixes(data)
	if len(prefixes) == 0 {
		return
	}

	var changed []string
	seen := make(map[string]bool)

	for gen, prefix := range prefixes {
		doc := parsePDF(prefix)
		dict := doc.infoDict()
		if dict == nil {
			continue
		}
		for _, key := range pdfInfoKeys {
			val := strings.TrimSpace(doc.resolveString(dict, key))
			if val == "" {
				continue
			}
			current := strings.TrimSpace(result.Fields[key])
			if strings.EqualFold(val, current) {
				continue
			}
			entry := fmt.Sprintf("rev-%d %s=%s", len(prefixes)-gen, key, val)
			if seen[entry] {
				continue
			}
			seen[entry] = true
			changed = append(changed, entry)

			// Surface a superseded person under the field the analyzer already
			// reads, so a name removed in a later save is still reported.
			switch key {
			case "Author", "Creator", "Company", "Manager":
				if current != "" || key == "Author" {
					appendField(result, "PriorRevisionAuthors", val)
				}
			}
		}
	}

	if len(changed) > 0 {
		if len(changed) > 40 {
			changed = changed[:40]
		}
		setIfFound(result, "PriorRevisionMetadata", strings.Join(changed, " | "))
	}
}

// --- text ---------------------------------------------------------------------

// maxTextExtracted bounds how much page text is mined from one document.
const maxTextExtracted = 512 * 1024

// pdfTextOps matches the operators that draw a string.
var pdfShowText = regexp.MustCompile(`\((?:[^()\\]|\\.)*\)\s*(?:Tj|TJ|'|")`)

// extractPDFText pulls readable page text out of the content streams.
//
// The structural metadata says who saved the file; the text says who signed
// it, which office it came from and which internal system generated it. The
// same detectors that run over metadata fields find far more when they can see
// the words as well.
//
// This is a deliberately shallow extractor: it reads literal strings from the
// text-showing operators and does not attempt font or CID decoding, so a
// document using a subset-encoded font yields little. That is an acceptable
// trade for not carrying a font machine.
func extractPDFText(d *pdfDoc, result *MetadataResult) {
	var b strings.Builder

	for _, body := range d.objs {
		if b.Len() >= maxTextExtracted {
			break
		}
		dict := pdfDictOf(body)
		if dict == nil {
			continue
		}
		// Only content streams; skip images, fonts and metadata streams.
		if sub := pdfRawValue(dict, "Subtype"); sub != nil {
			continue
		}
		if pdfRawValue(dict, "Length") == nil {
			continue
		}
		payload := d.streamBytes(body, dict)
		if len(payload) == 0 || len(payload) > 8*1024*1024 {
			continue
		}
		if !bytes.Contains(payload, []byte("Tj")) && !bytes.Contains(payload, []byte("TJ")) {
			continue
		}

		for _, m := range pdfShowText.FindAll(payload, 4000) {
			open := bytes.IndexByte(m, '(')
			if open < 0 {
				continue
			}
			decoded, _ := pdfReadLiteralString(m, open)
			if len(decoded) == 0 {
				continue
			}
			b.Write(decoded)
			b.WriteByte(' ')
			if b.Len() >= maxTextExtracted {
				break
			}
		}
	}

	text := strings.TrimSpace(b.String())
	if len(text) < 40 {
		return
	}
	setIfFound(result, "DocumentText", text)
}

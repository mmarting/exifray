package main

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"path"
	"strings"
	"time"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/rwcarlsen/goexif/exif"

	"github.com/mmarting/exifray/sources"
)

const maxFileSize = 50 * 1024 * 1024 // 50MB

// extractMetadata fetches a URL with retry logic for transient errors.
func extractMetadata(ctx context.Context, f *Fetcher, url string) MetadataResult {
	if cached, ok := f.cache.Get(url); ok {
		return cached
	}

	var result MetadataResult
	for attempt := 0; attempt <= f.cfg.MaxRetries; attempt++ {
		result = extractMetadataOnce(ctx, f, url)
		if result.Error == "" || !isRetryableError(result.Error) {
			f.cache.Put(result)
			return result
		}
		if attempt < f.cfg.MaxRetries {
			wait := f.cfg.RetryDelay * time.Duration(attempt+1)
			if result.retryAfter > wait {
				wait = result.retryAfter
			}
			select {
			case <-time.After(wait):
			case <-ctx.Done():
				return result
			}
		}
	}
	f.cache.Put(result)
	return result
}

// isRetryableError returns true for transient errors worth retrying:
// timeouts, client cancellations, and HTTP 429/502/503/504 responses.
func isRetryableError(errStr string) bool {
	return strings.Contains(errStr, "deadline exceeded") ||
		strings.Contains(errStr, "timeout") ||
		strings.Contains(errStr, "i/o timeout") ||
		strings.Contains(errStr, "request canceled") ||
		strings.Contains(errStr, "connection reset") ||
		strings.Contains(errStr, "HTTP 429") ||
		strings.Contains(errStr, "HTTP 503") ||
		strings.Contains(errStr, "HTTP 504")
}

// isProviderThrottle reports that the provider is rate-limiting us.
//
// Retrying after two seconds does not lift an hourly quota, and the three
// attempts only spend the budget faster. The useful response is to say which
// source was throttled and, where one exists, that a free key raises the
// limit.
func isProviderThrottle(errStr string) bool {
	return strings.Contains(errStr, "HTTP 429") ||
		strings.Contains(errStr, "rate limited")
}

// isDownstreamOutage reports a server-side failure that retrying will not fix
// within a scan.
//
// 502 and 522 were being retried three times with backoff. crt.sh has answered
// 502 to every request, including its own front page, for as long as this
// has been tested, so each scan spent six seconds and printed an alarming red
// error to learn something that was already known. A gateway error means the
// service is down, not that we asked too fast.
func isDownstreamOutage(errStr string) bool {
	return strings.Contains(errStr, "HTTP 502") ||
		strings.Contains(errStr, "HTTP 521") ||
		strings.Contains(errStr, "HTTP 522") ||
		strings.Contains(errStr, "HTTP 523") ||
		strings.Contains(errStr, "HTTP 524")
}

// rangeStrategy says where in a file its metadata lives, which decides how
// little of it has to be transferred.
type rangeStrategy int

const (
	rangeNone rangeStrategy = iota
	rangeHead               // EXIF, PNG text chunks, ID3v2, MP4 header atoms
	rangeTail               // PDF trailer and, usually, the /Info object
	rangeZip                // OOXML and ODF: central directory lives at the end
)

const (
	headProbeBytes = 192 * 1024
	tailProbeBytes = 256 * 1024
	zipTailBytes   = 320 * 1024
)

func strategyFor(ext string) rangeStrategy {
	switch ext {
	case ".jpg", ".jpeg", ".tiff", ".tif", ".png", ".gif", ".webp", ".bmp", ".mp3", ".mp4", ".mov", ".m4v", ".heic", ".heif":
		return rangeHead
	case ".pdf":
		return rangeTail
	case ".docx", ".xlsx", ".pptx", ".docm", ".xlsm", ".pptm", ".odt", ".ods", ".odp", ".epub":
		return rangeZip
	}
	return rangeNone
}

// extractMetadataOnce fetches a URL and extracts metadata based on file type.
func extractMetadataOnce(ctx context.Context, f *Fetcher, rawURL string) MetadataResult {
	result := MetadataResult{
		URL:    rawURL,
		Fields: make(map[string]string),
	}

	ext := strings.ToLower(path.Ext(urlPath(rawURL)))

	// What is hidden can be anywhere in a document, so those are read whole.
	if f.cfg.RangeFetch && !f.cfg.ArchiveOnly && !(f.cfg.Hidden && hiddenFormats[ext]) {
		if done := rangedExtract(ctx, f, rawURL, ext, &result); done {
			return result
		}
	}

	res, err := f.fetchWithFallback(ctx, rawURL, 0, 0)
	if err != nil && (res == nil || len(res.data) == 0) {
		result.Error = err.Error()
		if res != nil {
			result.retryAfter = res.retryAfter
		}
		return result
	}
	if res.status != http.StatusOK && res.status != http.StatusPartialContent {
		result.Error = fmt.Sprintf("HTTP %d", res.status)
		return result
	}
	if len(res.data) == 0 {
		result.Error = "empty response"
		return result
	}

	// A link that only looked like a document can be a video or a login page.
	if sources.IsDownload(rawURL) && !wanted(sniffFormat(res.data), f.cfg.Extensions) {
		result.Error = "not one of the file types asked for"
		return result
	}

	extractHTTPHeaders(res.header, &result)
	result.Archived = res.archived
	dispatchExtractor(ext, res.data, &result)
	if f.cfg.Hidden {
		extractHidden(res.data, &result)
	}
	finishResult(&result)
	return result
}

// wanted reports whether a detected format is among the extensions to look at.
// The old Office formats share one signature, and so do the new ones.
func wanted(ext string, exts []string) bool {
	same := map[string]string{".doc": ".doc", ".xls": ".doc", ".ppt": ".doc", ".docx": ".docx", ".xlsx": ".docx", ".pptx": ".docx",
		".docm": ".docx", ".xlsm": ".docx", ".pptm": ".docx", ".odt": ".docx", ".ods": ".docx", ".odp": ".docx", ".jpeg": ".jpg", ".tif": ".tiff"}
	family := func(e string) string {
		e = "." + strings.TrimPrefix(strings.ToLower(e), ".")
		if s, ok := same[e]; ok {
			return s
		}
		return e
	}
	if ext == "" {
		return false
	}
	for _, e := range exts {
		if family(e) == family(ext) {
			return true
		}
	}
	return false
}

// rangedExtract tries to satisfy a file from a byte range instead of a whole
// download, and reports whether it succeeded. Metadata is a few kilobytes; the
// whole-file download is what caps a realistic scan at a few thousand files.
//
// Each strategy costs one request in the common case. A server that ignores
// the Range header answers 200 with the whole object, which is simply parsed
// as normal, so nothing is lost against a range-unaware origin.
func rangedExtract(ctx context.Context, f *Fetcher, rawURL, ext string, result *MetadataResult) bool {
	switch strategyFor(ext) {
	case rangeHead:
		// EXIF, PNG text chunks, ID3v2 and MP4 header atoms are all near the
		// front of the file.
		res, err := f.get(ctx, rawURL, 0, headProbeBytes)
		if err != nil || len(res.data) == 0 {
			return false
		}
		extractHTTPHeaders(res.header, result)
		dispatchExtractor(ext, res.data, result)
		finishResult(result)
		if !res.partial {
			// The whole file arrived, so this is the complete answer either way.
			return true
		}
		// Nothing in the head: fall back to the whole file rather than
		// reporting a false negative.
		return len(result.Fields) > countHTTPFields(result)

	case rangeTail:
		// A PDF's trailer, and usually its /Info object, sit at the end. A
		// suffix range reads them without first learning the file's size.
		res, err := f.get(ctx, rawURL, -tailProbeBytes, 0)
		if err != nil || len(res.data) == 0 {
			return false
		}
		extractHTTPHeaders(res.header, result)
		dispatchExtractor(ext, res.data, result)
		finishResult(result)
		if !res.partial {
			return true
		}
		return len(result.Fields) > countHTTPFields(result)

	case rangeZip:
		return zipRangedExtract(ctx, f, rawURL, ext, result)
	}
	return false
}

// zipRangedExtract reads only the container entries that hold metadata, by
// presenting the remote file to archive/zip through byte-range requests. A
// 40MB deck becomes a handful of small reads.
func zipRangedExtract(ctx context.Context, f *Fetcher, rawURL, ext string, result *MetadataResult) bool {
	// One suffix read gets the end-of-central-directory record and, from
	// Content-Range, the total size the zip reader needs.
	res, err := f.get(ctx, rawURL, -zipTailBytes, 0)
	if err != nil || len(res.data) == 0 {
		return false
	}
	extractHTTPHeaders(res.header, result)

	if !res.partial {
		// Whole file in hand already.
		dispatchExtractor(ext, res.data, result)
		finishResult(result)
		return true
	}
	if res.totalSize <= int64(len(res.data)) {
		return false
	}

	ra := &httpReaderAt{ctx: ctx, f: f, url: rawURL, size: res.totalSize, blocks: map[int64][]byte{}}
	ra.seedTail(res.data)

	zr, err := zip.NewReader(ra, res.totalSize)
	if err != nil {
		return false
	}
	switch ext {
	case ".odt", ".ods", ".odp":
		extractODFZip(zr, result)
	default:
		extractOOXMLZip(zr, result)
	}
	finishResult(result)
	return len(result.Fields) > countHTTPFields(result)
}

func countHTTPFields(result *MetadataResult) int {
	n := 0
	for k := range result.Fields {
		if strings.HasPrefix(k, "HTTP") {
			n++
		}
	}
	return n
}

// dispatchExtractor routes a buffer to the parser for its file type.
//
// The extension is a hint, not an answer: it is absent on a resizing endpoint
// and wrong whenever a server hands back an error page under a .pdf name. When
// it does not name a format we handle, the leading bytes decide.
func dispatchExtractor(ext string, data []byte, result *MetadataResult) {
	if sniffed := sniffFormat(data); sniffed != "" && sniffed != ext {
		if !knownExtension(ext) {
			ext = sniffed
		} else if mismatchedFormat(ext, sniffed) {
			setIfFound(result, "FormatMismatch", "named "+ext+" but content is "+sniffed)
			ext = sniffed
		}
	}

	switch ext {
	case ".jpg", ".jpeg", ".tiff", ".tif":
		extractEXIF(data, result)
	case ".png":
		extractPNG(data, result)
		extractPNGExif(data, result)
	case ".gif":
		extractGIF(data, result)
	case ".webp":
		extractWebP(data, result)
	case ".pdf":
		extractPDF(data, result)
	case ".docx", ".xlsx", ".pptx", ".docm", ".xlsm", ".pptm", ".dotx", ".xltx", ".potx":
		extractOOXML(data, result)
	case ".odt", ".ods", ".odp", ".odg", ".odf":
		extractODF(data, result)
	case ".svg":
		extractSVG(data, result)
	case ".mp3":
		extractMP3(data, result)
	case ".doc", ".xls", ".ppt", ".msg":
		extractOLE(data, result)
	case ".mp4", ".mov", ".m4v", ".m4a", ".heic", ".heif", ".3gp":
		extractMP4(data, result)
	case ".exe", ".dll", ".sys", ".ocx":
		extractPE(data, result)
	case ".rtf":
		extractRTF(data, result)
	case ".eml":
		extractEML(data, result)
	default:
		extractEXIF(data, result)
	}

	// Try XMP on any file type, XMP can be embedded in many formats
	extractXMP(data, result)

	// IPTC and the manufacturer block sit outside the tags the EXIF decoder
	// returns, and a scrubber that strips GPS usually leaves both.
	extractIPTC(data, result)
	extractMakerNotes(data, result)

	// Identifiers that persist across saves, and signed content credentials.
	extractProvenance(data, result)
	extractC2PA(data, result)

	// A supplied image's photographer is not a member of staff.
	detectStockImage(result)
}

// extractHidden looks for content that the page does not show.
func extractHidden(data []byte, result *MetadataResult) {
	switch {
	case bytes.HasPrefix(data, []byte("PK\x03\x04")):
		extractHiddenOOXML(data, result)
		if len(result.Hidden) == 0 {
			extractHiddenODF(data, result)
		}
	case bytes.HasPrefix(data, []byte{0xD0, 0xCF, 0x11, 0xE0}):
		extractHiddenOLE(data, result)
	case bytes.Contains(data[:min(len(data), 1024)], []byte("%PDF-")):
		extractHiddenPDF(data, result)
	}
}

// hiddenFormats are the documents that can hide something.
var hiddenFormats = map[string]bool{
	".pdf": true, ".docx": true, ".xlsx": true, ".pptx": true, ".docm": true, ".xlsm": true, ".pptm": true,
	".dotx": true, ".xltx": true, ".potx": true, ".xls": true, ".ods": true, ".odt": true,
}

// knownExtension reports whether the name already identifies a format with a
// parser behind it.
func knownExtension(ext string) bool {
	switch ext {
	case ".jpg", ".jpeg", ".tiff", ".tif", ".png", ".gif", ".webp", ".bmp",
		".pdf", ".docx", ".xlsx", ".pptx", ".docm", ".xlsm", ".pptm",
		".odt", ".ods", ".odp", ".svg", ".mp3", ".doc", ".xls", ".ppt",
		".msg", ".mp4", ".mov", ".m4v", ".heic", ".exe", ".dll", ".rtf", ".eml":
		return true
	}
	return false
}

// mismatchedFormat reports a name and a content type that disagree in a way
// worth recording: a .pdf that is really HTML is an error page, and a .jpg
// that is really a PDF is worth a second look.
func mismatchedFormat(named, sniffed string) bool {
	equivalent := map[string]string{".jpeg": ".jpg", ".tif": ".tiff", ".docm": ".docx", ".xlsm": ".xlsx"}
	if e, ok := equivalent[named]; ok {
		named = e
	}
	if e, ok := equivalent[sniffed]; ok {
		sniffed = e
	}
	return named != sniffed
}

// finishResult normalises the collected fields.
func finishResult(result *MetadataResult) {
	cleanFields(result)
}

// extractHTTPHeaders captures metadata-relevant HTTP response headers.
func extractHTTPHeaders(headers http.Header, result *MetadataResult) {
	interesting := []struct {
		header string
		field  string
	}{
		{"Server", "HTTPServer"},
		{"X-Powered-By", "HTTPPoweredBy"},
		{"X-Generator", "HTTPGenerator"},
		{"X-AspNet-Version", "HTTPAspNetVersion"},
	}

	// Generic server values that aren't useful for metadata discovery
	boringServers := map[string]bool{
		"cloudflare": true, "nginx": true, "apache": true,
		"akamaighost": true, "akamainetstorage": true,
		"cloudfront": true, "gws": true, "gse": true,
		"microsoft-iis": true, "gunicorn": true, "openresty": true,
		"amazons3": true, "awselb": true, "elb": true,
		"varnish": true, "squid": true, "envoy": true,
		"lighttpd": true, "caddy": true, "tengine": true,
		"litespeed": true, "cowboy": true, "fastly": true,
	}

	for _, h := range interesting {
		val := headers.Get(h.header)
		if val == "" {
			continue
		}
		// Skip boring/generic server names for the Server header
		if h.header == "Server" && boringServers[strings.ToLower(strings.TrimSpace(val))] {
			continue
		}
		result.Fields[h.field] = val
	}
}

func urlPath(rawURL string) string {
	// Extract path from URL, handling query params
	idx := strings.Index(rawURL, "?")
	if idx != -1 {
		rawURL = rawURL[:idx]
	}
	idx = strings.LastIndex(rawURL, "/")
	if idx != -1 {
		return rawURL[idx:]
	}
	return rawURL
}

// extractEXIF extracts EXIF metadata from JPEG/TIFF data.
func extractEXIF(data []byte, result *MetadataResult) {
	x, err := exif.Decode(bytes.NewReader(data))
	if err != nil {
		return
	}

	tags := []string{
		"Make", "Model", "Software", "Artist", "Copyright",
		"ImageDescription", "DateTime", "DateTimeOriginal",
		"GPSLatitude", "GPSLongitude", "GPSLatitudeRef", "GPSLongitudeRef",
		"XPAuthor", "XPComment", "XPKeywords",
		"HostComputer", "CameraSerialNumber",
		"BodySerialNumber", "LensSerialNumber", "InternalSerialNumber",
		"ImageUniqueID",
	}

	for _, tag := range tags {
		t, err := x.Get(exif.FieldName(tag))
		if err != nil {
			continue
		}
		val := strings.TrimSpace(t.String())
		val = strings.Trim(val, "\"")
		if val != "" && val != "0" {
			result.Fields[tag] = val
		}
	}

	// Extract GPS coordinates as decimal degrees
	lat, lon, err := x.LatLong()
	if err == nil {
		result.Fields["GPSLatitude"] = fmt.Sprintf("%.6f", lat)
		result.Fields["GPSLongitude"] = fmt.Sprintf("%.6f", lon)
	}

	// The embedded thumbnail is not always regenerated when the main image is
	// edited, so it can still show what a later crop removed.
	if thumb, terr := x.JpegThumbnail(); terr == nil && len(thumb) > 0 {
		imgW, imgH := exifDimensions(x, data)
		recordThumbnail(thumb, imgW, imgH, result)
	}
}

// exifDimensions reports the full image's pixel dimensions, preferring the
// EXIF tags and falling back to the JPEG frame header.
func exifDimensions(x *exif.Exif, data []byte) (int, int) {
	read := func(name string) int {
		t, err := x.Get(exif.FieldName(name))
		if err != nil {
			return 0
		}
		v, err := t.Int(0)
		if err != nil {
			return 0
		}
		return v
	}
	w := read("PixelXDimension")
	h := read("PixelYDimension")
	if w == 0 || h == 0 {
		w, h = read("ImageWidth"), read("ImageLength")
	}
	if w == 0 || h == 0 {
		if jw, jh, ok := jpegSize(data); ok {
			w, h = jw, jh
		}
	}
	return w, h
}

// extractPNG extracts text chunks from PNG files.
func extractPNG(data []byte, result *MetadataResult) {
	if len(data) < 8 {
		return
	}
	// PNG signature: 137 80 78 71 13 10 26 10
	if !bytes.Equal(data[:8], []byte{137, 80, 78, 71, 13, 10, 26, 10}) {
		return
	}

	offset := 8
	for offset+12 <= len(data) {
		length := int(binary.BigEndian.Uint32(data[offset : offset+4]))
		chunkType := string(data[offset+4 : offset+8])

		if length < 0 || offset+12+length > len(data) {
			break
		}

		chunkData := data[offset+8 : offset+8+length]

		switch chunkType {
		case "tEXt":
			parts := bytes.SplitN(chunkData, []byte{0}, 2)
			if len(parts) == 2 {
				key := string(parts[0])
				val := string(parts[1])
				if key != "" && val != "" {
					result.Fields[key] = val
				}
			}
		case "iTXt":
			// iTXt: keyword\0 compression_flag compression_method language\0 translated_keyword\0 text
			nullIdx := bytes.IndexByte(chunkData, 0)
			if nullIdx > 0 && nullIdx+3 < len(chunkData) {
				key := string(chunkData[:nullIdx])
				compressed := chunkData[nullIdx+1] == 1
				rest := chunkData[nullIdx+3:] // skip null, compression flag, method
				// Find language tag end
				langEnd := bytes.IndexByte(rest, 0)
				if langEnd >= 0 && langEnd+1 < len(rest) {
					rest = rest[langEnd+1:]
					// Find translated keyword end
					tkEnd := bytes.IndexByte(rest, 0)
					if tkEnd >= 0 && tkEnd+1 < len(rest) {
						payload := rest[tkEnd+1:]
						// The compression flag was previously ignored, which
						// silently skipped the large XMP packets that are the
						// main reason to read iTXt at all.
						if compressed {
							payload = flateDecode(payload)
						}
						val := string(payload)
						if key != "" && val != "" {
							result.Fields[key] = val
							extractXMP(payload, result)
						}
					}
				}
			}
		case "zTXt":
			// zTXt: keyword\0 compression_method compressed_text.
			// Documented as supported but never actually implemented.
			nullIdx := bytes.IndexByte(chunkData, 0)
			if nullIdx > 0 && nullIdx+2 <= len(chunkData) {
				key := string(chunkData[:nullIdx])
				payload := flateDecode(chunkData[nullIdx+2:])
				if key != "" && len(payload) > 0 {
					result.Fields[key] = string(payload)
					extractXMP(payload, result)
				}
			}
		case "IEND":
			return
		}

		offset += 12 + length // 4 length + 4 type + data + 4 CRC
	}
}

func decodeHexString(hexStr string) string {
	hexStr = strings.ReplaceAll(hexStr, " ", "")
	hexStr = strings.ReplaceAll(hexStr, "\n", "")
	hexStr = strings.ReplaceAll(hexStr, "\r", "")

	// An odd-length hex string is padded with a trailing zero per the spec.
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

	return decodeBytes(raw)
}

// decodeBytes handles UTF-16BE (BOM: FE FF), UTF-16LE (BOM: FF FE), or raw bytes.
func decodeBytes(raw []byte) string {
	if len(raw) >= 2 && raw[0] == 0xFE && raw[1] == 0xFF {
		// UTF-16BE
		return decodeUTF16BE(raw[2:])
	}
	if len(raw) >= 2 && raw[0] == 0xFF && raw[1] == 0xFE {
		// UTF-16LE
		return decodeUTF16LE(raw[2:])
	}
	// Strip null bytes, then decide between UTF-8 and single-byte encoding.
	var clean []byte
	for _, b := range raw {
		if b != 0 {
			clean = append(clean, b)
		}
	}
	if utf8.Valid(clean) {
		return string(clean)
	}
	// Not valid UTF-8, so it is a single-byte encoding, PDFDocEncoding and
	// Latin-1 agree on the printable range that matters here (© ± é and so
	// on). Widening each byte to the matching rune keeps those characters
	// instead of letting cleanString drop them as invalid UTF-8.
	var b strings.Builder
	b.Grow(len(clean) * 2)
	for _, c := range clean {
		b.WriteRune(rune(c))
	}
	return b.String()
}

// hexNibble converts a single hex digit.
func hexNibble(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

func decodeUTF16BE(data []byte) string {
	var codepoints []uint16
	for i := 0; i+1 < len(data); i += 2 {
		cp := uint16(data[i])<<8 | uint16(data[i+1])
		if cp == 0 {
			break
		}
		codepoints = append(codepoints, cp)
	}
	return string(utf16.Decode(codepoints))
}

func decodeUTF16LE(data []byte) string {
	var codepoints []uint16
	for i := 0; i+1 < len(data); i += 2 {
		cp := uint16(data[i]) | uint16(data[i+1])<<8
		if cp == 0 {
			break
		}
		codepoints = append(codepoints, cp)
	}
	return string(utf16.Decode(codepoints))
}

// extractOOXML extracts metadata from Office Open XML files (.docx, .xlsx, .pptx).
func extractOOXML(data []byte, result *MetadataResult) {
	r, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return
	}
	extractOOXMLZip(r, result)
}

// extractOOXMLZip reads the parts of an OOXML package that carry metadata.
//
// core.xml and app.xml are only the beginning. The rest of the package is
// where the material an operator actually wants lives: the review chain in
// comments and tracked changes, links to internal file servers, the template
// the document was built from, and the printer it was last set up for.
func extractOOXMLZip(r *zip.Reader, result *MetadataResult) {
	for _, f := range r.File {
		name := f.Name
		switch {
		case name == "docProps/core.xml":
			extractOOXMLCore(f, result)
		case name == "docProps/app.xml":
			extractOOXMLApp(f, result)
		case name == "docProps/custom.xml":
			extractOOXMLCustom(f, result)
		case name == "word/comments.xml", name == "ppt/comments.xml",
			strings.HasPrefix(name, "xl/comments"), strings.HasPrefix(name, "ppt/comments/"):
			extractOOXMLComments(f, result)
		case name == "word/document.xml":
			extractOOXMLRevisions(f, result)
		case name == "word/settings.xml":
			extractOOXMLSettings(f, result)
			extractRSIDs(f, result)
		case strings.HasPrefix(name, "xl/externalLinks/") && strings.HasSuffix(name, ".xml"):
			extractOOXMLExternalLinks(f, result)
		case name == "xl/connections.xml":
			extractConnections(f, result)
		case strings.HasPrefix(name, "ppt/notesSlides/") && strings.HasSuffix(name, ".xml"):
			extractSpeakerNotes(f, result)
		case strings.HasSuffix(name, ".rels"):
			extractOOXMLRels(f, result)
		case strings.HasPrefix(name, "xl/printerSettings/"), strings.HasPrefix(name, "word/printerSettings/"):
			extractPrinterSettings(f, result)
		case strings.HasSuffix(name, "vbaProject.bin"):
			setIfFound(result, "HasMacros", "yes")
		}
	}
}

func extractOOXMLCore(f *zip.File, result *MetadataResult) {
	rc, err := f.Open()
	if err != nil {
		return
	}
	defer rc.Close()

	data, err := io.ReadAll(io.LimitReader(rc, 1*1024*1024))
	if err != nil {
		return
	}

	var core struct {
		Creator     string `xml:"creator"`
		LastModBy   string `xml:"lastModifiedBy"`
		Created     string `xml:"created"`
		Modified    string `xml:"modified"`
		Title       string `xml:"title"`
		Subject     string `xml:"subject"`
		Description string `xml:"description"`
		Keywords    string `xml:"keywords"`
		Revision    string `xml:"revision"`
	}

	if err := xml.Unmarshal(data, &core); err != nil {
		// Try a more lenient approach, look for tags manually
		content := string(data)
		setIfFound(result, "Creator", xmlExtract(content, "dc:creator"))
		setIfFound(result, "LastModifiedBy", xmlExtract(content, "cp:lastModifiedBy"))
		setIfFound(result, "Created", xmlExtract(content, "dcterms:created"))
		setIfFound(result, "Modified", xmlExtract(content, "dcterms:modified"))
		setIfFound(result, "Title", xmlExtract(content, "dc:title"))
		setIfFound(result, "Subject", xmlExtract(content, "dc:subject"))
		setIfFound(result, "Description", xmlExtract(content, "dc:description"))
		setIfFound(result, "Keywords", xmlExtract(content, "cp:keywords"))
		setIfFound(result, "Revision", xmlExtract(content, "cp:revision"))
		return
	}

	setIfFound(result, "Creator", core.Creator)
	setIfFound(result, "LastModifiedBy", core.LastModBy)
	setIfFound(result, "Created", core.Created)
	setIfFound(result, "Modified", core.Modified)
	setIfFound(result, "Title", core.Title)
	setIfFound(result, "Subject", core.Subject)
	setIfFound(result, "Description", core.Description)
	setIfFound(result, "Keywords", core.Keywords)
	setIfFound(result, "Revision", core.Revision)
}

func extractOOXMLApp(f *zip.File, result *MetadataResult) {
	rc, err := f.Open()
	if err != nil {
		return
	}
	defer rc.Close()

	data, err := io.ReadAll(io.LimitReader(rc, 1*1024*1024))
	if err != nil {
		return
	}

	content := string(data)
	setIfFound(result, "Application", xmlExtract(content, "Application"))
	setIfFound(result, "AppVersion", xmlExtract(content, "AppVersion"))
	setIfFound(result, "Company", xmlExtract(content, "Company"))
	setIfFound(result, "Manager", xmlExtract(content, "Manager"))
	setIfFound(result, "Template", xmlExtract(content, "Template"))
}

// extractODF extracts metadata from OpenDocument Format files (.odt, .ods, .odp).
func extractODF(data []byte, result *MetadataResult) {
	r, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return
	}
	extractODFZip(r, result)
}

func extractODFZip(r *zip.Reader, result *MetadataResult) {
	for _, f := range r.File {
		if f.Name != "meta.xml" {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return
		}
		metaData, err := io.ReadAll(io.LimitReader(rc, 4*1024*1024))
		rc.Close()
		if err != nil {
			return
		}

		content := string(metaData)
		setIfFound(result, "Creator", xmlExtract(content, "meta:initial-creator"))
		setIfFound(result, "LastModifiedBy", xmlExtract(content, "dc:creator"))
		setIfFound(result, "Title", xmlExtract(content, "dc:title"))
		setIfFound(result, "Subject", xmlExtract(content, "dc:subject"))
		setIfFound(result, "Description", xmlExtract(content, "dc:description"))
		setIfFound(result, "Generator", xmlExtract(content, "meta:generator"))
		setIfFound(result, "CreationDate", xmlExtract(content, "meta:creation-date"))
		setIfFound(result, "Date", xmlExtract(content, "dc:date"))
		setIfFound(result, "Language", xmlExtract(content, "dc:language"))
		setIfFound(result, "EditingCycles", xmlExtract(content, "meta:editing-cycles"))
		return
	}
}

// extractSVG extracts metadata from SVG files.
func extractSVG(data []byte, result *MetadataResult) {
	content := string(data)
	setIfFound(result, "Title", xmlExtract(content, "title"))
	setIfFound(result, "Description", xmlExtract(content, "desc"))
	setIfFound(result, "Creator", xmlExtract(content, "dc:creator"))
	setIfFound(result, "Publisher", xmlExtract(content, "dc:publisher"))
	setIfFound(result, "Rights", xmlExtract(content, "dc:rights"))
	setIfFound(result, "Date", xmlExtract(content, "dc:date"))

	// Look for Inkscape/Illustrator metadata
	setIfFound(result, "Generator", xmlExtract(content, "rdf:about"))

	// Check for XML comments that might contain tool info
	if idx := strings.Index(content, "<!-- Created with "); idx != -1 {
		end := strings.Index(content[idx:], "-->")
		if end > 0 {
			val := content[idx+18 : idx+end]
			val = strings.TrimSpace(val)
			if val != "" {
				result.Fields["Generator"] = val
			}
		}
	}
	if idx := strings.Index(content, "<!-- Generator: "); idx != -1 {
		end := strings.Index(content[idx:], "-->")
		if end > 0 {
			val := content[idx+16 : idx+end]
			val = strings.TrimSpace(val)
			if val != "" {
				result.Fields["Generator"] = val
			}
		}
	}
}

// extractMP3 extracts ID3 tag metadata from MP3 files.
func extractMP3(data []byte, result *MetadataResult) {
	if len(data) < 10 {
		return
	}

	// Check for ID3v2 header
	if string(data[:3]) == "ID3" {
		extractID3v2(data, result)
		return
	}

	// Check for ID3v1 at the end (last 128 bytes)
	if len(data) >= 128 {
		tail := data[len(data)-128:]
		if string(tail[:3]) == "TAG" {
			setIfFound(result, "Title", strings.TrimRight(string(tail[3:33]), "\x00 "))
			setIfFound(result, "Artist", strings.TrimRight(string(tail[33:63]), "\x00 "))
			setIfFound(result, "Album", strings.TrimRight(string(tail[63:93]), "\x00 "))
			setIfFound(result, "Year", strings.TrimRight(string(tail[93:97]), "\x00 "))
			setIfFound(result, "Comment", strings.TrimRight(string(tail[97:127]), "\x00 "))
		}
	}
}

func extractID3v2(data []byte, result *MetadataResult) {
	if len(data) < 10 {
		return
	}

	// Parse header
	// version := data[3]
	// revision := data[4]
	// flags := data[5]

	// Calculate tag size (syncsafe integer)
	size := int(data[6])<<21 | int(data[7])<<14 | int(data[8])<<7 | int(data[9])
	if size <= 0 || size+10 > len(data) {
		return
	}

	offset := 10
	end := offset + size

	// Frame map for common ID3v2.3/2.4 frames
	frameNames := map[string]string{
		"TIT2": "Title",
		"TPE1": "Artist",
		"TALB": "Album",
		"TDRC": "Year",
		"TYER": "Year",
		"COMM": "Comment",
		"TCON": "Genre",
		"TENC": "EncodedBy",
		"TSSE": "EncoderSettings",
		"TXXX": "UserDefined",
		"TCOP": "Copyright",
		"TPUB": "Publisher",
		"TPE2": "AlbumArtist",
		"TCOM": "Composer",
	}

	for offset+10 <= end {
		frameID := string(data[offset : offset+4])
		if frameID[0] == 0 {
			break // padding
		}

		frameSize := int(binary.BigEndian.Uint32(data[offset+4 : offset+8]))
		// Skip flags (2 bytes)
		offset += 10

		if frameSize <= 0 || offset+frameSize > end {
			break
		}

		if name, ok := frameNames[frameID]; ok {
			frameData := data[offset : offset+frameSize]
			val := decodeID3Text(frameData)
			setIfFound(result, name, val)
		}

		offset += frameSize
	}
}

func decodeID3Text(data []byte) string {
	if len(data) < 2 {
		return ""
	}

	encoding := data[0]
	text := data[1:]

	switch encoding {
	case 0: // ISO-8859-1
		return strings.TrimRight(string(text), "\x00")
	case 1: // UTF-16 with BOM
		if len(text) >= 2 {
			// Skip BOM
			if text[0] == 0xFF && text[1] == 0xFE {
				text = text[2:]
			} else if text[0] == 0xFE && text[1] == 0xFF {
				text = text[2:]
			}
		}
		var result []byte
		for i := 0; i+1 < len(text); i += 2 {
			ch := rune(text[i]) | rune(text[i+1])<<8
			if ch == 0 {
				break
			}
			if ch < 128 {
				result = append(result, byte(ch))
			}
		}
		return string(result)
	case 3: // UTF-8
		return strings.TrimRight(string(text), "\x00")
	default:
		return strings.TrimRight(string(text), "\x00")
	}
}

// extractOLE reads legacy Office files (.doc, .xls, .ppt, .msg), which are
// OLE2 compound documents.
func extractOLE(data []byte, result *MetadataResult) {
	// Check OLE2 magic number
	if len(data) < 512 || !bytes.Equal(data[:8], []byte{0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1}) {
		return
	}

	// Parse the property sets properly first; fall back to the string scan
	// only for files whose directory structure will not read.
	if extractOLEPropertySets(data, result) {
		return
	}
	extractOLEStrings(data, result)
}

// extractXMP searches for XMP metadata blocks in raw data.
// XMP can appear in JPEG, PNG, PDF, TIFF, and many other formats.
func extractXMP(data []byte, result *MetadataResult) {
	content := string(data)

	// Find XMP block boundaries
	var xmpBlock string
	if idx := strings.Index(content, "<x:xmpmeta"); idx != -1 {
		end := strings.Index(content[idx:], "</x:xmpmeta>")
		if end > 0 {
			xmpBlock = content[idx : idx+end+12]
		}
	} else if idx := strings.Index(content, "<rdf:RDF"); idx != -1 {
		end := strings.Index(content[idx:], "</rdf:RDF>")
		if end > 0 {
			xmpBlock = content[idx : idx+end+10]
		}
	}

	if xmpBlock == "" {
		return
	}

	// Extract XMP fields, only set if not already present from other extractors
	xmpFields := []struct {
		tag   string
		field string
	}{
		{"dc:creator", "Creator"},
		{"dc:title", "Title"},
		{"dc:description", "Description"},
		{"dc:subject", "Keywords"},
		{"dc:rights", "Copyright"},
		{"xmp:CreatorTool", "Creator"},
		{"xmp:CreateDate", "CreationDate"},
		{"xmp:ModifyDate", "ModDate"},
		{"xmp:MetadataDate", "MetadataDate"},
		{"pdf:Producer", "Producer"},
		{"pdf:Keywords", "Keywords"},
		{"photoshop:AuthorsPosition", "AuthorPosition"},
		{"photoshop:CaptionWriter", "CaptionWriter"},
		{"photoshop:City", "City"},
		{"photoshop:State", "State"},
		{"photoshop:Country", "Country"},
		{"Iptc4xmpCore:CreatorContactInfo", "CreatorContact"},
		{"tiff:Make", "Make"},
		{"tiff:Model", "Model"},
		{"tiff:Software", "Software"},
		{"exif:LensModel", "LensModel"},
	}

	for _, f := range xmpFields {
		// Try rdf:li extraction first (gives clean inner text)
		val := xmpExtractLi(xmpBlock, f.tag)
		if val == "" {
			val = xmlExtract(xmpBlock, f.tag)
			// Strip any remaining XML tags from the value
			val = stripXMLTags(val)
		}
		if val == "" {
			continue
		}
		existing, exists := result.Fields[f.field]
		if !exists {
			setIfFound(result, f.field, val)
			continue
		}
		// The container and the XMP packet disagree. Both matter: a PDF's
		// /Creator is usually the producing application while XMP dc:creator
		// is usually the person. Keep the second value under its own key
		// rather than discarding it.
		if !strings.EqualFold(strings.TrimSpace(existing), strings.TrimSpace(val)) {
			setIfFound(result, "XMP"+f.field, val)
		}
	}
}

// xmpExtractLi handles XMP fields wrapped in <rdf:Seq><rdf:li> or <rdf:Alt><rdf:li>.
func xmpExtractLi(content, tag string) string {
	open := "<" + tag
	idx := strings.Index(content, open)
	if idx == -1 {
		return ""
	}
	closeTag := "</" + tag + ">"
	end := strings.Index(content[idx:], closeTag)
	if end == -1 {
		return ""
	}
	block := content[idx : idx+end]
	val := xmlExtract(block, "rdf:li")
	return stripXMLTags(val)
}

// extractGIF extracts comment extensions from GIF files.
func extractGIF(data []byte, result *MetadataResult) {
	if len(data) < 6 {
		return
	}
	sig := string(data[:6])
	if sig != "GIF87a" && sig != "GIF89a" {
		return
	}

	// Skip header + logical screen descriptor
	offset := 6
	if offset+7 > len(data) {
		return
	}

	// Check for global color table
	flags := data[offset+4]
	hasGCT := flags&0x80 != 0
	gctSize := 0
	if hasGCT {
		gctSize = 3 * (1 << ((flags & 0x07) + 1))
	}
	offset += 7 + gctSize

	// Scan for comment extension blocks (0x21 0xFE)
	for offset+2 < len(data) {
		if data[offset] == 0x3B { // trailer
			break
		}
		if data[offset] == 0x21 { // extension
			if offset+1 < len(data) && data[offset+1] == 0xFE { // comment
				offset += 2
				var comment []byte
				for offset < len(data) {
					blockSize := int(data[offset])
					offset++
					if blockSize == 0 {
						break
					}
					if offset+blockSize > len(data) {
						break
					}
					comment = append(comment, data[offset:offset+blockSize]...)
					offset += blockSize
				}
				if len(comment) > 0 {
					setIfFound(result, "Comment", string(comment))
				}
				continue
			}
			// Skip other extensions
			offset += 2
			for offset < len(data) {
				blockSize := int(data[offset])
				offset++
				if blockSize == 0 {
					break
				}
				offset += blockSize
			}
			continue
		}
		if data[offset] == 0x2C { // image descriptor
			offset += 10
			if offset > len(data) {
				break
			}
			localFlags := data[offset-1]
			hasLCT := localFlags&0x80 != 0
			if hasLCT {
				lctSize := 3 * (1 << ((localFlags & 0x07) + 1))
				offset += lctSize
			}
			offset++ // LZW min code size
			// Skip image data sub-blocks
			for offset < len(data) {
				blockSize := int(data[offset])
				offset++
				if blockSize == 0 {
					break
				}
				offset += blockSize
			}
			continue
		}
		offset++
	}
}

// extractWebP extracts EXIF metadata from WebP files (RIFF container).
func extractWebP(data []byte, result *MetadataResult) {
	if len(data) < 12 {
		return
	}
	if string(data[:4]) != "RIFF" || string(data[8:12]) != "WEBP" {
		return
	}

	offset := 12
	for offset+8 <= len(data) {
		chunkID := string(data[offset : offset+4])
		chunkSize := int(binary.LittleEndian.Uint32(data[offset+4 : offset+8]))
		offset += 8

		if chunkSize < 0 || offset+chunkSize > len(data) {
			break
		}

		switch chunkID {
		case "EXIF":
			chunkData := data[offset : offset+chunkSize]
			// WebP EXIF may start with "Exif\x00\x00" prefix
			if len(chunkData) > 6 && string(chunkData[:4]) == "Exif" {
				chunkData = chunkData[6:]
			}
			extractEXIF(chunkData, result)
		case "XMP ":
			extractXMP(data[offset:offset+chunkSize], result)
		}

		// Chunks are padded to even size
		if chunkSize%2 != 0 {
			chunkSize++
		}
		offset += chunkSize
	}
}

// cleanFields strips non-printable/control characters from all extracted field values.
func cleanFields(result *MetadataResult) {
	for k, v := range result.Fields {
		cleaned := cleanString(v)
		if cleaned == "" {
			delete(result.Fields, k)
		} else {
			result.Fields[k] = cleaned
		}
	}
}

// cleanString removes non-printable characters, decodes XML entities, and trims whitespace.
func cleanString(s string) string {
	// Decode common XML/HTML entities
	s = strings.ReplaceAll(s, "&#39;", "'")
	s = strings.ReplaceAll(s, "&amp;", "&")
	s = strings.ReplaceAll(s, "&lt;", "<")
	s = strings.ReplaceAll(s, "&gt;", ">")
	s = strings.ReplaceAll(s, "&quot;", "\"")
	s = strings.ReplaceAll(s, "&apos;", "'")

	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r == '\t' || r == '\n' {
			b.WriteRune(' ')
		} else if r >= 0x80 && r <= 0x9F {
			// C1 controls are unprintable; they reach here when a producer
			// used an encoding we could not identify.
		} else if r >= ' ' && utf8.ValidRune(r) && r != 0xFFFD {
			b.WriteRune(r)
		}
	}
	return strings.TrimSpace(b.String())
}

func xmlExtract(content, tag string) string {
	open := "<" + tag
	closeTag := "</" + tag + ">"

	idx := strings.Index(content, open)
	if idx == -1 {
		return ""
	}

	// Find the end of the opening tag
	tagEnd := strings.IndexByte(content[idx:], '>')
	if tagEnd == -1 {
		return ""
	}
	start := idx + tagEnd + 1

	// Check for self-closing tag
	if content[idx+tagEnd-1] == '/' {
		return ""
	}

	end := strings.Index(content[start:], closeTag)
	if end == -1 {
		return ""
	}

	return strings.TrimSpace(content[start : start+end])
}

// stripXMLTags removes XML/HTML tags from a string.
func stripXMLTags(s string) string {
	var b strings.Builder
	inTag := false
	for _, r := range s {
		if r == '<' {
			inTag = true
			continue
		}
		if r == '>' {
			inTag = false
			continue
		}
		if !inTag {
			b.WriteRune(r)
		}
	}
	// Collapse whitespace
	result := strings.Join(strings.Fields(b.String()), " ")
	return strings.TrimSpace(result)
}

func setIfFound(result *MetadataResult, key, val string) {
	val = strings.TrimSpace(val)
	if val != "" {
		result.Fields[key] = val
	}
}

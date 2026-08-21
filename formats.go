package main

import (
	"bytes"
	"debug/pe"
	"encoding/binary"
	"fmt"
	"regexp"
	"strings"
	"unicode/utf16"
)

// Additional container formats.
//
// Video was already in the default extension list but had no parser at all, so
// every .mp4 and .mov discovered was downloaded — up to the size cap — and
// then handed to the EXIF decoder, which failed. Phone and drone footage is
// rarely stripped and carries GPS and device serials.

// --- ISO base media (MP4, MOV, M4A, HEIC) -----------------------------------

var (
	// ©xyz holds an ISO 6709 coordinate string, e.g. "+37.7749-122.4194/".
	iso6709Re = regexp.MustCompile(`([+\-]\d{2,3}\.\d+)([+\-]\d{2,3}\.\d+)`)
)

// mp4Atoms maps the metadata atoms worth reading to field names.
var mp4Atoms = map[string]string{
	"\xa9nam": "Title",
	"\xa9ART": "Artist",
	"\xa9alb": "Album",
	"\xa9cmt": "Comment",
	"\xa9day": "CreationDate",
	"\xa9too": "Software",
	"\xa9swr": "Software",
	"\xa9mak": "Make",
	"\xa9mod": "Model",
	"\xa9xyz": "GPSCoordinates",
	"\xa9enc": "EncodedBy",
	"\xa9cpy": "Copyright",
	"auth":    "Author",
	"albm":    "Album",
	"titl":    "Title",
	"dscp":    "Description",
	"cprt":    "Copyright",
	"yrrc":    "Year",
	"perf":    "Artist",
	"gnre":    "Genre",
}

// extractMP4 walks the ISO base media box tree and reads the user-data and
// iTunes-style metadata atoms.
func extractMP4(data []byte, result *MetadataResult) {
	if len(data) < 8 {
		return
	}
	// A valid file begins with a box whose type is one of these.
	boxType := string(data[4:8])
	switch boxType {
	case "ftyp", "moov", "mdat", "free", "skip", "wide", "styp":
	default:
		return
	}
	walkBoxes(data, 0, int64(len(data)), 0, result)

	// Normalise the coordinate atom into the GPS fields the analyzer expects.
	if coord, ok := result.Fields["GPSCoordinates"]; ok {
		if m := iso6709Re.FindStringSubmatch(coord); m != nil {
			if _, exists := result.Fields["GPSLatitude"]; !exists {
				result.Fields["GPSLatitude"] = strings.TrimPrefix(m[1], "+")
				result.Fields["GPSLongitude"] = strings.TrimPrefix(m[2], "+")
			}
		}
	}
}

// walkBoxes recurses through container boxes looking for metadata.
func walkBoxes(data []byte, start, end int64, depth int, result *MetadataResult) {
	if depth > 8 {
		return
	}
	containers := map[string]bool{
		"moov": true, "udta": true, "trak": true, "mdia": true,
		"meta": true, "ilst": true, "minf": true, "stbl": true,
	}

	off := start
	for off+8 <= end && off+8 <= int64(len(data)) {
		size := int64(binary.BigEndian.Uint32(data[off:]))
		typ := string(data[off+4 : off+8])
		headerLen := int64(8)

		switch {
		case size == 1:
			// 64-bit extended size.
			if off+16 > int64(len(data)) {
				return
			}
			size = int64(binary.BigEndian.Uint64(data[off+8:]))
			headerLen = 16
		case size == 0:
			size = end - off
		}
		if size < headerLen || off+size > int64(len(data)) {
			// Truncated (expected when only the head of the file was fetched):
			// process what is present and stop.
			size = int64(len(data)) - off
			if size < headerLen {
				return
			}
		}

		body := data[off+headerLen : off+size]

		if typ == "meta" {
			// A meta box has a 4-byte version/flags prefix before its children.
			if len(body) > 4 {
				walkBoxes(data, off+headerLen+4, off+size, depth+1, result)
			}
		} else if containers[typ] {
			walkBoxes(data, off+headerLen, off+size, depth+1, result)
		} else if field, ok := mp4Atoms[typ]; ok {
			if val := decodeAtomValue(body); val != "" {
				setIfFound(result, field, val)
			}
		}

		off += size
	}
}

// decodeAtomValue pulls the text out of a metadata atom, handling both the
// bare QuickTime form and the iTunes "data" sub-box.
func decodeAtomValue(body []byte) string {
	if len(body) >= 16 && string(body[4:8]) == "data" {
		// version(1) flags(3) locale(4) then payload
		if len(body) > 16 {
			return sanitizeAtomText(body[16:])
		}
		return ""
	}
	if len(body) >= 4 {
		// QuickTime: size(2) language(2) then text
		declared := int(binary.BigEndian.Uint16(body[:2]))
		if declared > 0 && declared <= len(body)-4 {
			return sanitizeAtomText(body[4 : 4+declared])
		}
	}
	return sanitizeAtomText(body)
}

func sanitizeAtomText(b []byte) string {
	s := strings.TrimSpace(strings.Trim(string(b), "\x00"))
	if len(s) < 2 || len(s) > 512 {
		return ""
	}
	printable := 0
	for _, r := range s {
		if r >= 0x20 || r == '\n' || r == '\t' {
			printable++
		}
	}
	if printable*4 < len(s)*3 {
		return "" // mostly binary
	}
	return s
}

// --- PE executables ----------------------------------------------------------

var pdbPathRe = regexp.MustCompile(`[A-Za-z]:\\[^\x00<>|"]{4,240}\.pdb`)

// extractPE reads Windows executables. The debug directory usually retains the
// full path of the symbol file from the machine that built it — which names a
// developer account, the project, and the layout of an internal build host.
func extractPE(data []byte, result *MetadataResult) {
	if len(data) < 64 || !bytes.HasPrefix(data, []byte("MZ")) {
		return
	}

	if f, err := pe.NewFile(bytes.NewReader(data)); err == nil {
		defer f.Close()
		switch h := f.OptionalHeader.(type) {
		case *pe.OptionalHeader32:
			setIfFound(result, "PEImageVersion", fmt.Sprintf("%d.%d", h.MajorImageVersion, h.MinorImageVersion))
			setIfFound(result, "PESubsystem", fmt.Sprintf("%d", h.Subsystem))
		case *pe.OptionalHeader64:
			setIfFound(result, "PEImageVersion", fmt.Sprintf("%d.%d", h.MajorImageVersion, h.MinorImageVersion))
			setIfFound(result, "PESubsystem", fmt.Sprintf("%d", h.Subsystem))
		}
		if f.FileHeader.TimeDateStamp > 0 {
			setIfFound(result, "PEBuildTimestamp", fmt.Sprintf("%d", f.FileHeader.TimeDateStamp))
		}
	}

	// The PDB path lives in the CodeView debug record; a direct scan finds it
	// whether or not the section table parses cleanly.
	if m := pdbPathRe.Find(data); m != nil {
		setIfFound(result, "InternalPath", string(m))
		setIfFound(result, "PDBPath", string(m))
	}

	// VersionInfo is a UTF-16 key/value block in the resource section.
	for _, key := range []string{"CompanyName", "FileDescription", "InternalName", "LegalCopyright", "OriginalFilename", "ProductName", "FileVersion", "ProductVersion"} {
		if val := versionInfoValue(data, key); val != "" {
			field := key
			switch key {
			case "CompanyName":
				field = "Company"
			case "LegalCopyright":
				field = "Copyright"
			case "ProductName":
				field = "Application"
			case "FileVersion":
				field = "AppVersion"
			}
			setIfFound(result, field, val)
		}
	}
}

// versionInfoValue finds a UTF-16 key in a PE resource block and returns the
// UTF-16 string that follows it.
func versionInfoValue(data []byte, key string) string {
	needle := utf16LE(key)
	idx := bytes.Index(data, needle)
	if idx < 0 {
		return ""
	}
	pos := idx + len(needle)
	// Skip the NUL terminator and any 32-bit alignment padding.
	for pos+1 < len(data) && data[pos] == 0 && data[pos+1] == 0 {
		pos += 2
		if pos%4 == 0 {
			break
		}
	}
	var cps []uint16
	for pos+1 < len(data) && len(cps) < 256 {
		cp := binary.LittleEndian.Uint16(data[pos:])
		if cp == 0 {
			break
		}
		cps = append(cps, cp)
		pos += 2
	}
	return strings.TrimSpace(string(utf16.Decode(cps)))
}

func utf16LE(s string) []byte {
	out := make([]byte, 0, len(s)*2)
	for _, r := range s {
		out = append(out, byte(r), byte(r>>8))
	}
	return out
}

// --- RTF ---------------------------------------------------------------------

var rtfInfoRe = regexp.MustCompile(`\\(author|operator|company|manager|title|subject|keywords)\s*([^{}\\]{1,200})`)

// extractRTF reads the \info group of a Rich Text Format document.
func extractRTF(data []byte, result *MetadataResult) {
	if !bytes.HasPrefix(bytes.TrimSpace(data), []byte(`{\rtf`)) {
		return
	}
	content := string(data)
	if len(content) > 4*1024*1024 {
		content = content[:4*1024*1024]
	}
	fieldFor := map[string]string{
		"author":   "Author",
		"operator": "LastModifiedBy",
		"company":  "Company",
		"manager":  "Manager",
		"title":    "Title",
		"subject":  "Subject",
		"keywords": "Keywords",
	}
	for _, m := range rtfInfoRe.FindAllStringSubmatch(content, 40) {
		if field, ok := fieldFor[m[1]]; ok {
			setIfFound(result, field, strings.TrimSpace(m[2]))
		}
	}
	if idx := strings.Index(content, `\*\generator `); idx >= 0 {
		rest := content[idx+len(`\*\generator `):]
		if end := strings.IndexAny(rest, "{};"); end > 0 {
			setIfFound(result, "Generator", strings.TrimSpace(rest[:end]))
		}
	}
}

// --- EML ---------------------------------------------------------------------

// emlHeaders are the message headers worth keeping: internal mail hosts, the
// client software, and the people on the message.
var emlHeaders = map[string]string{
	"from":                 "Author",
	"x-originating-ip":     "OriginatingIP",
	"x-mailer":             "Software",
	"user-agent":           "Software",
	"x-originating-client": "Application",
	"received":             "MailRelay",
	"organization":         "Company",
	"return-path":          "ReturnPath",
	"message-id":           "MessageID",
	"date":                 "Date",
	"subject":              "Subject",
}

// extractEML reads an RFC 5322 message. Mail headers expose the internal relay
// chain, which names mail servers, their software versions, and often private
// addressing.
func extractEML(data []byte, result *MetadataResult) {
	limit := len(data)
	if limit > 256*1024 {
		limit = 256 * 1024
	}
	head := string(data[:limit])
	if i := strings.Index(head, "\r\n\r\n"); i > 0 {
		head = head[:i]
	} else if i := strings.Index(head, "\n\n"); i > 0 {
		head = head[:i]
	}

	var relays []string
	for _, line := range strings.Split(head, "\n") {
		line = strings.TrimRight(line, "\r")
		colon := strings.Index(line, ":")
		if colon <= 0 || line[0] == ' ' || line[0] == '\t' {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(line[:colon]))
		val := strings.TrimSpace(line[colon+1:])
		field, ok := emlHeaders[key]
		if !ok || val == "" {
			continue
		}
		if field == "MailRelay" {
			if len(relays) < 10 {
				relays = append(relays, val)
			}
			continue
		}
		setIfFound(result, field, val)
	}
	if len(relays) > 0 {
		setIfFound(result, "MailRelay", strings.Join(relays, " | "))
	}
}

// --- EXIF thumbnails ---------------------------------------------------------

// A JPEG's embedded thumbnail is generated by the camera or the editor and is
// not always regenerated when the main image is edited. A picture cropped in
// an editor that leaves the thumbnail alone still carries a small copy of what
// was cropped out — faces, screens, whiteboards, documents on a desk. It is
// one of the oldest metadata leaks and it still happens.
//
// The comparison that matters is aspect ratio: when the thumbnail's shape does
// not match the full image's, the visible frame was changed after the
// thumbnail was made.

// jpegSize reads width and height from a JPEG's start-of-frame marker.
func jpegSize(data []byte) (w, h int, ok bool) {
	if len(data) < 4 || data[0] != 0xFF || data[1] != 0xD8 {
		return 0, 0, false
	}
	for i := 2; i+9 < len(data); {
		if data[i] != 0xFF {
			i++
			continue
		}
		marker := data[i+1]
		// Standalone markers carry no length.
		if marker == 0xD8 || marker == 0xD9 || (marker >= 0xD0 && marker <= 0xD7) {
			i += 2
			continue
		}
		segLen := int(binary.BigEndian.Uint16(data[i+2 : i+4]))
		if segLen < 2 || i+2+segLen > len(data) {
			return 0, 0, false
		}
		// SOF0..SOF15, excluding the non-frame markers in that range.
		if marker >= 0xC0 && marker <= 0xCF && marker != 0xC4 && marker != 0xC8 && marker != 0xCC {
			if i+9 >= len(data) {
				return 0, 0, false
			}
			h = int(binary.BigEndian.Uint16(data[i+5 : i+7]))
			w = int(binary.BigEndian.Uint16(data[i+7 : i+9]))
			return w, h, w > 0 && h > 0
		}
		i += 2 + segLen
	}
	return 0, 0, false
}

// aspectDiffers reports whether two aspect ratios are far enough apart that
// the frame must have changed. The tolerance absorbs the rounding a thumbnail
// picks up from being scaled to a fixed box.
func aspectDiffers(tw, th, iw, ih int) bool {
	if tw == 0 || th == 0 || iw == 0 || ih == 0 {
		return false
	}
	ta := float64(tw) / float64(th)
	ia := float64(iw) / float64(ih)
	if ia == 0 {
		return false
	}
	ratio := ta / ia
	return ratio < 0.92 || ratio > 1.08
}

// recordThumbnail notes an embedded thumbnail and flags it when its framing
// disagrees with the image it belongs to.
func recordThumbnail(thumb []byte, imgW, imgH int, result *MetadataResult) {
	if len(thumb) < 128 {
		return
	}
	setIfFound(result, "ThumbnailBytes", fmt.Sprintf("%d", len(thumb)))

	tw, th, ok := jpegSize(thumb)
	if !ok {
		return
	}
	setIfFound(result, "ThumbnailSize", fmt.Sprintf("%dx%d", tw, th))

	if imgW > 0 && imgH > 0 && aspectDiffers(tw, th, imgW, imgH) {
		setIfFound(result, "ThumbnailCropMismatch",
			fmt.Sprintf("thumbnail %dx%d does not match image %dx%d — it may show content cropped from the published frame",
				tw, th, imgW, imgH))
	}
}

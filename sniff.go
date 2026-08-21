package main

import (
	"bytes"
	"strings"
)

// Recognising a file by what it is rather than by what it is called.
//
// The extension filter is the whole basis for deciding what to fetch, and on a
// modern site there are no extensions. one site has 1,115 URLs in the
// archive and not one ends in .jpg or .pdf: images are served through
// /_next/image?url=… and the type is only visible in the response. Filtering
// by name found one URL there; the archive's own mimetype column shows 33
// images.

// magicSignatures maps a leading byte pattern to the extension whose parser
// handles it.
var magicSignatures = []struct {
	prefix []byte
	ext    string
}{
	{[]byte{0xFF, 0xD8, 0xFF}, ".jpg"},
	{[]byte{0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A}, ".png"},
	{[]byte("GIF87a"), ".gif"},
	{[]byte("GIF89a"), ".gif"},
	{[]byte("%PDF-"), ".pdf"},
	{[]byte{0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1}, ".doc"},
	{[]byte{'I', 'I', 0x2A, 0x00}, ".tiff"},
	{[]byte{'M', 'M', 0x00, 0x2A}, ".tiff"},
	{[]byte("ID3"), ".mp3"},
	{[]byte{'B', 'M'}, ".bmp"},
	{[]byte("{\\rtf"), ".rtf"},
	{[]byte{'M', 'Z'}, ".exe"},
}

// sniffFormat identifies a buffer by its leading bytes and returns the
// extension whose extractor should handle it, or "".
func sniffFormat(data []byte) string {
	if len(data) < 4 {
		return ""
	}
	for _, sig := range magicSignatures {
		if bytes.HasPrefix(data, sig.prefix) {
			return sig.ext
		}
	}
	// Containers that need a look past the first bytes.
	if len(data) > 12 {
		if bytes.Equal(data[:4], []byte("RIFF")) && bytes.Equal(data[8:12], []byte("WEBP")) {
			return ".webp"
		}
		switch string(data[4:12]) {
		case "ftypheic", "ftypheix", "ftyphevc", "ftypmif1":
			return ".heic"
		}
		if bytes.Equal(data[4:8], []byte("ftyp")) {
			return ".mp4"
		}
	}
	// A ZIP could be any OOXML flavour; the package contents decide.
	if bytes.HasPrefix(data, []byte("PK\x03\x04")) {
		switch {
		case bytes.Contains(data, []byte("word/")):
			return ".docx"
		case bytes.Contains(data, []byte("xl/")):
			return ".xlsx"
		case bytes.Contains(data, []byte("ppt/")):
			return ".pptx"
		case bytes.Contains(data, []byte("mimetypeapplication/vnd.oasis")):
			return ".odt"
		}
		return ".docx"
	}
	if bytes.Contains(data[:min(len(data), 512)], []byte("<svg")) {
		return ".svg"
	}
	return ""
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// mimeToExt maps the archive's recorded content type to an extension, for
// deciding whether a URL is worth fetching before anything is downloaded.
func mimeToExt(mime string) string {
	mime = strings.ToLower(strings.TrimSpace(mime))
	if i := strings.Index(mime, ";"); i >= 0 {
		mime = mime[:i]
	}
	switch mime {
	case "image/jpeg", "image/jpg":
		return ".jpg"
	case "image/png":
		return ".png"
	case "image/gif":
		return ".gif"
	case "image/tiff":
		return ".tiff"
	case "image/webp":
		return ".webp"
	case "image/heic", "image/heif":
		return ".heic"
	case "image/svg+xml":
		return ".svg"
	case "image/bmp", "image/x-ms-bmp":
		return ".bmp"
	case "application/pdf":
		return ".pdf"
	case "application/msword":
		return ".doc"
	case "application/vnd.ms-excel":
		return ".xls"
	case "application/vnd.ms-powerpoint":
		return ".ppt"
	case "application/vnd.openxmlformats-officedocument.wordprocessingml.document":
		return ".docx"
	case "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet":
		return ".xlsx"
	case "application/vnd.openxmlformats-officedocument.presentationml.presentation":
		return ".pptx"
	case "application/vnd.oasis.opendocument.text":
		return ".odt"
	case "audio/mpeg":
		return ".mp3"
	case "video/mp4":
		return ".mp4"
	case "video/quicktime":
		return ".mov"
	}
	return ""
}

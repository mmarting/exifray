package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"strings"
)

// Image metadata that sits outside the EXIF tags a general decoder returns.
//
// Three gaps, each confirmed against a sample of real files pulled from the
// scanned targets rather than assumed:
//
//   - PNG carries EXIF in an eXIf chunk, which the PNG text-chunk reader never
//     looked at. exiftool reads it and this did not.
//   - IPTC IIM appeared in 17% of the sample and carries the by-line, the
//     credit and the copyright notice. It also names the stock agency, which
//     is how a supplier's photographer can be kept out of the staff list.
//   - MakerNotes are the manufacturer's private block. Scrubbers that strip
//     GPS routinely leave it, and Canon writes the camera's registered owner
//     into it in plain text.

// --- PNG eXIf ----------------------------------------------------------------

// extractPNGExif finds the eXIf chunk and hands it to the EXIF decoder.
func extractPNGExif(data []byte, result *MetadataResult) {
	if len(data) < 8 || !bytes.Equal(data[:8], []byte{137, 80, 78, 71, 13, 10, 26, 10}) {
		return
	}
	offset := 8
	for offset+12 <= len(data) {
		length := int(binary.BigEndian.Uint32(data[offset : offset+4]))
		chunkType := string(data[offset+4 : offset+8])
		if length < 0 || offset+12+length > len(data) {
			return
		}
		switch chunkType {
		case "eXIf":
			payload := data[offset+8 : offset+8+length]
			// Some writers keep the "Exif\0\0" prefix from the JPEG segment.
			if len(payload) > 6 && bytes.HasPrefix(payload, []byte("Exif")) {
				payload = payload[6:]
			}
			extractEXIF(payload, result)
			return
		case "IEND":
			return
		}
		offset += 12 + length
	}
}

// --- IPTC IIM ----------------------------------------------------------------

// iptcDatasets maps the IIM datasets worth reading to field names. Record 2 is
// the application record, which is where editorial metadata lives.
var iptcDatasets = map[byte]string{
	0x05: "Title",          // ObjectName
	0x37: "Date",           // DateCreated
	0x50: "Author",         // By-line
	0x55: "AuthorPosition", // By-lineTitle
	0x5A: "City",
	0x5C: "Sublocation",
	0x5F: "State",
	0x65: "Country",
	0x69: "Headline",
	0x6E: "Credit", // the agency that supplied the image
	0x73: "Source", // the original owner
	0x74: "Copyright",
	0x76: "CaptionWriter",
	0x78: "Description",
	0x28: "SpecialInstructions",
	0x19: "Keywords",
}

// extractIPTC reads an IPTC IIM block.
//
// IIM is the pre-XMP form and is still what photo agencies and picture desks
// emit. The datasets are length-prefixed records introduced by 0x1C, which
// makes them findable without parsing the Photoshop resource block around
// them.
func extractIPTC(data []byte, result *MetadataResult) {
	// Anchor on the Photoshop marker when present so a stray 0x1C in image
	// data does not start a parse.
	start := bytes.Index(data, []byte("Photoshop 3.0\x00"))
	if start < 0 {
		start = 0
	}
	window := data[start:]
	if len(window) > 4*1024*1024 {
		window = window[:4*1024*1024]
	}

	found := map[string][]string{}
	for i := 0; i+5 < len(window); {
		if window[i] != 0x1C {
			i++
			continue
		}
		record, dataset := window[i+1], window[i+2]
		size := int(binary.BigEndian.Uint16(window[i+3 : i+5]))
		// An extended dataset sets the top bit; those are rare and long.
		if size&0x8000 != 0 || size == 0 || i+5+size > len(window) || size > 8192 {
			i++
			continue
		}
		if record != 0x02 {
			i += 5 + size
			continue
		}
		if name, ok := iptcDatasets[dataset]; ok {
			val := strings.TrimSpace(decodeBytes(window[i+5 : i+5+size]))
			if val != "" && len(val) < 500 {
				found[name] = append(found[name], val)
			}
		}
		i += 5 + size
	}

	for name, vals := range found {
		joined := strings.Join(dedupStrings(vals), "; ")
		if joined == "" {
			continue
		}
		// IPTC is a secondary source: only fill a field the primary parsers
		// left empty, so a container's own value is never overwritten.
		if _, exists := result.Fields[name]; exists {
			setIfFound(result, "IPTC"+name, joined)
			continue
		}
		setIfFound(result, name, joined)
	}
}

// --- MakerNotes --------------------------------------------------------------

// canonMakerTags are the Canon MakerNote tags worth reading. OwnerName is the
// camera's registered owner, written by the body itself.
var canonMakerTags = map[uint16]string{
	0x0009: "CameraOwnerName",
	0x000C: "CameraSerialNumber",
	0x0095: "LensModel",
	0x00E0: "SensorInfo",
}

// extractMakerNotes reads the manufacturer's private block.
//
// A scrubber that strips the obvious GPS tag usually leaves this alone, and a
// body serial number ties every photograph from one camera together even when
// nothing else in the file does.
func extractMakerNotes(data []byte, result *MetadataResult) {
	idx := bytes.Index(data, []byte("MakerNote"))
	// The tag is binary, so locate it through the EXIF structure instead: look
	// for the well-known manufacturer signatures.
	switch {
	case bytes.Contains(data, []byte("Canon")):
		extractCanonMakerNote(data, result)
	case bytes.Contains(data, []byte("NIKON")):
		setIfFound(result, "MakerNotePresent", "Nikon")
	case bytes.Contains(data, []byte("SONY")):
		setIfFound(result, "MakerNotePresent", "Sony")
	}
	_ = idx
}

// extractCanonMakerNote walks the Canon IFD, which follows the ordinary TIFF
// layout: a count, then twelve-byte entries, relative to the TIFF header.
func extractCanonMakerNote(data []byte, result *MetadataResult) {
	tiff, order := tiffHeader(data)
	if tiff < 0 {
		return
	}
	base := data[tiff:]

	// Canon's OwnerName is ASCII; scanning the IFD entries is more reliable
	// than chasing the MakerNote offset across the several ways it is written.
	for off := 0; off+12 <= len(base) && off < 512*1024; off += 2 {
		tag := order.Uint16(base[off:])
		name, ok := canonMakerTags[tag]
		if !ok {
			continue
		}
		format := order.Uint16(base[off+2:])
		count := int(order.Uint32(base[off+4:]))
		if format != 2 || count < 2 || count > 256 { // ASCII only
			continue
		}
		valOff := int(order.Uint32(base[off+8:]))
		if count <= 4 {
			valOff = off + 8
		}
		if valOff < 0 || valOff+count > len(base) {
			continue
		}
		val := strings.TrimSpace(strings.Trim(string(base[valOff:valOff+count]), "\x00"))
		if val == "" || len(val) < 2 {
			continue
		}
		printable := true
		for _, r := range val {
			if r < 0x20 || r > 0x7E {
				printable = false
				break
			}
		}
		if printable {
			setIfFound(result, name, val)
		}
	}
}

// tiffHeader locates the TIFF header inside a JPEG's EXIF segment and reports
// its byte order.
func tiffHeader(data []byte) (int, binary.ByteOrder) {
	i := bytes.Index(data, []byte("Exif\x00\x00"))
	if i >= 0 && i+8 < len(data) {
		i += 6
	} else {
		i = bytes.Index(data, []byte("II*\x00"))
		if i < 0 {
			i = bytes.Index(data, []byte("MM\x00*"))
		}
		if i < 0 {
			return -1, nil
		}
	}
	if i+4 > len(data) {
		return -1, nil
	}
	switch {
	case data[i] == 'I' && data[i+1] == 'I':
		return i, binary.LittleEndian
	case data[i] == 'M' && data[i+1] == 'M':
		return i, binary.BigEndian
	}
	return -1, nil
}

// --- stock photography -------------------------------------------------------

// stockAgencies are suppliers whose credit line means the image was bought,
// not taken by anyone at the target.
var stockAgencies = []string{
	"getty images", "getty", "shutterstock", "istock", "istockphoto",
	"adobe stock", "alamy", "unsplash", "pexels", "pixabay", "depositphotos",
	"dreamstime", "123rf", "reuters", "associated press", "afp", "epa images",
	"press association", "e+", "moment", "digitalvision", "stone",
}

// detectStockImage marks a file as supplied rather than produced in-house, so
// its photographer is not mistaken for staff.
func detectStockImage(result *MetadataResult) {
	for _, field := range []string{"Credit", "Source", "IPTCCredit", "IPTCSource"} {
		val := strings.ToLower(strings.TrimSpace(result.Fields[field]))
		if val == "" {
			continue
		}
		for _, agency := range stockAgencies {
			if strings.Contains(val, agency) {
				setIfFound(result, "StockImage", result.Fields[field])
				return
			}
		}
	}
}

func dedupStrings(in []string) []string {
	seen := make(map[string]bool, len(in))
	var out []string
	for _, s := range in {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

var _ = fmt.Sprintf

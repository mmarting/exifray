package main

import (
	"bytes"
	"encoding/binary"
	"strings"
	"time"
	"unicode/utf16"
)

// A reader for OLE2 compound documents (.doc, .xls, .ppt, .msg).
//
// The previous implementation scanned the raw bytes for runs of UTF-16 text
// and guessed. That misses everything that matters: the property sets hold the
// author, the person who last saved the file, the template it came from and
// the total editing time, all in defined slots. Walking the directory and
// decoding the property sets returns those directly.

const (
	oleHeaderSize   = 512
	oleMaxSectors   = 1 << 20
	oleDirEntrySize = 128
)

type oleFile struct {
	data          []byte
	sectorSize    int
	miniSectorLen int
	fat           []uint32
	miniFAT       []uint32
	dirEntries    []oleDirEntry
	miniStream    []byte
}

type oleDirEntry struct {
	name       string
	objectType byte
	startSect  uint32
	size       uint64
}

// parseOLE reads enough of the compound-file structure to fetch named streams.
func parseOLE(data []byte) *oleFile {
	if len(data) < oleHeaderSize {
		return nil
	}
	sectorShift := binary.LittleEndian.Uint16(data[30:32])
	miniSectorShift := binary.LittleEndian.Uint16(data[32:34])
	if sectorShift < 7 || sectorShift > 12 || miniSectorShift < 4 || miniSectorShift > 12 {
		return nil
	}
	f := &oleFile{
		data:          data,
		sectorSize:    1 << sectorShift,
		miniSectorLen: 1 << miniSectorShift,
	}

	numFATSectors := int(binary.LittleEndian.Uint32(data[44:48]))
	firstDirSector := binary.LittleEndian.Uint32(data[48:52])
	firstMiniFATSector := binary.LittleEndian.Uint32(data[60:64])
	numMiniFATSectors := int(binary.LittleEndian.Uint32(data[64:68]))
	firstDIFATSector := binary.LittleEndian.Uint32(data[68:72])
	numDIFATSectors := int(binary.LittleEndian.Uint32(data[72:76]))

	// The first 109 FAT sector numbers live in the header itself.
	var fatSectors []uint32
	for i := 0; i < 109 && i < numFATSectors; i++ {
		off := 76 + i*4
		if off+4 > len(data) {
			break
		}
		fatSectors = append(fatSectors, binary.LittleEndian.Uint32(data[off:off+4]))
	}
	// Any remainder is chained through DIFAT sectors.
	sect := firstDIFATSector
	for i := 0; i < numDIFATSectors && i < 1024 && sect < 0xFFFFFFFA; i++ {
		block := f.sector(sect)
		if block == nil {
			break
		}
		entries := len(block)/4 - 1
		for j := 0; j < entries; j++ {
			v := binary.LittleEndian.Uint32(block[j*4 : j*4+4])
			if v < 0xFFFFFFFA {
				fatSectors = append(fatSectors, v)
			}
		}
		sect = binary.LittleEndian.Uint32(block[entries*4:])
	}

	for _, fs := range fatSectors {
		block := f.sector(fs)
		if block == nil {
			continue
		}
		for i := 0; i+4 <= len(block); i += 4 {
			f.fat = append(f.fat, binary.LittleEndian.Uint32(block[i:i+4]))
			if len(f.fat) > oleMaxSectors {
				break
			}
		}
	}
	if len(f.fat) == 0 {
		return nil
	}

	// Mini FAT.
	miniFATData := f.chainBytes(firstMiniFATSector, uint64(numMiniFATSectors*f.sectorSize))
	for i := 0; i+4 <= len(miniFATData); i += 4 {
		f.miniFAT = append(f.miniFAT, binary.LittleEndian.Uint32(miniFATData[i:i+4]))
	}

	// Directory.
	dirData := f.chainBytes(firstDirSector, 0)
	for off := 0; off+oleDirEntrySize <= len(dirData); off += oleDirEntrySize {
		e := dirData[off : off+oleDirEntrySize]
		nameLen := int(binary.LittleEndian.Uint16(e[64:66]))
		if nameLen < 2 || nameLen > 64 {
			continue
		}
		var cps []uint16
		for i := 0; i+1 < nameLen-2; i += 2 {
			cps = append(cps, binary.LittleEndian.Uint16(e[i:i+2]))
		}
		f.dirEntries = append(f.dirEntries, oleDirEntry{
			name:       string(utf16.Decode(cps)),
			objectType: e[66],
			startSect:  binary.LittleEndian.Uint32(e[116:120]),
			size:       binary.LittleEndian.Uint64(e[120:128]),
		})
	}
	if len(f.dirEntries) == 0 {
		return nil
	}

	// The root entry points at the mini stream container.
	root := f.dirEntries[0]
	if root.objectType == 5 && root.size > 0 {
		f.miniStream = f.chainBytes(root.startSect, root.size)
	}

	return f
}

func (f *oleFile) sector(n uint32) []byte {
	if n >= 0xFFFFFFFA {
		return nil
	}
	start := oleHeaderSize + int(n)*f.sectorSize
	if start < 0 || start+f.sectorSize > len(f.data) {
		return nil
	}
	return f.data[start : start+f.sectorSize]
}

// chainBytes follows a FAT chain and concatenates its sectors.
func (f *oleFile) chainBytes(start uint32, size uint64) []byte {
	var out []byte
	sect := start
	for steps := 0; sect < 0xFFFFFFFA && steps < oleMaxSectors; steps++ {
		block := f.sector(sect)
		if block == nil {
			break
		}
		out = append(out, block...)
		if size > 0 && uint64(len(out)) >= size {
			break
		}
		if int(sect) >= len(f.fat) {
			break
		}
		sect = f.fat[sect]
	}
	if size > 0 && uint64(len(out)) > size {
		out = out[:size]
	}
	return out
}

// miniChainBytes follows a mini-FAT chain inside the mini stream.
func (f *oleFile) miniChainBytes(start uint32, size uint64) []byte {
	var out []byte
	sect := start
	for steps := 0; sect < 0xFFFFFFFA && steps < oleMaxSectors; steps++ {
		off := int(sect) * f.miniSectorLen
		if off < 0 || off+f.miniSectorLen > len(f.miniStream) {
			break
		}
		out = append(out, f.miniStream[off:off+f.miniSectorLen]...)
		if size > 0 && uint64(len(out)) >= size {
			break
		}
		if int(sect) >= len(f.miniFAT) {
			break
		}
		sect = f.miniFAT[sect]
	}
	if size > 0 && uint64(len(out)) > size {
		out = out[:size]
	}
	return out
}

// stream returns the contents of a named stream.
func (f *oleFile) stream(name string) []byte {
	for _, e := range f.dirEntries {
		if e.objectType != 2 || !strings.EqualFold(strings.TrimSpace(e.name), name) {
			continue
		}
		if e.size < 4096 && len(f.miniStream) > 0 {
			return f.miniChainBytes(e.startSect, e.size)
		}
		return f.chainBytes(e.startSect, e.size)
	}
	return nil
}

// --- property sets -----------------------------------------------------------

// summaryProps maps SummaryInformation property IDs to field names.
var summaryProps = map[uint32]string{
	0x02: "Title",
	0x03: "Subject",
	0x04: "Author",
	0x05: "Keywords",
	0x06: "Comment",
	0x07: "Template",
	0x08: "LastModifiedBy",
	0x09: "Revision",
	0x0A: "TotalEditTime",
	0x0B: "LastPrinted",
	0x0C: "CreationDate",
	0x0D: "ModDate",
	0x12: "Application",
}

// docSummaryProps maps DocumentSummaryInformation property IDs.
var docSummaryProps = map[uint32]string{
	0x0E: "Manager",
	0x0F: "Company",
	0x02: "Category",
	0x1A: "ContentType",
	0x1B: "ContentStatus",
	0x1C: "Language",
	0x1D: "DocVersion",
}

// extractOLEPropertySets decodes the two standard property sets and reports
// whether it found anything.
func extractOLEPropertySets(data []byte, result *MetadataResult) bool {
	f := parseOLE(data)
	if f == nil {
		return false
	}

	found := false
	if s := f.stream("\x05SummaryInformation"); len(s) > 0 {
		if readPropertySet(s, summaryProps, result) {
			found = true
		}
	}
	if s := f.stream("\x05DocumentSummaryInformation"); len(s) > 0 {
		if readPropertySet(s, docSummaryProps, result) {
			found = true
		}
	}

	// Word keeps the last ten authors and the paths they saved to in the
	// document's own stream; those paths name workstations and network shares.
	if s := f.stream("WordDocument"); len(s) > 0 {
		collectOLEPaths(s, result)
	}
	if s := f.stream("1Table"); len(s) > 0 {
		collectOLEPaths(s, result)
	}

	return found
}

// readPropertySet walks an OLE property set section.
func readPropertySet(data []byte, propNames map[uint32]string, result *MetadataResult) bool {
	if len(data) < 48 {
		return false
	}
	// Header: byte order (2), format (2), OS version (4), CLSID (16),
	// section count (4), then per-section FMTID (16) + offset (4).
	sectionCount := binary.LittleEndian.Uint32(data[24:28])
	if sectionCount == 0 || sectionCount > 8 {
		return false
	}
	found := false
	for i := uint32(0); i < sectionCount; i++ {
		base := 28 + int(i)*20
		if base+20 > len(data) {
			break
		}
		off := int(binary.LittleEndian.Uint32(data[base+16 : base+20]))
		if off < 0 || off+8 > len(data) {
			continue
		}
		numProps := int(binary.LittleEndian.Uint32(data[off+4 : off+8]))
		if numProps <= 0 || numProps > 512 {
			continue
		}
		codepage := 0
		for p := 0; p < numProps; p++ {
			entry := off + 8 + p*8
			if entry+8 > len(data) {
				break
			}
			id := binary.LittleEndian.Uint32(data[entry : entry+4])
			valOff := off + int(binary.LittleEndian.Uint32(data[entry+4:entry+8]))
			if valOff < 0 || valOff+4 > len(data) {
				continue
			}
			if id == 1 { // codepage
				if v, _ := readPropertyValue(data, valOff, 0); v != "" {
					codepage = atoiSafe(v)
				}
				continue
			}
			name, ok := propNames[id]
			if !ok {
				continue
			}
			val, _ := readPropertyValue(data, valOff, codepage)
			if val = strings.TrimSpace(val); val != "" {
				setIfFound(result, name, val)
				found = true
			}
		}
	}
	return found
}

// readPropertyValue decodes one typed property value.
func readPropertyValue(data []byte, off, codepage int) (string, bool) {
	if off+4 > len(data) {
		return "", false
	}
	typ := binary.LittleEndian.Uint32(data[off : off+4])
	body := data[off+4:]

	switch typ {
	case 0x1E: // VT_LPSTR
		if len(body) < 4 {
			return "", false
		}
		n := int(binary.LittleEndian.Uint32(body[:4]))
		if n <= 0 || 4+n > len(body) {
			return "", false
		}
		raw := bytes.TrimRight(body[4:4+n], "\x00")
		if codepage == 1200 {
			return decodeUTF16LE(raw), true
		}
		return decodeBytes(raw), true

	case 0x1F: // VT_LPWSTR
		if len(body) < 4 {
			return "", false
		}
		n := int(binary.LittleEndian.Uint32(body[:4]))
		if n <= 0 || 4+n*2 > len(body) {
			return "", false
		}
		return decodeUTF16LE(body[4 : 4+n*2]), true

	case 0x02: // VT_I2
		if len(body) < 2 {
			return "", false
		}
		return itoa(int(int16(binary.LittleEndian.Uint16(body[:2])))), true

	case 0x03: // VT_I4
		if len(body) < 4 {
			return "", false
		}
		return itoa(int(int32(binary.LittleEndian.Uint32(body[:4])))), true

	case 0x40: // VT_FILETIME
		if len(body) < 8 {
			return "", false
		}
		ft := binary.LittleEndian.Uint64(body[:8])
		return filetimeToISO(ft), true
	}
	return "", false
}

// olePathRe finds Windows and UNC paths inside a stream.
var olePathScan = [][]byte{[]byte(`\\`), []byte(`C:\`), []byte(`D:\`), []byte(`\\\\`)}

// collectOLEPaths pulls saved-location paths out of a document stream.
func collectOLEPaths(data []byte, result *MetadataResult) {
	seen := map[string]bool{}
	var out []string
	for _, s := range extractUTF16LEStrings(data, 8) {
		if !windowsPath.MatchString(s) && !uncPath.MatchString(s) {
			continue
		}
		if seen[s] || len(out) >= 10 {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	// Legacy Word wrote these as single-byte text too.
	for _, marker := range olePathScan {
		idx := 0
		for hits := 0; hits < 20; hits++ {
			rel := bytes.Index(data[idx:], marker)
			if rel < 0 {
				break
			}
			start := idx + rel
			end := start
			for end < len(data) && end-start < 240 && data[end] >= 0x20 && data[end] < 0x7F {
				end++
			}
			candidate := string(data[start:end])
			idx = start + len(marker)
			if (windowsPath.MatchString(candidate) || uncPath.MatchString(candidate)) && !seen[candidate] && len(out) < 10 {
				seen[candidate] = true
				out = append(out, candidate)
			}
		}
	}
	if len(out) > 0 {
		appendField(result, "InternalPath", strings.Join(out, "; "))
	}
}

func itoa(v int) string {
	if v == 0 {
		return "0"
	}
	neg := v < 0
	if neg {
		v = -v
	}
	var buf [20]byte
	i := len(buf)
	for v > 0 {
		i--
		buf[i] = byte('0' + v%10)
		v /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}

func atoiSafe(s string) int {
	n := 0
	for _, c := range s {
		if c < '0' || c > '9' {
			return n
		}
		n = n*10 + int(c-'0')
	}
	return n
}

// filetimeToISO converts a Windows FILETIME to an ISO 8601 date string.
func filetimeToISO(ft uint64) string {
	if ft == 0 {
		return ""
	}
	// 100-nanosecond intervals since 1601-01-01, offset to the Unix epoch.
	const epochDiff = 11644473600
	secs := int64(ft/10000000) - epochDiff
	if secs < 0 || secs > 4102444800 { // beyond year 2100 is noise
		return ""
	}
	return isoFromUnix(secs)
}

// isoFromUnix formats a Unix timestamp without pulling in a timezone database
// lookup, since these values are already UTC.
func isoFromUnix(secs int64) string {
	t := time.Unix(secs, 0).UTC()
	return t.Format("2006-01-02T15:04:05Z")
}

// --- legacy fallback ---------------------------------------------------------

// extractOLEStrings is the original heuristic scan, kept as a fallback for
// compound documents whose directory structure will not parse.
func extractOLEStrings(data []byte, result *MetadataResult) {
	content := string(data)

	appMarkers := []string{"Microsoft Word", "Microsoft Excel", "Microsoft PowerPoint", "Microsoft Office"}
	for _, marker := range appMarkers {
		if idx := strings.Index(content, marker); idx != -1 {
			end := idx + len(marker)
			for end < len(content) && end < idx+100 && data[end] != 0 {
				end++
			}
			setIfFound(result, "Application", content[idx:end])
			break
		}
	}

	for _, s := range extractUTF16LEStrings(data, 8) {
		lower := strings.ToLower(s)
		for _, marker := range appMarkers {
			if strings.Contains(lower, strings.ToLower(marker)) {
				setIfFound(result, "Application", s)
			}
		}
		if windowsPath.MatchString(s) {
			setIfFound(result, "InternalPath", s)
		}
	}
}

// extractUTF16LEStrings finds UTF-16LE encoded strings in binary data.
func extractUTF16LEStrings(data []byte, minLen int) []string {
	var out []string
	var current []uint16

	for i := 0; i+1 < len(data); i += 2 {
		cp := uint16(data[i]) | uint16(data[i+1])<<8
		if cp >= 0x20 && cp < 0x7F {
			current = append(current, cp)
		} else {
			if len(current) >= minLen {
				out = append(out, string(utf16.Decode(current)))
			}
			current = current[:0]
		}
	}
	if len(current) >= minLen {
		out = append(out, string(utf16.Decode(current)))
	}
	return out
}

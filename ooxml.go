package main

import (
	"archive/zip"
	"encoding/binary"
	"io"
	"regexp"
	"sort"
	"strings"
	"unicode/utf16"
)

// The parts of an Office Open XML package beyond core.xml and app.xml.
//
// A document's core properties name one person: whoever last saved it. The
// rest of the package names everybody who touched it, where it was stored,
// what it was built from and which device it was printed on — which is the
// difference between one name and an org chart.

const ooxmlPartLimit = 8 * 1024 * 1024

var (
	wAuthorAttr   = regexp.MustCompile(`w:author="([^"]{1,120})"`)
	wInitialsAttr = regexp.MustCompile(`w:initials="([^"]{1,40})"`)
	relTargetAttr = regexp.MustCompile(`Target="([^"]{1,600})"`)
	xlAuthorTag   = regexp.MustCompile(`(?s)<author>(.*?)</author>`)
	customPropRe  = regexp.MustCompile(`(?s)<property[^>]*name="([^"]{1,80})"[^>]*>(.*?)</property>`)
)

func readZipPart(f *zip.File) string {
	rc, err := f.Open()
	if err != nil {
		return ""
	}
	defer rc.Close()
	data, err := io.ReadAll(io.LimitReader(rc, ooxmlPartLimit))
	if err != nil {
		return ""
	}
	return string(data)
}

// extractOOXMLCustom reads docProps/custom.xml, where document management and
// data-loss-prevention tools stamp classification labels, matter numbers and
// internal document identifiers.
func extractOOXMLCustom(f *zip.File, result *MetadataResult) {
	content := readZipPart(f)
	if content == "" {
		return
	}
	var names []string
	for _, m := range customPropRe.FindAllStringSubmatch(content, 60) {
		name := strings.TrimSpace(m[1])
		val := strings.TrimSpace(stripXMLTags(m[2]))
		if name == "" || val == "" {
			continue
		}
		names = append(names, name+"="+val)
	}
	if len(names) > 0 {
		setIfFound(result, "CustomProperties", strings.Join(names, " | "))
	}
}

// extractOOXMLComments collects the authors of review comments. A document
// that went through review names its whole review chain here, while core.xml
// names only the last person to hit save.
func extractOOXMLComments(f *zip.File, result *MetadataResult) {
	content := readZipPart(f)
	if content == "" {
		return
	}

	authors := map[string]bool{}
	for _, m := range wAuthorAttr.FindAllStringSubmatch(content, 500) {
		if a := strings.TrimSpace(m[1]); a != "" {
			authors[a] = true
		}
	}
	// Excel keeps its comment authors in an <authors> list instead.
	for _, m := range xlAuthorTag.FindAllStringSubmatch(content, 500) {
		if a := strings.TrimSpace(stripXMLTags(m[1])); a != "" {
			authors[a] = true
		}
	}
	if len(authors) > 0 {
		setIfFound(result, "CommentAuthors", joinSorted(authors, 50))
	}

	initials := map[string]bool{}
	for _, m := range wInitialsAttr.FindAllStringSubmatch(content, 500) {
		if a := strings.TrimSpace(m[1]); a != "" {
			initials[a] = true
		}
	}
	if len(initials) > 0 {
		setIfFound(result, "CommentInitials", joinSorted(initials, 50))
	}
}

// extractOOXMLRevisions collects the authors of tracked changes. Insertions
// and deletions each carry the name of whoever made them, along with the date.
func extractOOXMLRevisions(f *zip.File, result *MetadataResult) {
	content := readZipPart(f)
	if content == "" {
		return
	}
	authors := map[string]bool{}
	for _, m := range wAuthorAttr.FindAllStringSubmatch(content, 2000) {
		if a := strings.TrimSpace(m[1]); a != "" {
			authors[a] = true
		}
	}
	if len(authors) > 0 {
		setIfFound(result, "RevisionAuthors", joinSorted(authors, 50))
		setIfFound(result, "HasTrackedChanges", "yes")
	}
}

// extractOOXMLSettings reads word/settings.xml, whose attachedTemplate often
// points at a template on a network share — which names the share, and usually
// the department that owns it.
func extractOOXMLSettings(f *zip.File, result *MetadataResult) {
	content := readZipPart(f)
	if content == "" {
		return
	}
	for _, m := range relTargetAttr.FindAllStringSubmatch(content, 20) {
		target := strings.TrimSpace(m[1])
		if target != "" && !strings.HasPrefix(target, "#") {
			setIfFound(result, "AttachedTemplate", target)
			break
		}
	}
	if strings.Contains(content, "w:trackChanges") {
		setIfFound(result, "HasTrackedChanges", "yes")
	}
}

// extractOOXMLExternalLinks reads xl/externalLinks/*.xml.
//
// This is the highest-value part of a spreadsheet: a workbook that references
// another workbook records the full path it was linked from, which is
// routinely a UNC path naming an internal file server and share.
func extractOOXMLExternalLinks(f *zip.File, result *MetadataResult) {
	content := readZipPart(f)
	if content == "" {
		return
	}
	links := map[string]bool{}
	for _, m := range relTargetAttr.FindAllStringSubmatch(content, 100) {
		if t := strings.TrimSpace(m[1]); t != "" {
			links[t] = true
		}
	}
	if len(links) > 0 {
		appendField(result, "ExternalLinks", joinSorted(links, 40))
	}
}

// extractOOXMLRels reads relationship parts for external targets: SharePoint
// sites, mapped drives, mailto: addresses and images hosted on internal hosts.
func extractOOXMLRels(f *zip.File, result *MetadataResult) {
	content := readZipPart(f)
	if content == "" || !strings.Contains(content, "External") {
		return
	}
	targets := map[string]bool{}
	mails := map[string]bool{}
	for _, m := range relTargetAttr.FindAllStringSubmatch(content, 300) {
		t := strings.TrimSpace(m[1])
		switch {
		case t == "" || strings.HasPrefix(t, "#"):
		case strings.HasPrefix(strings.ToLower(t), "mailto:"):
			mails[strings.TrimPrefix(strings.TrimPrefix(t, "mailto:"), "MAILTO:")] = true
		case strings.HasPrefix(t, "\\\\"),
			strings.HasPrefix(strings.ToLower(t), "http://"),
			strings.HasPrefix(strings.ToLower(t), "https://"),
			strings.HasPrefix(strings.ToLower(t), "file:"):
			targets[t] = true
		}
	}
	if len(targets) > 0 {
		appendField(result, "ExternalLinks", joinSorted(targets, 40))
	}
	if len(mails) > 0 {
		appendField(result, "LinkedEmails", joinSorted(mails, 40))
	}
}

// extractPrinterSettings parses the Windows DEVMODE structure Office embeds
// when a document has print settings, which names the device and driver
// directly rather than inferring them from a model-name substring.
func extractPrinterSettings(f *zip.File, result *MetadataResult) {
	rc, err := f.Open()
	if err != nil {
		return
	}
	defer rc.Close()
	data, err := io.ReadAll(io.LimitReader(rc, 256*1024))
	if err != nil || len(data) < 64 {
		return
	}

	// DEVMODE begins with dmDeviceName: 32 UTF-16 code units, then a few
	// version fields, then dmFormName at offset 0x66. Both are NUL-padded.
	device := utf16Field(data, 0, 32)
	if device != "" {
		setIfFound(result, "PrinterName", device)
	}
	if len(data) >= 0x66+64 {
		if form := utf16Field(data, 0x66, 32); form != "" {
			setIfFound(result, "PrinterForm", form)
		}
	}
}

// utf16Field reads a fixed-length NUL-padded UTF-16LE field.
func utf16Field(data []byte, off, units int) string {
	if off+units*2 > len(data) {
		return ""
	}
	var cps []uint16
	for i := 0; i < units; i++ {
		cp := binary.LittleEndian.Uint16(data[off+i*2:])
		if cp == 0 {
			break
		}
		cps = append(cps, cp)
	}
	s := strings.TrimSpace(string(utf16.Decode(cps)))
	// Reject binary noise that happens to decode.
	for _, r := range s {
		if r < 0x20 {
			return ""
		}
	}
	if len(s) < 2 {
		return ""
	}
	return s
}

func joinSorted(set map[string]bool, max int) string {
	var out []string
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	if len(out) > max {
		out = out[:max]
	}
	return strings.Join(out, "; ")
}

// appendField merges into an existing field rather than overwriting it, so
// several relationship parts contribute to one value.
func appendField(result *MetadataResult, key, val string) {
	val = strings.TrimSpace(val)
	if val == "" {
		return
	}
	if existing, ok := result.Fields[key]; ok && existing != "" {
		if strings.Contains(existing, val) {
			return
		}
		result.Fields[key] = existing + "; " + val
		return
	}
	result.Fields[key] = val
}

// --- revision save identifiers -----------------------------------------------

var (
	rsidRootRe = regexp.MustCompile(`w:rsidRoot\s+w:val="([0-9A-Fa-f]{6,10})"`)
	rsidValRe  = regexp.MustCompile(`w:rsid\s+w:val="([0-9A-Fa-f]{6,10})"`)
)

// extractRSIDs reads the revision save identifiers from word/settings.xml.
//
// Word stamps a random identifier into every editing session and keeps the
// full list in the document. Two documents that share an rsidRoot were the
// same file before somebody saved one under a new name, and a shared session
// identifier means they were open in the same sitting. Forensic work puts the
// false-positive rate around 2%, which makes this one of the few metadata
// links that is worth acting on rather than merely noting.
//
// It answers a question nothing else here can: which of these documents came
// from the same template, the same author's working copy, or the same
// afternoon.
func extractRSIDs(f *zip.File, result *MetadataResult) {
	content := readZipPart(f)
	if content == "" {
		return
	}
	if m := rsidRootRe.FindStringSubmatch(content); m != nil {
		setIfFound(result, "RSIDRoot", strings.ToUpper(m[1]))
	}
	seen := map[string]bool{}
	var sessions []string
	for _, m := range rsidValRe.FindAllStringSubmatch(content, 2000) {
		v := strings.ToUpper(m[1])
		if seen[v] {
			continue
		}
		seen[v] = true
		sessions = append(sessions, v)
	}
	if len(sessions) > 0 {
		setIfFound(result, "RSIDSessionCount", itoa(len(sessions)))
		if len(sessions) > 40 {
			sessions = sessions[:40]
		}
		setIfFound(result, "RSIDSessions", strings.Join(sessions, " "))
	}
}

// --- external data connections -----------------------------------------------

var (
	connStringRe = regexp.MustCompile(`(?i)connection="([^"]{4,600})"`)
	odcFileRe    = regexp.MustCompile(`(?i)odcFile="([^"]{4,400})"`)
	connNameRe   = regexp.MustCompile(`(?i)<connection[^>]*\sname="([^"]{1,120})"`)
)

// extractConnections reads xl/connections.xml.
//
// A workbook that pulls from a database keeps the connection string in the
// file: the server, the instance, the catalogue, the provider, and often the
// account it connects as. It is a description of internal infrastructure
// written by the people who run it, published by accident in a spreadsheet.
func extractConnections(f *zip.File, result *MetadataResult) {
	content := readZipPart(f)
	if content == "" {
		return
	}
	var parts []string
	for _, m := range connStringRe.FindAllStringSubmatch(content, 30) {
		if v := strings.TrimSpace(m[1]); v != "" {
			parts = append(parts, v)
		}
	}
	for _, m := range odcFileRe.FindAllStringSubmatch(content, 30) {
		if v := strings.TrimSpace(m[1]); v != "" {
			parts = append(parts, v)
		}
	}
	if len(parts) > 0 {
		appendField(result, "DataConnections", strings.Join(dedupStrings(parts), " | "))
	}

	var names []string
	for _, m := range connNameRe.FindAllStringSubmatch(content, 30) {
		if v := strings.TrimSpace(m[1]); v != "" {
			names = append(names, v)
		}
	}
	if len(names) > 0 {
		setIfFound(result, "DataConnectionNames", strings.Join(dedupStrings(names), "; "))
	}
}

// --- speaker notes -----------------------------------------------------------

// extractSpeakerNotes reads a slide's notes.
//
// Presenter notes are written for the speaker and not for the audience, so
// they carry the caveats, the figures that were not shown, and the names of
// people to thank or avoid. A deck published as a PDF loses them; a deck
// published as .pptx does not.
func extractSpeakerNotes(f *zip.File, result *MetadataResult) {
	content := readZipPart(f)
	if content == "" {
		return
	}
	text := strings.TrimSpace(stripXMLTags(content))
	if len(text) < 25 {
		return
	}
	if len(text) > 4000 {
		text = text[:4000]
	}
	appendField(result, "SpeakerNotes", text)
}

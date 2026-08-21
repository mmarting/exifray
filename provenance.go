package main

import (
	"bytes"
	"regexp"
	"strings"
)

// Provenance metadata: the identifiers that survive editing.
//
// Modern editors stamp a document with identifiers that persist across saves,
// exports and format changes. XMP's xmpMM block carries a DocumentID that
// stays constant through a document's whole life, an InstanceID that changes
// on every save, and DerivedFrom pointing at what it was made out of.
// Photoshop additionally records DocumentAncestors, the identifiers of every
// document that contributed to the current one.
//
// For recon this is a pivot rather than a fact: two files published years
// apart on unrelated pages that share a DocumentID came out of the same
// original, which links the pages, the teams and often the source file nobody
// meant to publish. That is a link no filename or author field would show.

var (
	xmpMMDocumentID  = regexp.MustCompile(`(?i)xmpMM:DocumentID\s*=\s*["']([^"']{6,200})["']`)
	xmpMMInstanceID  = regexp.MustCompile(`(?i)xmpMM:InstanceID\s*=\s*["']([^"']{6,200})["']`)
	xmpMMOriginalID  = regexp.MustCompile(`(?i)xmpMM:OriginalDocumentID\s*=\s*["']([^"']{6,200})["']`)
	xmpMMDerivedFrom = regexp.MustCompile(`(?i)<stRef:documentID>([^<]{6,200})</stRef:documentID>`)
	// Ancestor identifiers are usually hex UUIDs but the field is free-form,
	// so this accepts any identifier-shaped token. It is only ever applied
	// inside the DocumentAncestors block, so ordinary rdf:li text elsewhere
	// in the packet cannot be swept up.
	xmpAncestor    = regexp.MustCompile(`(?i)<rdf:li>\s*(?:xmp\.did:)?([0-9A-Za-z._:-]{8,90})\s*</rdf:li>`)
	xmpHistorySoft = regexp.MustCompile(`(?i)<stEvt:softwareAgent>([^<]{2,120})</stEvt:softwareAgent>`)
	xmpHistoryWhen = regexp.MustCompile(`(?i)<stEvt:when>([^<]{4,40})</stEvt:when>`)
)

// extractProvenance pulls the persistent identifiers out of an XMP packet.
func extractProvenance(data []byte, result *MetadataResult) {
	block := xmpBlockOf(data)
	if block == "" {
		return
	}

	first := func(re *regexp.Regexp) string {
		if m := re.FindStringSubmatch(block); m != nil {
			return strings.TrimSpace(m[1])
		}
		return ""
	}

	setIfFound(result, "XMPDocumentID", first(xmpMMDocumentID))
	setIfFound(result, "XMPInstanceID", first(xmpMMInstanceID))
	setIfFound(result, "XMPOriginalDocumentID", first(xmpMMOriginalID))
	setIfFound(result, "XMPDerivedFrom", first(xmpMMDerivedFrom))

	// DocumentAncestors names every file that fed into this one. A long list
	// is a composite built from a working library, and each identifier is a
	// join key to whatever else that library produced.
	if idx := strings.Index(strings.ToLower(block), "documentancestors"); idx >= 0 {
		tail := block[idx:]
		if end := strings.Index(strings.ToLower(tail), "</photoshop:documentancestors>"); end > 0 {
			tail = tail[:end]
		}
		seen := map[string]bool{}
		var ids []string
		for _, m := range xmpAncestor.FindAllStringSubmatch(tail, 400) {
			id := strings.TrimSpace(m[1])
			if id == "" || seen[id] {
				continue
			}
			seen[id] = true
			ids = append(ids, id)
		}
		if len(ids) > 0 {
			setIfFound(result, "XMPAncestorCount", itoa(len(ids)))
			if len(ids) > 25 {
				ids = ids[:25]
			}
			setIfFound(result, "XMPAncestors", strings.Join(ids, " "))
		}
	}

	// The edit history names each tool that touched the file and when.
	var hist []string
	agents := xmpHistorySoft.FindAllStringSubmatch(block, 40)
	whens := xmpHistoryWhen.FindAllStringSubmatch(block, 40)
	for i, m := range agents {
		entry := strings.TrimSpace(m[1])
		if i < len(whens) {
			entry += " @ " + strings.TrimSpace(whens[i][1])
		}
		hist = append(hist, entry)
	}
	if len(hist) > 0 {
		if len(hist) > 12 {
			hist = hist[:12]
		}
		setIfFound(result, "XMPHistory", strings.Join(hist, " | "))
	}
}

// xmpBlockOf returns the XMP packet from a buffer, or "".
func xmpBlockOf(data []byte) string {
	content := string(data)
	if idx := strings.Index(content, "<x:xmpmeta"); idx != -1 {
		if end := strings.Index(content[idx:], "</x:xmpmeta>"); end > 0 {
			return content[idx : idx+end+12]
		}
	}
	if idx := strings.Index(content, "<rdf:RDF"); idx != -1 {
		if end := strings.Index(content[idx:], "</rdf:RDF>"); end > 0 {
			return content[idx : idx+end+10]
		}
	}
	return ""
}

// --- C2PA / Content Credentials ---------------------------------------------

// C2PA embeds a cryptographically signed manifest recording what made a file,
// on what device, whether a generative model was involved, and what it was
// edited from. Adoption is no longer marginal — camera makers, Adobe and the
// large image generators all emit it — and unlike ordinary metadata it is
// signed, so what it says is harder to have faked by accident.
//
// The manifest is CBOR inside a JUMBF box. Decoding it properly means carrying
// a CBOR and X.509 stack; what is done here is read the readable identifiers
// out of it, which is where the useful names are: the generating tool and the
// signing organisation.
var (
	c2paGenerator = regexp.MustCompile(`(?i)(c2pa\.[a-z_.]{3,40})`)
	c2paPrintable = regexp.MustCompile(`[\x20-\x7E]{6,120}`)
)

// c2paMarkers are the box identifiers that indicate a manifest is present.
var c2paMarkers = [][]byte{
	[]byte("c2pa"), []byte("jumb"), []byte("urn:uuid:"), []byte("contentauth"),
}

// extractC2PA reports a content-credentials manifest and the identifiers in it.
func extractC2PA(data []byte, result *MetadataResult) {
	idx := bytes.Index(data, []byte("c2pa"))
	if idx < 0 {
		return
	}
	// Require a second corroborating marker so a stray four-byte match in
	// image data is not reported as a manifest.
	corroborated := 0
	for _, m := range c2paMarkers {
		if bytes.Contains(data, m) {
			corroborated++
		}
	}
	if corroborated < 2 {
		return
	}
	setIfFound(result, "ContentCredentials", "present")

	window := data[idx:]
	if len(window) > 256*1024 {
		window = window[:256*1024]
	}

	// The claim generator names the producing software and version.
	seen := map[string]bool{}
	var actions []string
	for _, m := range c2paGenerator.FindAllString(string(window), 40) {
		m = strings.ToLower(strings.TrimSpace(m))
		if seen[m] {
			continue
		}
		seen[m] = true
		actions = append(actions, m)
	}
	if len(actions) > 0 {
		if len(actions) > 15 {
			actions = actions[:15]
		}
		setIfFound(result, "C2PAAssertions", strings.Join(actions, " "))
		for _, a := range actions {
			// The standard records generative-AI involvement explicitly.
			if strings.Contains(a, "generative") || strings.Contains(a, "ai_generated") ||
				strings.Contains(a, "trainedalgorithmicmedia") {
				setIfFound(result, "C2PAGenerativeAI", "yes")
				break
			}
		}
	}

	// The signing certificate's subject is plain text inside the DER.
	for _, s := range c2paPrintable.FindAllString(string(window), 300) {
		low := strings.ToLower(s)
		if strings.Contains(low, "claim_generator") || strings.Contains(low, "adobe") ||
			strings.Contains(low, "truepic") || strings.Contains(low, "leica") ||
			strings.Contains(low, ", o=") || strings.HasPrefix(low, "cn=") {
			setIfFound(result, "C2PASigner", strings.TrimSpace(s))
			break
		}
	}
}

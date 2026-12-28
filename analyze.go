package main

import (
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

var (
	emailRegex   = regexp.MustCompile(`[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}`)
	windowsPath  = regexp.MustCompile(`[A-Z]:\\[^\s"',;]{2,}\\[^\s"',;]+`)
	linuxPath    = regexp.MustCompile(`/(?:home|Users|tmp|var|etc|opt|srv|mnt)/[^\s"',;<>]+`)
	inWebAddress = regexp.MustCompile(`[A-Za-z0-9._~%-]`)
	uncPath      = regexp.MustCompile(`\\\\[a-zA-Z0-9._\-]+\\[a-zA-Z0-9._\-\\]+`)
	privateIPv4  = regexp.MustCompile(`(?:^|[^0-9])(10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})(?:[^0-9]|$)`)
	internalHost = regexp.MustCompile(`(?i)(?:^|[\s,;])([a-z0-9\-]+\.(?:internal|local|corp|intranet|lan|private|home)\b)`)
	internalURL  = regexp.MustCompile(`(?i)https?://[a-z0-9.\-]+\.(?:internal|local|corp|intranet|lan|private)[:/][^\s"'<>]*`)
	intranetURL  = regexp.MustCompile(`(?i)https?://(?:sharepoint|confluence|jira|wiki|gitlab|jenkins|bamboo|nexus|artifactory|sonar|grafana|kibana|nagios|zabbix)[.\-][^\s"'<>]+`)
	byteArray    = regexp.MustCompile(`^\[[\d,\s]+\]$`)
	pureYear     = regexp.MustCompile(`^\d{4}$`)
	trailingYear = regexp.MustCompile(`\s*\d{4}\s*$`)
	userAgentStr = regexp.MustCompile(`(?i)^mozilla/[\d.]`)
	canvaParams  = regexp.MustCompile(`(?i)\s*doc=\S*`)
	garbledUTF16 = regexp.MustCompile(`(?:000[a-zA-Z0-9]){3,}|(?:376377)`)
)

// softwareIndicators are substrings that identify a value as software rather than a person.
var softwareIndicators = []string{
	"adobe", "microsoft", "office", "word", "excel", "powerpoint",
	"acrobat", "photoshop", "gimp", "inkscape", "libreoffice",
	"openoffice", "illustrator", "indesign", "imageready",
	"openpyxl", "python-docx", "python-pptx", "apache poi", "xlsxwriter", "phpspreadsheet", "phpexcel", "closedxml", "aspose",
	"canon", "nikon", "sony", "fuji", "olympus", "panasonic",
	"samsung", "apple", "google", "huawei", "xerox", "hp ",
	"windows", "macos", "linux", "ios", "android",
	"version", "ver.", "pdf library", "software", "dalim",
	"quarkxpress", "corel", "affinity", "sketch", "figma",
	"latex", "tex", "ghostscript", "cairo", "poppler",
	"canva", "renderer", "telerik", "ilovepdf",
	"pdfium", "capture one", "skia", "distiller",
	"convertapi", "print to pdf", "photoshelter",
	"dji", "hasselblad",
	"tcpdf", "jasperreports", "jasper", "pdfcreator",
	"wkhtmltopdf", "itext", "fpdf", "reportlab",
	"prince", "weasyprint", "puppeteer", "headless",
	"servlet", "tomcat",
}

// orgIndicators mark a value as an organisation rather than a person.
//
// This matters most for image copyright. A photograph's Copyright field almost
// never names anyone at the target: it names the photographer, their studio,
// or the agency that supplied the picture. Measured on one site,
// the Users list was carrying "Sample Person Photogrphy Ltd", "Example
// Party" and a stray "Info" alongside the three genuine staff usernames.
var orgIndicators = []string{
	" ltd", " ltd.", " limited", " llc", " inc", " inc.", " plc", " gmbh",
	" b.v.", " n.v.", " s.a.", " s.l.", " srl", " oy", " ab", " a/s", " pty",
	"photography", "photograph", "photos", "fotograf", "studio", "studios",
	"images", "imaging", "picture", "pictures", "agency", "media group",
	"press association", "getty", "reuters", "shutterstock", "istock",
	"alamy", "associated press", " party", "foundation", "trust ",
	"holdings", "group plc", "corporation", "institute",
}

// looksLikeOrganisation reports whether a value names an entity rather than a
// person.
func looksLikeOrganisation(val string) bool {
	lower := " " + strings.ToLower(strings.TrimSpace(val)) + " "
	for _, ind := range orgIndicators {
		if strings.Contains(lower, ind) {
			return true
		}
	}
	return false
}

// creditFields are third-party attribution slots. A value here describes who
// supplied the asset, not who works at the target.
var creditFields = map[string]bool{
	"Copyright": true, "Rights": true, "CaptionWriter": true, "Publisher": true,
}

// printerIndicators are substrings that identify a metadata value as a printer.
var printerIndicators = []string{
	"printer", "print driver", "print service",
	"laserjet", "deskjet", "officejet", "pagewide",
	"stylus", "workforce", "ecotank",
	"mfc-", "hl-", "dcp-",
	"imagerunner", "imagepress", "imageclass",
	"workcentre", "phaser", "versalink", "altalink",
	"bizhub", "accurio",
	"aficio", "mp c", "im c",
	"ecosys", "taskalfa",
	"clx-", "scx-", "xpress",
	"pixma", "maxify", "imageprograf",
	"pcl-6", "pcl6", "pcl 6", "postscript",
	"cups", "lpd://", "ipp://", "smb://",
}

// analyzeFindings scans all metadata results and identifies interesting findings.
func analyzeFindings(results []MetadataResult) []Finding {
	var findings []Finding

	for _, r := range results {
		if r.Error != "" {
			continue
		}

		filePath := shortenURL(r.URL)

		findings = append(findings, detectUploads(r, filePath)...)
		if len(r.Fields) == 0 && len(r.Hidden) == 0 {
			continue
		}

		findings = append(findings, detectHidden(r, filePath)...)

		findings = append(findings, detectGPS(r, filePath)...)
		findings = append(findings, detectUsers(r, filePath)...)
		findings = append(findings, detectEmails(r, filePath)...)
		findings = append(findings, detectSoftware(r, filePath)...)
		findings = append(findings, detectPrinters(r, filePath)...)
		findings = append(findings, detectSerials(r, filePath)...)
		findings = append(findings, detectPaths(r, filePath)...)
		findings = append(findings, detectURLs(r, filePath)...)
		findings = append(findings, detectHostnames(r, filePath)...)
		findings = append(findings, detectSecrets(r, filePath)...)
		findings = append(findings, detectClassification(r, filePath)...)
		findings = append(findings, detectSupersededContent(r, filePath)...)
	}

	return findings
}

func detectGPS(r MetadataResult, filePath string) []Finding {
	lat, hasLat := r.Fields["GPSLatitude"]
	lon, hasLon := r.Fields["GPSLongitude"]

	if !hasLat || !hasLon {
		return nil
	}

	if lat == "0.000000" && lon == "0.000000" {
		return nil
	}

	return []Finding{{
		Category: CategoryGPS,
		Severity: SeverityNotable,
		File:     filePath,
		Details:  map[string]string{"Latitude": lat, "Longitude": lon},
	}}
}

func detectUsers(r MetadataResult, filePath string) []Finding {
	var findings []Finding
	seen := make(map[string]bool)

	// A stock photograph names the agency's photographer, in the by-line as
	// well as the copyright line. Reporting them as a person at the target is
	// the mistake an operator is most likely to act on, so nothing from a
	// bought image reaches the people list.
	if r.Fields["StockImage"] != "" {
		return nil
	}

	// Fields that typically contain person names
	userFields := []string{
		"Artist", "Author", "LastModifiedBy",
		"XPAuthor", "Company", "Manager",
		"Composer", "AlbumArtist",
		"AuthorPosition", "CaptionWriter",
		"SignerName", "XMPCreator", "CameraOwnerName",
	}

	// Multi-valued fields: comments and tracked changes name everyone who
	// touched the document, not just whoever last saved it.
	for _, field := range []string{"CommentAuthors", "RevisionAuthors", "PriorRevisionAuthors"} {
		val, ok := r.Fields[field]
		if !ok {
			continue
		}
		for _, name := range strings.Split(val, ";") {
			name = strings.TrimSpace(name)
			// Excel names the author of a threaded comment by an identifier.
			if len(name) < 3 || strings.HasPrefix(name, "tc={") || !isUsefulValue(name) || looksLikeSoftware(name) || seen[strings.ToLower(name)] {
				continue
			}
			seen[strings.ToLower(name)] = true
			findings = append(findings, Finding{
				Category: CategoryUser,
				Severity: SeverityInteresting,
				File:     filePath,
				Details:  map[string]string{"Value": name, "Field": field},
			})
		}
	}

	for _, field := range userFields {
		val, ok := r.Fields[field]
		if !ok {
			continue
		}
		val = strings.TrimSpace(val)
		if len(val) < 3 || !isUsefulValue(val) || seen[strings.ToLower(val)] {
			continue
		}
		// If it looks like software, skip, it belongs in the software category
		if looksLikeSoftware(val) {
			continue
		}
		// A credit slot naming an organisation is a supplier, not a person.
		// Company and Manager are exempt: an organisation there is the
		// document's own, which is worth reporting.
		if looksLikeOrganisation(val) && field != "Company" && field != "Manager" {
			continue
		}
		conf := "medium"
		if creditFields[field] {
			conf = "low"
		} else if looksLikePerson(val) {
			conf = "high"
		}
		seen[strings.ToLower(val)] = true
		findings = append(findings, Finding{
			Category:   CategoryUser,
			Severity:   SeverityInteresting,
			Confidence: conf,
			File:       filePath,
			Details:    map[string]string{"Value": val, "Field": field},
		})
	}

	// Creator is ambiguous: person in OOXML/ODF, software in PDF.
	// Classify based on content.
	if val, ok := r.Fields["Creator"]; ok {
		val = strings.TrimSpace(val)
		if len(val) >= 3 && isUsefulValue(val) && !seen[strings.ToLower(val)] {
			if !looksLikeSoftware(val) && !looksLikeOrganisation(val) {
				seen[strings.ToLower(val)] = true
				findings = append(findings, Finding{
					Category:   CategoryUser,
					Severity:   SeverityInteresting,
					Confidence: "medium",
					File:       filePath,
					Details:    map[string]string{"Value": val, "Field": "Creator"},
				})
			}
		}
	}

	// Copyright, a credit line, so the bar is higher than for an authoring
	// field. It has to survive prefix stripping, not be boilerplate, not be
	// software, not be an organisation, and still read like a person's name.
	if val, ok := r.Fields["Copyright"]; ok {
		cleaned := cleanCreditValue(val)
		if cleaned != "" && !seen[strings.ToLower(cleaned)] &&
			!looksLikeSoftware(cleaned) && !looksLikeOrganisation(cleaned) &&
			looksLikePerson(cleaned) {
			seen[strings.ToLower(cleaned)] = true
			findings = append(findings, Finding{
				Category: CategoryUser,
				Severity: SeverityInteresting,
				// A photo credit names the photographer, not an employee, so
				// even a well-formed name from here is weak evidence about the
				// target's staff.
				Confidence: "low",
				File:       filePath,
				Details:    map[string]string{"Value": cleaned, "Field": "Copyright"},
			})
		}
	}

	return findings
}

func detectEmails(r MetadataResult, filePath string) []Finding {
	var findings []Finding
	seen := make(map[string]bool)

	for field, val := range r.Fields {
		matches := emailRegex.FindAllString(val, -1)
		for _, email := range matches {
			email = strings.Trim(email, ".-_")
			if !plausibleEmail(email) {
				continue
			}
			lower := strings.ToLower(email)
			if seen[lower] {
				continue
			}
			seen[lower] = true
			findings = append(findings, Finding{
				Category:   CategoryEmail,
				Severity:   SeverityInteresting,
				Confidence: provenanceConfidence(field, "high"),
				File:       filePath,
				Details:    map[string]string{"Value": email, "Field": field},
			})
		}
	}

	return findings
}

// provenanceConfidence downgrades a value recovered from mined page text.
//
// A shallow text extractor reads literal strings out of content streams
// without decoding fonts, so kerning and glyph positioning can split a word
// across operators, "antifork.org" arrives as "antifork.or". Values from a
// defined metadata slot do not have that problem, and the output should not
// present the two as equally reliable.
func provenanceConfidence(field, normal string) string {
	if field == "DocumentText" {
		return "low"
	}
	return normal
}

// plausibleEmail rejects the fragments that shallow text extraction produces.
func plausibleEmail(email string) bool {
	at := strings.LastIndex(email, "@")
	if at <= 0 || at == len(email)-1 {
		return false
	}
	local, domain := email[:at], email[at+1:]
	if strings.HasPrefix(local, ".") || strings.HasSuffix(local, ".") || strings.Contains(local, "..") {
		return false
	}
	// An empty label in the domain means the token was split and rejoined.
	if strings.HasPrefix(domain, ".") || strings.Contains(domain, "..") {
		return false
	}
	dot := strings.LastIndex(domain, ".")
	if dot <= 0 || dot == len(domain)-1 {
		return false
	}
	tld := domain[dot+1:]
	if len(tld) < 2 || len(tld) > 24 {
		return false
	}
	for _, c := range tld {
		if c < 'a' || c > 'z' {
			if c < 'A' || c > 'Z' {
				return false
			}
		}
	}
	return true
}

func detectSoftware(r MetadataResult, filePath string) []Finding {
	var findings []Finding
	seen := make(map[string]bool)

	// Fields that are always software
	softwareFields := []string{
		"Software", "Producer", "Application",
		"AppVersion", "Generator", "EncoderSettings",
		"Model", "HostComputer", "LensModel",
		"HTTPServer", "HTTPPoweredBy", "HTTPGenerator", "HTTPAspNetVersion",
		"PEImageVersion", "ProductVersion", "FileDescription", "InternalName",
		"OriginalFilename", "EncodedBy",
	}

	for _, field := range softwareFields {
		val, ok := r.Fields[field]
		if !ok {
			continue
		}
		val = strings.TrimSpace(val)
		if !isUsefulValue(val) {
			continue
		}
		// "16.0300" says nothing without the name of the program.
		if field == "AppVersion" && len(findings) > 0 && r.Fields["Application"] != "" {
			continue
		}
		// Skip if it's a printer, handled by detectPrinters
		if looksLikePrinter(val) {
			continue
		}
		// Skip user agent strings
		if userAgentStr.MatchString(val) {
			continue
		}
		// Normalize Canva entries, strip doc/user/brand/template params
		val = normalizeSoftware(val)
		key := strings.ToLower(val)
		if seen[key] {
			continue
		}
		seen[key] = true
		findings = append(findings, Finding{
			Category: CategorySoftware,
			Severity: SeverityInfo,
			File:     filePath,
			Details:  map[string]string{"Value": val, "Field": field},
		})
	}

	// Creator, if it looks like software (which it usually is in PDFs)
	if val, ok := r.Fields["Creator"]; ok {
		val = strings.TrimSpace(val)
		if isUsefulValue(val) && looksLikeSoftware(val) && !looksLikePrinter(val) && !userAgentStr.MatchString(val) {
			val = normalizeSoftware(val)
			key := strings.ToLower(val)
			if !seen[key] {
				seen[key] = true
				findings = append(findings, Finding{
					Category: CategorySoftware,
					Severity: SeverityInfo,
					File:     filePath,
					Details:  map[string]string{"Value": val, "Field": "Creator"},
				})
			}
		}
	}

	// Copyright mentioning software
	if val, ok := r.Fields["Copyright"]; ok {
		val = strings.TrimSpace(val)
		if isUsefulValue(val) && looksLikeSoftware(val) && !looksLikePrinter(val) {
			val = normalizeSoftware(val)
			key := strings.ToLower(val)
			if !seen[key] {
				seen[key] = true
				findings = append(findings, Finding{
					Category: CategorySoftware,
					Severity: SeverityInfo,
					File:     filePath,
					Details:  map[string]string{"Value": val, "Field": "Copyright"},
				})
			}
		}
	}

	return findings
}

func looksLikeSoftware(val string) bool {
	lower := strings.ToLower(val)
	for _, ind := range softwareIndicators {
		if strings.Contains(lower, ind) {
			return true
		}
	}
	for _, ind := range vendorTokens {
		if strings.Contains(lower, ind) {
			return true
		}
	}
	// Contains version-like pattern: digit.digit
	for i := 0; i+2 < len(val); i++ {
		if val[i] >= '0' && val[i] <= '9' && val[i+1] == '.' && val[i+2] >= '0' && val[i+2] <= '9' {
			return true
		}
	}
	// A trailing bare version number ("Fireworks 8", "Acrobat 7") marks a
	// product, unless the value otherwise reads as a person's name.
	if trailingVersion.MatchString(val) && !looksLikePerson(val) {
		return true
	}
	return false
}

var trailingVersion = regexp.MustCompile(`\s\d{1,4}(?:\s*(?:x86|x64|pro|std|se|lt))?$`)

var (
	// paperSize is what the printer form usually says, and it names no device.
	paperSize = regexp.MustCompile(`(?i)^(?:(?:us )?(?:letter|legal|tabloid|ledger|executive|statement|folio|quarto)|(?:iso |jis )?[abc]\d{1,2})\b[^\\]*$|envelope|\bplain paper\b`)
	// virtualPrinter are the ones that come with the system.
	virtualPrinter = regexp.MustCompile(`(?i)print to pdf|xps document writer|onenote|\bpdf\s?(?:creator|writer|printer|995)|adobe pdf|\bfax\b`)
)

func detectPrinters(r MetadataResult, filePath string) []Finding {
	var findings []Finding
	seen := make(map[string]bool)

	// PrinterName and PrinterForm come from the DEVMODE structure Office
	// embeds, so they name the device outright rather than being inferred
	// from a model-name substring.
	for _, field := range []string{"PrinterName", "PrinterForm"} {
		val, ok := r.Fields[field]
		if !ok {
			continue
		}
		val = strings.TrimSpace(val)
		if val == "" || seen[strings.ToLower(val)] || paperSize.MatchString(val) {
			continue
		}
		seen[strings.ToLower(val)] = true
		severity := SeverityNotable
		if virtualPrinter.MatchString(val) {
			severity = SeverityInfo
		}
		findings = append(findings, Finding{
			Category: CategoryPrinter,
			Severity: severity,
			File:     filePath,
			Details:  map[string]string{"Value": val, "Field": field},
		})
	}

	// Fields that may contain printer names
	printerFields := []string{
		"Producer", "Creator", "Software", "Application", "Generator",
	}

	for _, field := range printerFields {
		val, ok := r.Fields[field]
		if !ok {
			continue
		}
		val = strings.TrimSpace(val)
		if !looksLikePrinter(val) {
			continue
		}
		key := strings.ToLower(val)
		if seen[key] {
			continue
		}
		seen[key] = true
		findings = append(findings, Finding{
			Category: CategoryPrinter,
			Severity: SeverityInteresting,
			File:     filePath,
			Details:  map[string]string{"Value": val, "Field": field},
		})
	}

	return findings
}

func looksLikePrinter(val string) bool {
	lower := strings.ToLower(val)
	for _, ind := range printerIndicators {
		if strings.Contains(lower, ind) {
			return true
		}
	}
	return false
}

// normalizeSoftware cleans up noisy software values.
// E.g. "Canva (Renderer) doc=DAGliN user=UAF brand=BAF template=" → "Canva (Renderer)"
func normalizeSoftware(val string) string {
	// Strip Canva doc/user/brand/template params
	if idx := strings.Index(strings.ToLower(val), "doc="); idx > 0 {
		val = strings.TrimSpace(val[:idx])
	}
	if idx := strings.Index(strings.ToLower(val), "user="); idx > 0 {
		val = strings.TrimSpace(val[:idx])
	}
	return val
}

func detectSerials(r MetadataResult, filePath string) []Finding {
	var findings []Finding
	seen := make(map[string]bool)

	serialFields := []string{
		"CameraSerialNumber", "BodySerialNumber", "RSIDRoot",
		"LensSerialNumber", "InternalSerialNumber",
		"ImageUniqueID",
	}

	for _, field := range serialFields {
		val, ok := r.Fields[field]
		if !ok {
			continue
		}
		val = strings.TrimSpace(val)
		if val == "" || val == "0" {
			continue
		}
		key := strings.ToLower(val)
		if seen[key] {
			continue
		}
		seen[key] = true
		findings = append(findings, Finding{
			Category: CategorySerial,
			Severity: SeverityInteresting,
			File:     filePath,
			Details:  map[string]string{"Value": val, "Field": field},
		})
	}

	return findings
}

func detectURLs(r MetadataResult, filePath string) []Finding {
	var findings []Finding
	seen := make(map[string]bool)

	for _, val := range r.Fields {
		// Internal domain URLs (*.internal, *.local, *.corp, etc.)
		for _, match := range internalURL.FindAllString(val, -1) {
			if !seen[match] {
				seen[match] = true
				findings = append(findings, Finding{
					Category: CategoryURL,
					Severity: SeverityNotable,
					File:     filePath,
					Details:  map[string]string{"Value": match},
				})
			}
		}
		// Known intranet service URLs (SharePoint, Confluence, Jira, etc.)
		for _, match := range intranetURL.FindAllString(val, -1) {
			if !seen[match] {
				seen[match] = true
				findings = append(findings, Finding{
					Category: CategoryURL,
					Severity: SeverityNotable,
					File:     filePath,
					Details:  map[string]string{"Value": match},
				})
			}
		}
	}

	return findings
}

func detectPaths(r MetadataResult, filePath string) []Finding {
	var findings []Finding
	seen := make(map[string]bool)

	// Direct path fields from extractors. AttachedTemplate and ExternalLinks
	// routinely hold UNC paths naming an internal file server and share.
	for _, field := range []string{"AttachedTemplate", "ExternalLinks", "PDBPath", "DataConnections"} {
		val, ok := r.Fields[field]
		if !ok {
			continue
		}
		for _, part := range strings.Split(val, ";") {
			part = strings.TrimSpace(part)
			// file:///C:\folder and C:\folder are the same place.
			if local := strings.TrimPrefix(part, "file:///"); windowsPath.MatchString(local) || strings.HasPrefix(local, `\\`) {
				part = local
			}
			if part == "" || seen[part] {
				continue
			}
			if !strings.HasPrefix(part, `\\`) && !windowsPath.MatchString(part) && !strings.HasPrefix(strings.ToLower(part), "file:") {
				continue
			}
			seen[part] = true
			findings = append(findings, Finding{
				Category: CategoryPath,
				Severity: SeverityNotable,
				File:     filePath,
				Details:  map[string]string{"Value": part, "Field": field},
			})
		}
	}

	if val, ok := r.Fields["InternalPath"]; ok {
		val = strings.TrimSpace(val)
		if val != "" && !seen[val] {
			seen[val] = true
			findings = append(findings, Finding{
				Category: CategoryPath,
				Severity: SeverityNotable,
				File:     filePath,
				Details:  map[string]string{"Value": val},
			})
		}
	}

	for _, val := range r.Fields {
		for _, match := range windowsPath.FindAllString(val, -1) {
			if !seen[match] {
				seen[match] = true
				findings = append(findings, Finding{
					Category: CategoryPath,
					Severity: SeverityNotable,
					File:     filePath,
					Details:  map[string]string{"Value": match},
				})
			}
		}
		for _, at := range linuxPath.FindAllStringIndex(val, -1) {
			// In "example.com/news/home/2016/" it is part of a web address.
			if at[0] > 0 && inWebAddress.MatchString(val[at[0]-1:at[0]]) {
				continue
			}
			if match := val[at[0]:at[1]]; !seen[match] {
				seen[match] = true
				findings = append(findings, Finding{
					Category: CategoryPath,
					Severity: SeverityNotable,
					File:     filePath,
					Details:  map[string]string{"Value": match},
				})
			}
		}
		for _, match := range uncPath.FindAllString(val, -1) {
			if !seen[match] {
				seen[match] = true
				findings = append(findings, Finding{
					Category: CategoryPath,
					Severity: SeverityNotable,
					File:     filePath,
					Details:  map[string]string{"Value": match},
				})
			}
		}
	}

	return findings
}

func detectHostnames(r MetadataResult, filePath string) []Finding {
	var findings []Finding
	seen := make(map[string]bool)

	for field, val := range r.Fields {
		for _, match := range privateIPv4.FindAllStringSubmatch(val, -1) {
			if len(match) > 1 && !seen[match[1]] {
				seen[match[1]] = true
				findings = append(findings, Finding{
					Category:   CategoryHostname,
					Severity:   SeverityNotable,
					Confidence: provenanceConfidence(field, "high"),
					File:       filePath,
					Details:    map[string]string{"Value": match[1], "Field": field},
				})
			}
		}
		for _, match := range internalHost.FindAllStringSubmatch(val, -1) {
			if len(match) > 1 && !seen[match[1]] {
				seen[match[1]] = true
				findings = append(findings, Finding{
					Category:   CategoryHostname,
					Severity:   SeverityNotable,
					Confidence: provenanceConfidence(field, "high"),
					File:       filePath,
					Details:    map[string]string{"Value": match[1], "Field": field},
				})
			}
		}
	}

	return findings
}

// isUsefulValue filters out empty, whitespace-only, and generic values.
func isUsefulValue(val string) bool {
	val = strings.TrimSpace(val)
	if val == "" {
		return false
	}
	lower := strings.ToLower(val)
	skip := []string{
		"unknown", "none", "n/a", "null", "undefined", "default",
		"contributor", "author", "editor", "photographer",
		"creator", "owner", "untitled", "test", "writer",
		// Seen in the wild as the entire content of a Copyright field.
		"info", "photo", "photos", "image", "images", "picture",
		"copyright", "all rights reserved", "rights reserved",
		"no copyright", "private", "personal", "staff", "admin",
	}
	for _, s := range skip {
		if lower == s {
			return false
		}
	}
	// Raw byte arrays like [67,0,105,0,...]
	if byteArray.MatchString(val) {
		return false
	}
	// Pure year (e.g. "2017")
	if pureYear.MatchString(val) {
		return false
	}
	// URLs are not person names
	if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") || strings.HasPrefix(lower, "www.") {
		return false
	}
	// Garbled UTF-16 / binary data
	if garbledUTF16.MatchString(val) {
		return false
	}
	// All whitespace / control chars
	for _, c := range val {
		if c > ' ' {
			return true
		}
	}
	return false
}

func shortenURL(rawURL string) string {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return rawURL
	}
	p := parsed.Path
	if p == "" {
		p = "/"
	}
	return fmt.Sprintf("%s%s", parsed.Host, p)
}

// --- added detections --------------------------------------------------------

var (
	// secretPattern catches credential-shaped strings that end up in comments,
	// keywords and custom document properties.
	secretPatterns = []*regexp.Regexp{
		regexp.MustCompile(`(?i)\b(?:password|passwd|pwd|secret|api[_\-]?key|apikey|token|auth)\s*[:=]\s*([^\s"';,]{6,80})`),
		regexp.MustCompile(`(?i)\b(?:mongodb|postgres|postgresql|mysql|redis|amqp)://[^\s"'<>]{8,200}`),
		regexp.MustCompile(`(?i)\bAKIA[0-9A-Z]{16}\b`),
		regexp.MustCompile(`(?i)\bgh[pousr]_[A-Za-z0-9]{30,}\b`),
		regexp.MustCompile(`(?i)\bxox[baprs]-[A-Za-z0-9\-]{10,}\b`),
		regexp.MustCompile(`(?i)\b(?:Data Source|Server)\s*=\s*[^\s;]{3,80};[^"'\n]{0,120}Password\s*=`),
	}

	// classificationPattern catches handling markings. A file marked internal
	// that is served publicly is a finding on its own, and it writes its own
	// report line.
	classificationPattern = regexp.MustCompile(`(?i)\b(strictly confidential|company confidential|internal use only|internal only|for internal use|confidential|restricted|classified|not for distribution|proprietary and confidential|tlp:(?:red|amber\+strict|amber|green|clear|white))\b`)
)

// secretFields are the free-text fields worth scanning; scanning everything
// would flag ordinary prose.
var secretFields = []string{
	"Comment", "XPComment", "Keywords", "Description", "Subject",
	"CustomProperties", "Title", "ImageDescription", "UserDefined",
	// A connection string carries the account it connects as, and speaker
	// notes are written for one person rather than for publication.
	"DataConnections", "SpeakerNotes", "DocumentText",
}

func detectSecrets(r MetadataResult, filePath string) []Finding {
	var findings []Finding
	seen := make(map[string]bool)

	for _, field := range secretFields {
		val, ok := r.Fields[field]
		if !ok || len(val) < 8 {
			continue
		}
		for _, re := range secretPatterns {
			for _, match := range re.FindAllString(val, 5) {
				match = strings.TrimSpace(match)
				if match == "" || seen[match] {
					continue
				}
				seen[match] = true
				findings = append(findings, Finding{
					Category: CategorySecret,
					Severity: SeverityNotable,
					File:     filePath,
					Details:  map[string]string{"Value": truncate(match, 120), "Field": field},
				})
			}
		}
	}
	return findings
}

func detectClassification(r MetadataResult, filePath string) []Finding {
	var findings []Finding
	seen := make(map[string]bool)

	for _, field := range []string{"Title", "Subject", "Keywords", "Description", "CustomProperties", "Comment", "Category"} {
		val, ok := r.Fields[field]
		if !ok {
			continue
		}
		for _, match := range classificationPattern.FindAllString(val, 3) {
			key := strings.ToLower(strings.TrimSpace(match))
			if key == "" || seen[key] {
				continue
			}
			seen[key] = true
			findings = append(findings, Finding{
				Category: CategoryClassification,
				Severity: SeverityNotable,
				File:     filePath,
				Details:  map[string]string{"Value": strings.TrimSpace(match), "Field": field},
			})
		}
	}
	return findings
}

// looksLikePerson is a positive signal that a value names a human, used to
// stop product names without a dotted version, "Macromedia Fireworks 8" was
// previously reported as a user, from being classified as people.
func looksLikePerson(val string) bool {
	fields := strings.Fields(val)
	if len(fields) < 2 || len(fields) > 4 {
		return false
	}
	capitalised := 0
	for _, f := range fields {
		if f == "" {
			continue
		}
		if strings.ContainsAny(f, "0123456789") {
			return false
		}
		r := []rune(f)[0]
		if r >= 'A' && r <= 'Z' {
			capitalised++
		}
	}
	return capitalised >= 2
}

// vendorTokens are brand words that mark a value as a product even when it
// carries no version number.
var vendorTokens = []string{
	"macromedia", "fireworks", "freehand", "coreldraw", "paint", "publisher",
	"scribus", "pages", "keynote", "numbers", "framemaker", "pagemaker",
	"visio", "autocad", "solidworks", "sketchup", "blender", "krita",
	"snagit", "camtasia", "irfanview", "xnview", "picasa", "lightroom",
	"nitro", "foxit", "pdfsam", "sejda", "smallpdf", "docusign", "adobesign",
	"crystal reports", "aspose", "syncfusion", "devexpress", "spire",
	"quartz", "cups-pdf", "chromium", "webkit", "gecko", "openpdf",
}

// replacedText finds a replaced value that says something. Every save changes
// the dates, and often the program too.
var replacedText = regexp.MustCompile(`rev-\d+ (?:Title|Author|Subject|Keywords|Creator|Company|Manager)=\S`)

// detectSupersededContent reports documents that still carry an earlier
// generation of themselves.
//
// A PDF saved incrementally is appended to, not rewritten, so a redaction
// applied by covering content and saving leaves the original underneath. The
// same is true of a name or a title edited out before publication.
func detectSupersededContent(r MetadataResult, filePath string) []Finding {
	var findings []Finding

	if val, ok := r.Fields["ThumbnailCropMismatch"]; ok && strings.TrimSpace(val) != "" {
		findings = append(findings, Finding{
			Category:   CategoryRevision,
			Severity:   SeverityNotable,
			Confidence: "medium",
			File:       filePath,
			Details:    map[string]string{"Value": val, "Field": "ThumbnailCropMismatch"},
		})
	}

	if val, ok := r.Fields["PriorRevisionMetadata"]; ok && replacedText.MatchString(val) {
		findings = append(findings, Finding{
			Category:   CategoryRevision,
			Severity:   SeverityNotable,
			Confidence: "high",
			File:       filePath,
			Details: map[string]string{
				"Value": truncate(val, 300),
				"Field": "PriorRevisionMetadata",
			},
		})
		return findings
	}

	// No recovered values, but the file is still layered. This is reported at
	// info level on purpose: an incremental save is common and on its own says
	// only that earlier bytes exist, not that they differ. The notable finding
	// above is the one where something was actually recovered.
	if n, ok := r.Fields["IncrementalUpdates"]; ok && n != "" && n != "1" {
		findings = append(findings, Finding{
			Category:   CategoryRevision,
			Severity:   SeverityInfo,
			Confidence: "low",
			File:       filePath,
			Details: map[string]string{
				"Value": "document contains " + n + " saved revisions; earlier content may be recoverable",
				"Field": "IncrementalUpdates",
			},
		})
	}
	return findings
}

// cleanCreditValue strips the decoration a copyright line carries so the name
// underneath can be judged on its own.
func cleanCreditValue(val string) string {
	v := strings.TrimSpace(val)
	for {
		before := v
		v = strings.TrimSpace(v)
		v = strings.TrimPrefix(v, "\u00a9")
		v = strings.TrimPrefix(v, "(c)")
		v = strings.TrimPrefix(v, "(C)")
		for _, p := range []string{"copyright:", "copyright", "photo:", "photo by", "credit:", "foto:"} {
			if len(v) >= len(p) && strings.EqualFold(v[:len(p)], p) {
				v = v[len(p):]
			}
		}
		v = strings.TrimLeft(v, " \t:-–—")
		v = trailingYear.ReplaceAllString(v, "")
		if v == before {
			break
		}
	}
	v = strings.TrimSpace(v)
	if len(v) < 3 || !isUsefulValue(v) {
		return ""
	}
	return v
}

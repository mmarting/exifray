package main

import (
	"fmt"
	"math"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// The correlation pass. Individual metadata fields are only raw material; the
// value to an operator is in what they say collectively — who the people are,
// how the organisation formats an address, what software estate is in use,
// when the staff are at their desks, and where the photographs were taken.

// Intel is the aggregated view over every finding in a scan.
type Intel struct {
	Identities      []Identity       `json:"identities,omitempty"`
	EmailPattern    *EmailPattern    `json:"email_pattern,omitempty"`
	CandidateEmails []string         `json:"candidate_emails,omitempty"`
	Software        []SoftwareEntry  `json:"software,omitempty"`
	Activity        *ActivityProfile `json:"activity,omitempty"`
	GPSClusters     []GPSCluster     `json:"gps_clusters,omitempty"`
	InternalHosts   []string         `json:"internal_hosts,omitempty"`
	InternalPaths   []string         `json:"internal_paths,omitempty"`
	// SharedOrigins groups files that came out of the same source document.
	SharedOrigins []OriginGroup `json:"shared_origins,omitempty"`
	// SharedTemplates groups documents built from the same template.
	SharedTemplates []TemplateGroup `json:"shared_templates,omitempty"`
	// Hygiene describes how consistently the target strips metadata.
	Hygiene *HygieneProfile `json:"hygiene,omitempty"`
}

// TemplateGroup is a set of documents built from one template, which usually
// means one team or department.
type TemplateGroup struct {
	Template string   `json:"template"`
	Files    []string `json:"files"`
}

// HygieneProfile describes whether the target strips metadata before
// publishing, and which files escaped the process.
type HygieneProfile struct {
	Documents   int    `json:"documents"`
	Named       int    `json:"named"`
	StrippedPct int    `json:"stripped_pct"`
	Assessment  string `json:"assessment"`
	// Leaks are the files that carry a name when most do not — the ones that
	// slipped past whatever process cleans the rest.
	Leaks []string `json:"leaks,omitempty"`
}

// OriginGroup is a set of published files that share a provenance identifier,
// meaning they were produced from one original.
type OriginGroup struct {
	ID    string   `json:"id"`
	Files []string `json:"files"`
}

// Identity is one person, assembled from the several spellings their name
// takes across documents.
type Identity struct {
	Name    string   `json:"name"`
	Aliases []string `json:"aliases,omitempty"`
	// Emails are addresses the address itself ties to this person.
	Emails []string `json:"emails,omitempty"`
	// SeenWith are addresses that merely appeared in the same documents. They
	// are kept separate because co-occurrence is not attribution — a press
	// release names its author in the metadata and a different person in the
	// contact footer.
	SeenWith []string `json:"seen_with,omitempty"`
	Files    int      `json:"files"`
	Software []string `json:"software,omitempty"`
	// FirstSeen and LastSeen bound when this person's work was authored.
	// Whether somebody is current or left years ago changes who is worth
	// approaching, and it is derivable from timestamps already extracted.
	FirstSeen string `json:"first_seen,omitempty"`
	LastSeen  string `json:"last_seen,omitempty"`
	Status    string `json:"status,omitempty"`
}

// EmailPattern is the address format inferred from observed addresses.
type EmailPattern struct {
	Pattern    string `json:"pattern"`
	Domain     string `json:"domain"`
	Confidence string `json:"confidence"`
	Evidence   int    `json:"evidence"`
	Samples    int    `json:"samples"`
}

// SoftwareEntry is one product seen across the corpus.
type SoftwareEntry struct {
	Product string `json:"product"`
	Version string `json:"version,omitempty"`
	Count   int    `json:"count"`
	Note    string `json:"note,omitempty"`
}

// ActivityProfile summarises when documents were authored.
type ActivityProfile struct {
	Samples       int            `json:"samples"`
	PeakHours     string         `json:"peak_hours,omitempty"`
	HourHistogram map[string]int `json:"hour_histogram,omitempty"`
	Timezones     map[string]int `json:"timezones,omitempty"`
	EarliestDate  string         `json:"earliest,omitempty"`
	LatestDate    string         `json:"latest,omitempty"`
}

// GPSCluster groups coordinates that fall within roughly the same place.
type GPSCluster struct {
	Latitude  float64 `json:"latitude"`
	Longitude float64 `json:"longitude"`
	Count     int     `json:"count"`
	MapsURL   string  `json:"maps_url"`
}

var (
	nameTokenSplit = regexp.MustCompile(`[^\p{L}]+`)
	camelBoundary  = regexp.MustCompile(`([\p{Ll}])([\p{Lu}])`)
	versionInName  = regexp.MustCompile(`\s*\bv?(\d+(?:\.\d+){0,3})\b\s*$`)
	// The offset is optional and, when it is Z, carries no digits of its own.
	pdfDateRe = regexp.MustCompile(`D:(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})?([Zz]|[+\-]\d{2})?'?(\d{2})?`)
	isoDateRe = regexp.MustCompile(`(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2})(?::(\d{2}))?(Z|[+\-]\d{2}:?\d{2})?`)
)

// buildIntel runs the correlation pass over the raw results and findings.
func buildIntel(domain string, results []MetadataResult, findings []Finding) *Intel {
	intel := &Intel{}

	intel.Identities = clusterIdentities(results, findings)
	intel.Software = softwareInventory(findings)
	intel.Activity = activityProfile(results)
	intel.GPSClusters = clusterGPS(findings)
	intel.InternalHosts = uniqueValues(findings, CategoryHostname, 100)
	intel.SharedOrigins = linkBySharedOrigin(results)
	intel.SharedTemplates = linkByTemplate(results)
	intel.Hygiene = assessHygiene(results)
	datePerFile := fileDates(results)
	applyActivityWindows(intel.Identities, findings, datePerFile)
	intel.InternalPaths = uniqueValues(findings, CategoryPath, 100)

	emails := uniqueValues(findings, CategoryEmail, 500)
	if pattern := inferEmailPattern(domain, emails, intel.Identities); pattern != nil {
		intel.EmailPattern = pattern
		intel.CandidateEmails = projectEmails(pattern, intel.Identities, emails)
	}

	if len(intel.SharedOrigins) > 0 {
		return intel
	}
	if len(intel.Identities) == 0 && intel.EmailPattern == nil && len(intel.Software) == 0 &&
		len(intel.GPSClusters) == 0 && len(intel.InternalHosts) == 0 && len(intel.InternalPaths) == 0 &&
		(intel.Activity == nil || intel.Activity.Samples == 0) {
		return nil
	}
	return intel
}

// --- identities --------------------------------------------------------------

// nameTokens splits a name into lowercase alphabetic tokens, treating
// camelCase as a word boundary so "JohnSmith" and "John Smith" agree.
func nameTokens(s string) []string {
	s = camelBoundary.ReplaceAllString(s, "$1 $2")
	var out []string
	for _, t := range nameTokenSplit.Split(strings.ToLower(s), -1) {
		if len(t) >= 2 {
			out = append(out, t)
		}
	}
	return out
}

// identityKey is the clustering key for a name: its sorted token set.
func identityKey(tokens []string) string {
	cp := append([]string(nil), tokens...)
	sort.Strings(cp)
	return strings.Join(cp, " ")
}

// clusterIdentities merges the spellings of a person into one entry.
// "SMITHJ", "jsmith", "smith.john" and "John Smith" are one human, and a
// report that lists them as four separate findings is a report that has not
// done its job.
func clusterIdentities(results []MetadataResult, findings []Finding) []Identity {
	type bucket struct {
		display string
		tokens  []string
		aliases map[string]bool
		files   map[string]bool
		emails  map[string]bool
		nearby  map[string]bool
		soft    map[string]bool
	}

	buckets := make(map[string]*bucket)
	var order []string

	touch := func(name, file string) *bucket {
		tokens := nameTokens(name)
		if len(tokens) == 0 {
			return nil
		}
		key := identityKey(tokens)
		b, ok := buckets[key]
		if !ok {
			b = &bucket{
				display: strings.TrimSpace(name),
				tokens:  tokens,
				aliases: map[string]bool{},
				files:   map[string]bool{},
				emails:  map[string]bool{},
				nearby:  map[string]bool{},
				soft:    map[string]bool{},
			}
			buckets[key] = b
			order = append(order, key)
		}
		b.aliases[strings.TrimSpace(name)] = true
		// Prefer the most human-looking spelling for display: multi-token and
		// mixed case beats an all-caps login handle.
		if scoreDisplay(name) > scoreDisplay(b.display) {
			b.display = strings.TrimSpace(name)
		}
		if file != "" {
			b.files[file] = true
		}
		return b
	}

	for _, f := range findings {
		if f.Category != CategoryUser {
			continue
		}
		// An organisation reported from a Company field is a useful finding
		// but it is not a person, and mixing it into the people list makes
		// that list wrong for the thing it is used for.
		if looksLikeOrganisation(f.Details["Value"]) {
			continue
		}
		touch(f.Details["Value"], f.File)
	}

	// Fold single-token handles into full names they plausibly abbreviate:
	// jsmith / smithj / j.smith all reduce to {john, smith}.
	merged := make(map[string]bool)
	for _, key := range order {
		b := buckets[key]
		if b == nil || len(b.tokens) != 1 || merged[key] {
			continue
		}
		handle := b.tokens[0]
		for _, otherKey := range order {
			ob := buckets[otherKey]
			if ob == nil || otherKey == key || len(ob.tokens) < 2 {
				continue
			}
			if handleMatchesName(handle, ob.tokens) {
				for a := range b.aliases {
					ob.aliases[a] = true
				}
				for f := range b.files {
					ob.files[f] = true
				}
				merged[key] = true
				break
			}
		}
	}

	// Attach emails and software seen in the same file as the person.
	fileEmails := make(map[string][]string)
	fileSoftware := make(map[string][]string)
	for _, f := range findings {
		switch f.Category {
		case CategoryEmail:
			fileEmails[f.File] = append(fileEmails[f.File], f.Details["Value"])
		case CategorySoftware:
			fileSoftware[f.File] = append(fileSoftware[f.File], f.Details["Value"])
		}
	}

	var out []Identity
	for _, key := range order {
		if merged[key] {
			continue
		}
		b := buckets[key]
		if b == nil {
			continue
		}
		for file := range b.files {
			for _, e := range fileEmails[file] {
				addr := strings.ToLower(e)
				// Only claim an address for a person when the address itself
				// says so. Appearing in the same document proves nothing: a
				// press release names its author in the metadata and the press
				// contact in the footer, and they are different people. On
				// one site every one of twelve co-occurrence guesses was
				// wrong, including pairings that would have sent a targeted
				// mail to the wrong employee.
				if emailMatchesName(addr, b.tokens) {
					b.emails[addr] = true
				} else {
					b.nearby[addr] = true
				}
			}
			for _, s := range fileSoftware[file] {
				b.soft[s] = true
			}
		}
		id := Identity{
			Name:     b.display,
			Files:    len(b.files),
			Emails:   sortedKeys(b.emails),
			SeenWith: capSlice(sortedKeys(b.nearby), 5),
			Software: capSlice(sortedKeys(b.soft), 5),
		}
		for _, a := range sortedKeys(b.aliases) {
			if !strings.EqualFold(a, b.display) {
				id.Aliases = append(id.Aliases, a)
			}
		}
		out = append(out, id)
	}

	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Files != out[j].Files {
			return out[i].Files > out[j].Files
		}
		return out[i].Name < out[j].Name
	})
	return out
}

// handleMatchesName reports whether a single-token login handle is a plausible
// contraction of a full name.
func handleMatchesName(handle string, tokens []string) bool {
	if len(tokens) < 2 {
		return false
	}
	first, last := tokens[0], tokens[len(tokens)-1]
	candidates := []string{
		first + last,
		last + first,
		string(first[0]) + last,
		last + string(first[0]),
		first + string(last[0]),
	}
	for _, c := range candidates {
		if handle == c {
			return true
		}
	}
	return false
}

func scoreDisplay(name string) int {
	score := 0
	if strings.ContainsAny(name, " ") {
		score += 4
	}
	if name != strings.ToUpper(name) {
		score += 2
	}
	if name != strings.ToLower(name) {
		score++
	}
	return score
}

// --- email pattern -----------------------------------------------------------

// emailPatterns are the formats worth testing, most specific first.
var emailPatterns = []struct {
	name  string
	build func(first, last string) string
}{
	{"{first}.{last}", func(f, l string) string { return f + "." + l }},
	{"{f}{last}", func(f, l string) string { return string(f[0]) + l }},
	{"{first}{last}", func(f, l string) string { return f + l }},
	{"{first}_{last}", func(f, l string) string { return f + "_" + l }},
	{"{last}.{first}", func(f, l string) string { return l + "." + f }},
	{"{f}.{last}", func(f, l string) string { return string(f[0]) + "." + l }},
	{"{first}.{l}", func(f, l string) string { return f + "." + string(l[0]) }},
	{"{last}{f}", func(f, l string) string { return l + string(f[0]) }},
	{"{first}", func(f, l string) string { return f }},
}

// inferEmailPattern works out how the organisation formats an address by
// testing each candidate format against the addresses actually observed.
func inferEmailPattern(domain string, emails []string, identities []Identity) *EmailPattern {
	if len(emails) == 0 || len(identities) == 0 {
		return nil
	}

	// Only addresses on the target's own domain describe its format.
	corpDomain := ""
	byDomain := make(map[string][]string)
	for _, e := range emails {
		at := strings.LastIndex(e, "@")
		if at < 0 {
			continue
		}
		d := strings.ToLower(e[at+1:])
		byDomain[d] = append(byDomain[d], strings.ToLower(e[:at]))
	}
	best := 0
	for d, locals := range byDomain {
		if !strings.HasSuffix(d, domain) && !strings.HasSuffix(domain, d) {
			continue
		}
		if len(locals) > best {
			best, corpDomain = len(locals), d
		}
	}
	if corpDomain == "" {
		// Fall back to the most common domain seen at all.
		for d, locals := range byDomain {
			if len(locals) > best {
				best, corpDomain = len(locals), d
			}
		}
	}
	if corpDomain == "" {
		return nil
	}

	locals := make(map[string]bool)
	for _, l := range byDomain[corpDomain] {
		locals[l] = true
	}

	scores := make(map[string]int)
	for _, id := range identities {
		tokens := nameTokens(id.Name)
		if len(tokens) < 2 {
			continue
		}
		first, last := tokens[0], tokens[len(tokens)-1]
		for _, p := range emailPatterns {
			if locals[p.build(first, last)] {
				scores[p.name]++
			}
		}
	}

	bestName, bestScore := "", 0
	for _, p := range emailPatterns {
		if scores[p.name] > bestScore {
			bestName, bestScore = p.name, scores[p.name]
		}
	}

	// The addresses also have a shape of their own, independent of whether any
	// of them belongs to a person named in document metadata. On one site
	// exactly one address cross-matched while six were plainly first.last, so
	// taking the cross-match alone reported the right format at the wrong
	// confidence. Whichever line of evidence is stronger wins.
	shaped := inferPatternFromShape(corpDomain, locals)
	if bestScore == 0 {
		return shaped
	}
	if shaped != nil && shaped.Pattern == bestName+"@"+corpDomain && shaped.Evidence > bestScore {
		// Same answer, better support.
		return shaped
	}
	if shaped != nil && shaped.Evidence > bestScore*2 {
		// The shape disagrees and is much better supported.
		return shaped
	}

	confidence := "low"
	switch {
	case bestScore >= 5:
		confidence = "high"
	case bestScore >= 2:
		confidence = "medium"
	}

	return &EmailPattern{
		Pattern:    bestName + "@" + corpDomain,
		Domain:     corpDomain,
		Confidence: confidence,
		Evidence:   bestScore,
		Samples:    len(locals),
	}
}

// projectEmails applies the inferred format to every identity that has no
// known address, producing the candidate list an operator carries forward.
func projectEmails(pattern *EmailPattern, identities []Identity, known []string) []string {
	var builder func(first, last string) string
	prefix := strings.TrimSuffix(pattern.Pattern, "@"+pattern.Domain)
	for _, p := range emailPatterns {
		if p.name == prefix {
			builder = p.build
			break
		}
	}
	if builder == nil {
		return nil
	}

	seen := make(map[string]bool)
	for _, k := range known {
		seen[strings.ToLower(k)] = true
	}

	var out []string
	for _, id := range identities {
		tokens := nameTokens(id.Name)
		if len(tokens) < 2 {
			continue
		}
		addr := strings.ToLower(builder(tokens[0], tokens[len(tokens)-1]) + "@" + pattern.Domain)
		addr = stripAccents(addr)
		if seen[addr] {
			continue
		}
		seen[addr] = true
		out = append(out, addr)
	}
	sort.Strings(out)
	return out
}

// stripAccents folds accented characters to ASCII, which is what mail systems
// almost always do when deriving an address from a name.
func stripAccents(s string) string {
	repl := strings.NewReplacer(
		"á", "a", "à", "a", "ä", "a", "â", "a", "ã", "a", "å", "a",
		"é", "e", "è", "e", "ë", "e", "ê", "e",
		"í", "i", "ì", "i", "ï", "i", "î", "i",
		"ó", "o", "ò", "o", "ö", "o", "ô", "o", "õ", "o",
		"ú", "u", "ù", "u", "ü", "u", "û", "u",
		"ñ", "n", "ç", "c", "ý", "y", "ß", "ss",
	)
	return repl.Replace(s)
}

// --- software inventory ------------------------------------------------------

// eolProducts flags software generations that are out of support. The note is
// what turns a metadata curiosity into a reportable finding.
var eolProducts = []struct {
	match string
	note  string
}{
	{"microsoft office word 2007", "Office 2007 — end of support Oct 2017"},
	{"microsoft word 2010", "Office 2010 — end of support Oct 2020"},
	{"microsoft word 2013", "Office 2013 — end of support Apr 2023"},
	{"microsoft office powerpoint 2007", "Office 2007 — end of support Oct 2017"},
	{"microsoft excel 2007", "Office 2007 — end of support Oct 2017"},
	{"microsoft excel 2010", "Office 2010 — end of support Oct 2020"},
	{"acrobat distiller 5", "Distiller 5 — released 2001"},
	{"acrobat distiller 6", "Distiller 6 — released 2003"},
	{"acrobat distiller 7", "Distiller 7 — released 2005"},
	{"acrobat distiller 8", "Distiller 8 — released 2006"},
	{"acrobat distiller 9", "Distiller 9 — released 2008"},
	{"pdfcreator 1.", "PDFCreator 1.x — released 2011 or earlier"},
	{"openoffice.org", "OpenOffice.org — superseded by LibreOffice in 2011"},
	{"windows xp", "Windows XP — end of support Apr 2014"},
	{"windows 7", "Windows 7 — end of support Jan 2020"},
	{"mac os x 10.", "macOS 10.x — out of support"},
}

// softwareInventory aggregates the software column into a picture of the
// organisation's standard build.
func softwareInventory(findings []Finding) []SoftwareEntry {
	counts := make(map[string]int)
	for _, f := range findings {
		if f.Category != CategorySoftware {
			continue
		}
		val := strings.TrimSpace(f.Details["Value"])
		if val != "" {
			counts[val]++
		}
	}

	var out []SoftwareEntry
	for val, n := range counts {
		entry := SoftwareEntry{Product: val, Count: n}
		if m := versionInName.FindStringSubmatch(val); m != nil {
			entry.Version = m[1]
			entry.Product = strings.TrimSpace(versionInName.ReplaceAllString(val, ""))
		}
		lower := strings.ToLower(val)
		for _, eol := range eolProducts {
			if strings.Contains(lower, eol.match) {
				entry.Note = eol.note
				break
			}
		}
		out = append(out, entry)
	}

	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Product < out[j].Product
	})
	if len(out) > 100 {
		out = out[:100]
	}
	return out
}

// --- activity ----------------------------------------------------------------

var dateFields = []string{"CreationDate", "ModDate", "Created", "Modified", "Date", "DateTime", "DateTimeOriginal", "MetadataDate", "SourceModified"}

// activityProfile histograms authoring times. The hour distribution describes
// the working day and the UTC offsets describe where the desks are — both from
// timestamps the extractor was already collecting and then discarding.
func activityProfile(results []MetadataResult) *ActivityProfile {
	prof := &ActivityProfile{
		HourHistogram: make(map[string]int),
		Timezones:     make(map[string]int),
	}

	for _, r := range results {
		if r.Error != "" {
			continue
		}
		for _, field := range dateFields {
			val, ok := r.Fields[field]
			if !ok {
				continue
			}
			hour, tz, date, ok := parseMetadataDate(val)
			if !ok {
				continue
			}
			prof.Samples++
			prof.HourHistogram[fmt.Sprintf("%02d", hour)]++
			if tz != "" {
				prof.Timezones[tz]++
			}
			if prof.EarliestDate == "" || date < prof.EarliestDate {
				prof.EarliestDate = date
			}
			if date > prof.LatestDate {
				prof.LatestDate = date
			}
		}
	}

	if prof.Samples == 0 {
		return nil
	}

	// Report the contiguous 9-hour window holding the most activity.
	bestStart, bestSum := 0, -1
	for start := 0; start < 24; start++ {
		sum := 0
		for k := 0; k < 9; k++ {
			sum += prof.HourHistogram[fmt.Sprintf("%02d", (start+k)%24)]
		}
		if sum > bestSum {
			bestStart, bestSum = start, sum
		}
	}
	if bestSum > 0 {
		prof.PeakHours = fmt.Sprintf("%02d:00–%02d:00 (%d%% of activity)",
			bestStart, (bestStart+9)%24, bestSum*100/prof.Samples)
	}
	return prof
}

// parseMetadataDate handles the PDF D:YYYYMMDDHHmmSS+HH'MM' form and ISO 8601.
func parseMetadataDate(val string) (hour int, tz, date string, ok bool) {
	if m := pdfDateRe.FindStringSubmatch(val); m != nil {
		h, err := strconv.Atoi(m[4])
		if err != nil || h > 23 {
			return 0, "", "", false
		}
		// A PDF date ending in Z is UTC. The offset group also matches the
		// two digits that can follow it, so testing for a bare "Z" left
		// "Z00" in hand and appending the minutes produced "Z00:00" — a
		// timezone that does not exist, reported to the operator as if it did.
		offset := m[7]
		switch {
		case offset == "":
		case offset[0] == 'Z' || offset[0] == 'z':
			offset = "+00:00"
		default:
			if m[8] != "" {
				offset += ":" + m[8]
			} else {
				offset += ":00"
			}
		}
		return h, offset, m[1] + "-" + m[2] + "-" + m[3], true
	}
	if m := isoDateRe.FindStringSubmatch(val); m != nil {
		h, err := strconv.Atoi(m[4])
		if err != nil || h > 23 {
			return 0, "", "", false
		}
		offset := m[7]
		if offset == "Z" {
			offset = "+00:00"
		}
		return h, offset, m[1] + "-" + m[2] + "-" + m[3], true
	}
	return 0, "", "", false
}

// --- GPS ---------------------------------------------------------------------

// clusterGPS groups coordinates that fall within roughly a kilometre of each
// other, so a hundred photographs resolve to the handful of sites they were
// actually taken at.
func clusterGPS(findings []Finding) []GPSCluster {
	var pts [][2]float64
	for _, f := range findings {
		if f.Category != CategoryGPS {
			continue
		}
		lat, err1 := strconv.ParseFloat(f.Details["Latitude"], 64)
		lon, err2 := strconv.ParseFloat(f.Details["Longitude"], 64)
		if err1 != nil || err2 != nil {
			continue
		}
		pts = append(pts, [2]float64{lat, lon})
	}
	if len(pts) == 0 {
		return nil
	}

	const threshold = 0.01 // ~1.1 km of latitude
	var clusters []GPSCluster
	for _, p := range pts {
		placed := false
		for i := range clusters {
			if math.Abs(clusters[i].Latitude-p[0]) < threshold &&
				math.Abs(clusters[i].Longitude-p[1]) < threshold {
				// Running mean keeps the centroid honest as points arrive.
				n := float64(clusters[i].Count)
				clusters[i].Latitude = (clusters[i].Latitude*n + p[0]) / (n + 1)
				clusters[i].Longitude = (clusters[i].Longitude*n + p[1]) / (n + 1)
				clusters[i].Count++
				placed = true
				break
			}
		}
		if !placed {
			clusters = append(clusters, GPSCluster{Latitude: p[0], Longitude: p[1], Count: 1})
		}
	}

	for i := range clusters {
		clusters[i].MapsURL = fmt.Sprintf("https://maps.google.com/?q=%.6f,%.6f",
			clusters[i].Latitude, clusters[i].Longitude)
	}
	sort.SliceStable(clusters, func(i, j int) bool { return clusters[i].Count > clusters[j].Count })
	return clusters
}

// --- helpers -----------------------------------------------------------------

func uniqueValues(findings []Finding, cat FindingCategory, max int) []string {
	seen := make(map[string]bool)
	var out []string
	for _, f := range findings {
		if f.Category != cat {
			continue
		}
		v := strings.TrimSpace(f.Details["Value"])
		key := strings.ToLower(v)
		if v == "" || seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, v)
		if len(out) >= max {
			break
		}
	}
	sort.Strings(out)
	return out
}

func sortedKeys(m map[string]bool) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func capSlice(s []string, n int) []string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// emailMatchesName reports whether an address plausibly belongs to a person.
//
// The local part has to actually contain a piece of the name. Anything looser
// turns "these appeared in the same file" into "this is their address", which
// is a claim the evidence does not support.
func emailMatchesName(addr string, tokens []string) bool {
	at := strings.Index(addr, "@")
	if at <= 0 || len(tokens) == 0 {
		return false
	}
	local := strings.ToLower(addr[:at])
	// Reduce the local part to its alphabetic runs so first.last, first_last
	// and firstlast all compare the same way.
	parts := nameTokenSplit.Split(local, -1)
	joined := strings.Join(parts, "")

	matched := 0
	for _, t := range tokens {
		if len(t) < 3 {
			continue
		}
		t = stripAccents(t)
		for _, p := range parts {
			if stripAccents(p) == t {
				matched++
				break
			}
		}
		if matched == 0 && strings.Contains(stripAccents(joined), t) {
			matched++
		}
	}
	if matched > 0 {
		return true
	}

	// An initial-plus-surname handle: jsmith for John Smith.
	if len(tokens) >= 2 {
		first, last := stripAccents(tokens[0]), stripAccents(tokens[len(tokens)-1])
		if len(first) > 0 && len(last) > 2 {
			for _, candidate := range []string{
				first[:1] + last, last + first[:1], first + last[:1],
			} {
				if stripAccents(joined) == candidate {
					return true
				}
			}
		}
	}
	return false
}

// functionalMailbox matches an address that belongs to a desk rather than a
// person: a city office, a team, a service.
func functionalMailbox(local string) bool {
	switch local {
	case "info", "contact", "hello", "press", "media", "sales", "support",
		"admin", "office", "enquiries", "enquiry", "hr", "careers", "jobs",
		"marketing", "legal", "privacy", "compliance", "quality", "security",
		"informationsecurity", "esg", "general", "mail", "team", "help":
		return true
	}
	return false
}

// inferPatternFromShape derives the address format from the addresses alone,
// for the common case where the people named in document metadata and the
// people whose addresses appear in those documents do not overlap.
func inferPatternFromShape(domain string, locals map[string]bool) *EmailPattern {
	shape := map[string]int{}
	considered := 0

	for local := range locals {
		if functionalMailbox(local) {
			continue
		}
		parts := nameTokenSplit.Split(strings.ToLower(local), -1)
		var words []string
		for _, p := range parts {
			if len(p) >= 2 {
				words = append(words, p)
			}
		}
		if len(words) != 2 {
			continue
		}
		considered++
		switch {
		case strings.Contains(local, "."):
			shape["{first}.{last}"]++
		case strings.Contains(local, "_"):
			shape["{first}_{last}"]++
		case strings.Contains(local, "-"):
			shape["{first}-{last}"]++
		}
	}

	best, bestN := "", 0
	for name, n := range shape {
		if n > bestN {
			best, bestN = name, n
		}
	}
	// Two examples is the minimum that distinguishes a format from a coincidence.
	if bestN < 2 {
		return nil
	}

	confidence := "low"
	switch {
	case bestN >= 6:
		confidence = "high"
	case bestN >= 3:
		confidence = "medium"
	}

	return &EmailPattern{
		Pattern:    best + "@" + domain,
		Domain:     domain,
		Confidence: confidence,
		Evidence:   bestN,
		Samples:    considered,
	}
}

// originFields are identifiers that stay with a document across saves and
// exports, so two files carrying the same value were produced from one source.
//
// RSIDRoot belongs here for the same reason and for Word documents rather than
// images: it is stamped when a document is first created and survives every
// later save, so two files sharing one were the same document before somebody
// saved a copy under a new name. Forensic work puts the false-positive rate
// around 2%.
var originFields = []string{"XMPOriginalDocumentID", "XMPDocumentID", "XMPDerivedFrom", "RSIDRoot"}

// linkBySharedOrigin groups published files that came out of the same original.
//
// A DocumentID survives editing, re-export and format changes. Two files on
// unrelated pages that carry the same one were made from a single source
// document — which links the pages, the teams that published them, and often
// points at a working file nobody intended to release. Filenames and author
// fields do not show that.
func linkBySharedOrigin(results []MetadataResult) []OriginGroup {
	byID := make(map[string]map[string]bool)

	for _, r := range results {
		if r.Error != "" || len(r.Fields) == 0 {
			continue
		}
		file := shortenURL(r.URL)
		for _, field := range originFields {
			id := strings.TrimSpace(r.Fields[field])
			if len(id) < 8 {
				continue
			}
			id = strings.TrimPrefix(strings.TrimPrefix(id, "xmp.did:"), "uuid:")
			if byID[id] == nil {
				byID[id] = make(map[string]bool)
			}
			byID[id][file] = true
		}
	}

	var out []OriginGroup
	for id, files := range byID {
		// One file per identifier is the normal case and says nothing.
		if len(files) < 2 {
			continue
		}
		// A CMS publishes one image at several sizes and every rendition
		// inherits the identifier. That they share an origin is arithmetic,
		// not intelligence. The finding is two *different* assets sharing one,
		// which is what says they came out of the same working file.
		if distinctAssets(files) < 2 {
			continue
		}
		g := OriginGroup{ID: id, Files: sortedKeys(files)}
		if len(g.Files) > 25 {
			g.Files = g.Files[:25]
		}
		out = append(out, g)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if len(out[i].Files) != len(out[j].Files) {
			return len(out[i].Files) > len(out[j].Files)
		}
		return out[i].ID < out[j].ID
	})
	if len(out) > 50 {
		out = out[:50]
	}
	return out
}

// renditionSuffix matches the size variants a CMS appends when it publishes an
// image: -1110x740, -1536x1023, _600x400, @2x, -scaled, -thumbnail.
var renditionSuffix = regexp.MustCompile(`(?i)([-_]\d{2,5}x\d{2,5}|@\d+x|[-_](?:scaled|thumb|thumbnail|small|medium|large|full))+$`)

// assetKey reduces a path to the identity of the underlying asset, so that a
// file and its renditions collapse to one.
func assetKey(file string) string {
	p := file
	if i := strings.IndexAny(p, "?#"); i >= 0 {
		p = p[:i]
	}
	if i := strings.LastIndex(p, "/"); i >= 0 {
		p = p[i+1:]
	}
	if i := strings.LastIndex(p, "."); i > 0 {
		p = p[:i]
	}
	p = strings.ToLower(p)
	// Applied repeatedly: "name-1536x1024-scaled" carries more than one.
	for {
		next := renditionSuffix.ReplaceAllString(p, "")
		if next == p {
			return next
		}
		p = next
	}
}

// distinctAssets counts how many genuinely different assets a set of paths
// represents.
func distinctAssets(files map[string]bool) int {
	keys := make(map[string]bool, len(files))
	for f := range files {
		keys[assetKey(f)] = true
	}
	return len(keys)
}

// --- per-person timeline -----------------------------------------------------

// fileDates maps each file to the authoring dates found in it.
func fileDates(results []MetadataResult) map[string][]string {
	out := make(map[string][]string)
	for _, r := range results {
		if r.Error != "" {
			continue
		}
		file := shortenURL(r.URL)
		for _, field := range dateFields {
			val, ok := r.Fields[field]
			if !ok {
				continue
			}
			if _, _, date, ok := parseMetadataDate(val); ok && date != "" {
				out[file] = append(out[file], date)
			}
		}
	}
	return out
}

// staleAfterYears is how long without a trace before somebody is described as
// having left. It is deliberately generous: people go quiet for a year without
// changing employer.
const staleAfterYears = 3

// applyActivityWindows dates each identity from the documents they authored.
//
// A name on its own does not say whether the person is still there. Somebody
// who last authored anything in 2016 has almost certainly moved on, and
// somebody active last month has not — which decides who is worth approaching
// and who is a dead end. The timestamps were already being extracted and then
// used only for an aggregate working-hours histogram.
func applyActivityWindows(identities []Identity, findings []Finding, dates map[string][]string) {
	// Which files each identity's names appear in.
	filesFor := make(map[string]map[string]bool)
	for _, f := range findings {
		if f.Category != CategoryUser {
			continue
		}
		key := identityKey(nameTokens(f.Details["Value"]))
		if key == "" {
			continue
		}
		if filesFor[key] == nil {
			filesFor[key] = make(map[string]bool)
		}
		filesFor[key][f.File] = true
	}

	newest := ""
	for _, ds := range dates {
		for _, d := range ds {
			if d > newest {
				newest = d
			}
		}
	}

	for i := range identities {
		key := identityKey(nameTokens(identities[i].Name))
		var first, last string
		for file := range filesFor[key] {
			for _, d := range dates[file] {
				if first == "" || d < first {
					first = d
				}
				if d > last {
					last = d
				}
			}
		}
		if first == "" {
			continue
		}
		identities[i].FirstSeen = first
		identities[i].LastSeen = last
		identities[i].Status = activityStatus(last, newest)
	}
}

// activityStatus compares a person's last trace against the most recent
// document in the corpus, so the judgement is relative to the target's own
// publishing rather than to today.
func activityStatus(last, newest string) string {
	if last == "" || newest == "" || len(last) < 4 || len(newest) < 4 {
		return ""
	}
	ly, err1 := strconv.Atoi(last[:4])
	ny, err2 := strconv.Atoi(newest[:4])
	if err1 != nil || err2 != nil {
		return ""
	}
	switch {
	case ny-ly >= staleAfterYears:
		return "dormant"
	case ny-ly >= 1:
		return "intermittent"
	default:
		return "current"
	}
}

// --- shared templates --------------------------------------------------------

// linkByTemplate groups documents built from the same template.
//
// A template lives on a share owned by a team, so documents that share one
// usually come from the same department even when their authors differ. It is
// the cheapest available signal for which side of an organisation a document
// came from.
func linkByTemplate(results []MetadataResult) []TemplateGroup {
	byTemplate := make(map[string]map[string]bool)
	for _, r := range results {
		if r.Error != "" {
			continue
		}
		tpl := strings.TrimSpace(r.Fields["AttachedTemplate"])
		if tpl == "" {
			tpl = strings.TrimSpace(r.Fields["Template"])
		}
		// "Normal.dotm" is Word's default and says nothing.
		if tpl == "" || strings.EqualFold(tpl, "Normal.dotm") || strings.EqualFold(tpl, "Normal") {
			continue
		}
		if byTemplate[tpl] == nil {
			byTemplate[tpl] = make(map[string]bool)
		}
		byTemplate[tpl][shortenURL(r.URL)] = true
	}

	var out []TemplateGroup
	for tpl, files := range byTemplate {
		if len(files) < 2 {
			continue
		}
		g := TemplateGroup{Template: tpl, Files: sortedKeys(files)}
		if len(g.Files) > 25 {
			g.Files = g.Files[:25]
		}
		out = append(out, g)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if len(out[i].Files) != len(out[j].Files) {
			return len(out[i].Files) > len(out[j].Files)
		}
		return out[i].Template < out[j].Template
	})
	return out
}

// --- metadata hygiene --------------------------------------------------------

// documentExtensions are the file types expected to carry an author.
var documentExtensions = map[string]bool{
	".pdf": true, ".docx": true, ".doc": true, ".xlsx": true, ".xls": true,
	".pptx": true, ".ppt": true, ".odt": true, ".ods": true, ".odp": true,
	".docm": true, ".xlsm": true, ".pptm": true,
}

// assessHygiene reports whether the target strips metadata before publishing.
//
// This cuts both ways and both are worth knowing. An organisation that never
// strips anything is simply open. One that strips consistently is telling you
// about its maturity — and the handful of files that still carry a name are
// the ones that escaped the process, which makes them more interesting than
// they would be somewhere careless, not less.
func assessHygiene(results []MetadataResult) *HygieneProfile {
	var docs, named int
	var leaks []string

	for _, r := range results {
		if r.Error != "" {
			continue
		}
		ext := strings.ToLower(path.Ext(urlPath(r.URL)))
		if !documentExtensions[ext] {
			continue
		}
		docs++
		hasName := false
		for _, f := range []string{"Author", "LastModifiedBy", "Creator", "CommentAuthors", "RevisionAuthors"} {
			if v := strings.TrimSpace(r.Fields[f]); v != "" && !looksLikeSoftware(v) {
				hasName = true
				break
			}
		}
		if hasName {
			named++
			leaks = append(leaks, shortenURL(r.URL))
		}
	}

	if docs < 10 {
		return nil // too few to say anything about a process
	}

	stripped := 100 * (docs - named) / docs
	p := &HygieneProfile{Documents: docs, Named: named, StrippedPct: stripped}

	switch {
	case stripped >= 90:
		p.Assessment = "metadata is stripped consistently; the files below escaped the process"
		if len(leaks) > 25 {
			leaks = leaks[:25]
		}
		p.Leaks = leaks
	case stripped >= 50:
		p.Assessment = "metadata is stripped inconsistently"
	default:
		p.Assessment = "metadata is not stripped before publishing"
	}
	return p
}

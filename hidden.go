package main

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"unicode"
)

// Hidden content: what is in the file but not on the page.
//
// A hidden column on its own means nothing, most spreadsheets have one. What
// matters is data that the reader has no way to see, so everything found here
// is compared with what the document does show, and only the rest is reported.

// Kinds of hidden content.
const (
	hiddenSheet    = "hidden-sheet"
	hiddenRows     = "hidden-rows"
	hiddenColumns  = "hidden-columns"
	hiddenPivot    = "pivot-data"
	hiddenExternal = "linked-workbook-data"
	hiddenEmbedded = "embedded-workbook"
	hiddenSlide    = "hidden-slide"
	hiddenDeleted  = "deleted-text"
	hiddenVanish   = "hidden-text"
	hiddenComments = "comments"
	hiddenCrop     = "cropped-image"
	hiddenCovered  = "covered-text"
)

// HiddenItem is one piece of content that the reader does not see.
type HiddenItem struct {
	Kind     string   `json:"kind"`
	Severity Severity `json:"severity"`
	// Sees and Has are the two halves of the finding: what the page shows and
	// what the file carries.
	Sees string `json:"reader_sees"`
	Has  string `json:"file_has"`
	// Count is how many cells, characters or records are not shown.
	Count   int      `json:"count"`
	Columns []string `json:"columns,omitempty"`
	// Data says which sensitive kinds of data were recognized.
	Data []string `json:"data,omitempty"`
	// Sample is masked unless --show-hidden is given.
	Sample []string `json:"sample,omitempty"`
}

// showHidden prints the hidden values as they are. It is off by default: the
// structure is enough to know whether a document needs a closer look, and
// nobody wants other people's data in a terminal or in a report.
var showHidden bool

const (
	maxHiddenItems   = 60
	maxHiddenSample  = 4
	maxHiddenColumns = 14
	maxSampleWidth   = 48
)

// --- values ------------------------------------------------------------------

// normValue makes two spellings of the same value comparable.
func normValue(s string) string {
	// Excel writes a line break inside a cell as _x000a_ in some places and as
	// the character in others.
	if strings.Contains(s, "_x") {
		s = excelEscape.ReplaceAllString(s, " ")
	}
	return strings.ToLower(strings.Join(strings.Fields(s), " "))
}

var excelEscape = regexp.MustCompile(`(?i)_x00(?:0[0-9a-f]|1[0-9a-f])_`)

// valueSet is the text that a document shows.
type valueSet map[string]bool

func (v valueSet) add(s string) {
	if n := normValue(s); n != "" {
		v[n] = true
	}
}

func (v valueSet) has(s string) bool { return v[normValue(s)] }

// trivialValue reports values that say nothing by themselves.
func trivialValue(s string) bool {
	n := normValue(s)
	if len([]rune(n)) < 2 {
		return true
	}
	switch n {
	case "true", "false", "yes", "no", "n/a", "#n/a", "#ref!", "#name?", "#value!", "total", "null", "none":
		return true
	}
	return false
}

// unseen returns the values that are not in the visible set, without repeats.
func (v valueSet) unseen(values []string) []string {
	done := make(map[string]bool)
	var out []string
	for _, s := range values {
		n := normValue(s)
		if n == "" || done[n] || v[n] || trivialValue(s) {
			continue
		}
		done[n] = true
		out = append(out, strings.TrimSpace(s))
	}
	return out
}

// --- what kind of data it is -------------------------------------------------

const (
	dataCredentials = "credentials"
	dataEmails      = "emails"
	dataPeople      = "people"
	dataPay         = "pay"
	dataIdentity    = "identity numbers"
	dataBank        = "bank details"
	dataPhones      = "phone numbers"
	dataAddresses   = "addresses"
	dataPaths       = "internal paths"
	dataCosts       = "costs and margins"
)

// headerKinds recognizes a column by its title. The titles are short, so the
// words are matched whole.
var headerKinds = []struct {
	kind string
	re   *regexp.Regexp
}{
	{dataCredentials, regexp.MustCompile(`(?i)\b(passwords?|passwd|pwd|api[ _-]?keys?|secrets?|contrase[nñ]as?|private key|access token)\b`)},
	{dataPay, regexp.MustCompile(`(?i)\b(salary|salaries|wages?|payroll|bonus|compensation|salarios?|sueldos?|n[oó]mina|gehalt|salaire)\b`)},
	{dataIdentity, regexp.MustCompile(`(?i)\b(ssn|social security|passport|national id|identification number|id number|n[uú]mero de identificaci[oó]n|c[eé]dula|dni|nif|nie|tax id|date of birth|dob|birth ?date|fecha de nacimiento)\b`)},
	{dataBank, regexp.MustCompile(`(?i)\b(iban|bic|swift|sort code|bank account|account number|routing number|cuenta bancaria)\b`)},
	{dataPeople, regexp.MustCompile(`(?i)\b(surname|last ?name|first ?name|full ?name|employee(?: name| id)?|staff name|customer name|client name|contact(?: name| person)|apellidos?|nombre completo|empleado|nachname|vorname)\b`)},
	{dataEmails, regexp.MustCompile(`(?i)\b(e-?mails?|email address|correo(?: electr[oó]nico)?)\b`)},
	{dataPhones, regexp.MustCompile(`(?i)\b(phone|telephone|mobile|cell ?phone|tel[eé]fono|m[oó]vil)\b`)},
	{dataAddresses, regexp.MustCompile(`(?i)\b(home address|street address|address line|postcode|postal code|zip code|direcci[oó]n)\b`)},
	{dataCosts, regexp.MustCompile(`(?i)\b(margins?|markup|unit cost|cost price|net price|discounts?|purchase price|margen|coste|descuento)\b`)},
}

var (
	countryListRe = regexp.MustCompile(`(?i)\b(country|subdivision|currency|language)[ _-]?(code|name|list)s?\b`)
	hiddenEmailRe = regexp.MustCompile(`(?i)\b[a-z0-9._%+\-]{1,64}@[a-z0-9.\-]{1,190}\.[a-z]{2,24}\b`)
	hiddenPhoneRe = regexp.MustCompile(`\+\d{1,3}[ .\-]?\(?\d{1,4}\)?(?:[ .\-]?\d{2,4}){2,4}`)
	hiddenIBANRe  = regexp.MustCompile(`\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){3,7}(?: ?[A-Z0-9]{1,4})?\b`)
	hiddenUNCRe   = regexp.MustCompile(`(?i)(?:\\\\[a-z0-9._\-]{2,}\\[^\s"]{2,}|\b[a-z]:\\(?:users|documents and settings)\\[^\s"\\]{2,})`)
)

// minContacts is how many different addresses make a list of people. One or
// two are usually the author or a help desk.
const minContacts = 3

// dataKinds says which sensitive kinds of data appear in a set of values.
// rows is how many records there are, so that an empty template with a
// "Surname" column is not taken for a list of names.
func dataKinds(columns, values []string, rows int) []string {
	found := make(map[string]bool)
	if rows >= 3 {
		for _, c := range columns {
			if len(c) > 60 {
				continue
			}
			for _, h := range headerKinds {
				if h.re.MatchString(c) {
					found[h.kind] = true
				}
			}
		}
	}

	emails, phones := map[string]bool{}, map[string]bool{}
	for _, v := range values {
		for _, m := range hiddenEmailRe.FindAllString(v, 50) {
			// In a sheet, an address inside a long text is a help desk in the
			// instructions of a form, and "name@xxx.com" is an example.
			if m = strings.ToLower(m); rows > 0 && len(v) > 150 || strings.Contains(m, "xxx") {
				continue
			}
			emails[m] = true
		}
		for _, m := range hiddenPhoneRe.FindAllString(v, 50) {
			phones[m] = true
		}
		if hiddenIBANRe.MatchString(v) && validIBAN(hiddenIBANRe.FindString(v)) {
			found[dataBank] = true
		}
		if hiddenUNCRe.MatchString(v) {
			found[dataPaths] = true
		}
		for _, re := range secretPatterns {
			if re.MatchString(v) {
				found[dataCredentials] = true
			}
		}
	}
	// A list of countries has a full name too.
	for _, c := range columns {
		if countryListRe.MatchString(c) {
			delete(found, dataPeople)
		}
	}
	// The column title alone is not enough for these two, the values are easy
	// to recognize.
	delete(found, dataEmails)
	if len(emails) >= minContacts {
		found[dataEmails] = true
	}
	if len(phones) >= minContacts {
		found[dataPhones] = true
	}

	var out []string
	for _, k := range []string{dataCredentials, dataPay, dataIdentity, dataBank, dataPeople, dataEmails, dataPhones, dataAddresses, dataPaths, dataCosts} {
		if found[k] {
			out = append(out, k)
		}
	}
	return out
}

// ibanLength is the length of an account number in each country.
var ibanLength = map[string]int{
	"AD": 24, "AE": 23, "AT": 20, "BE": 16, "BG": 22, "BR": 29, "CH": 21, "CY": 28, "CZ": 24, "DE": 22,
	"DK": 18, "EE": 20, "ES": 24, "FI": 18, "FR": 27, "GB": 22, "GI": 23, "GR": 27, "HR": 21, "HU": 28,
	"IE": 22, "IL": 23, "IS": 26, "IT": 27, "LI": 21, "LT": 20, "LU": 20, "LV": 21, "MC": 27, "MT": 31,
	"NL": 18, "NO": 15, "PL": 28, "PT": 25, "RO": 24, "RS": 22, "SA": 24, "SE": 24, "SI": 19, "SK": 24,
	"TR": 26, "UA": 29,
}

// validIBAN checks the control digits, because many product codes look alike.
func validIBAN(s string) bool {
	s = strings.ToUpper(strings.ReplaceAll(s, " ", ""))
	if len(s) < 15 || ibanLength[s[:2]] != len(s) {
		return false
	}
	mod := 0
	for _, r := range s[4:] + s[:4] {
		switch {
		case r >= '0' && r <= '9':
			mod = (mod*10 + int(r-'0')) % 97
		case r >= 'A' && r <= 'Z':
			mod = (mod*100 + int(r-'A') + 10) % 97
		default:
			return false
		}
	}
	return mod == 1
}

// severityOf ranks an item by the data it carries and by its size.
func severityOf(data []string, count int) Severity {
	sev := SeverityInfo
	if count >= 100 {
		sev = SeverityInteresting
	}
	for _, k := range data {
		switch k {
		case dataCredentials, dataPay, dataIdentity, dataBank, dataPeople, dataEmails:
			return SeverityNotable
		default:
			sev = SeverityInteresting
		}
	}
	return sev
}

// --- masking -----------------------------------------------------------------

// maskValue keeps the shape of a value and hides its content: the first letter
// of each word stays, the rest of the letters and all the digits go.
func maskValue(s string) string {
	words := strings.Fields(s)
	masked := make([]string, 0, len(words))
	single := func(i int) bool { return i >= 0 && i < len(words) && len([]rune(words[i])) == 1 }
	for i, w := range words {
		var b strings.Builder
		inWord := single(i) && single(i-1) // t i t l e s  w r i t t e n  l i k e  t h i s
		for _, r := range w {
			switch {
			case unicode.IsDigit(r), unicode.IsLetter(r) && inWord:
				b.WriteRune('•')
				inWord = true
			case unicode.IsLetter(r):
				b.WriteRune(r)
				inWord = true
			default:
				b.WriteRune(r)
				inWord = false
			}
		}
		masked = append(masked, b.String())
	}
	return truncateRunes(strings.Join(masked, " "), maxSampleWidth)
}

// sampleOf picks a few values for the output. The most telling ones go first.
func sampleOf(values []string) []string {
	rank := func(v string) int {
		switch {
		case hiddenEmailRe.MatchString(v):
			return 0
		case strings.ContainsFunc(v, unicode.IsLetter) && len(v) > 3:
			return 1
		}
		return 2
	}
	picked := append([]string(nil), values...)
	sort.SliceStable(picked, func(i, j int) bool { return rank(picked[i]) < rank(picked[j]) })

	limit := maxHiddenSample
	if showHidden {
		limit = 200
	}
	var out []string
	seen := map[string]bool{}
	for _, v := range picked {
		if len(out) >= limit {
			break
		}
		if showHidden {
			v = truncateRunes(strings.Join(strings.Fields(v), " "), 400)
		} else {
			v = maskValue(v)
		}
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}

func truncateRunes(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}

// titleWord matches the words that column titles are made of.
var titleWord = regexp.MustCompile(`(?i)(^|[^\pL])(` +
	`(sur|last|first|full|user|file|host|company)?name|e-?mail|mail|phone|mobile|date|day|month|year|quarter|period|time|start|end|id|code|number|num|no|nr|ref|reference|` +
	`price|pricing|cost|total|subtotal|amount|sum|budget|revenue|sales|margin|discount|tax|vat|currency|rate|salary|wage|bonus|fee|balance|msrp|list|` +
	`item|product|part|sku|model|description|desc|details|type|category|class|group|size|unit|units|qty|quantity|weight|color|version|` +
	`customer|client|supplier|vendor|contact|employee|staff|manager|owner|author|role|position|title|job|department|dept|team|office|location|site|` +
	`address|street|city|state|region|country|zip|postcode|postal|status|priority|notes?|comments?|remarks?|source|url|link|key|value|user|login|password|account|iban|bank|` +
	`headcount|people|count|score|percent|share|project|task|action|due|created|updated|approved|` +
	`nombre|apellidos?|correo|tel[eé]fono|fecha|d[ií]a|mes|a[nñ]o|c[oó]digo|n[uú]mero|precio|coste|importe|cantidad|producto|descripci[oó]n|tipo|cliente|proveedor|puesto|departamento|direcci[oó]n|ciudad|provincia|pa[ií]s|estado|usuario|contrase[nñ]a|cuenta|sueldo|salario|dni|nif|` +
	`nom|pr[eé]nom|courriel|t[eé]l[eé]phone|prix|co[uû]t|montant|quantit[eé]|adresse|ville|pays|statut|` +
	`vorname|nachname|telefon|datum|preis|kosten|betrag|menge|artikel|beschreibung|kunde|lieferant|stadt|land|gehalt` +
	`)s?($|[^\pL])`)

var longNumber = regexp.MustCompile(`\d{4,}`)

// cleanColumns prepares column titles for the output. A title is structure and
// not data, so it is shown as it is. The first row of a sheet can also be data,
// or a form with labels and values: what does not look like a title is masked.
func cleanColumns(cols []string) []string {
	titles := 0
	for _, c := range cols {
		if titleWord.MatchString(c) {
			titles++
		}
	}
	mostly := titles >= 2 && titles*2 >= len(cols)
	var out []string
	seen := map[string]bool{}
	for _, c := range cols {
		c = strings.Join(strings.Fields(c), " ")
		if c == "" || seen[c] {
			continue
		}
		seen[c] = true
		label := strings.HasSuffix(c, ":") && titleWord.MatchString(c)
		title := (mostly || label) && !longNumber.MatchString(c) && len(c) <= 60 &&
			!hiddenEmailRe.MatchString(c) && !hiddenPhoneRe.MatchString(c)
		if !showHidden && !title {
			c = maskValue(c)
		}
		out = append(out, truncateRunes(c, 40))
		if len(out) >= maxHiddenColumns {
			break
		}
	}
	return out
}

// --- helpers for the parsers ---------------------------------------------------

// addHidden appends an item to a result, up to a limit.
func addHidden(result *MetadataResult, items ...HiddenItem) {
	for _, it := range items {
		if len(result.Hidden) >= maxHiddenItems {
			return
		}
		result.Hidden = append(result.Hidden, it)
	}
}

// textItem builds an item for running text, such as deleted paragraphs.
func textItem(kind, sees, has string, parts []string) (HiddenItem, bool) {
	total := 0
	for _, p := range parts {
		total += len([]rune(strings.TrimSpace(p)))
	}
	if total == 0 {
		return HiddenItem{}, false
	}
	data := dataKinds(nil, parts, 0)
	sev := severityOf(data, 0)
	if total >= 40 && sev == SeverityInfo {
		sev = SeverityInteresting
	}
	return HiddenItem{
		Kind: kind, Severity: sev, Sees: sees,
		Has:   fmt.Sprintf(has, total),
		Count: total, Data: data, Sample: sampleOf(parts),
	}, true
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

func quoteNames(names []string, max int) string {
	extra := 0
	if len(names) > max {
		extra = len(names) - max
		names = names[:max]
	}
	q := make([]string, len(names))
	for i, n := range names {
		q[i] = truncateRunes(n, 32)
	}
	s := strings.Join(q, ", ")
	if extra > 0 {
		s += fmt.Sprintf(" and %d more", extra)
	}
	return s
}

// --- findings ------------------------------------------------------------------

// detectHidden turns the hidden content of a document into findings.
func detectHidden(r MetadataResult, filePath string) []Finding {
	var out []Finding
	for _, h := range r.Hidden {
		d := map[string]string{"Value": h.Has, "Field": h.Kind, "Sees": h.Sees}
		if len(h.Columns) > 0 {
			d["Columns"] = strings.Join(h.Columns, ", ")
		}
		if len(h.Data) > 0 {
			d["Data"] = strings.Join(h.Data, ", ")
		}
		if len(h.Sample) > 0 {
			d["Sample"] = strings.Join(h.Sample, " | ")
		}
		out = append(out, Finding{
			Category: CategoryHidden, Severity: h.Severity, Confidence: "high",
			File: filePath, Details: d,
		})
	}
	return out
}

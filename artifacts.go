package main

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// Output beyond the single JSON blob: the per-category files an operator feeds
// into the next tool, an NDJSON stream for long scans, and a diff against a
// previous run so continuous monitoring reports only what changed.

// emitStreamRecord writes one NDJSON record as soon as a file is processed.
// A long scan that is interrupted previously lost everything, because output
// happened only at the very end.
func emitStreamRecord(res MetadataResult) {
	enc := json.NewEncoder(os.Stdout)
	enc.Encode(res)
}

// applyDiff removes findings that were already present in a previous run.
func applyDiff(cfg *Config, findings []Finding) []Finding {
	if cfg.DiffFile == "" {
		return findings
	}
	data, err := os.ReadFile(cfg.DiffFile)
	if err != nil {
		red.Fprintf(os.Stderr, "Error: cannot read --diff file: %v\n", err)
		return findings
	}
	var prev JSONOutput
	if err := json.Unmarshal(data, &prev); err != nil {
		red.Fprintf(os.Stderr, "Error: --diff file is not exifray JSON: %v\n", err)
		return findings
	}

	seen := make(map[string]bool, len(prev.Findings))
	for _, f := range prev.Findings {
		seen[findingKey(f)] = true
	}

	var out []Finding
	for _, f := range findings {
		if !seen[findingKey(f)] {
			out = append(out, f)
		}
	}
	if !cfg.Quiet && !cfg.JSON {
		dim.Fprintf(os.Stderr, "  Diff against %s: %d new of %d findings\n",
			filepath.Base(cfg.DiffFile), len(out), len(findings))
	}
	return out
}

func findingKey(f Finding) string {
	if f.Category == CategoryGPS {
		return string(f.Category) + "|" + f.Details["Latitude"] + "," + f.Details["Longitude"]
	}
	key := string(f.Category) + "|" + strings.ToLower(f.Details["Value"])
	if f.Category == CategoryHidden {
		key += "|" + f.File
	}
	return key
}

// writeArtifacts writes the per-category files that feed the next stage of an
// engagement: a user list, an address list, the candidate addresses derived
// from the inferred pattern, a software inventory, and GPS as KML.
func writeArtifacts(cfg *Config, domain string, findings []Finding, intel *Intel, urls []string) error {
	if cfg.OutputDir == "" {
		return nil
	}
	dir := filepath.Join(cfg.OutputDir, sanitizeFilename(domain))
	if err := os.MkdirAll(dir, 0755); err != nil {
		return fmt.Errorf("failed to create output dir: %w", err)
	}

	write := func(name string, lines []string) error {
		if len(lines) == 0 {
			return nil
		}
		path := filepath.Join(dir, name)
		return os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0644)
	}

	if err := write("urls.txt", urls); err != nil {
		return err
	}
	if err := write("emails.txt", uniqueValues(findings, CategoryEmail, 100000)); err != nil {
		return err
	}
	if err := write("paths.txt", uniqueValues(findings, CategoryPath, 100000)); err != nil {
		return err
	}
	if err := write("hosts.txt", uniqueValues(findings, CategoryHostname, 100000)); err != nil {
		return err
	}

	if err := write("hidden.txt", hiddenLines(findings)); err != nil {
		return err
	}

	if intel != nil {
		var users []string
		for _, id := range intel.Identities {
			users = append(users, id.Name)
		}
		if err := write("users.txt", users); err != nil {
			return err
		}
		if err := write("candidate-emails.txt", intel.CandidateEmails); err != nil {
			return err
		}

		if len(intel.Software) > 0 {
			if err := writeSoftwareCSV(filepath.Join(dir, "software.csv"), intel.Software); err != nil {
				return err
			}
		}

		if len(intel.GPSClusters) > 0 {
			if err := os.WriteFile(filepath.Join(dir, "gps.kml"), []byte(buildKML(domain, intel.GPSClusters)), 0644); err != nil {
				return err
			}
		}
	}

	if err := os.WriteFile(filepath.Join(dir, "report.md"), []byte(buildMarkdownReport(domain, findings, intel)), 0644); err != nil {
		return err
	}
	if cfg.HTMLReport {
		if err := writeHTMLReport(filepath.Join(dir, "report.html"), domain, findings, intel); err != nil {
			return err
		}
	}

	if !cfg.Quiet && !cfg.JSON {
		dim.Fprintf(os.Stderr, "  Artifacts written to %s/\n", dir)
	}
	return nil
}

// hiddenLines lists the hidden content, one finding per line.
func hiddenLines(findings []Finding) []string {
	var out []string
	for _, f := range findings {
		if f.Category != CategoryHidden {
			continue
		}
		line := fmt.Sprintf("%s\t%s\treader sees: %s\tfile has: %s", f.Severity, f.File, f.Details["Sees"], f.Details["Value"])
		if d := f.Details["Data"]; d != "" {
			line += "\tdata: " + d
		}
		out = append(out, line)
	}
	return out
}

func sanitizeFilename(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '-', r == '_':
			b.WriteRune(r)
		default:
			b.WriteRune('_')
		}
	}
	out := b.String()
	// "." and ".." survive the character filter above but would relocate the
	// output directory. The label can originate in a user-supplied URL list,
	// so it is not trusted.
	out = strings.Trim(out, ".")
	if out == "" {
		return "scan"
	}
	return out
}

func buildKML(domain string, clusters []GPSCluster) string {
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>` + "\n")
	b.WriteString(`<kml xmlns="http://www.opengis.net/kml/2.2"><Document>` + "\n")
	fmt.Fprintf(&b, "<name>exifray — %s</name>\n", xmlEscape(domain))
	for i, c := range clusters {
		fmt.Fprintf(&b, "<Placemark><name>Site %d (%d photo(s))</name>", i+1, c.Count)
		fmt.Fprintf(&b, "<Point><coordinates>%.6f,%.6f,0</coordinates></Point></Placemark>\n", c.Longitude, c.Latitude)
	}
	b.WriteString("</Document></kml>\n")
	return b.String()
}

func xmlEscape(s string) string {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;")
	return r.Replace(s)
}

// buildMarkdownReport produces a summary ready to paste into a deliverable.
func buildMarkdownReport(domain string, findings []Finding, intel *Intel) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Metadata exposure: %s\n\n", domain)
	fmt.Fprintf(&b, "Generated by exifray v%s.\n\n", Version)

	counts := countCategories(dedupFindingsGlobal(findings))
	if len(counts) > 0 {
		b.WriteString("## Findings by category\n\n| Category | Unique values |\n|---|---|\n")
		for _, cat := range categoryOrder {
			if n := counts[cat]; n > 0 {
				fmt.Fprintf(&b, "| %s | %d |\n", cat, n)
			}
		}
		b.WriteString("\n")
	}

	n := 0
	for _, f := range findings {
		if f.Category != CategoryHidden || f.Severity == SeverityInfo {
			continue
		}
		if n == 0 {
			b.WriteString("## Hidden content\n\n| File | Reader sees | File has | Data |\n|---|---|---|---|\n")
		}
		if n++; n > 200 {
			break
		}
		fmt.Fprintf(&b, "| `%s` | %s | %s | %s |\n", mdSafe(f.File), mdSafe(f.Details["Sees"]), mdSafe(f.Details["Value"]), mdSafe(f.Details["Data"]))
	}
	if n > 0 {
		b.WriteString("\n")
	}

	if intel == nil {
		return b.String()
	}

	if len(intel.Identities) > 0 {
		b.WriteString("## People\n\n| Name | Files | Active | Status | Emails |\n|---|---|---|---|---|\n")
		for i, id := range intel.Identities {
			if i >= 50 {
				fmt.Fprintf(&b, "| _…and %d more_ | | | | |\n", len(intel.Identities)-50)
				break
			}
			window := ""
			if id.FirstSeen != "" {
				window = id.FirstSeen + " → " + id.LastSeen
			}
			fmt.Fprintf(&b, "| %s | %d | %s | %s | %s |\n",
				mdSafe(id.Name), id.Files, window, id.Status,
				mdSafe(strings.Join(id.Emails, ", ")))
		}
		b.WriteString("\n")
	}

	if intel.Hygiene != nil {
		b.WriteString("## Metadata hygiene\n\n")
		fmt.Fprintf(&b, "%d%% of %d documents carry no author — %s\n\n",
			intel.Hygiene.StrippedPct, intel.Hygiene.Documents, intel.Hygiene.Assessment)
		for _, f := range intel.Hygiene.Leaks {
			fmt.Fprintf(&b, "- `%s`\n", mdSafe(f))
		}
		if len(intel.Hygiene.Leaks) > 0 {
			b.WriteString("\n")
		}
	}

	if len(intel.SharedTemplates) > 0 {
		b.WriteString("## Shared templates\n\n| Template | Files |\n|---|---|\n")
		for i, g := range intel.SharedTemplates {
			if i >= 25 {
				break
			}
			fmt.Fprintf(&b, "| `%s` | %d |\n", mdSafe(g.Template), len(g.Files))
		}
		b.WriteString("\n")
	}

	if intel.EmailPattern != nil {
		b.WriteString("## Address format\n\n")
		fmt.Fprintf(&b, "Inferred format: `%s` (%s confidence, matched %d of %d observed addresses).\n\n",
			mdSafe(intel.EmailPattern.Pattern), intel.EmailPattern.Confidence,
			intel.EmailPattern.Evidence, intel.EmailPattern.Samples)
		if len(intel.CandidateEmails) > 0 {
			fmt.Fprintf(&b, "%d candidate addresses derived for people with no address observed; see `candidate-emails.txt`.\n\n",
				len(intel.CandidateEmails))
		}
	}

	if len(intel.Software) > 0 {
		b.WriteString("## Software estate\n\n| Product | Version | Files | Note |\n|---|---|---|---|\n")
		for i, s := range intel.Software {
			if i >= 30 {
				break
			}
			fmt.Fprintf(&b, "| %s | %s | %d | %s |\n",
				mdSafe(s.Product), mdSafe(s.Version), s.Count, mdSafe(s.Note))
		}
		b.WriteString("\n")
	}

	if intel.Activity != nil && intel.Activity.Samples > 0 {
		b.WriteString("## Activity\n\n")
		fmt.Fprintf(&b, "- Samples: %d timestamps\n", intel.Activity.Samples)
		if intel.Activity.PeakHours != "" {
			fmt.Fprintf(&b, "- Working window: %s\n", intel.Activity.PeakHours)
		}
		if len(intel.Activity.Timezones) > 0 {
			fmt.Fprintf(&b, "- UTC offsets seen: %s\n", formatCounts(intel.Activity.Timezones))
		}
		if intel.Activity.EarliestDate != "" {
			fmt.Fprintf(&b, "- Date range: %s to %s\n", intel.Activity.EarliestDate, intel.Activity.LatestDate)
		}
		b.WriteString("\n")
	}

	if len(intel.GPSClusters) > 0 {
		b.WriteString("## Locations\n\n")
		for i, c := range intel.GPSClusters {
			fmt.Fprintf(&b, "%d. %.6f, %.6f — %d photo(s) — %s\n", i+1, c.Latitude, c.Longitude, c.Count, c.MapsURL)
		}
		b.WriteString("\n")
	}

	if len(intel.InternalHosts) > 0 {
		b.WriteString("## Internal hosts\n\n")
		for _, h := range intel.InternalHosts {
			fmt.Fprintf(&b, "- `%s`\n", mdSafe(h))
		}
		b.WriteString("\n")
	}

	if len(intel.InternalPaths) > 0 {
		b.WriteString("## Internal paths\n\n")
		for _, p := range intel.InternalPaths {
			fmt.Fprintf(&b, "- `%s`\n", mdSafe(p))
		}
		b.WriteString("\n")
	}

	return b.String()
}

func formatCounts(m map[string]int) string {
	type kv struct {
		k string
		v int
	}
	var pairs []kv
	for k, v := range m {
		pairs = append(pairs, kv{k, v})
	}
	sort.SliceStable(pairs, func(i, j int) bool { return pairs[i].v > pairs[j].v })
	var parts []string
	for i, p := range pairs {
		if i >= 5 {
			break
		}
		parts = append(parts, fmt.Sprintf("%s (%d)", p.k, p.v))
	}
	return strings.Join(parts, ", ")
}

// writeSoftwareCSV emits the software inventory through a real CSV writer.
//
// Every value here came out of a document downloaded from an untrusted host —
// or, more cheaply, straight off a Server: response header — and the file
// exists to be opened in a spreadsheet. Go's %q is not CSV quoting: it escapes
// an embedded quote as \" rather than "", which breaks the field boundary and
// hands the next cell to the attacker unquoted. Neither form neutralises a
// leading formula character.
func writeSoftwareCSV(path string, entries []SoftwareEntry) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()

	w := csv.NewWriter(f)
	if err := w.Write([]string{"product", "version", "count", "note"}); err != nil {
		return err
	}
	for _, e := range entries {
		rec := []string{
			csvSafe(e.Product),
			csvSafe(e.Version),
			strconv.Itoa(e.Count),
			csvSafe(e.Note),
		}
		if err := w.Write(rec); err != nil {
			return err
		}
	}
	w.Flush()
	return w.Error()
}

// csvSafe defuses a spreadsheet formula without altering what the value says.
// A leading =, +, - or @ makes Excel and LibreOffice evaluate the cell, so the
// value is prefixed with an apostrophe, which spreadsheets treat as "this is
// text" and hide from the displayed content.
func csvSafe(v string) string {
	if v == "" {
		return v
	}
	switch v[0] {
	case '=', '+', '-', '@':
		return "'" + v
	}
	return v
}

// mdSafe neutralises Markdown structure in a value taken from a scanned
// document. Cell separators and inline HTML are the two things that let a
// value change the shape of the report rather than just its content.
//
// This is not the XSS sink — report.html is, and that one escapes properly.
// It matters because report.md is meant to be pasted into a deliverable, and a
// value should never be able to forge a table cell or smuggle a tag into
// whatever renders it.
func mdSafe(v string) string {
	r := strings.NewReplacer(
		"|", "\\|",
		"<", "&lt;",
		">", "&gt;",
		"`", "\\`",
	)
	return r.Replace(v)
}

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/mmarting/exifray/sources"
)

// --- confidence scoring ------------------------------------------------------

// scoreFindings annotates each finding with how much weight to put on it.
//
// Severity says how bad a category is in principle; confidence says how sure
// we are that this particular value is what it claims to be. A name pulled
// from a tracked-change author attribute is close to certain; the same string
// pattern-matched out of a free-text comment is not.
func scoreFindings(findings []Finding) {
	for i := range findings {
		// A detector that already knows the provenance of its value has more
		// information than the category-level rules below.
		if findings[i].Confidence != "" {
			continue
		}
		findings[i].Confidence = confidenceFor(findings[i])
	}
}

// strongFields are metadata slots whose meaning is defined by the format, so a
// value found there is what it says it is.
var strongFields = map[string]bool{
	"Author": true, "LastModifiedBy": true, "CommentAuthors": true,
	"RevisionAuthors": true, "SignerName": true, "Artist": true,
	"CameraSerialNumber": true, "BodySerialNumber": true, "LensSerialNumber": true,
	"PrinterName": true, "ExternalLinks": true, "AttachedTemplate": true,
	"PDBPath": true, "Company": true, "Manager": true,
}

func confidenceFor(f Finding) string {
	field := f.Details["Field"]
	value := strings.TrimSpace(f.Details["Value"])

	switch f.Category {
	case CategoryGPS:
		// Coordinates are numeric and format-defined; there is nothing to
		// misread.
		return "high"

	case CategorySerial, CategoryPrinter, CategoryClassification:
		if strongFields[field] {
			return "high"
		}
		return "medium"

	case CategoryUser:
		switch {
		case strongFields[field] && looksLikePerson(value):
			return "high"
		case strongFields[field]:
			return "medium"
		case looksLikePerson(value):
			return "medium"
		default:
			// Creator and Copyright are shared by people and software.
			return "low"
		}

	case CategoryEmail:
		// The pattern is unambiguous, but the address may belong to a vendor
		// rather than the target.
		return "high"

	case CategoryPath, CategoryURL, CategoryHostname:
		if strongFields[field] {
			return "high"
		}
		return "medium"

	case CategorySecret:
		// Pattern-matched out of free text; worth looking at, not worth
		// believing on sight.
		return "medium"

	default:
		return "medium"
	}
}

// --- HTML report -------------------------------------------------------------

// writeHTMLReport renders the same content as report.md as a self-contained
// page, which is what actually gets shared with a client.
func writeHTMLReport(path, domain string, findings []Finding, intel *Intel) error {
	var b strings.Builder

	b.WriteString(`<!doctype html><html lang="en"><head><meta charset="utf-8">`)
	b.WriteString(`<meta name="viewport" content="width=device-width,initial-scale=1">`)
	fmt.Fprintf(&b, `<title>Metadata exposure — %s</title>`, html.EscapeString(domain))
	b.WriteString(`<style>
:root{--bg:#f5f7f8;--card:#fff;--ink:#111a1d;--ink2:#41545b;--rule:#d2dbde;--accent:#0b6e78;--crit:#a32218;--warn:#8a5a00}
@media(prefers-color-scheme:dark){:root{--bg:#0d1416;--card:#141d20;--ink:#e2eaec;--ink2:#a8bbc1;--rule:#26343a;--accent:#49bcc6;--crit:#f08c82;--warn:#e0ae58}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.6 system-ui,-apple-system,Segoe UI,sans-serif}
.wrap{max-width:70rem;margin:0 auto;padding:2rem 1rem 4rem}
h1{font-size:1.9rem;letter-spacing:-.02em;margin:0 0 .25rem}
h2{font-size:1.2rem;letter-spacing:-.01em;margin:2.5rem 0 .75rem;padding-bottom:.4rem;border-bottom:1px solid var(--rule)}
.sub{color:var(--ink2);margin:0 0 1.5rem}
.stats{display:flex;flex-wrap:wrap;gap:1.5rem;margin:1.5rem 0}
.stat{background:var(--card);border:1px solid var(--rule);border-radius:6px;padding:.75rem 1rem;min-width:8rem}
.stat b{display:block;font-size:1.5rem;font-variant-numeric:tabular-nums}
.stat span{font-size:.7rem;letter-spacing:.09em;text-transform:uppercase;color:var(--ink2)}
.tw{overflow-x:auto;background:var(--card);border:1px solid var(--rule);border-radius:6px}
table{border-collapse:collapse;width:100%;font-size:.92rem;min-width:34rem}
th,td{text-align:left;padding:.5rem .8rem;border-bottom:1px solid var(--rule);vertical-align:top}
th{font-size:.68rem;letter-spacing:.08em;text-transform:uppercase;color:var(--ink2)}
tr:last-child td{border-bottom:none}
td.n{font-variant-numeric:tabular-nums;white-space:nowrap}
code{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:.86em;background:var(--bg);padding:1px 4px;border-radius:3px;word-break:break-all}
.pill{display:inline-block;font-size:.65rem;letter-spacing:.06em;text-transform:uppercase;padding:2px 6px;border-radius:3px;background:var(--bg);color:var(--ink2)}
.pill.high{color:var(--crit)}.pill.medium{color:var(--warn)}
a{color:var(--accent)}
footer{margin-top:3rem;padding-top:1rem;border-top:1px solid var(--rule);color:var(--ink2);font-size:.85rem}
</style></head><body><div class="wrap">`)

	fmt.Fprintf(&b, `<h1>Metadata exposure: %s</h1>`, html.EscapeString(domain))
	fmt.Fprintf(&b, `<p class="sub">Generated by exifray v%s on %s.</p>`,
		Version, time.Now().UTC().Format("2006-01-02 15:04 UTC"))

	counts := countCategories(dedupFindingsGlobal(findings))
	b.WriteString(`<div class="stats">`)
	total := 0
	for _, n := range counts {
		total += n
	}
	fmt.Fprintf(&b, `<div class="stat"><b>%d</b><span>unique findings</span></div>`, total)
	if intel != nil {
		fmt.Fprintf(&b, `<div class="stat"><b>%d</b><span>people</span></div>`, len(intel.Identities))
		fmt.Fprintf(&b, `<div class="stat"><b>%d</b><span>products</span></div>`, len(intel.Software))
		if len(intel.GPSClusters) > 0 {
			fmt.Fprintf(&b, `<div class="stat"><b>%d</b><span>locations</span></div>`, len(intel.GPSClusters))
		}
	}
	b.WriteString(`</div>`)

	if len(counts) > 0 {
		b.WriteString(`<h2>Findings by category</h2><div class="tw"><table><tr><th>Category</th><th>Unique values</th></tr>`)
		for _, cat := range categoryOrder {
			if n := counts[cat]; n > 0 {
				fmt.Fprintf(&b, `<tr><td>%s</td><td class="n">%d</td></tr>`, html.EscapeString(string(cat)), n)
			}
		}
		b.WriteString(`</table></div>`)
	}

	hidden := 0
	for _, f := range findings {
		if f.Category != CategoryHidden || f.Severity == SeverityInfo {
			continue
		}
		if hidden == 0 {
			b.WriteString(`<h2>Hidden content</h2><div class="tw"><table><tr><th>File</th><th>Reader sees</th><th>File has</th><th>Data</th></tr>`)
		}
		if hidden++; hidden > 200 {
			break
		}
		fmt.Fprintf(&b, `<tr><td><code>%s</code></td><td>%s</td><td>%s</td><td>%s</td></tr>`,
			html.EscapeString(f.File), html.EscapeString(f.Details["Sees"]),
			html.EscapeString(f.Details["Value"]), html.EscapeString(f.Details["Data"]))
	}
	if hidden > 0 {
		b.WriteString(`</table></div>`)
	}

	if intel != nil {
		if len(intel.Identities) > 0 {
			b.WriteString(`<h2>People</h2><div class="tw"><table><tr><th>Name</th><th>Files</th><th>Also seen as</th><th>Emails</th></tr>`)
			for i, id := range intel.Identities {
				if i >= 100 {
					break
				}
				fmt.Fprintf(&b, `<tr><td>%s</td><td class="n">%d</td><td>%s</td><td>%s</td></tr>`,
					html.EscapeString(id.Name), id.Files,
					html.EscapeString(strings.Join(id.Aliases, ", ")),
					html.EscapeString(strings.Join(id.Emails, ", ")))
			}
			b.WriteString(`</table></div>`)
		}

		if intel.EmailPattern != nil {
			b.WriteString(`<h2>Address format</h2>`)
			fmt.Fprintf(&b, `<p>Inferred format <code>%s</code> <span class="pill %s">%s confidence</span> — matched %d of %d observed addresses.</p>`,
				html.EscapeString(intel.EmailPattern.Pattern),
				html.EscapeString(intel.EmailPattern.Confidence),
				html.EscapeString(intel.EmailPattern.Confidence),
				intel.EmailPattern.Evidence, intel.EmailPattern.Samples)
			if n := len(intel.CandidateEmails); n > 0 {
				fmt.Fprintf(&b, `<p>%d candidate addresses derived; see <code>candidate-emails.txt</code>.</p>`, n)
			}
		}

		if len(intel.Software) > 0 {
			b.WriteString(`<h2>Software estate</h2><div class="tw"><table><tr><th>Product</th><th>Version</th><th>Files</th><th>Note</th></tr>`)
			for i, s := range intel.Software {
				if i >= 60 {
					break
				}
				note := ""
				if s.Note != "" {
					note = `<span class="pill high">` + html.EscapeString(s.Note) + `</span>`
				}
				fmt.Fprintf(&b, `<tr><td>%s</td><td>%s</td><td class="n">%d</td><td>%s</td></tr>`,
					html.EscapeString(s.Product), html.EscapeString(s.Version), s.Count, note)
			}
			b.WriteString(`</table></div>`)
		}

		if intel.Activity != nil && intel.Activity.Samples > 0 {
			b.WriteString(`<h2>Activity</h2><ul>`)
			fmt.Fprintf(&b, `<li>%d timestamps</li>`, intel.Activity.Samples)
			if intel.Activity.PeakHours != "" {
				fmt.Fprintf(&b, `<li>Working window %s</li>`, html.EscapeString(intel.Activity.PeakHours))
			}
			if len(intel.Activity.Timezones) > 0 {
				fmt.Fprintf(&b, `<li>UTC offsets %s</li>`, html.EscapeString(formatCounts(intel.Activity.Timezones)))
			}
			if intel.Activity.EarliestDate != "" {
				fmt.Fprintf(&b, `<li>%s to %s</li>`,
					html.EscapeString(intel.Activity.EarliestDate), html.EscapeString(intel.Activity.LatestDate))
			}
			b.WriteString(`</ul>`)
		}

		if len(intel.GPSClusters) > 0 {
			b.WriteString(`<h2>Locations</h2><div class="tw"><table><tr><th>Latitude</th><th>Longitude</th><th>Photos</th><th>Map</th></tr>`)
			for _, c := range intel.GPSClusters {
				fmt.Fprintf(&b, `<tr><td class="n">%.6f</td><td class="n">%.6f</td><td class="n">%d</td><td><a href="%s" rel="noreferrer noopener">open</a></td></tr>`,
					c.Latitude, c.Longitude, c.Count, html.EscapeString(c.MapsURL))
			}
			b.WriteString(`</table></div>`)
		}

		for _, sec := range []struct {
			title  string
			values []string
		}{
			{"Internal hosts", intel.InternalHosts},
			{"Internal paths", intel.InternalPaths},
		} {
			if len(sec.values) == 0 {
				continue
			}
			fmt.Fprintf(&b, `<h2>%s</h2><ul>`, html.EscapeString(sec.title))
			for _, v := range sec.values {
				fmt.Fprintf(&b, `<li><code>%s</code></li>`, html.EscapeString(v))
			}
			b.WriteString(`</ul>`)
		}
	}

	// The high-confidence findings that are not covered by a section above.
	var notable []Finding
	for _, f := range dedupFindingsGlobal(findings) {
		if f.Severity == SeverityNotable && f.Category != CategoryGPS &&
			f.Category != CategoryPath && f.Category != CategoryHostname && f.Category != CategoryHidden {
			notable = append(notable, f)
		}
	}
	if len(notable) > 0 {
		b.WriteString(`<h2>Other notable findings</h2><div class="tw"><table><tr><th>Category</th><th>Value</th><th>Field</th><th>Confidence</th></tr>`)
		for i, f := range notable {
			if i >= 200 {
				break
			}
			fmt.Fprintf(&b, `<tr><td>%s</td><td><code>%s</code></td><td>%s</td><td><span class="pill %s">%s</span></td></tr>`,
				html.EscapeString(string(f.Category)),
				html.EscapeString(f.Details["Value"]),
				html.EscapeString(f.Details["Field"]),
				html.EscapeString(f.Confidence), html.EscapeString(f.Confidence))
		}
		b.WriteString(`</table></div>`)
	}

	b.WriteString(`<footer>Metadata is extracted in memory; no files were saved during the scan.</footer>`)
	b.WriteString(`</div></body></html>`)

	return os.WriteFile(path, []byte(b.String()), 0644)
}

// --- webhook -----------------------------------------------------------------

// webhookPayload is deliberately small: a notification should say what
// happened and where to look, not carry the whole result set.
type webhookPayload struct {
	Tool       string         `json:"tool"`
	Version    string         `json:"version"`
	Domain     string         `json:"domain"`
	Timestamp  string         `json:"timestamp"`
	Findings   int            `json:"findings"`
	Categories map[string]int `json:"categories,omitempty"`
	People     []string       `json:"people,omitempty"`
	Text       string         `json:"text"`
}

// notifyWebhook posts a summary when a webhook is configured and something was
// found. Paired with --diff it turns a cron entry into change monitoring.
//
// It takes the scan's own HTTP client so that every egress control the
// operator set applies here too.
func notifyWebhook(cfg *Config, client *http.Client, domain string, findings []Finding, intel *Intel) {
	if cfg.Webhook == "" || len(findings) == 0 {
		return
	}

	unique := dedupFindingsGlobal(findings)
	cats := make(map[string]int)
	for cat, n := range countCategories(unique) {
		cats[string(cat)] = n
	}

	var people []string
	if intel != nil {
		for i, id := range intel.Identities {
			if i >= 10 {
				break
			}
			people = append(people, id.Name)
		}
	}

	var parts []string
	for _, cat := range categoryOrder {
		if n := cats[string(cat)]; n > 0 {
			parts = append(parts, fmt.Sprintf("%s %d", cat, n))
		}
	}
	text := fmt.Sprintf("exifray: %d findings for %s (%s)", len(unique), domain, strings.Join(parts, ", "))

	payload := webhookPayload{
		Tool:       "exifray",
		Version:    Version,
		Domain:     domain,
		Timestamp:  time.Now().UTC().Format(time.RFC3339),
		Findings:   len(unique),
		Categories: cats,
		People:     people,
		// "text" is what Slack and Mattermost render directly; other
		// receivers can read the structured fields alongside it.
		Text: text,
	}

	body, err := json.Marshal(payload)
	if err != nil {
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, cfg.Webhook, bytes.NewReader(body))
	if err != nil {
		red.Fprintf(os.Stderr, "Error: webhook: %v\n", err)
		return
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", sources.UserAgent())

	// The configured client, not http.DefaultClient: --proxy, --insecure and
	// --rate-limit are documented as global, and an operator running the scan
	// through a SOCKS tunnel for attribution reasons does not expect the one
	// request carrying staff names to leave by a different route.
	if client == nil {
		client = http.DefaultClient
	}
	resp, err := client.Do(req)
	if err != nil {
		red.Fprintf(os.Stderr, "Error: webhook: %v\n", err)
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		red.Fprintf(os.Stderr, "Error: webhook returned HTTP %d\n", resp.StatusCode)
		return
	}
	if !cfg.Quiet && !cfg.JSON {
		dim.Fprintf(os.Stderr, "  Webhook notified (%d findings)\n", len(unique))
	}
}

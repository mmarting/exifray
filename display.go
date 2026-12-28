package main

import (
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/fatih/color"
)

var (
	cyan   = color.New(color.FgCyan)
	green  = color.New(color.FgGreen)
	yellow = color.New(color.FgYellow)
	red    = color.New(color.FgRed)
	white  = color.New(color.FgWhite)
	bold   = color.New(color.Bold)
	dim    = color.New(color.Faint)
)

const banner = `
               .__  _____
  ____ ___  __ |__|/ ____\___________  ___.__.
_/ __ \\  \/  / |  \   __\\_  __ \__  \<   |  |
\  ___/ >    <  |  ||  |   |  | \// __ \\___  |
 \___  >__/\_ \ |__||__|   |__|  (____  / ____|
     \/      \/                       \/\/
`

func printBanner() {
	fmt.Fprint(os.Stderr, banner)
	dim.Fprintf(os.Stderr, "  v%s, metadata and hidden content of published documents\n  by Martín Martín (mmartin.me)\n\n", Version)
}

func printUsage() {
	printBanner()
	fmt.Fprintf(os.Stderr, "Usage:\n")
	fmt.Fprintf(os.Stderr, "  exifray [flags]\n\n")
	fmt.Fprintf(os.Stderr, "Input:\n")
	fmt.Fprintf(os.Stderr, "  -d, --domain string       Target domain\n")
	fmt.Fprintf(os.Stderr, "  -l, --list string         File with list of domains\n")
	fmt.Fprintf(os.Stderr, "  -u, --urls string         File with list of URLs, or - for stdin (skips discovery)\n")
	fmt.Fprintf(os.Stderr, "      --dir string          Scan files in a local directory instead of the network\n")
	fmt.Fprintf(os.Stderr, "  -s, --sources string      Sources to use (default \"all\")\n")
	fmt.Fprintf(os.Stderr, "  -e, --extensions string   File extensions, replacing the defaults\n")
	fmt.Fprintf(os.Stderr, "      --ext-add string      File extensions to add to the defaults\n")
	fmt.Fprintf(os.Stderr, "      --docs                Only documents, no images or video\n\n")
	fmt.Fprintf(os.Stderr, "Target:\n")
	fmt.Fprintf(os.Stderr, "  -H string                 Extra header for the target, repeatable (\"X-Bug-Bounty: user\")\n")
	fmt.Fprintf(os.Stderr, "      --exclude string      Hosts or paths that get no request (*.dev.example.com,*/private/*)\n")
	fmt.Fprintf(os.Stderr, "      --follow-external     Follow redirects out of the target domain\n\n")
	fmt.Fprintf(os.Stderr, "Hidden content:\n")
	fmt.Fprintf(os.Stderr, "      --show-hidden         Show the hidden values, which are masked by default\n")
	fmt.Fprintf(os.Stderr, "      --no-hidden           Do not look for it (documents are then not downloaded whole)\n\n")
	fmt.Fprintf(os.Stderr, "Discovery:\n")
	fmt.Fprintf(os.Stderr, "      --expand-hosts int    Crawl this many discovered subdomains (default 5, 0 disables)\n")
	fmt.Fprintf(os.Stderr, "      --crawl-depth int     Crawl depth per host (default 2)\n")
	fmt.Fprintf(os.Stderr, "      --crawl-pages int     Max pages crawled per host (default 60)\n")
	fmt.Fprintf(os.Stderr, "      --crawl-known int     Visit N pages other sources found, for document links (default 150)\n")
	fmt.Fprintf(os.Stderr, "      --cc-indexes int      Common Crawl indexes to query (default 3)\n")
	fmt.Fprintf(os.Stderr, "      --limit int           Max file URLs to analyze (0 = unlimited)\n")
	fmt.Fprintf(os.Stderr, "      --urls-only           Print discovered file URLs and exit\n\n")
	fmt.Fprintf(os.Stderr, "Fetching:\n")
	fmt.Fprintf(os.Stderr, "  -w, --workers int         Concurrent workers (default 20)\n")
	fmt.Fprintf(os.Stderr, "      --host-concurrency int  Max simultaneous requests per host (default 5)\n")
	fmt.Fprintf(os.Stderr, "      --timeout int         HTTP timeout in seconds (default 15)\n")
	fmt.Fprintf(os.Stderr, "      --max-retries int     Max retries on transient errors (default 2)\n")
	fmt.Fprintf(os.Stderr, "      --retry-delay int     Retry delay in seconds (default 2)\n")
	fmt.Fprintf(os.Stderr, "      --max-size int        Max megabytes downloaded per file (default 50)\n")
	fmt.Fprintf(os.Stderr, "      --range-fetch         Fetch only the bytes that carry metadata (default true)\n")
	fmt.Fprintf(os.Stderr, "      --archive-fallback    Refetch from the Wayback Machine when a file is gone (default true)\n")
	fmt.Fprintf(os.Stderr, "      --no-archive-fallback Disable the Wayback Machine fallback\n")
	fmt.Fprintf(os.Stderr, "      --archive-rate-limit float  Max archive requests per second (default 2)\n")
	fmt.Fprintf(os.Stderr, "      --archive-only        Fetch from the archive without trying the live host\n")
	fmt.Fprintf(os.Stderr, "      --archive-latest      Use the newest capture instead of the earliest\n")
	fmt.Fprintf(os.Stderr, "      --cache-dir string    Cache results here so re-runs skip completed work\n")
	fmt.Fprintf(os.Stderr, "      --cache-ttl int       Expire cached entries after N days (0 = never)\n")
	fmt.Fprintf(os.Stderr, "      --cache-discovery-ttl int  Hours a cached URL list stays usable (default 24)\n")
	fmt.Fprintf(os.Stderr, "      --rate-limit float    Max requests per second (0 = unlimited)\n")
	fmt.Fprintf(os.Stderr, "      --proxy string        HTTP/SOCKS5 proxy URL\n")
	fmt.Fprintf(os.Stderr, "  -k, --insecure            Skip TLS verification (for an intercepting proxy)\n\n")
	fmt.Fprintf(os.Stderr, "Output:\n")
	fmt.Fprintf(os.Stderr, "  -v, --verbose             Verbose output\n")
	fmt.Fprintf(os.Stderr, "  -q, --quiet               Silent mode (findings only)\n")
	fmt.Fprintf(os.Stderr, "      --json                JSON output\n")
	fmt.Fprintf(os.Stderr, "      --stream              Emit NDJSON per result as it completes\n")
	fmt.Fprintf(os.Stderr, "  -o, --output string       Write results to a JSON file\n")
	fmt.Fprintf(os.Stderr, "      --output-dir string   Write users.txt, emails.txt, gps.kml, report.md ...\n")
	fmt.Fprintf(os.Stderr, "      --show-urls           Show source file URLs per finding\n")
	fmt.Fprintf(os.Stderr, "      --min-severity string Minimum severity: info|interesting|notable (default info)\n")
	fmt.Fprintf(os.Stderr, "      --diff string         Report only findings absent from a previous JSON run\n")
	fmt.Fprintf(os.Stderr, "      --no-intel            Skip the correlation pass\n")
	fmt.Fprintf(os.Stderr, "      --html                Also write report.html into --output-dir\n")
	fmt.Fprintf(os.Stderr, "      --webhook string      POST a summary here when findings exist\n")
	fmt.Fprintf(os.Stderr, "      --combined            Merge results across all scanned domains\n")
	fmt.Fprintf(os.Stderr, "      --exit-code           Exit 1 when nothing is found\n")
	fmt.Fprintf(os.Stderr, "  -c, --config string       Config file path (default ~/.exifray.conf)\n")
	fmt.Fprintf(os.Stderr, "      --version             Print version\n")
	fmt.Fprintf(os.Stderr, "  -h, --help                Show this help\n\n")
	fmt.Fprintf(os.Stderr, "Sources:\n")
	fmt.Fprintf(os.Stderr, "  Free:  wayback, commoncrawl, otx, urlscan, scrape, sitemap, hackertarget,\n")
	fmt.Fprintf(os.Stderr, "         crtsh, certspotter, rapiddns, duckduckgo, passivedns, robotshistory\n")
	fmt.Fprintf(os.Stderr, "  Opt-in: buckets (probes third-party cloud storage; -s buckets)\n")
	fmt.Fprintf(os.Stderr, "  Keyed: virustotal, brave, github, chaos\n\n")
	fmt.Fprintf(os.Stderr, "Config:\n")
	fmt.Fprintf(os.Stderr, "  API keys are stored in ~/.exifray.conf (created on first run).\n")
	fmt.Fprintf(os.Stderr, "  Supported keys: vt_api_key, urlscan_api_key, otx_api_key,\n")
	fmt.Fprintf(os.Stderr, "                  brave_api_key, github_token, chaos_api_key\n\n")
	fmt.Fprintf(os.Stderr, "Stdin:\n")
	fmt.Fprintf(os.Stderr, "  Reads domains from stdin when piped and no -d/-l/-u is given.\n\n")
	fmt.Fprintf(os.Stderr, "Examples:\n")
	fmt.Fprintf(os.Stderr, "  exifray -d example.com\n")
	fmt.Fprintf(os.Stderr, "  exifray -d example.com --json -o results.json\n")
	fmt.Fprintf(os.Stderr, "  exifray -d example.com --docs --rate-limit 2 -H \"X-Bug-Bounty: user\"\n")
	fmt.Fprintf(os.Stderr, "  exifray -d example.com --output-dir ./loot --min-severity interesting\n")
	fmt.Fprintf(os.Stderr, "  exifray -l domains.txt -w 50 --sources wayback,scrape,sitemap\n")
	fmt.Fprintf(os.Stderr, "  exifray --urls file_urls.txt --show-urls\n")
	fmt.Fprintf(os.Stderr, "  gau example.com | exifray -u -\n")
	fmt.Fprintf(os.Stderr, "  subfinder -d example.com -silent | exifray\n")
	fmt.Fprintf(os.Stderr, "  exifray -d example.com --diff yesterday.json --exit-code\n")
	fmt.Fprintf(os.Stderr, "  exifray -d example.com --cache-dir ~/.cache/exifray --output-dir ./loot --html\n")
	fmt.Fprintf(os.Stderr, "  exifray --dir ./downloaded-docs --output-dir ./loot\n")
	fmt.Fprintf(os.Stderr, "  exifray -l domains.txt --combined --output-dir ./loot\n\n")
	fmt.Fprintf(os.Stderr, "Author:\n")
	fmt.Fprintf(os.Stderr, "  Name:               Martín Martín\n")
	fmt.Fprintf(os.Stderr, "  Website:            https://mmartin.me/\n")
	fmt.Fprintf(os.Stderr, "  LinkedIn:           https://www.linkedin.com/in/martinmarting/\n")
	fmt.Fprintf(os.Stderr, "  GitHub:             https://github.com/mmarting/exifray\n\n")
}

func printSection(title string) {
	fmt.Fprintf(os.Stderr, "\n")
	dim.Fprintf(os.Stderr, "── %s ", title)
	for i := 0; i < 55-len(title); i++ {
		dim.Fprint(os.Stderr, "─")
	}
	fmt.Fprintf(os.Stderr, "\n")
}

func sourcePrefix(index, total int) string {
	width := len(fmt.Sprintf("%d", total))
	return fmt.Sprintf("%*d/%d", width, index, total)
}

func printSourceResult(index, total int, label string, urlCount, fileCount int, skipped bool) {
	prefix := sourcePrefix(index, total)
	if skipped {
		dim.Fprintf(os.Stderr, "  [skip] %-35s\n", label)
		return
	}
	green.Fprintf(os.Stderr, "  [%s] ", prefix)
	fmt.Fprintf(os.Stderr, "%-35s ", label)
	cyan.Fprintf(os.Stderr, "%d URLs", urlCount)
	if fileCount != urlCount {
		dim.Fprintf(os.Stderr, " → %d files", fileCount)
	}
	fmt.Fprintln(os.Stderr)
}

func printSourceSkip(index, total int, label string, hint string) {
	prefix := sourcePrefix(index, total)
	dim.Fprintf(os.Stderr, "  [%s] %-35s %s\n", prefix, label, hint)
}

func printSourceError(index, total int, label string, err error) {
	prefix := sourcePrefix(index, total)
	yellow.Fprintf(os.Stderr, "  [%s] ", prefix)
	fmt.Fprintf(os.Stderr, "%-35s ", label)
	red.Fprintf(os.Stderr, "error: %v\n", err)
}

func printDedup(unique int) {
	green.Fprintf(os.Stderr, "  ✓ ")
	fmt.Fprintf(os.Stderr, "%d unique file URLs discovered (after dedup)\n", unique)
}

// categoryOrder defines the display order of finding categories.
var categoryOrder = []FindingCategory{
	CategoryGPS,
	CategoryUser,
	CategoryEmail,
	CategorySoftware,
	CategoryPrinter,
	CategorySerial,
	CategoryPath,
	CategoryURL,
	CategoryHostname,
	CategorySecret,
	CategoryClassification,
	CategoryRevision,
	CategoryHidden,
}

// dedupFinding groups a finding by its display value for dedup purposes.
type dedupFinding struct {
	value string
	files []string
	first Finding
}

// printFindings prints all findings grouped by category, with deduplication.
func printFindings(findings []Finding, showURLs bool) {
	// Group by category
	groups := make(map[FindingCategory][]Finding)
	for _, f := range findings {
		groups[f.Category] = append(groups[f.Category], f)
	}

	for _, cat := range categoryOrder {
		items, ok := groups[cat]
		if !ok || len(items) == 0 || cat == CategoryHidden {
			continue
		}
		fmt.Fprintln(os.Stderr)
		bold.Fprintf(os.Stderr, "  %s\n", string(cat))

		if cat == CategoryGPS {
			// GPS findings are unique per location, show each with Maps link
			for _, f := range items {
				lat, lon := f.Details["Latitude"], f.Details["Longitude"]
				green.Fprintf(os.Stderr, "    ✓ ")
				fmt.Fprintf(os.Stderr, "%s, %s\n", lat, lon)
				if showURLs {
					dim.Fprintf(os.Stderr, "      %s\n", f.File)
				}
				cyan.Fprintf(os.Stderr, "      https://maps.google.com/?q=%s,%s\n", lat, lon)
			}
			continue
		}

		// Deduplicate by value, group files under the same finding
		deduped := dedupByValue(items)
		for _, d := range deduped {
			green.Fprintf(os.Stderr, "    ✓ ")
			fmt.Fprintln(os.Stderr, d.value)
			if showURLs {
				if len(d.files) == 1 {
					dim.Fprintf(os.Stderr, "      %s\n", d.files[0])
				} else {
					dim.Fprintf(os.Stderr, "      %s\n", d.files[0])
					dim.Fprintf(os.Stderr, "      ... and %d more files\n", len(d.files)-1)
				}
			}
		}
	}
}

func dedupByValue(items []Finding) []dedupFinding {
	seen := make(map[string]int) // value -> index in result
	var result []dedupFinding

	for _, f := range items {
		val := f.Details["Value"]
		key := strings.ToLower(val)
		if idx, ok := seen[key]; ok {
			result[idx].files = append(result[idx].files, f.File)
		} else {
			seen[key] = len(result)
			result = append(result, dedupFinding{
				value: val,
				files: []string{f.File},
				first: f,
			})
		}
	}
	return result
}

func printQuietFinding(f Finding) {
	val := f.Details["Value"]
	if f.Category == CategoryGPS {
		lat, lon := f.Details["Latitude"], f.Details["Longitude"]
		fmt.Printf("[%s] %s, %s https://maps.google.com/?q=%s,%s\n", f.Category, lat, lon, lat, lon)
		return
	}
	if f.Category == CategoryHidden {
		fmt.Printf("[%s] %s %s\n", f.Category, f.File, val)
		return
	}
	fmt.Printf("[%s] %s\n", f.Category, val)
}

func printExpansion(hosts, urls int) {
	green.Fprintf(os.Stderr, "  ✓ ")
	fmt.Fprintf(os.Stderr, "%d URLs from %d expanded hosts\n", urls, hosts)
}

func printArchived(n int) {
	cyan.Fprintf(os.Stderr, "  ↺ ")
	fmt.Fprintf(os.Stderr, "%d recovered from the Wayback Machine\n", n)
}

// printIntel renders the correlation pass.
func printIntel(intel *Intel) {
	if intel == nil {
		return
	}
	printSection("Intelligence")

	if len(intel.Identities) > 0 {
		bold.Fprintf(os.Stderr, "  People (%d)\n", len(intel.Identities))
		for i, id := range intel.Identities {
			if i >= 15 {
				dim.Fprintf(os.Stderr, "    ... and %d more\n", len(intel.Identities)-15)
				break
			}
			green.Fprintf(os.Stderr, "    ✓ ")
			fmt.Fprintf(os.Stderr, "%-32s ", truncate(id.Name, 32))
			dim.Fprintf(os.Stderr, "%d file(s)", id.Files)
			if len(id.Aliases) > 0 {
				dim.Fprintf(os.Stderr, " · also: %s", truncate(strings.Join(id.Aliases, ", "), 40))
			}
			if id.Status != "" {
				switch id.Status {
				case "dormant":
					dim.Fprintf(os.Stderr, " · %s→%s dormant", id.FirstSeen, id.LastSeen)
				case "intermittent":
					fmt.Fprintf(os.Stderr, " · %s→%s", id.FirstSeen, id.LastSeen)
				default:
					green.Fprintf(os.Stderr, " · %s→%s current", id.FirstSeen, id.LastSeen)
				}
			}
			if len(id.Emails) > 0 {
				cyan.Fprintf(os.Stderr, " · %s", id.Emails[0])
			}
			fmt.Fprintln(os.Stderr)
		}
	}

	if intel.EmailPattern != nil {
		fmt.Fprintln(os.Stderr)
		bold.Fprintf(os.Stderr, "  Address format\n")
		green.Fprintf(os.Stderr, "    ✓ ")
		fmt.Fprintf(os.Stderr, "%s ", intel.EmailPattern.Pattern)
		dim.Fprintf(os.Stderr, "(%s confidence, %d/%d observed addresses match)\n",
			intel.EmailPattern.Confidence, intel.EmailPattern.Evidence, intel.EmailPattern.Samples)
		if n := len(intel.CandidateEmails); n > 0 {
			dim.Fprintf(os.Stderr, "      %d candidate addresses derived\n", n)
		}
	}

	if len(intel.Software) > 0 {
		fmt.Fprintln(os.Stderr)
		bold.Fprintf(os.Stderr, "  Software estate\n")
		for i, sw := range intel.Software {
			if i >= 10 {
				dim.Fprintf(os.Stderr, "    ... and %d more\n", len(intel.Software)-10)
				break
			}
			green.Fprintf(os.Stderr, "    ✓ ")
			label := sw.Product
			if sw.Version != "" {
				label += " " + sw.Version
			}
			fmt.Fprintf(os.Stderr, "%-42s ", truncate(label, 42))
			dim.Fprintf(os.Stderr, "%d file(s)", sw.Count)
			if sw.Note != "" {
				yellow.Fprintf(os.Stderr, "  %s", sw.Note)
			}
			fmt.Fprintln(os.Stderr)
		}
	}

	if intel.Activity != nil && intel.Activity.Samples > 0 {
		fmt.Fprintln(os.Stderr)
		bold.Fprintf(os.Stderr, "  Activity\n")
		if intel.Activity.PeakHours != "" {
			green.Fprintf(os.Stderr, "    ✓ ")
			fmt.Fprintf(os.Stderr, "Working window %s\n", intel.Activity.PeakHours)
		}
		if len(intel.Activity.Timezones) > 0 {
			green.Fprintf(os.Stderr, "    ✓ ")
			fmt.Fprintf(os.Stderr, "UTC offsets %s\n", formatCounts(intel.Activity.Timezones))
		}
		if intel.Activity.EarliestDate != "" {
			dim.Fprintf(os.Stderr, "      %s → %s (%d timestamps)\n",
				intel.Activity.EarliestDate, intel.Activity.LatestDate, intel.Activity.Samples)
		}
	}

	if intel.Hygiene != nil {
		fmt.Fprintln(os.Stderr)
		bold.Fprintf(os.Stderr, "  Metadata hygiene\n")
		green.Fprintf(os.Stderr, "    ✓ ")
		fmt.Fprintf(os.Stderr, "%d%% of %d documents carry no author, %s\n",
			intel.Hygiene.StrippedPct, intel.Hygiene.Documents, intel.Hygiene.Assessment)
		for i, f := range intel.Hygiene.Leaks {
			if i >= 5 {
				dim.Fprintf(os.Stderr, "      ... and %d more\n", len(intel.Hygiene.Leaks)-5)
				break
			}
			yellow.Fprintf(os.Stderr, "      %s\n", truncate(f, 78))
		}
	}

	if len(intel.SharedTemplates) > 0 {
		fmt.Fprintln(os.Stderr)
		bold.Fprintf(os.Stderr, "  Shared templates (%d)\n", len(intel.SharedTemplates))
		dim.Fprintf(os.Stderr, "    documents built from one template, usually one team\n")
		for i, g := range intel.SharedTemplates {
			if i >= 6 {
				dim.Fprintf(os.Stderr, "    ... and %d more\n", len(intel.SharedTemplates)-6)
				break
			}
			green.Fprintf(os.Stderr, "    ✓ ")
			fmt.Fprintf(os.Stderr, "%d files · %s\n", len(g.Files), truncate(g.Template, 56))
		}
	}

	if len(intel.SharedOrigins) > 0 {
		fmt.Fprintln(os.Stderr)
		bold.Fprintf(os.Stderr, "  Shared origins (%d group(s))\n", len(intel.SharedOrigins))
		dim.Fprintf(os.Stderr, "    files produced from the same source document\n")
		for i, g := range intel.SharedOrigins {
			if i >= 8 {
				dim.Fprintf(os.Stderr, "    ... and %d more\n", len(intel.SharedOrigins)-8)
				break
			}
			green.Fprintf(os.Stderr, "    ✓ ")
			fmt.Fprintf(os.Stderr, "%d files share %s\n", len(g.Files), truncate(g.ID, 44))
			for j, f := range g.Files {
				if j >= 3 {
					break
				}
				dim.Fprintf(os.Stderr, "        %s\n", truncate(f, 76))
			}
		}
	}

	if len(intel.GPSClusters) > 0 {
		fmt.Fprintln(os.Stderr)
		bold.Fprintf(os.Stderr, "  Locations (%d site(s))\n", len(intel.GPSClusters))
		for i, c := range intel.GPSClusters {
			if i >= 10 {
				break
			}
			green.Fprintf(os.Stderr, "    ✓ ")
			fmt.Fprintf(os.Stderr, "%.6f, %.6f ", c.Latitude, c.Longitude)
			dim.Fprintf(os.Stderr, "(%d photo(s))\n", c.Count)
			cyan.Fprintf(os.Stderr, "      %s\n", c.MapsURL)
		}
	}
	fmt.Fprintln(os.Stderr)
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	if n <= 1 {
		return s[:n]
	}
	return s[:n-1] + "…"
}

func printReachability(reachable, total, errCount int) {
	green.Fprintf(os.Stderr, "  ✓ ")
	fmt.Fprintf(os.Stderr, "%d reachable", reachable)
	if errCount > 0 {
		dim.Fprintf(os.Stderr, ", %d offline", errCount)
	}
	fmt.Fprintf(os.Stderr, " (out of %d file URLs)\n", total)
	printRefusals()
}

func printRefusals() {
	if h := refusedHosts(); len(h) > 0 {
		yellow.Fprintf(os.Stderr, "  ! %s: refuses automated requests, exifray stopped asking\n", strings.Join(h, ", "))
	}
}

func printSummary(analyzed, total, findingsCount int, categoryCounts map[FindingCategory]int) {
	printSection("Summary")
	fmt.Fprintf(os.Stderr, "  Files analyzed:  %d/%d\n", analyzed, total)
	fmt.Fprintf(os.Stderr, "  Findings:        %d\n", findingsCount)
	if len(categoryCounts) > 0 {
		for _, cat := range categoryOrder {
			if c, ok := categoryCounts[cat]; ok && c > 0 {
				fmt.Fprintf(os.Stderr, "    %-15s%d\n", string(cat)+":", c)
			}
		}
	}
	fmt.Fprintln(os.Stderr)
}

func logVerbose(format string, args ...interface{}) {
	dim.Fprintf(os.Stderr, "  [debug] "+format+"\n", args...)
}

// throttleHint explains a rate limit and names the key that would lift it,
// so the operator is not left guessing whether the source is broken.
func throttleHint(source string, err error) string {
	base := "rate limited by the provider"
	switch source {
	case "otx", "passivedns":
		return base + ", a free otx_api_key raises the limit"
	case "urlscan":
		return base + ", a free urlscan_api_key raises the limit"
	case "certspotter":
		return base + ", the keyless tier is a few queries per hour"
	case "duckduckgo":
		return base + ", keyless search throttles after a few queries"
	}
	return base + " (" + err.Error() + ")"
}

// printWarnings tells the operator when the numbers above are a floor.
func printWarnings(w *ScanWarnings) {
	if w == nil || w.Complete {
		return
	}
	fmt.Fprintln(os.Stderr)
	yellow.Fprintf(os.Stderr, "  Coverage\n")
	report := func(label string, names []string) {
		if len(names) == 0 {
			return
		}
		dim.Fprintf(os.Stderr, "    %-14s %s\n", label, strings.Join(names, ", "))
	}
	report("throttled", w.Throttled)
	report("unavailable", w.Unavailable)
	report("truncated", w.Truncated)
	report("cache kept", w.DegradedCacheWrites)
	dim.Fprintln(os.Stderr, "    the counts above are a lower bound, not a total")
}

// printOpacity reports a corpus that yielded almost nothing, which is a fact
// about the target rather than a failed scan.
func printOpacity(withMeta, total int, hint string) {
	if total < 10 || withMeta*5 > total {
		return
	}
	fmt.Fprintln(os.Stderr)
	yellow.Fprintf(os.Stderr, "  Opaque corpus\n")
	dim.Fprintf(os.Stderr, "    %d of %d files carried no metadata at all\n", total-withMeta, total)
	if hint != "" {
		dim.Fprintf(os.Stderr, "    %s\n", hint)
	}
}

// printHidden shows what each document has and the reader does not see.
func printHidden(findings []Finding) {
	byFile := map[string][]Finding{}
	var files []string
	for _, f := range findings {
		if f.Category != CategoryHidden {
			continue
		}
		if len(byFile[f.File]) == 0 {
			files = append(files, f.File)
		}
		byFile[f.File] = append(byFile[f.File], f)
	}
	if len(files) == 0 {
		return
	}
	worst := func(file string) int {
		w := 0
		for _, f := range byFile[file] {
			w = max(w, severityRank[f.Severity])
		}
		return w
	}
	sort.SliceStable(files, func(i, j int) bool { return worst(files[i]) > worst(files[j]) })

	printSection("Hidden content")
	var minor []string
	for _, file := range files {
		if worst(file) == 0 {
			minor = append(minor, file)
			continue
		}
		fmt.Fprintln(os.Stderr)
		bold.Fprintf(os.Stderr, "  %s\n", file)
		items := byFile[file]
		sort.SliceStable(items, func(i, j int) bool {
			return severityRank[items[i].Severity] > severityRank[items[j].Severity]
		})
		for i, f := range items {
			if i >= 6 {
				dim.Fprintf(os.Stderr, "    and %d more\n", len(items)-i)
				break
			}
			fmt.Fprintf(os.Stderr, "    reader sees  %s\n", f.Details["Sees"])
			fmt.Fprint(os.Stderr, "    file has     ")
			switch f.Severity {
			case SeverityNotable:
				red.Fprintln(os.Stderr, f.Details["Value"])
			case SeverityInteresting:
				yellow.Fprintln(os.Stderr, f.Details["Value"])
			default:
				fmt.Fprintln(os.Stderr, f.Details["Value"])
			}
			for _, k := range []struct{ label, key string }{{"columns", "Columns"}, {"data", "Data"}, {"sample", "Sample"}} {
				if v := f.Details[k.key]; v != "" {
					dim.Fprintf(os.Stderr, "    %-12s", k.label)
					fmt.Fprintf(os.Stderr, " %s\n", v)
				}
			}
			if i+1 < len(items) && i < 5 {
				fmt.Fprintln(os.Stderr)
			}
		}
	}
	if len(minor) == 0 {
		return
	}
	fmt.Fprintln(os.Stderr)
	dim.Fprintln(os.Stderr, "  Less important:")
	for i, file := range minor {
		if i >= 10 {
			dim.Fprintf(os.Stderr, "    and %s, see --json\n", plural(len(minor)-i, "more file", "more files"))
			break
		}
		dim.Fprintf(os.Stderr, "    %s: %s\n", file, byFile[file][0].Details["Value"])
	}
}

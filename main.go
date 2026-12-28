package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/mmarting/exifray/sources"
)

func main() {
	// Suppress Go's default logger (noisy HTTP/2 frame messages)
	log.SetOutput(io.Discard)
	// --- Flag parsing (unwaf pattern) ---
	domain := flag.String("domain", "", "Target domain")
	flag.StringVar(domain, "d", "", "Target domain")

	list := flag.String("list", "", "File with list of domains")
	flag.StringVar(list, "l", "", "File with list of domains")

	workers := flag.Int("workers", 20, "Concurrent workers")
	flag.IntVar(workers, "w", 20, "Concurrent workers")

	timeout := flag.Int("timeout", 15, "HTTP timeout (seconds)")

	verbose := flag.Bool("verbose", false, "Verbose output")
	flag.BoolVar(verbose, "v", false, "Verbose output")

	quiet := flag.Bool("quiet", false, "Silent mode (findings only)")
	flag.BoolVar(quiet, "q", false, "Silent mode")

	jsonOutput := flag.Bool("json", false, "JSON output")

	output := flag.String("output", "", "Output file path")
	flag.StringVar(output, "o", "", "Output file path")

	proxy := flag.String("proxy", "", "Proxy URL (http:// or socks5://)")

	rateLimit := flag.Float64("rate-limit", 0, "Max requests per second (0 = unlimited)")

	version := flag.Bool("version", false, "Print version")

	extensions := flag.String("extensions", "", "Custom file extensions (comma-separated)")
	flag.StringVar(extensions, "e", "", "Custom file extensions")

	showURLs := flag.Bool("show-urls", false, "Show source file URLs per finding")

	sourcesFlag := flag.String("sources", "all", "Sources to use (comma-separated)")
	flag.StringVar(sourcesFlag, "s", "all", "Sources to use")

	maxRetries := flag.Int("max-retries", 2, "Max retries on timeout")
	retryDelay := flag.Int("retry-delay", 2, "Retry delay in seconds")

	urlsFile := flag.String("urls", "", "File with list of URLs (skip discovery)")
	flag.StringVar(urlsFile, "u", "", "File with list of URLs (skip discovery)")

	configPath := flag.String("config", filepath.Join(os.Getenv("HOME"), ".exifray.conf"), "Config file path")
	flag.StringVar(configPath, "c", filepath.Join(os.Getenv("HOME"), ".exifray.conf"), "Config file path")

	// --- 1.2 additions. Every existing flag above keeps its name, type and
	// default, so integrations that shell out to exifray are unaffected. ---
	archiveFallback := flag.Bool("archive-fallback", true, "Fetch from the Wayback Machine when a file is gone")
	noArchive := flag.Bool("no-archive-fallback", false, "Disable the Wayback Machine fallback")
	archiveRate := flag.Float64("archive-rate-limit", 2, "Max Wayback Machine requests per second (0 = unlimited)")
	archiveLatest := flag.Bool("archive-latest", false, "Use the most recent archive capture instead of the earliest")
	// Kept deliberately low. Expansion crawls every host it is given, so a
	// large default silently turns one command into thousands of page fetches
	// against an estate the operator did not enumerate themselves.
	expandHosts := flag.Int("expand-hosts", 5, "Crawl this many discovered subdomains (0 disables)")
	crawlDepth := flag.Int("crawl-depth", 2, "Crawl depth for the scrape source")
	crawlPages := flag.Int("crawl-pages", 60, "Max pages to crawl per host")
	crawlKnown := flag.Int("crawl-known", 150, "Visit this many pages other sources found, looking for document links (0 disables)")
	ccIndexes := flag.Int("cc-indexes", 3, "Common Crawl indexes to query")
	limit := flag.Int("limit", 0, "Max file URLs to analyze (0 = unlimited)")
	rangeFetch := flag.Bool("range-fetch", true, "Request only the byte ranges that carry metadata")
	insecure := flag.Bool("insecure", false, "Skip TLS verification (for use with an intercepting proxy)")
	flag.BoolVar(insecure, "k", false, "Skip TLS verification")
	minSeverity := flag.String("min-severity", "info", "Minimum severity to report (info|interesting|notable)")
	maxSizeMB := flag.Int("max-size", 50, "Max megabytes to download per file")
	hostConcurrency := flag.Int("host-concurrency", 5, "Max simultaneous requests per host")
	outputDir := flag.String("output-dir", "", "Write users.txt, emails.txt and other artifacts here")
	stream := flag.Bool("stream", false, "Emit one NDJSON record per result as it completes")
	urlsOnly := flag.Bool("urls-only", false, "Print discovered file URLs and skip extraction")
	diffFile := flag.String("diff", "", "Report only findings absent from a previous JSON run")
	exitCode := flag.Bool("exit-code", false, "Exit 1 when no findings, 2 on error")
	extAdd := flag.String("ext-add", "", "Extensions to add to the defaults (comma-separated)")
	noIntel := flag.Bool("no-intel", false, "Skip the correlation pass")
	cacheDir := flag.String("cache-dir", "", "Cache extraction results here so re-runs skip completed work")
	cacheTTL := flag.Int("cache-ttl", 0, "Expire cached entries after this many days (0 = never)")
	cacheDiscTTL := flag.Int("cache-discovery-ttl", 24, "Hours a cached URL list stays usable")
	localDir := flag.String("dir", "", "Scan files in a local directory instead of the network")
	archiveOnly := flag.Bool("archive-only", false, "Read everything from the Wayback Machine, without connecting to the target")
	webhook := flag.String("webhook", "", "POST a summary to this URL when findings exist")
	htmlReport := flag.Bool("html", false, "Also write report.html into --output-dir")
	noHidden := flag.Bool("no-hidden", false, "Do not look for hidden content")
	flag.BoolVar(&showHidden, "show-hidden", false, "Show the hidden values without masking them")
	docsOnly := flag.Bool("docs", false, "Only documents, no images or video")
	exclude := flag.String("exclude", "", "Hosts or paths that get no request, comma-separated (*.dev.example.com, */private/*)")
	followExternal := flag.Bool("follow-external", false, "Follow redirects out of the target domain")
	var headers headerFlag
	flag.Var(&headers, "H", "Extra header for the target, repeatable (\"X-Bug-Bounty: user\")")
	combined := flag.Bool("combined", false, "Merge results across all scanned domains into one report")

	flag.Usage = printUsage
	flag.Parse()

	// --- Version ---
	if *version {
		fmt.Printf("exifray v%s\n", Version)
		os.Exit(0)
	}

	if err := checkProxy(*proxy); err != nil {
		red.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}

	// --- Collect domains ---
	var domains []string
	if *domain != "" {
		if d := cleanDomain(*domain); d != "" {
			domains = append(domains, d)
		}
	}
	if *list != "" {
		f, err := os.Open(*list)
		if err != nil {
			red.Fprintf(os.Stderr, "Error: cannot open list file: %v\n", err)
			os.Exit(1)
		}
		scanner := bufio.NewScanner(f)
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if line != "" && !strings.HasPrefix(line, "#") {
				if d := cleanDomain(line); d != "" {
					domains = append(domains, d)
				}
			}
		}
		f.Close()
	}

	// Read domains from stdin only when no input source was named on the
	// command line. Reading unconditionally whenever stdin is not a terminal
	// makes the tool block forever under cron, CI, systemd and xargs, which
	// all hand the process an open pipe it will never see data on.
	if *domain == "" && *list == "" && *urlsFile == "" && *localDir == "" {
		if stat, _ := os.Stdin.Stat(); stat != nil && (stat.Mode()&os.ModeCharDevice) == 0 {
			scanner := bufio.NewScanner(os.Stdin)
			for scanner.Scan() {
				line := strings.TrimSpace(scanner.Text())
				if line != "" && !strings.HasPrefix(line, "#") {
					if d := cleanDomain(line); d != "" {
						domains = append(domains, d)
					}
				}
			}
		}
	}

	// Dedup domains
	domains = dedupDomains(domains)

	if len(domains) == 0 && *urlsFile == "" && *localDir == "" {
		printUsage()
		os.Exit(1)
	}

	// --- Load API config ---
	apiCfg, err := loadAPIConfig(*configPath)
	if err != nil {
		apiCfg = &APIConfig{}
	}

	// Pass API keys to sources package
	keys := make(map[string]string)
	if apiCfg.VTAPIKey != "" {
		keys["vt_api_key"] = apiCfg.VTAPIKey
	}
	if apiCfg.URLScanAPIKey != "" {
		keys["urlscan_api_key"] = apiCfg.URLScanAPIKey
	}
	if apiCfg.OTXAPIKey != "" {
		keys["otx_api_key"] = apiCfg.OTXAPIKey
	}
	if apiCfg.GitHubToken != "" {
		keys["github_token"] = apiCfg.GitHubToken
	}
	if apiCfg.ChaosAPIKey != "" {
		keys["chaos_api_key"] = apiCfg.ChaosAPIKey
	}
	if apiCfg.BraveAPIKey != "" {
		keys["brave_api_key"] = apiCfg.BraveAPIKey
	}
	sources.SetAPIKeys(keys)

	// --- Config ---
	exts := DefaultExtensions
	if *docsOnly {
		exts = docsOnlyExtensions
	}
	if *extensions != "" {
		exts = parseExtensions(*extensions)
	}
	if *extAdd != "" {
		exts = append(append([]string{}, exts...), parseExtensions(*extAdd)...)
	}

	cfg := &Config{
		Domains:    domains,
		Workers:    *workers,
		Timeout:    time.Duration(*timeout) * time.Second,
		MaxRetries: *maxRetries,
		RetryDelay: time.Duration(*retryDelay) * time.Second,
		Verbose:    *verbose,
		Quiet:      *quiet,
		JSON:       *jsonOutput,
		Output:     *output,
		Proxy:      *proxy,
		RateLimit:  *rateLimit,
		Extensions: exts,
		Sources:    strings.Split(*sourcesFlag, ","),
		ShowURLs:   *showURLs,
		URLsFile:   *urlsFile,

		ArchiveFallback:  *archiveFallback && !*noArchive,
		ArchiveRateLimit: *archiveRate,
		ExpandHosts:      *expandHosts,
		CrawlDepth:       *crawlDepth,
		CrawlPages:       *crawlPages,
		CrawlKnown:       *crawlKnown,
		CCIndexes:        *ccIndexes,
		Limit:            *limit,
		RangeFetch:       *rangeFetch,
		Insecure:         *insecure,
		MinSeverity:      parseSeverity(*minSeverity),
		MaxSize:          int64(*maxSizeMB) * 1024 * 1024,
		HostConcurrency:  *hostConcurrency,
		OutputDir:        *outputDir,
		Stream:           *stream,
		URLsOnly:         *urlsOnly,
		DiffFile:         *diffFile,
		ExitCode:         *exitCode,
		NoIntel:          *noIntel,
		CacheDir:         *cacheDir,
		CacheTTLDays:     *cacheTTL,
		LocalDir:         *localDir,
		ArchiveOnly:      *archiveOnly,
		Webhook:          *webhook,
		HTMLReport:       *htmlReport,
		Combined:         *combined,
		Hidden:           !*noHidden,
		Headers:          headers,
		Exclude:          parseExcludes(*exclude),
		FollowExternal:   *followExternal,
	}

	// Hand scan-wide settings to the sources package so they can filter
	// server-side rather than transferring everything and discarding it here.
	sources.SetPreferLatestCapture(*archiveLatest)
	sources.SetExtensions(cfg.Extensions)
	sources.SetCrawl(cfg.CrawlDepth, cfg.CrawlPages)
	sources.SetCommonCrawlIndexes(cfg.CCIndexes)

	// --- Context with signal handling ---
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt)
	go func() {
		<-sigCh
		cancel()
	}()

	// --- Banner ---
	if !cfg.Quiet && !cfg.JSON {
		printBanner()
	}

	// --- HTTP client ---
	client := newHTTPClient(cfg)

	// --- Process ---
	cache, cerr := newCache(cfg.CacheDir, cfg.CacheTTLDays)
	if cerr != nil {
		red.Fprintf(os.Stderr, "Error: cannot use cache dir: %v\n", cerr)
		os.Exit(2)
	}
	cache.SetDiscoveryTTL(*cacheDiscTTL)
	cache.SetHidden(cfg.Hidden, showHidden)
	cache.SetExtensions(cfg.Extensions)
	fetcher := newFetcher(cfg, client).withCache(cache)

	totalFindings := 0
	if cfg.LocalDir != "" {
		totalFindings += processLocalDir(ctx, cfg, client, cfg.LocalDir)
	} else if cfg.URLsFile != "" {
		urls := readURLsFromFile(cfg.URLsFile)
		if len(cfg.Domains) > 0 {
			// -d says what the target is, so the rest of the list is left out.
			all := len(urls)
			urls = inDomains(urls, cfg.Domains)
			if left := all - len(urls); left > 0 && !cfg.Quiet {
				yellow.Fprintf(os.Stderr, "  [warn] ")
				fmt.Fprintf(os.Stderr, "%d URLs are not in %s and were left out\n", left, strings.Join(cfg.Domains, ", "))
			}
		} else {
			// The hosts of the list are the target.
			cfg.Domains = hostsOf(urls)
		}
		client = newHTTPClient(cfg)
		fetcher = newFetcher(cfg, client).withCache(cache)
		if len(urls) == 0 {
			red.Fprintf(os.Stderr, "Error: no valid URLs found in %s\n", cfg.URLsFile)
			os.Exit(1)
		}
		totalFindings += processURLs(ctx, cfg, urls, fetcher)
	} else {
		for _, d := range cfg.Domains {
			totalFindings += processDomain(ctx, cfg, d, fetcher)
		}
	}

	// --- Combined view across every domain in this run ---
	if cfg.Combined {
		emitCombined(cfg, client)
	}

	if h, m, w := cache.Stats(); h+w > 0 && !cfg.Quiet {
		dim.Fprintf(os.Stderr, "  Cache: %d hits, %d misses, %d written\n", h, m, w)
	}

	// Exit status stays 0 unless the caller opts in, so existing pipelines
	// that check the return code keep working exactly as before.
	if cfg.ExitCode && totalFindings == 0 {
		os.Exit(1)
	}
}

// runAccumulator collects results across domains so --combined can report the
// organisation rather than each domain separately. One company routinely owns
// several domains, and the same people appear across all of them.
var runAccumulator struct {
	sync.Mutex
	domains  []string
	results  []MetadataResult
	findings []Finding
	urls     []string
}

func accumulate(domain string, urls []string, results []MetadataResult, findings []Finding) {
	runAccumulator.Lock()
	defer runAccumulator.Unlock()
	runAccumulator.domains = append(runAccumulator.domains, domain)
	runAccumulator.results = append(runAccumulator.results, results...)
	runAccumulator.findings = append(runAccumulator.findings, findings...)
	runAccumulator.urls = append(runAccumulator.urls, urls...)
}

// emitCombined writes the merged view once every domain has been scanned.
func emitCombined(cfg *Config, combinedClient *http.Client) {
	runAccumulator.Lock()
	defer runAccumulator.Unlock()

	if len(runAccumulator.domains) < 2 {
		return // nothing to merge
	}

	label := "combined"
	if len(runAccumulator.domains) > 0 {
		label = "combined-" + runAccumulator.domains[0]
	}

	// Identity clustering is what makes this worth doing: a person who
	// appears as one spelling on one domain and another elsewhere collapses
	// into a single entry only when the corpora are merged.
	intel := buildIntel(runAccumulator.domains[0], runAccumulator.results, runAccumulator.findings)

	if !cfg.Quiet && !cfg.JSON {
		printSection("Combined")
		fmt.Fprintf(os.Stderr, "  %d domains, %d findings merged\n",
			len(runAccumulator.domains), len(dedupFindingsGlobal(runAccumulator.findings)))
		if intel != nil {
			printIntel(intel)
		}
	}

	if err := writeArtifacts(cfg, label, runAccumulator.findings, intel, runAccumulator.urls); err != nil {
		red.Fprintf(os.Stderr, "Error: %v\n", err)
	}
	notifyWebhook(cfg, combinedClient, strings.Join(runAccumulator.domains, ","), runAccumulator.findings, intel)
}

func processDomain(ctx context.Context, cfg *Config, domain string, f *Fetcher) int {
	// Filter sources
	sourceNames := cfg.Sources
	enabledSources := sources.FilterByName(sourceNames)
	allSources := sources.All()

	// --- Discovery ---
	if !cfg.Quiet && !cfg.JSON {
		printSection("Discovery")
		enabled := 0
		for _, src := range allSources {
			if sources.IsEnabled(src.Name(), enabledSources) {
				enabled++
			}
		}
		dim.Fprintf(os.Stderr, "  Querying %s...\n", plural(enabled, "source", "sources"))
	}

	var allURLs []string
	var sourceResults []SourceResult
	var partialSources []string

	// Sources run concurrently. They were serialised, which on one domain meant
	// 223 seconds of the 670-second scan spent waiting on nineteen endpoints
	// one at a time, most of that idle, since the slow ones are slow because
	// they are remote rather than because they are busy. Per-host pacing still
	// applies, so a shared API is not hit any harder than before.
	type discovery struct {
		index   int
		src     sources.Source
		urls    []string
		err     error
		cached  bool
		partial *sources.ErrPartial
	}

	discovered := make([]discovery, len(allSources))
	// One channel per source, closed when that source finishes. Closing gives
	// the reporter a happens-before edge on the slot it then reads.
	done := make([]chan struct{}, len(allSources))
	for i := range done {
		done[i] = make(chan struct{})
	}
	var dwg sync.WaitGroup
	dsem := make(chan struct{}, minInt(cfg.Workers, 8))

	for i, src := range allSources {
		discovered[i] = discovery{index: i, src: src}
		if !sources.IsEnabled(src.Name(), enabledSources) || ctx.Err() != nil {
			close(done[i])
			continue
		}

		if cfg.ArchiveOnly && sources.VisitsTarget(src.Name()) {
			discovered[i].err = errArchiveOnly
			close(done[i])
			continue
		}

		dwg.Add(1)
		dsem <- struct{}{}
		go func(idx int, s sources.Source) {
			defer dwg.Done()
			defer close(done[idx])
			defer func() { <-dsem }()

			if cached, ok := f.cache.GetDiscovery(domain, s.Name()); ok {
				discovered[idx].urls = cached
				discovered[idx].cached = true
				return
			}

			// Attribute whatever this source records to this source, which a
			// shared counter could not do once these run concurrently.
			collector := sources.BeginCollect()
			urls, err := discoverWithRetry(ctx, cfg, s, domain, f.client)
			hosts, snaps := collector.End()

			var partial *sources.ErrPartial
			if errors.As(err, &partial) {
				discovered[idx].partial = partial
				err = nil
			}
			discovered[idx].urls, discovered[idx].err = urls, err

			if err == nil && partial == nil {
				f.cache.PutDiscovery(domain, s.Name(), urls, hosts, snaps)
			}
		}(i, src)
	}
	// Report in registry order, but as results arrive rather than after all of
	// them. Waiting for every source before printing anything left the screen
	// on a bare "Discovery" heading for minutes and then dumped nineteen lines
	// at once, which reads as a hang.
	var unused []string
	for i := range discovered {
		waitForSource(ctx, cfg, done, i, allSources)
		r := discovered[i]
		src := r.src
		if !sources.IsEnabled(src.Name(), enabledSources) {
			if !cfg.Quiet && !cfg.JSON {
				if sources.IsOptIn(src.Name()) {
					printSourceSkip(i+1, len(allSources), src.Label(),
						"opt-in, enable with -s "+src.Name())
				} else {
					unused = append(unused, src.Name())
				}
			}
			sourceResults = append(sourceResults, SourceResult{
				Name: src.Name(), Label: src.Label(), Count: 0,
			})
			continue
		}

		if r.partial != nil && r.partial.Got == 0 {
			if !cfg.Quiet {
				printSourceSkip(i+1, len(allSources), src.Label(), r.partial.Cause.Error())
			}
			sourceResults = append(sourceResults, SourceResult{
				Name: src.Name(), Label: src.Label(), Count: 0,
			})
			continue
		}
		if r.partial != nil {
			if !cfg.Quiet {
				yellow.Fprintf(os.Stderr, "  [warn] ")
				fmt.Fprintf(os.Stderr, "%s returned partial results: %v\n", src.Name(), r.partial.Cause)
			}
			partialSources = append(partialSources, src.Name())
		}

		if r.err != nil {
			if needsCfg, ok := r.err.(*sources.ErrNeedsConfig); ok {
				if !cfg.Quiet && !cfg.JSON {
					printSourceSkip(i+1, len(allSources), src.Label(), needsCfg.Hint)
				}
			} else if !cfg.Quiet {
				switch {
				case errors.Is(r.err, errArchiveOnly):
					printSourceSkip(i+1, len(allSources), src.Label(), errArchiveOnly.Error())
				case isDownstreamOutage(r.err.Error()):
					printSourceSkip(i+1, len(allSources), src.Label(),
						"service unavailable ("+r.err.Error()+")")
				case isProviderThrottle(r.err.Error()):
					printSourceSkip(i+1, len(allSources), src.Label(), throttleHint(src.Name(), r.err))
				default:
					printSourceError(i+1, len(allSources), src.Label(), r.err)
				}
			}
			if cfg.Verbose {
				logVerbose("%s error: %v", src.Name(), r.err)
			}
			sourceResults = append(sourceResults, SourceResult{
				Name: src.Name(), Label: src.Label(), Count: 0, Err: r.err,
			})
			continue
		}

		fileURLs := filterByExtension(r.urls, cfg.Extensions)
		if !cfg.Quiet && !cfg.JSON {
			printSourceResult(i+1, len(allSources), src.Label(), len(r.urls), len(fileURLs))
			if r.cached {
				dim.Fprintf(os.Stderr, "        (from cache)\n")
			}
		}
		allURLs = append(allURLs, r.urls...)
		sourceResults = append(sourceResults, SourceResult{
			Name: src.Name(), Label: src.Label(), Count: len(fileURLs),
		})
	}
	dwg.Wait()
	if len(unused) > 0 && !cfg.Quiet && !cfg.JSON {
		dim.Fprintf(os.Stderr, "  Not used: %s\n", strings.Join(unused, ", "))
	}

	// --- Harvest the pages discovery already proved exist ---
	if harvested := harvestKnownPages(ctx, cfg, domain, f, allURLs); len(harvested) > 0 {
		allURLs = append(allURLs, harvested...)
		sourceResults = append(sourceResults, SourceResult{
			Name:  "known-pages",
			Label: "Known Page Harvest",
			Count: len(filterByExtension(harvested, cfg.Extensions)),
		})
	}

	// --- Crawl the subdomains that the sources found ---
	if expanded, hosts, cached := expandWithCache(ctx, cfg, domain, f, allURLs); len(expanded) > 0 {
		allURLs = append(allURLs, expanded...)
		count := len(filterByExtension(expanded, cfg.Extensions))
		sourceResults = append(sourceResults, SourceResult{Name: "subdomains", Label: "Subdomain Expansion", Count: count})
		if !cfg.Quiet && !cfg.JSON && !cached {
			printExpansion(hosts, count)
		}
	}

	// --- Dedup & filter ---
	uniqueURLs := dropExcluded(dedup(allURLs), cfg.Exclude)
	filteredURLs := filterByExtension(uniqueURLs, cfg.Extensions)

	// Rank and prune before any limit is applied, so --limit keeps the most
	// promising URLs rather than the first ones discovery happened to return.
	ranked := prioritize(filteredURLs, cfg)
	if dropped := ranked.DroppedStatus + ranked.DroppedDup + ranked.DroppedEmpty; dropped > 0 {
		if !cfg.Quiet && !cfg.JSON {
			dim.Fprintf(os.Stderr,
				"  Skipped %d URLs the archive already answered for: %d non-200, %d duplicate content, %d empty\n",
				dropped, ranked.DroppedStatus, ranked.DroppedDup, ranked.DroppedEmpty)
		}
	}
	filteredURLs = ranked.URLs

	if cfg.Limit > 0 && len(filteredURLs) > cfg.Limit {
		docsBefore := ranked.Documents
		filteredURLs = filteredURLs[:cfg.Limit]
		docsKept := 0
		for _, u := range filteredURLs {
			if docExtensions[strings.ToLower(filepath.Ext(urlPath(u)))] > 0 {
				docsKept++
			}
		}
		if !cfg.Quiet && !cfg.JSON {
			dim.Fprintf(os.Stderr, "  Limiting to the %d highest-value of %d URLs (%d/%d documents kept)\n",
				cfg.Limit, len(ranked.URLs), docsKept, docsBefore)
		}
	}

	if !cfg.Quiet && !cfg.JSON {
		printDedup(len(filteredURLs))
	}
	if len(partialSources) > 0 && !cfg.Quiet {
		yellow.Fprintf(os.Stderr, "  [warn] ")
		fmt.Fprintf(os.Stderr, "discovery was truncated for: %s, the real total is higher\n",
			strings.Join(partialSources, ", "))
	}

	if cfg.URLsOnly {
		if !cfg.Quiet {
			printRefusals()
		}
		for _, u := range filteredURLs {
			fmt.Println(u)
		}
		return len(filteredURLs)
	}

	if len(filteredURLs) == 0 {
		if !cfg.Quiet && !cfg.JSON {
			dim.Fprintln(os.Stderr, "  No files to analyze.")
		}
		emptyWarn := buildWarnings(sourceResults, partialSources, f.cache.Degraded())
		outputResults(cfg, domain, sourceResults, filteredURLs, nil, nil, nil, emptyWarn)
		outputToFile(cfg, domain, sourceResults, filteredURLs, nil, nil, nil, emptyWarn)
		return 0
	}

	// --- Metadata extraction ---
	if !cfg.Quiet && !cfg.JSON {
		printSection("Metadata Extraction")
		fmt.Fprintf(os.Stderr, "  Processing %d file URLs...\n", len(filteredURLs))
	}

	var bar ProgressBar
	if !cfg.Quiet && !cfg.JSON {
		bar = newProgressBar(len(filteredURLs), "  ")
	} else {
		bar = newNoopBar()
	}

	results := extractAll(ctx, cfg, filteredURLs, f, bar)
	bar.Finish()
	if cfg.Verbose {
		for _, r := range results {
			if r.Error != "" {
				logVerbose("%s: %s", r.URL, r.Error)
			}
		}
	}

	reachable, archived := reachabilityCounts(results)
	offline := len(filteredURLs) - reachable

	if !cfg.Quiet && !cfg.JSON {
		printReachability(reachable, len(filteredURLs), offline)
		if archived > 0 {
			printArchived(archived)
		}
	}

	// --- Analyze ---
	withholdUploads(results)
	findings := analyzeFindings(results)
	findings = append(findings, disallowedFindings(domain)...)
	findings = filterBySeverity(findings, cfg.MinSeverity)
	findings = applyDiff(cfg, findings)
	scoreFindings(findings)

	var intel *Intel
	if !cfg.NoIntel {
		intel = buildIntel(domain, results, findings)
	}

	// --- Output ---
	warn := buildWarnings(sourceResults, partialSources, f.cache.Degraded())
	if !cfg.Quiet && !cfg.JSON {
		withMeta, total := countWithMetadata(results)
		printOpacity(withMeta, total, opacityHint(results))
	}

	outputResults(cfg, domain, sourceResults, filteredURLs, results, findings, intel, warn)

	if err := outputToFile(cfg, domain, sourceResults, filteredURLs, results, findings, intel, warn); err != nil {
		red.Fprintf(os.Stderr, "Error: %v\n", err)
	}
	if err := writeArtifacts(cfg, domain, findings, intel, filteredURLs); err != nil {
		red.Fprintf(os.Stderr, "Error: %v\n", err)
	}
	notifyWebhook(cfg, f.client, domain, findings, intel)
	if cfg.Combined {
		accumulate(domain, filteredURLs, results, findings)
	}
	return len(findings)
}

// waitForSource blocks until source i has finished, showing what is holding
// the line up once the wait becomes long enough to look like a hang.
//
// Reporting in registry order keeps the output stable, but it means one slow
// source stalls every line below it: a run that streamed the first eight
// sources then sat silent for ninety seconds before printing the remaining
// eleven at once. The results were arriving; the screen just could not say so.
func waitForSource(ctx context.Context, cfg *Config, done []chan struct{}, i int, all []sources.Source) {
	select {
	case <-done[i]:
		return
	case <-ctx.Done():
		return
	case <-time.After(3 * time.Second):
	}

	quiet := cfg.Quiet || cfg.JSON
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-done[i]:
			if !quiet {
				clearStatusLine()
			}
			return
		case <-ctx.Done():
			if !quiet {
				clearStatusLine()
			}
			return
		case <-ticker.C:
			if quiet {
				continue
			}
			ready := 0
			for _, d := range done {
				select {
				case <-d:
					ready++
				default:
				}
			}
			dim.Fprintf(os.Stderr, "\r  … waiting on %s (%d/%d sources done)%s",
				truncate(all[i].Label(), 34), ready, len(done), strings.Repeat(" ", 12))
		}
	}
}

// clearStatusLine wipes the transient waiting line so the result that follows
// starts on a clean row.
func clearStatusLine() {
	fmt.Fprintf(os.Stderr, "\r%s\r", strings.Repeat(" ", 78))
}

// discoverWithRetry runs one source with the configured retry policy.
func discoverWithRetry(ctx context.Context, cfg *Config, src sources.Source, domain string, client *http.Client) ([]string, error) {
	var urls []string
	var err error
	// Discovery sources get 3x timeout, APIs like crt.sh and Wayback
	// return large responses that need more time than file downloads.
	discoverTimeout := cfg.Timeout * 3
	if name := src.Name(); name == "scrape" || name == "sitemap" {
		discoverTimeout = crawlBudget(cfg, 2)
	}
	for attempt := 0; attempt <= cfg.MaxRetries; attempt++ {
		dctx, dcancel := context.WithTimeout(ctx, discoverTimeout)
		urls, err = src.Discover(dctx, domain, client)
		dcancel()
		if err == nil {
			return urls, nil
		}
		// Don't retry config errors, non-retryable errors, or an outage at the
		// other end that waiting will not cure.
		if _, ok := err.(*sources.ErrNeedsConfig); ok || !isRetryableError(err.Error()) ||
			isDownstreamOutage(err.Error()) || isProviderThrottle(err.Error()) {
			return nil, err
		}
		if attempt < cfg.MaxRetries {
			wait := cfg.RetryDelay * time.Duration(attempt+1)
			if !cfg.Quiet && !cfg.JSON {
				dim.Fprintf(os.Stderr, "  [retry] %s failed (%v), waiting %ds...\n", src.Name(), err, int(wait.Seconds()))
			}
			select {
			case <-time.After(wait):
			case <-ctx.Done():
				return nil, err
			}
		}
	}
	return urls, err
}

// expandWithCache wraps the expansion crawl in the discovery cache.
func expandWithCache(ctx context.Context, cfg *Config, domain string, f *Fetcher, discovered []string) ([]string, int, bool) {
	if cached, ok := f.cache.GetDiscovery(domain, "host-expansion"); ok {
		sources.DiscoveredHosts() // drain, the crawl is not going to run
		return cached, 0, true
	}
	urls, hosts := expandDiscoveredHosts(ctx, cfg, domain, f, discovered)
	if len(urls) > 0 {
		f.cache.PutDiscovery(domain, "host-expansion", urls, nil, nil)
	}
	return urls, hosts, false
}

// crawlBudget is the time a host gets when several are crawled at once. With
// --rate-limit they all share the same allowance, so a fixed time would cut
// every one of them short after a few pages.
func crawlBudget(cfg *Config, atOnce int) time.Duration {
	budget := cfg.Timeout * 4
	if cfg.RateLimit > 0 {
		// The pages, plus the usual folders and sitemaps.
		requests := float64(atOnce * (cfg.CrawlPages + 30))
		budget += time.Duration(requests / cfg.RateLimit * float64(time.Second))
	}
	return budget
}

// liveHosts returns the first n hosts that have an address. Certificate logs
// are full of names that no longer exist.
func liveHosts(ctx context.Context, hosts []string, n int) []string {
	var live []string
	for start := 0; start < len(hosts) && len(live) < n; start += 5 {
		batch := hosts[start:minInt(start+5, len(hosts))]
		ok := make([]bool, len(batch))
		var wg sync.WaitGroup
		for i, h := range batch {
			wg.Add(1)
			go func(i int, h string) {
				defer wg.Done()
				lctx, cancel := context.WithTimeout(ctx, 5*time.Second)
				defer cancel()
				addrs, err := net.DefaultResolver.LookupHost(lctx, h)
				ok[i] = err == nil && len(addrs) > 0
			}(i, h)
		}
		wg.Wait()
		for i, h := range batch {
			if ok[i] && len(live) < n {
				live = append(live, h)
			}
		}
	}
	return live
}

// expandDiscoveredHosts crawls the subdomains that host-yielding sources found,
// plus any host seen in a discovered URL, and returns the file URLs found.
func expandDiscoveredHosts(ctx context.Context, cfg *Config, domain string, f *Fetcher, discovered []string) ([]string, int) {
	if cfg.ExpandHosts <= 0 || cfg.ArchiveOnly {
		sources.DiscoveredHosts() // drain so the next domain starts clean
		return nil, 0
	}

	hostSet := make(map[string]bool)
	for _, h := range sources.DiscoveredHosts() {
		if sources.InScope(h, domain) {
			hostSet[h] = true
		}
	}
	for _, u := range discovered {
		if parsed, err := url.Parse(u); err == nil && parsed.Host != "" {
			h := strings.ToLower(parsed.Host)
			if i := strings.Index(h, ":"); i >= 0 {
				h = h[:i]
			}
			if sources.InScope(h, domain) {
				hostSet[h] = true
			}
		}
	}
	for h := range hostSet {
		if excluded(&url.URL{Host: h}, cfg.Exclude) {
			delete(hostSet, h)
		}
	}
	// The apex is already covered by the ordinary scrape source.
	delete(hostSet, domain)
	if len(hostSet) == 0 {
		return nil, 0
	}

	hosts := make([]string, 0, len(hostSet))
	for h := range hostSet {
		hosts = append(hosts, h)
	}
	sort.Strings(hosts)
	// Prefer hosts whose names suggest documents.
	sort.SliceStable(hosts, func(i, j int) bool {
		return hostInterest(hosts[i]) > hostInterest(hosts[j])
	})
	hosts = liveHosts(ctx, hosts, cfg.ExpandHosts)

	if !cfg.Quiet && !cfg.JSON {
		printSection("Subdomain Expansion")
		if total := len(hostSet); total > len(hosts) {
			fmt.Fprintf(os.Stderr, "  Crawling %d of %d discovered hosts (raise --expand-hosts to cover more)...\n",
				len(hosts), total)
		} else {
			fmt.Fprintf(os.Stderr, "  Crawling %d discovered hosts...\n", len(hosts))
		}
	}

	var (
		mu   sync.Mutex
		out  []string
		cut  int
		wg   sync.WaitGroup
		sem  = make(chan struct{}, minInt(cfg.Workers, 10))
		scr  = &sources.Scrape{}
		smap = &sources.Sitemap{}
	)

	for _, h := range hosts {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(host string) {
			defer wg.Done()
			defer func() { <-sem }()

			hctx, cancel := context.WithTimeout(ctx, crawlBudget(cfg, minInt(len(hosts), cap(sem))))
			defer cancel()

			var found []string
			if urls, err := scr.Discover(hctx, host, f.client); err == nil {
				found = append(found, urls...)
			}
			if urls, err := smap.Discover(hctx, host, f.client); err == nil {
				found = append(found, urls...)
			}
			mu.Lock()
			out = append(out, found...)
			if hctx.Err() != nil {
				cut++
			}
			mu.Unlock()
		}(h)
	}
	wg.Wait()
	if cut > 0 && !cfg.Quiet {
		yellow.Fprintf(os.Stderr, "  [warn] ")
		fmt.Fprintf(os.Stderr, "%d hosts ran out of time before the crawl ended\n", cut)
	}

	return out, len(hosts)
}

// hostInterest ranks subdomains by how likely they are to serve documents.
func hostInterest(host string) int {
	score := 0
	for _, kw := range []string{"doc", "file", "media", "download", "static", "assets", "cdn", "intranet", "portal", "press", "investor", "careers", "support", "help", "kb", "wiki",
		"publication", "report", "library", "resource", "legal", "sustainab", "supplier", "vendor", "procure"} {
		if strings.Contains(host, kw) {
			score += 2
		}
	}
	if sources.IsLinkedHost(host) {
		score += 3
	}
	for _, kw := range []string{"www", "web", "public"} {
		if strings.Contains(host, kw) {
			score++
		}
	}
	return score
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// disallowedFindings turns the paths an organisation asked crawlers to avoid
// into findings of their own. The list is written by the target and says which
// parts of the site it did not want seen, which is worth reporting whether or
// not the path still serves anything.
func disallowedFindings(domain string) []Finding {
	paths := sources.DisallowedPaths(domain)
	if len(paths) == 0 {
		return nil
	}
	seen := make(map[string]bool)
	var out []Finding
	for _, p := range paths {
		if seen[p] {
			continue
		}
		seen[p] = true
		out = append(out, Finding{
			Category:   CategoryPath,
			Severity:   SeverityInteresting,
			Confidence: "high",
			File:       domain + "/robots.txt",
			Details:    map[string]string{"Value": p, "Field": "RobotsDisallow"},
		})
		if len(out) >= 300 {
			break
		}
	}
	return out
}

// opacityHint explains why a corpus produced nothing, when the reason is
// visible in what was fetched.
//
// A modern framework that resizes images on demand re-encodes them, and the
// metadata does not survive. Measured on one domain: 32 files fetched, 31
// of them images served through /_next/image, and every one of those stripped
// clean. That is worth saying, because it means no amount of better discovery
// will help and the effort belongs on documents.
func opacityHint(results []MetadataResult) string {
	var resized, images int
	for _, r := range results {
		if r.Error != "" {
			continue
		}
		lower := strings.ToLower(r.URL)
		switch {
		case strings.Contains(lower, "/_next/image"), strings.Contains(lower, "/cdn-cgi/image"),
			strings.Contains(lower, "/i/") && strings.Contains(lower, "?w="),
			strings.Contains(lower, "imgix.net"), strings.Contains(lower, "/image?url="):
			resized++
		}
		if ext := strings.ToLower(filepath.Ext(urlPath(r.URL))); mediaExtensions[ext] > 0 {
			images++
		}
	}
	if resized*2 >= images && resized > 3 {
		return "images are served through a resizing endpoint, which re-encodes and strips them, target documents instead"
	}
	return ""
}

// countWithMetadata reports how many results carried anything beyond the HTTP
// headers.
func countWithMetadata(results []MetadataResult) (withMeta, total int) {
	for _, r := range results {
		if r.Error != "" {
			continue
		}
		total++
		for k := range r.Fields {
			if !strings.HasPrefix(k, "HTTP") {
				withMeta++
				break
			}
		}
	}
	return withMeta, total
}

// buildWarnings summarises what stopped the scan from seeing everything.
func buildWarnings(sourceResults []SourceResult, partial []string, degraded []string) *ScanWarnings {
	w := &ScanWarnings{Truncated: partial, DegradedCacheWrites: degraded, Refused: refusedHosts(), Complete: true}
	for _, sr := range sourceResults {
		if sr.Err == nil {
			continue
		}
		if _, ok := sr.Err.(*sources.ErrNeedsConfig); ok {
			continue
		}
		switch {
		case isProviderThrottle(sr.Err.Error()):
			w.Throttled = append(w.Throttled, sr.Name)
		case isDownstreamOutage(sr.Err.Error()):
			w.Unavailable = append(w.Unavailable, sr.Name)
		}
	}
	if len(w.Throttled) > 0 || len(w.Unavailable) > 0 || len(w.Truncated) > 0 || len(w.DegradedCacheWrites) > 0 || len(w.Refused) > 0 {
		w.Complete = false
	}
	return w
}

// reachabilityCounts reports how many URLs produced bytes, and how many of
// those came from the archive rather than the live host.
func reachabilityCounts(results []MetadataResult) (reachable, archived int) {
	for _, r := range results {
		if r.Error == "" && r.URL != "" {
			reachable++
			if r.Archived {
				archived++
			}
		}
	}
	return reachable, archived
}

// filterBySeverity drops findings below the configured threshold.
func filterBySeverity(findings []Finding, min Severity) []Finding {
	if severityRank[min] == 0 {
		return findings
	}
	var out []Finding
	for _, f := range findings {
		if severityRank[f.Severity] >= severityRank[min] {
			out = append(out, f)
		}
	}
	return out
}

// extractAll runs metadata extraction concurrently using a worker pool.
func extractAll(ctx context.Context, cfg *Config, urls []string, f *Fetcher, bar ProgressBar) []MetadataResult {
	results := make([]MetadataResult, len(urls))
	// Seed every slot so that a cancelled scan reports un-run URLs as
	// un-run rather than as successful fetches.
	for i, u := range urls {
		results[i] = MetadataResult{URL: u, Error: "not attempted"}
	}

	var wg sync.WaitGroup
	var streamMu sync.Mutex
	sem := make(chan struct{}, cfg.Workers)

	for i, u := range urls {
		if ctx.Err() != nil {
			break
		}

		wg.Add(1)
		sem <- struct{}{}

		go func(idx int, fileURL string) {
			defer wg.Done()
			defer func() { <-sem }()

			if ctx.Err() != nil {
				return
			}

			res := extractMetadata(ctx, f, fileURL)
			results[idx] = res
			if cfg.Stream && res.Error == "" && (len(res.Fields) > 0 || len(res.Hidden) > 0) {
				streamMu.Lock()
				emitStreamRecord(res)
				streamMu.Unlock()
			}
			bar.Add(1)
		}(i, u)
	}

	wg.Wait()
	return results
}

// dedup removes duplicate URLs. Trimming a trailing slash is not enough on
// its own: passive sources routinely return the same file as http and https,
// with a mixed-case host, or with a fragment, and each variant would otherwise
// be downloaded separately.
func dedup(urls []string) []string {
	seen := make(map[string]bool, len(urls))
	var unique []string
	for _, u := range urls {
		key := normalizeURLKey(u)
		if !seen[key] {
			seen[key] = true
			unique = append(unique, u)
		}
	}
	return unique
}

// normalizeURLKey builds the identity used for deduplication. The query string
// is preserved because it frequently selects which file is served.
func normalizeURLKey(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return strings.ToLower(strings.TrimRight(raw, "/"))
	}
	host := strings.ToLower(u.Host)
	host = strings.TrimSuffix(host, ":80")
	host = strings.TrimSuffix(host, ":443")
	path := strings.TrimRight(u.Path, "/")
	key := host + path
	if strings.Contains(path, "/-/media/") {
		// Here the query is only the version of the file.
		return key
	}
	if u.RawQuery != "" {
		key += "?" + u.RawQuery
	}
	return key
}

// filterByExtension keeps only URLs with matching file extensions.
func filterByExtension(urls []string, exts []string) []string {
	extSet := make(map[string]bool, len(exts))
	for _, e := range exts {
		e = strings.ToLower(e)
		if !strings.HasPrefix(e, ".") {
			e = "." + e
		}
		extSet[e] = true
	}

	var filtered []string
	for _, u := range urls {
		ext := strings.ToLower(filepath.Ext(urlPath(u)))
		if extSet[ext] || sources.IsDownload(u) {
			filtered = append(filtered, u)
			continue
		}
		// A modern site serves images through a resizing endpoint with no
		// extension at all. Where the archive recorded what it actually
		// received, believe that over the URL's name.
		if c, ok := sources.CaptureFor(u); ok {
			if byMime := mimeToExt(c.MimeType); byMime != "" && extSet[byMime] {
				filtered = append(filtered, u)
			}
		}
	}
	return filtered
}

// cleanDomain extracts a hostname from various input formats:
// example.com, http://example.com, https://example.com:8080/path?q=1,
// *.example.com, sub.example.com, HTTP://EXAMPLE.COM, etc.
func cleanDomain(d string) string {
	d = strings.TrimSpace(d)
	if d == "" {
		return ""
	}

	// Lowercase for consistency
	d = strings.ToLower(d)

	// Strip protocol
	if strings.HasPrefix(d, "http://") || strings.HasPrefix(d, "https://") {
		// Remove everything up to ://
		d = d[strings.Index(d, "://")+3:]
	}

	// Strip userinfo (user:pass@host)
	if at := strings.Index(d, "@"); at != -1 {
		d = d[at+1:]
	}

	// Strip path, query, fragment
	for _, sep := range []string{"/", "?", "#"} {
		if idx := strings.Index(d, sep); idx != -1 {
			d = d[:idx]
		}
	}

	// Strip port
	if idx := strings.LastIndex(d, ":"); idx != -1 {
		d = d[:idx]
	}

	// Strip wildcard prefix
	d = strings.TrimPrefix(d, "*.")

	// Strip trailing dots
	d = strings.TrimRight(d, ".")

	return d
}

// dedupDomains removes duplicate domains preserving order.
func dedupDomains(domains []string) []string {
	seen := make(map[string]bool, len(domains))
	var unique []string
	for _, d := range domains {
		lower := strings.ToLower(d)
		if !seen[lower] {
			seen[lower] = true
			unique = append(unique, d)
		}
	}
	return unique
}

// readURLsFromFile reads URLs from a file, one per line.
func readURLsFromFile(path string) []string {
	var f *os.File
	if path == "-" {
		// Lets URLs stream straight in from another recon tool:
		//   gau target.com | exifray -u -
		f = os.Stdin
	} else {
		var err error
		f, err = os.Open(path)
		if err != nil {
			red.Fprintf(os.Stderr, "Error: cannot open URLs file: %v\n", err)
			os.Exit(1)
		}
		defer f.Close()
	}

	var urls []string
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line != "" && !strings.HasPrefix(line, "#") {
			urls = append(urls, line)
		}
	}
	return dedup(urls)
}

// processURLs handles direct URL input mode (skips discovery).
func processURLs(ctx context.Context, cfg *Config, urls []string, f *Fetcher) int {
	// Filter by extension
	filteredURLs := filterByExtension(urls, cfg.Extensions)
	if len(filteredURLs) == 0 {
		// If no extension filter matches, use all URLs as-is
		filteredURLs = urls
	}
	if cfg.Limit > 0 && len(filteredURLs) > cfg.Limit {
		filteredURLs = filteredURLs[:cfg.Limit]
	}

	label := "direct-urls"
	if len(filteredURLs) > 0 {
		// Derive domain label from first URL for output
		parts := strings.SplitN(filteredURLs[0], "/", 4)
		if len(parts) >= 3 {
			label = strings.TrimPrefix(strings.TrimPrefix(parts[2], "www."), ":")
			// Strip port if present
			if idx := strings.LastIndex(label, ":"); idx != -1 {
				label = label[:idx]
			}
		}
	}

	if cfg.URLsOnly {
		if !cfg.Quiet {
			printRefusals()
		}
		for _, u := range filteredURLs {
			fmt.Println(u)
		}
		return len(filteredURLs)
	}

	if !cfg.Quiet && !cfg.JSON {
		printSection("Metadata Extraction")
		fmt.Fprintf(os.Stderr, "  Processing %d URLs (direct mode)...\n", len(filteredURLs))
	}

	var bar ProgressBar
	if !cfg.Quiet && !cfg.JSON {
		bar = newProgressBar(len(filteredURLs), "  ")
	} else {
		bar = newNoopBar()
	}

	results := extractAll(ctx, cfg, filteredURLs, f, bar)
	bar.Finish()
	if cfg.Verbose {
		for _, r := range results {
			if r.Error != "" {
				logVerbose("%s: %s", r.URL, r.Error)
			}
		}
	}

	reachable, archived := reachabilityCounts(results)
	offline := len(filteredURLs) - reachable

	if !cfg.Quiet && !cfg.JSON {
		printReachability(reachable, len(filteredURLs), offline)
		if archived > 0 {
			printArchived(archived)
		}
	}

	withholdUploads(results)
	findings := filterBySeverity(analyzeFindings(results), cfg.MinSeverity)
	findings = applyDiff(cfg, findings)
	scoreFindings(findings)

	var intel *Intel
	if !cfg.NoIntel {
		intel = buildIntel(label, results, findings)
	}

	outputResults(cfg, label, nil, filteredURLs, results, findings, intel, nil)
	if err := outputToFile(cfg, label, nil, filteredURLs, results, findings, intel, nil); err != nil {
		red.Fprintf(os.Stderr, "Error: %v\n", err)
	}
	if err := writeArtifacts(cfg, label, findings, intel, filteredURLs); err != nil {
		red.Fprintf(os.Stderr, "Error: %v\n", err)
	}
	notifyWebhook(cfg, f.client, label, findings, intel)
	return len(findings)
}

// parseExtensions splits a comma-separated extension string.
func parseExtensions(s string) []string {
	parts := strings.Split(s, ",")
	var exts []string
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			if !strings.HasPrefix(p, ".") {
				p = "." + p
			}
			exts = append(exts, p)
		}
	}
	return exts
}

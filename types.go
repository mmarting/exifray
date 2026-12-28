package main

import (
	"strings"
	"time"
)

// Version info
const Version = "2.0.0"

// Severity levels for findings
type Severity string

const (
	SeverityInfo        Severity = "info"
	SeverityInteresting Severity = "interesting"
	SeverityNotable     Severity = "notable"
)

// Finding categories
type FindingCategory string

const (
	CategoryGPS      FindingCategory = "GPS"
	CategoryUser     FindingCategory = "Users"
	CategoryEmail    FindingCategory = "Emails"
	CategorySoftware FindingCategory = "Software"
	CategoryPrinter  FindingCategory = "Printers"
	CategorySerial   FindingCategory = "Serials"
	CategoryPath     FindingCategory = "Paths"
	CategoryURL      FindingCategory = "URLs"
	CategoryHostname FindingCategory = "Hostnames"
	// Added in 1.2. Appending to this list is additive for JSON consumers.
	CategorySecret         FindingCategory = "Secrets"
	CategoryClassification FindingCategory = "Classification"
	CategoryRevision       FindingCategory = "Revisions"
	CategoryHidden         FindingCategory = "Hidden content"
	CategoryUpload         FindingCategory = "Files sent by visitors"
)

// MetadataResult holds extracted metadata from a single file.
type MetadataResult struct {
	URL    string            `json:"url"`
	Fields map[string]string `json:"fields,omitempty"`
	Error  string            `json:"error,omitempty"`
	// Hidden is the content that is in the file and not on the page.
	Hidden []HiddenItem `json:"hidden,omitempty"`
	// Archived records that the bytes came from the Wayback Machine because
	// the live host no longer serves the file. Omitted when false, so
	// existing consumers of this structure are unaffected.
	Archived bool `json:"archived,omitempty"`
	// retryAfter carries a server-requested backoff to the retry loop. It is
	// unexported so it never reaches the JSON output.
	retryAfter time.Duration
}

// Finding represents an interesting piece of metadata.
type Finding struct {
	Category FindingCategory   `json:"category"`
	Severity Severity          `json:"severity"`
	File     string            `json:"file"`
	Details  map[string]string `json:"details"`
	// Confidence says how sure we are the value is what it claims to be,
	// which is a separate question from how bad the category is. Omitted when
	// unset so existing consumers see no change.
	Confidence string `json:"confidence,omitempty"`
}

// JSONOutput is the top-level structure for --json output.
type JSONOutput struct {
	Version        string           `json:"version"`
	Timestamp      string           `json:"timestamp"`
	Domain         string           `json:"domain"`
	URLsDiscovered int              `json:"urls_discovered"`
	FilesAnalyzed  int              `json:"files_analyzed"`
	Findings       []Finding        `json:"findings"`
	Metadata       []MetadataResult `json:"metadata"`
	Sources        map[string]int   `json:"sources"`
	// Intel is the correlation pass. It is additive: every pre-existing key
	// above keeps its meaning and position, so consumers that ignore this
	// field are unaffected.
	Intel *Intel `json:"intel,omitempty"`
	// Warnings records conditions that make the counts above a floor rather
	// than a total: a source that was throttled, an outage, a truncated
	// result. Without it urls_discovered is indistinguishable between a small
	// domain and a rate-limited run.
	Warnings *ScanWarnings `json:"warnings,omitempty"`
}

// ScanWarnings describes why a scan may under-report.
type ScanWarnings struct {
	// Throttled names sources the provider rate-limited.
	Throttled []string `json:"throttled,omitempty"`
	// Unavailable names sources that were down.
	Unavailable []string `json:"unavailable,omitempty"`
	// Truncated names sources that returned partial results.
	Truncated []string `json:"truncated,omitempty"`
	// DegradedCacheWrites names sources whose fresh result was worse than the
	// cached one and was therefore not stored.
	DegradedCacheWrites []string `json:"degraded_cache_writes,omitempty"`
	// Refused names hosts of the target that do not accept automated
	// requests, and were left alone.
	Refused []string `json:"refused,omitempty"`
	// Complete is false when any of the above occurred, so a consumer can
	// treat the counts as a lower bound.
	Complete bool `json:"complete"`
}

// SourceResult tracks discovery results per source.
type SourceResult struct {
	Name  string
	Label string
	Count int
	Err   error
}

// Config holds parsed CLI configuration.
type Config struct {
	Domains    []string
	Workers    int
	Timeout    time.Duration
	MaxRetries int
	RetryDelay time.Duration
	Verbose    bool
	Quiet      bool
	JSON       bool
	Output     string
	Proxy      string
	RateLimit  float64
	Extensions []string
	Sources    []string
	ShowURLs   bool
	URLsFile   string

	// --- added in 1.2; every one of these has a default that preserves or
	// repairs previous behaviour, and none change an existing flag. ---

	// ArchiveFallback refetches a file from the Wayback Machine when the live
	// host no longer serves it.
	ArchiveFallback bool
	// ArchiveRateLimit caps archive requests per second, independently of the
	// scan-wide rate limit.
	ArchiveRateLimit float64
	// ExpandHosts is how many subdomains discovered by certificate
	// transparency and passive DNS get crawled. 0 disables expansion.
	ExpandHosts int
	// CrawlDepth and CrawlPages bound the site crawl.
	CrawlDepth int
	CrawlPages int
	// CrawlKnown is how many pages that other sources already found get
	// visited for links to documents. Discovery returns far more pages than
	// files and they were simply discarded.
	CrawlKnown int
	// CCIndexes is how many recent Common Crawl indexes to query.
	CCIndexes int
	// Limit caps how many file URLs are analyzed. 0 means no cap.
	Limit int
	// RangeFetch requests only the byte ranges that carry metadata.
	RangeFetch bool
	// Insecure skips TLS verification, for use with an intercepting proxy.
	Insecure bool
	// MinSeverity filters findings below the given level.
	MinSeverity Severity
	// MaxSize caps how many bytes of any single file are downloaded.
	MaxSize int64
	// HostConcurrency limits simultaneous requests to a single host.
	HostConcurrency int
	// OutputDir writes the per-category artifact files.
	OutputDir string
	// Stream emits one NDJSON record per result as it completes.
	Stream bool
	// URLsOnly prints discovered file URLs and skips extraction.
	URLsOnly bool
	// DiffFile is a previous JSON run to report new findings against.
	DiffFile string
	// ExitCode makes the process exit non-zero when nothing is found.
	ExitCode bool
	// NoIntel disables the correlation pass.
	NoIntel bool

	// CacheDir stores extraction results between runs so a re-run skips the
	// network work that already succeeded.
	CacheDir string
	// CacheTTLDays expires cached entries. 0 means never.
	CacheTTLDays int
	// LocalDir scans files on disk instead of the network.
	LocalDir string
	// ArchiveOnly reads everything from the Wayback Machine and never
	// connects to the target.
	ArchiveOnly bool
	// Webhook receives a summary when the scan finds something.
	Webhook string
	// HTMLReport writes report.html alongside the other artifacts.
	HTMLReport bool
	// Hidden looks for content that the reader does not see, which needs the
	// whole document and not only its metadata.
	Hidden bool
	// Headers go only to the target, never to the sources.
	Headers []header
	// Exclude names hosts and paths that get no request at all.
	Exclude []string
	// FollowExternal lets a redirect leave the target domain.
	FollowExternal bool
	// Combined merges results across every domain in one run.
	Combined bool
}

// severityRank orders severities for filtering.
var severityRank = map[Severity]int{
	SeverityInfo:        0,
	SeverityInteresting: 1,
	SeverityNotable:     2,
}

// parseSeverity maps a flag value to a severity, defaulting to info.
func parseSeverity(s string) Severity {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "interesting":
		return SeverityInteresting
	case "notable":
		return SeverityNotable
	default:
		return SeverityInfo
	}
}

// Default file extensions to look for.
var DefaultExtensions = []string{
	// Images
	".jpg", ".jpeg", ".png", ".gif", ".tiff", ".tif", ".bmp", ".webp", ".svg",
	// Documents
	".pdf", ".doc", ".docx", ".docm", ".xls", ".xlsx", ".xlsm", ".ppt", ".pptx", ".pptm", ".odt", ".ods", ".odp",
	// Media
	".mp3", ".mp4", ".avi", ".mov", ".wmv", ".flv",
}

// docsOnlyExtensions is what --docs looks for.
var docsOnlyExtensions = []string{
	".pdf", ".doc", ".docx", ".docm", ".xls", ".xlsx", ".xlsm", ".ppt", ".pptx", ".pptm",
	".odt", ".ods", ".odp", ".rtf",
}

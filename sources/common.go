package sources

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"
)

// userAgents is a small rotation pool. A single fixed User-Agent is a trivial
// signature for a WAF to block on.
var userAgents = []string{
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
	"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36",
	"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/129.0.0.0 Safari/537.36",
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0",
	"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.6 Safari/605.1.15",
}

// runUserAgent is chosen once. A visitor whose browser changes with every
// request is what protections look for, and it helps nobody who reads the logs.
var runUserAgent = userAgents[time.Now().UnixNano()%int64(len(userAgents))]

// UserAgent returns the User-Agent of this run.
func UserAgent() string { return runUserAgent }

// hostGate serialises requests to hosts that rate-limit an entire API rather
// than a single endpoint.
//
// otx and passivedns are two endpoints on otx.alienvault.com. Querying them
// back to back earned a 429 on the second every single time, so the scan was
// rate-limiting itself and then reporting the result as the source failing.
var hostGate = struct {
	sync.Mutex
	last map[string]time.Time
}{last: map[string]time.Time{}}

// sharedHostDelay is the minimum gap between requests to one rate-limited API.
var sharedHostDelay = map[string]time.Duration{
	// The archive is queried by wayback (twice, once by extension, once by
	// recorded type), by robots.txt history, and once per dead file by the
	// fallback. Once discovery runs concurrently those overlap, and the
	// archive answers 429: on one domain the wayback sweep returned 31
	// URLs when run alone and 3 as part of a full scan.
	"web.archive.org":       700 * time.Millisecond,
	"otx.alienvault.com":    2500 * time.Millisecond,
	"api.certspotter.com":   1500 * time.Millisecond,
	"html.duckduckgo.com":   1500 * time.Millisecond,
	"rapiddns.io":           1000 * time.Millisecond,
	"index.commoncrawl.org": 500 * time.Millisecond,
}

// waitForHost pauses until the configured gap for a host has elapsed.
func waitForHost(ctx context.Context, rawURL string) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return
	}
	delay, ok := sharedHostDelay[strings.ToLower(u.Host)]
	if !ok {
		return
	}

	hostGate.Lock()
	last := hostGate.last[u.Host]
	wait := delay - time.Since(last)
	if wait < 0 {
		wait = 0
	}
	hostGate.last[u.Host] = time.Now().Add(wait)
	hostGate.Unlock()

	if wait > 0 {
		select {
		case <-time.After(wait):
		case <-ctx.Done():
		}
	}
}

// doRequest issues a GET with a rotating browser User-Agent and any extra
// headers supplied.
func doRequest(ctx context.Context, client *http.Client, apiURL string, headers map[string]string) (*http.Response, error) {
	waitForHost(ctx, apiURL)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, apiURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", UserAgent())
	req.Header.Set("Accept", "*/*")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	return client.Do(req)
}

// --- target extensions -------------------------------------------------------

var extState struct {
	sync.RWMutex
	exts   []string
	filter string
}

var extShapeRe = regexp.MustCompile(`^[a-z0-9]{1,8}$`)

// SetExtensions tells sources which file extensions the scan cares about, so
// they can filter server-side instead of transferring everything.
func SetExtensions(exts []string) {
	extState.Lock()
	defer extState.Unlock()
	extState.exts = nil
	var clean []string
	for _, e := range exts {
		e = strings.ToLower(strings.TrimSpace(strings.TrimPrefix(e, ".")))
		if e == "" || !extShapeRe.MatchString(e) {
			continue
		}
		clean = append(clean, e)
		extState.exts = append(extState.exts, e)
	}
	if len(clean) == 0 {
		extState.filter = ""
		return
	}
	extState.filter = `urlkey:.*\.(` + strings.Join(clean, "|") + `)($|\?.*)`
}

// Extensions returns the configured extension list without leading dots.
func Extensions() []string {
	extState.RLock()
	defer extState.RUnlock()
	out := make([]string, len(extState.exts))
	copy(out, extState.exts)
	return out
}

// cdxExtensionFilter returns a CDX-compatible regex filter, or "" when no
// extensions were configured.
func cdxExtensionFilter() string {
	extState.RLock()
	defer extState.RUnlock()
	return extState.filter
}

// HasTargetExtension reports whether a URL's path ends in a configured
// extension. Used by sources that would otherwise return whole-site URL lists.
func HasTargetExtension(rawURL string) bool {
	exts := Extensions()
	if len(exts) == 0 {
		return true
	}
	p := rawURL
	if i := strings.IndexAny(p, "?#"); i >= 0 {
		p = p[:i]
	}
	dot := strings.LastIndex(p, ".")
	slash := strings.LastIndex(p, "/")
	if dot < 0 || dot < slash {
		return false
	}
	got := strings.ToLower(p[dot+1:])
	for _, e := range exts {
		if got == e {
			return true
		}
	}
	return false
}

// --- archive captures --------------------------------------------------------

// Capture is what the archive recorded about one URL. The CDX API returns all
// of this in the same response that yields the URL itself, so it costs nothing
// extra, and it answers, before a single byte is fetched, the questions the
// scan would otherwise spend a request each to ask: did this URL serve
// anything, what was it really, how big, and is it the same bytes as some
// other URL already queued.
type Capture struct {
	Timestamp string
	MimeType  string
	Status    string
	Digest    string
	Length    int64
}

var captures struct {
	sync.RWMutex
	m map[string]Capture
}

// preferLatestCapture selects which capture to keep when a URL was archived
// more than once.
var preferLatestCapture bool

// SetPreferLatestCapture switches to the most recent capture instead of the
// earliest.
func SetPreferLatestCapture(latest bool) { preferLatestCapture = latest }

// RecordCapture stores what the archive knows about a URL.
//
// The earliest capture wins by default. A document that has been through a
// sanitisation pass, author stripped, an old version replaced, a paragraph
// removed, is least sanitised the first time the archive saw it, so the
// oldest copy is usually the one worth fetching.
func RecordCapture(rawURL string, c Capture) {
	if rawURL == "" || c.Timestamp == "" {
		return
	}
	captures.Lock()
	defer captures.Unlock()
	if captures.m == nil {
		captures.m = make(map[string]Capture)
	}
	noteCapture(rawURL, c.Timestamp)
	prev, ok := captures.m[rawURL]
	if !ok {
		captures.m[rawURL] = c
		return
	}
	if preferLatestCapture {
		if c.Timestamp > prev.Timestamp {
			captures.m[rawURL] = c
		}
		return
	}
	if c.Timestamp < prev.Timestamp {
		// Keep the earlier capture, but do not lose a digest or size the
		// later record supplied and this one lacks.
		if c.Digest == "" {
			c.Digest = prev.Digest
		}
		if c.Length == 0 {
			c.Length = prev.Length
		}
		if c.MimeType == "" {
			c.MimeType = prev.MimeType
		}
		captures.m[rawURL] = c
	}
}

// CaptureFor returns the archive's record for a URL, if there is one.
func CaptureFor(rawURL string) (Capture, bool) {
	captures.RLock()
	defer captures.RUnlock()
	c, ok := captures.m[rawURL]
	return c, ok
}

// RecordSnapshot remembers the archive timestamp a URL was seen at, so a file
// that no longer exists on the live host can still be fetched from the
// archive.
func RecordSnapshot(rawURL, timestamp string) {
	RecordCapture(rawURL, Capture{Timestamp: timestamp})
}

// SnapshotFor returns the recorded archive timestamp for a URL, if any.
func SnapshotFor(rawURL string) (string, bool) {
	c, ok := CaptureFor(rawURL)
	if !ok || c.Timestamp == "" {
		return "", false
	}
	return c.Timestamp, true
}

// AnyCapture stands for the timestamp of a file that no source has seen in the
// archive. The archive answers with its first copy, or with the last one.
func AnyCapture() string {
	if preferLatestCapture {
		return "2"
	}
	return "0"
}

// ArchiveURL builds a Wayback replay URL that returns the original bytes.
// The "id_" modifier is what keeps EXIF and PDF structures intact; without it
// the archive rewrites the response.
func ArchiveURL(rawURL, timestamp string) string {
	return fmt.Sprintf("%s/%sid_/%s", archiveBase, timestamp, rawURL)
}

// SnapshotCount reports how many archive captures were collected.
func SnapshotCount() int {
	captures.RLock()
	defer captures.RUnlock()
	return len(captures.m)
}

// --- collection sessions -----------------------------------------------------

// A Collector attributes hosts and archive captures to the source that
// produced them.
//
// This replaces a scheme that took a count of the map before a source ran and
// treated everything past that index as the source's own. Go map iteration
// order is not stable, so that was already approximate, and it becomes
// meaningless once sources run concurrently.
type Collector struct {
	id        int
	hosts     map[string]bool
	snapshots map[string]string
}

var collectors = struct {
	sync.Mutex
	next   int
	active map[int]*Collector
}{active: map[int]*Collector{}}

// BeginCollect starts attributing recorded hosts and captures to a session.
func BeginCollect() *Collector {
	collectors.Lock()
	defer collectors.Unlock()
	collectors.next++
	c := &Collector{
		id:        collectors.next,
		hosts:     map[string]bool{},
		snapshots: map[string]string{},
	}
	collectors.active[c.id] = c
	return c
}

// End stops attribution and returns what was recorded during the session.
func (c *Collector) End() (hosts []string, snapshots [][2]string) {
	if c == nil {
		return nil, nil
	}
	collectors.Lock()
	delete(collectors.active, c.id)
	collectors.Unlock()

	for h := range c.hosts {
		hosts = append(hosts, h)
	}
	for u, ts := range c.snapshots {
		snapshots = append(snapshots, [2]string{u, ts})
	}
	return hosts, snapshots
}

// noteHost records a host against every open session.
func noteHost(host string) {
	collectors.Lock()
	defer collectors.Unlock()
	for _, c := range collectors.active {
		c.hosts[host] = true
	}
}

// noteCapture records a capture against every open session.
func noteCapture(rawURL, timestamp string) {
	collectors.Lock()
	defer collectors.Unlock()
	for _, c := range collectors.active {
		c.snapshots[rawURL] = timestamp
	}
}

// --- host discovery ----------------------------------------------------------

var hostState struct {
	sync.Mutex
	hosts map[string]bool
}

// hostnameRe is the letter-digit-hyphen grammar a DNS name has to satisfy.
//
// Anything looser is dangerous here, because a recorded host is later
// interpolated into "https://%s/" and handed to url.Parse. Go splits the
// fragment and query off before it reads the authority, so a string like
// "evil.example?x=.target.com" parses to host "evil.example" while still
// ending in the target domain, and "target.com:9@evil.example" parses to
// userinfo "target.com:9" with host "evil.example". Either one satisfies a
// naive suffix test and sends the crawl somewhere it was never scoped for.
var hostnameRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)

// validHostname reports whether a string is a plain DNS hostname.
func validHostname(host string) bool {
	if host == "" || len(host) > 253 {
		return false
	}
	return hostnameRe.MatchString(host)
}

// RecordHost notes a hostname discovered by a source that yields hosts rather
// than file URLs (certificate transparency, passive DNS). The main scan
// expands these into crawlable targets.
func RecordHost(host string) {
	host = strings.ToLower(strings.TrimSpace(host))
	host = strings.TrimPrefix(host, "*.")
	host = strings.TrimSuffix(host, ".")
	// These names come from third-party datasets, CT logs and passive DNS
	// carry whatever was published, not necessarily a hostname.
	if !validHostname(host) {
		return
	}
	hostState.Lock()
	defer hostState.Unlock()
	if hostState.hosts == nil {
		hostState.hosts = make(map[string]bool)
	}
	hostState.hosts[host] = true
	noteHost(host)
}

var linkedHosts sync.Map

// recordLinkedHost keeps a host that a page of the target links to. Unlike a
// name from a certificate log, it is in use and meant for the public.
func recordLinkedHost(host string) {
	host = strings.ToLower(host)
	if i := strings.LastIndex(host, ":"); i >= 0 {
		host = host[:i]
	}
	if _, known := linkedHosts.LoadOrStore(host, true); !known {
		RecordHost(host)
	}
}

// IsLinkedHost reports whether a page of the target links to this host.
func IsLinkedHost(host string) bool {
	_, ok := linkedHosts.Load(strings.ToLower(host))
	return ok
}

// PeekHosts returns the accumulated host set without clearing it.
func PeekHosts() []string {
	hostState.Lock()
	defer hostState.Unlock()
	var out []string
	for h := range hostState.hosts {
		out = append(out, h)
	}
	return out
}

// DiscoveredHosts returns and clears the accumulated host set.
func DiscoveredHosts() []string {
	hostState.Lock()
	defer hostState.Unlock()
	var out []string
	for h := range hostState.hosts {
		out = append(out, h)
	}
	hostState.hosts = nil
	return out
}

// InScope reports whether host belongs to the target domain.
//
// The host is validated as a hostname before the suffix test rather than
// merely truncated at the first colon: truncating accepts
// "target.com:9@evil.example", which url.Parse resolves to a request against
// evil.example.
func InScope(host, domain string) bool {
	host = strings.ToLower(strings.TrimSpace(host))
	// Strip a port, but only a numeric one in the trailing position; anything
	// else means this is not a bare host:port pair.
	if i := strings.LastIndex(host, ":"); i >= 0 {
		if port := host[i+1:]; port != "" && isAllDigits(port) {
			host = host[:i]
		}
	}
	host = strings.TrimSuffix(host, ".")
	if !validHostname(host) {
		return false
	}
	domain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	return host == domain || strings.HasSuffix(host, "."+domain)
}

func isAllDigits(s string) bool {
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// --- test hooks --------------------------------------------------------------

var archiveBase = "https://web.archive.org/web"

// SetArchiveBaseForTest points the archive fallback at a local server so the
// mechanism can be verified without depending on web.archive.org.
func SetArchiveBaseForTest(base string) {
	if base == "" {
		archiveBase = "https://web.archive.org/web"
		return
	}
	archiveBase = base
}

// ResetSnapshotsForTest clears the recorded archive timestamps.
func ResetSnapshotsForTest() {
	captures.Lock()
	defer captures.Unlock()
	captures.m = nil
}

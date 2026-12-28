package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/mmarting/exifray/sources"
)

// An on-disk result cache keyed by URL.
//
// Scans became large once discovery started working: a domain that used to
// yield four URLs now yields tens of thousands, most of them dead and each
// costing a live 404 plus an archive fetch. Re-running such a scan, to add a
// source, to change a filter, or simply because it was interrupted, should
// not repeat the network work that already succeeded.

// cacheEntry is one stored result.
type cacheEntry struct {
	URL       string            `json:"url"`
	FetchedAt time.Time         `json:"fetched_at"`
	Fields    map[string]string `json:"fields,omitempty"`
	Error     string            `json:"error,omitempty"`
	Archived  bool              `json:"archived,omitempty"`
	// Hidden is stored as it is shown, masked.
	Hidden    []HiddenItem `json:"hidden,omitempty"`
	HiddenRun bool         `json:"hidden_run,omitempty"`
}

// Cache stores extraction results between runs.
type Cache struct {
	exts string // file types of this run
	dir  string
	ttl  time.Duration
	// discoveryTTL is separate and always bounded: a file's metadata does not
	// change, but the set of URLs a domain exposes does, so a discovery entry
	// that never expired would quietly freeze the scan's view of the target.
	discoveryTTL time.Duration

	mu     sync.Mutex
	hits   int
	misses int
	writes int
	// degraded names sources whose fresh result was worse than the stored one
	// and was therefore not written.
	degraded []string

	// hidden says whether this run looks for hidden content.
	hidden bool
	bypass bool
}

// newCache prepares the cache directory. A nil Cache is valid and does nothing,
// so callers never need to branch.
func newCache(dir string, ttlDays int) (*Cache, error) {
	if dir == "" {
		return nil, nil
	}
	if err := os.MkdirAll(dir, 0755); err != nil {
		return nil, err
	}
	c := &Cache{dir: dir, discoveryTTL: 24 * time.Hour}
	if ttlDays > 0 {
		c.ttl = time.Duration(ttlDays) * 24 * time.Hour
	}
	return c, nil
}

// SetDiscoveryTTL overrides how long a cached URL list stays usable.
func (c *Cache) SetDiscoveryTTL(hours int) {
	if c == nil || hours <= 0 {
		return
	}
	c.discoveryTTL = time.Duration(hours) * time.Hour
}

// SetExtensions records the file types of this run. The sources only return
// those, so a list made for PDFs does not answer a search for spreadsheets.
func (c *Cache) SetExtensions(exts []string) {
	if c == nil {
		return
	}
	sorted := append([]string(nil), exts...)
	sort.Strings(sorted)
	c.exts = strings.Join(sorted, ",")
}

// SetHidden says whether this run looks for hidden content. A run that shows
// the values does not use the cache, which only has them masked.
func (c *Cache) SetHidden(on, show bool) {
	if c == nil {
		return
	}
	c.hidden, c.bypass = on, show
}

// path returns the file backing a URL. Entries are sharded across two levels
// so a directory never accumulates a million files.
func (c *Cache) path(rawURL string) string {
	sum := sha256.Sum256([]byte(normalizeURLKey(rawURL)))
	h := hex.EncodeToString(sum[:])
	return filepath.Join(c.dir, h[:2], h[2:4], h+".json")
}

// Get returns a cached result for a URL, if one is present and fresh.
func (c *Cache) Get(rawURL string) (MetadataResult, bool) {
	if c == nil || c.bypass {
		return MetadataResult{}, false
	}
	data, err := os.ReadFile(c.path(rawURL))
	if err != nil {
		c.mu.Lock()
		c.misses++
		c.mu.Unlock()
		return MetadataResult{}, false
	}
	var e cacheEntry
	if err := json.Unmarshal(data, &e); err != nil {
		c.mu.Lock()
		c.misses++
		c.mu.Unlock()
		return MetadataResult{}, false
	}
	if c.ttl > 0 && time.Since(e.FetchedAt) > c.ttl {
		c.mu.Lock()
		c.misses++
		c.mu.Unlock()
		return MetadataResult{}, false
	}

	// An entry from a run that did not look for hidden content does not
	// answer this one.
	if c.hidden && !e.HiddenRun && e.Error == "" {
		c.mu.Lock()
		c.misses++
		c.mu.Unlock()
		return MetadataResult{}, false
	}

	c.mu.Lock()
	c.hits++
	c.mu.Unlock()
	return MetadataResult{
		URL:      rawURL,
		Fields:   e.Fields,
		Hidden:   e.Hidden,
		Error:    e.Error,
		Archived: e.Archived,
	}, true
}

// Put stores a result. Transient failures are not cached: a timeout says
// nothing durable about the file, and caching it would make a retry pointless.
func (c *Cache) Put(res MetadataResult) {
	// What visitors sent stays out of the disk too.
	if _, sure := uploadFolder(res.URL); sure && !showHidden {
		return
	}
	if c == nil || c.bypass || res.URL == "" {
		return
	}
	if res.Error != "" && (isRetryableError(res.Error) || res.Error == "not attempted" || notAskedFor(res.Error)) {
		return
	}

	entry := cacheEntry{
		URL:       res.URL,
		FetchedAt: time.Now().UTC(),
		Fields:    res.Fields,
		Hidden:    res.Hidden,
		HiddenRun: c.hidden,
		Error:     res.Error,
		Archived:  res.Archived,
	}
	data, err := json.Marshal(entry)
	if err != nil {
		return
	}

	p := c.path(res.URL)
	if err := os.MkdirAll(filepath.Dir(p), 0755); err != nil {
		return
	}
	// Write through a temporary file so an interrupted run never leaves a
	// half-written entry that would be read back as valid.
	tmp, err := os.CreateTemp(filepath.Dir(p), ".tmp-*")
	if err != nil {
		return
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpName)
		return
	}
	if err := os.Rename(tmpName, p); err != nil {
		os.Remove(tmpName)
		return
	}

	c.mu.Lock()
	c.writes++
	c.mu.Unlock()
}

// Stats reports cache activity for the run.
func (c *Cache) Stats() (hits, misses, writes int) {
	if c == nil {
		return 0, 0, 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.hits, c.misses, c.writes
}

// --- discovery cache ---------------------------------------------------------

// discoveryEntry is one source's URL list for one domain.
type discoveryEntry struct {
	Domain    string      `json:"domain"`
	Source    string      `json:"source"`
	FetchedAt time.Time   `json:"fetched_at"`
	URLs      []string    `json:"urls"`
	Hosts     []string    `json:"hosts,omitempty"`
	Snapshots [][2]string `json:"snapshots,omitempty"`
	Downloads []string    `json:"downloads,omitempty"`
}

func (c *Cache) discoveryPath(domain, source string) string {
	sum := sha256.Sum256([]byte("discovery\x00" + strings.ToLower(domain) + "\x00" + source + "\x00" + c.exts))
	h := hex.EncodeToString(sum[:])
	return filepath.Join(c.dir, "discovery", h[:2], h+".json")
}

// GetDiscovery returns a cached URL list for one source, replaying the hosts
// and archive timestamps it recorded so the rest of the pipeline behaves as if
// the source had just run.
func (c *Cache) GetDiscovery(domain, source string) ([]string, bool) {
	if c == nil {
		return nil, false
	}
	data, err := os.ReadFile(c.discoveryPath(domain, source))
	if err != nil {
		return nil, false
	}
	var e discoveryEntry
	if err := json.Unmarshal(data, &e); err != nil {
		return nil, false
	}
	if time.Since(e.FetchedAt) > c.discoveryTTL {
		return nil, false
	}

	for _, h := range e.Hosts {
		sources.RecordHost(h)
	}
	for _, snap := range e.Snapshots {
		sources.RecordSnapshot(snap[0], snap[1])
	}
	for _, u := range e.Downloads {
		sources.MarkDownload(u)
	}

	c.mu.Lock()
	c.hits++
	c.mu.Unlock()
	return e.URLs, true
}

// degradedFactor is how much worse a new result has to be than the stored one
// before it is treated as a degraded run rather than a genuine change.
const degradedFactor = 4

// PutDiscovery stores a source's URL list along with the side effects it
// produced, so a cache hit reproduces them.
//
// A result markedly worse than what is already stored is not written. A
// provider that throttles by answering 200 with a short list rather than 429
// looks like success from here, and caching that freezes the degraded view for
// the whole TTL. Measured on one domain, the same command returned 3, 32
// and 32 URLs on three consecutive runs; without this the first of those would
// have poisoned the next day of scans.
func (c *Cache) PutDiscovery(domain, source string, urls, hosts []string, snapshots [][2]string) {
	if c == nil {
		return
	}
	if prev, ok := c.peekDiscovery(domain, source); ok {
		if len(prev) > degradedFactor*len(urls) && len(prev) > 10 {
			c.mu.Lock()
			c.degraded = append(c.degraded, fmt.Sprintf("%s (%d vs %d cached)", source, len(urls), len(prev)))
			c.mu.Unlock()
			return
		}
	}
	entry := discoveryEntry{
		Domain:    domain,
		Source:    source,
		FetchedAt: time.Now().UTC(),
		URLs:      urls,
		Hosts:     hosts,
		Snapshots: snapshots,
	}
	for _, u := range urls {
		if sources.IsDownload(u) {
			entry.Downloads = append(entry.Downloads, u)
		}
	}
	data, err := json.Marshal(entry)
	if err != nil {
		return
	}

	p := c.discoveryPath(domain, source)
	if err := os.MkdirAll(filepath.Dir(p), 0755); err != nil {
		return
	}
	tmp, err := os.CreateTemp(filepath.Dir(p), ".tmp-*")
	if err != nil {
		return
	}
	name := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		os.Remove(name)
		return
	}
	if err := tmp.Close(); err != nil {
		os.Remove(name)
		return
	}
	if err := os.Rename(name, p); err != nil {
		os.Remove(name)
	}
}

// peekDiscovery reads a stored URL list without replaying its side effects or
// counting a hit, for comparing against a fresh result.
func (c *Cache) peekDiscovery(domain, source string) ([]string, bool) {
	if c == nil {
		return nil, false
	}
	data, err := os.ReadFile(c.discoveryPath(domain, source))
	if err != nil {
		return nil, false
	}
	var e discoveryEntry
	if err := json.Unmarshal(data, &e); err != nil {
		return nil, false
	}
	// Deliberately ignores the TTL: a stale good result is still evidence
	// about what this source normally returns.
	return e.URLs, true
}

// Degraded returns the sources whose fresh result was rejected as worse than
// what was already cached.
func (c *Cache) Degraded() []string {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.degraded...)
}

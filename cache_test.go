package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mmarting/exifray/sources"
)

func TestCacheRoundTrip(t *testing.T) {
	c, err := newCache(t.TempDir(), 0)
	if err != nil {
		t.Fatal(err)
	}
	res := MetadataResult{URL: "https://a.com/x.pdf", Fields: map[string]string{"Author": "Ana"}}
	c.Put(res)

	got, ok := c.Get("https://a.com/x.pdf")
	if !ok {
		t.Fatal("cache miss immediately after Put")
	}
	if got.Fields["Author"] != "Ana" {
		t.Errorf("Author = %q, want %q", got.Fields["Author"], "Ana")
	}
}

func TestCacheKeyMatchesURLNormalisation(t *testing.T) {
	// http/https and host case describe the same file, and dedup already
	// treats them as one; the cache must agree or it will refetch.
	c, _ := newCache(t.TempDir(), 0)
	c.Put(MetadataResult{URL: "https://a.com/x.pdf", Fields: map[string]string{"Author": "Ana"}})

	for _, variant := range []string{"http://a.com/x.pdf", "https://A.com/x.pdf", "https://a.com/x.pdf/"} {
		if _, ok := c.Get(variant); !ok {
			t.Errorf("cache miss for %q, which normalises to the stored key", variant)
		}
	}
	if _, ok := c.Get("https://a.com/other.pdf"); ok {
		t.Error("cache hit for a different URL")
	}
}

func TestCacheDoesNotStoreTransientFailures(t *testing.T) {
	// A timeout says nothing durable about the file; caching it would make
	// the retry on the next run pointless.
	c, _ := newCache(t.TempDir(), 0)
	c.Put(MetadataResult{URL: "https://a.com/t.pdf", Error: "context deadline exceeded"})
	if _, ok := c.Get("https://a.com/t.pdf"); ok {
		t.Error("a transient failure was cached")
	}

	c.Put(MetadataResult{URL: "https://a.com/n.pdf", Error: "not attempted"})
	if _, ok := c.Get("https://a.com/n.pdf"); ok {
		t.Error("an un-attempted URL was cached")
	}

	// A permanent answer is worth keeping.
	c.Put(MetadataResult{URL: "https://a.com/g.pdf", Error: "HTTP 404"})
	if _, ok := c.Get("https://a.com/g.pdf"); !ok {
		t.Error("a permanent 404 was not cached")
	}
}

func TestCacheTTLExpires(t *testing.T) {
	dir := t.TempDir()
	c, _ := newCache(dir, 1)
	c.Put(MetadataResult{URL: "https://a.com/x.pdf", Fields: map[string]string{"A": "b"}})

	// Age the stored entry past the TTL.
	var found string
	filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() && strings.HasSuffix(p, ".json") {
			found = p
		}
		return nil
	})
	if found == "" {
		t.Fatal("no cache file written")
	}
	stale := cacheEntry{
		URL:       "https://a.com/x.pdf",
		FetchedAt: time.Now().UTC().Add(-72 * time.Hour),
		Fields:    map[string]string{"A": "b"},
	}
	data, _ := json.Marshal(stale)
	if err := os.WriteFile(found, data, 0644); err != nil {
		t.Fatal(err)
	}

	if _, ok := c.Get("https://a.com/x.pdf"); ok {
		t.Error("an entry older than the TTL was served")
	}
}

func TestCacheAvoidsRefetch(t *testing.T) {
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		w.Write(minimalPDF("Cached Author"))
	}))
	defer srv.Close()

	cfg := testConfig()
	cfg.RangeFetch = false
	c, _ := newCache(t.TempDir(), 0)
	f := newFetcher(cfg, srv.Client()).withCache(c)

	u := srv.URL + "/doc.pdf"
	first := extractMetadata(context.Background(), f, u)
	second := extractMetadata(context.Background(), f, u)

	if first.Fields["Author"] != "Cached Author" || second.Fields["Author"] != "Cached Author" {
		t.Fatalf("author mismatch: %q / %q", first.Fields["Author"], second.Fields["Author"])
	}
	if n := atomic.LoadInt32(&hits); n != 1 {
		t.Errorf("server was hit %d times, want 1, the second read should come from cache", n)
	}
}

func TestNilCacheIsUsable(t *testing.T) {
	var c *Cache
	if _, ok := c.Get("https://a.com/x.pdf"); ok {
		t.Error("nil cache reported a hit")
	}
	c.Put(MetadataResult{URL: "https://a.com/x.pdf"}) // must not panic
	if h, m, w := c.Stats(); h+m+w != 0 {
		t.Error("nil cache reported activity")
	}
}

func TestArchiveOnlySkipsLiveHost(t *testing.T) {
	var liveHits int32
	live := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&liveHits, 1)
		w.Write(minimalPDF("Live"))
	}))
	defer live.Close()

	archive := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write(minimalPDF("Archived"))
	}))
	defer archive.Close()

	u := live.URL + "/doc.pdf"
	sources.RecordSnapshot(u, "20180101000000")
	t.Cleanup(sources.ResetSnapshotsForTest)
	sources.SetArchiveBaseForTest(archive.URL)
	t.Cleanup(func() { sources.SetArchiveBaseForTest("") })

	cfg := testConfig()
	cfg.RangeFetch = false
	cfg.ArchiveOnly = true
	f := newFetcher(cfg, live.Client())

	res := extractMetadata(context.Background(), f, u)
	if res.Fields["Author"] != "Archived" {
		t.Errorf("Author = %q, want the archived copy", res.Fields["Author"])
	}
	if n := atomic.LoadInt32(&liveHits); n != 0 {
		t.Errorf("live host was contacted %d times in archive-only mode", n)
	}
}

func TestArchiveOnlyNeverTouchesTheTarget(t *testing.T) {
	var liveHits int32
	live := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&liveHits, 1)
		w.Write(minimalPDF("Live"))
	}))
	defer live.Close()

	// The archive has old.pdf, though no source said so, and not new.pdf.
	archive := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/0id_/") || !strings.HasSuffix(r.URL.Path, "/old.pdf") {
			http.NotFound(w, r)
			return
		}
		w.Write(minimalPDF("Archived"))
	}))
	defer archive.Close()
	sources.SetArchiveBaseForTest(archive.URL)
	t.Cleanup(func() { sources.SetArchiveBaseForTest("") })

	cfg := testConfig()
	cfg.ArchiveOnly = true
	cfg.RangeFetch = true
	f := newFetcher(cfg, live.Client())
	if res := extractMetadata(context.Background(), f, live.URL+"/old.pdf"); res.Fields["Author"] != "Archived" {
		t.Errorf("Author = %q (%s), want the archived copy", res.Fields["Author"], res.Error)
	}
	for _, name := range []string{"/new.pdf", "/new.jpg", "/new.docx"} {
		if res := extractMetadata(context.Background(), f, live.URL+name); res.Error != errNotArchived.Error() {
			t.Errorf("%s: error %q, want %q", name, res.Error, errNotArchived)
		}
	}

	// Whatever part of the tool asks, the connection is refused.
	cfg.Domains = []string{"127.0.0.1"}
	if resp, err := newHTTPClient(cfg).Get(live.URL + "/sitemap.xml"); err == nil {
		resp.Body.Close()
		t.Error("a request to the target went through")
	}
	if n := atomic.LoadInt32(&liveHits); n != 0 {
		t.Errorf("the target got %d requests", n)
	}
}

func TestDiscoveryCacheReplaysSideEffects(t *testing.T) {
	// A cache hit has to reproduce what the source did, not just what it
	// returned: the archive timestamps are what make the Wayback fallback
	// work, and the hosts are what feed subdomain expansion.
	c, _ := newCache(t.TempDir(), 0)
	t.Cleanup(sources.ResetSnapshotsForTest)
	t.Cleanup(func() { sources.DiscoveredHosts() })

	urls := []string{"https://a.example.com/x.pdf"}
	hosts := []string{"a.example.com"}
	snaps := [][2]string{{"https://a.example.com/x.pdf", "20200101000000"}}
	c.PutDiscovery("example.com", "wayback", urls, hosts, snaps)

	sources.ResetSnapshotsForTest()
	sources.DiscoveredHosts() // drain

	got, ok := c.GetDiscovery("example.com", "wayback")
	if !ok {
		t.Fatal("discovery cache miss straight after a write")
	}
	if len(got) != 1 || got[0] != urls[0] {
		t.Errorf("urls = %v, want %v", got, urls)
	}
	if ts, ok := sources.SnapshotFor(urls[0]); !ok || ts != "20200101000000" {
		t.Errorf("archive timestamp not replayed (got %q, %v)", ts, ok)
	}
	if hs := sources.DiscoveredHosts(); len(hs) != 1 || hs[0] != "a.example.com" {
		t.Errorf("hosts not replayed: %v", hs)
	}
}

func TestDiscoveryCacheExpires(t *testing.T) {
	// A file's metadata does not change, but the set of URLs a domain exposes
	// does, so a discovery entry must never be served indefinitely.
	c, _ := newCache(t.TempDir(), 0)
	c.SetDiscoveryTTL(1) // one hour

	c.PutDiscovery("example.com", "wayback", []string{"https://a.com/x.pdf"}, nil, nil)
	if _, ok := c.GetDiscovery("example.com", "wayback"); !ok {
		t.Fatal("fresh discovery entry was not served")
	}

	// Age it past the TTL.
	p := c.discoveryPath("example.com", "wayback")
	stale := discoveryEntry{
		Domain: "example.com", Source: "wayback",
		FetchedAt: time.Now().UTC().Add(-3 * time.Hour),
		URLs:      []string{"https://a.com/x.pdf"},
	}
	data, _ := json.Marshal(stale)
	os.WriteFile(p, data, 0644)

	if _, ok := c.GetDiscovery("example.com", "wayback"); ok {
		t.Error("a stale discovery entry was served; the scan's view of the target would freeze")
	}
}

func TestDiscoveryCacheIsPerSourceAndDomain(t *testing.T) {
	c, _ := newCache(t.TempDir(), 0)
	c.PutDiscovery("a.com", "wayback", []string{"https://a.com/1.pdf"}, nil, nil)

	if _, ok := c.GetDiscovery("a.com", "commoncrawl"); ok {
		t.Error("a different source read another source's entry")
	}
	if _, ok := c.GetDiscovery("b.com", "wayback"); ok {
		t.Error("a different domain read another domain's entry")
	}
}

func TestDegradedDiscoveryIsNotCached(t *testing.T) {
	// A provider that throttles by answering 200 with a short list looks like
	// success from here. Caching that freezes the degraded view for the whole
	// TTL. Measured on one domain: the same command returned 3, 32 and 32
	// URLs on three consecutive runs.
	c, _ := newCache(t.TempDir(), 0)

	good := make([]string, 32)
	for i := range good {
		good[i] = "https://a.com/" + itoa(i) + ".pdf"
	}
	c.PutDiscovery("a.com", "wayback", good, nil, nil)

	// A throttled run returns almost nothing.
	c.PutDiscovery("a.com", "wayback", []string{"https://a.com/0.pdf"}, nil, nil)

	got, ok := c.GetDiscovery("a.com", "wayback")
	if !ok {
		t.Fatal("the entry disappeared")
	}
	if len(got) != 32 {
		t.Errorf("cache holds %d URLs, want the 32 from the healthy run", len(got))
	}
	if len(c.Degraded()) != 1 {
		t.Errorf("Degraded() = %v, want the rejected write reported", c.Degraded())
	}
}

func TestGenuineShrinkIsStillCached(t *testing.T) {
	// A site that really did lose most of its files must not be pinned to a
	// stale view forever, so only a drastic drop is treated as degradation.
	c, _ := newCache(t.TempDir(), 0)
	before := make([]string, 20)
	for i := range before {
		before[i] = "https://a.com/" + itoa(i) + ".pdf"
	}
	c.PutDiscovery("a.com", "wayback", before, nil, nil)

	// Half as many is a plausible change, not a throttled run.
	after := before[:12]
	c.PutDiscovery("a.com", "wayback", after, nil, nil)

	got, _ := c.GetDiscovery("a.com", "wayback")
	if len(got) != 12 {
		t.Errorf("cache holds %d, want the updated 12, a modest drop is a real change", len(got))
	}
}

func TestSmallResultsAreNotProtected(t *testing.T) {
	// Below the floor there is not enough evidence to call anything degraded.
	c, _ := newCache(t.TempDir(), 0)
	c.PutDiscovery("a.com", "otx", []string{"a", "b", "c", "d", "e"}, nil, nil)
	c.PutDiscovery("a.com", "otx", []string{"a"}, nil, nil)
	got, _ := c.GetDiscovery("a.com", "otx")
	if len(got) != 1 {
		t.Errorf("cache holds %d, want the fresh result for a small sample", len(got))
	}
}

func TestWarningsMarkAnIncompleteScan(t *testing.T) {
	// urls_discovered on its own cannot distinguish a small domain from a
	// rate-limited run.
	srs := []SourceResult{
		{Name: "wayback", Count: 3},
		{Name: "passivedns", Err: errors.New("HTTP 429")},
		{Name: "crtsh", Err: errors.New("HTTP 502")},
		{Name: "google", Err: &sources.ErrNeedsConfig{Hint: "needs a key"}},
	}
	w := buildWarnings(srs, []string{"wayback"}, []string{"commoncrawl (2 vs 40 cached)"})

	if w.Complete {
		t.Error("Complete = true despite a throttled source")
	}
	if len(w.Throttled) != 1 || w.Throttled[0] != "passivedns" {
		t.Errorf("Throttled = %v", w.Throttled)
	}
	if len(w.Unavailable) != 1 || w.Unavailable[0] != "crtsh" {
		t.Errorf("Unavailable = %v", w.Unavailable)
	}
	if len(w.Truncated) != 1 {
		t.Errorf("Truncated = %v", w.Truncated)
	}
	if len(w.DegradedCacheWrites) != 1 {
		t.Errorf("DegradedCacheWrites = %v", w.DegradedCacheWrites)
	}

	// A missing API key is a configuration choice, not a coverage problem.
	clean := buildWarnings([]SourceResult{{Name: "google", Err: &sources.ErrNeedsConfig{Hint: "x"}}}, nil, nil)
	if !clean.Complete {
		t.Error("an unconfigured optional source marked the scan incomplete")
	}
}

func TestOpacityHintRecognisesResizingEndpoints(t *testing.T) {
	// 31 of 32 files on one site came through /_next/image and every
	// one was stripped clean by the re-encode.
	var results []MetadataResult
	for i := 0; i < 20; i++ {
		results = append(results, MetadataResult{
			URL: "https://a.com/_next/image?url=x" + itoa(i) + "&w=1920",
		})
	}
	if h := opacityHint(results); h == "" {
		t.Error("a corpus served entirely through a resizing endpoint produced no explanation")
	}

	plain := []MetadataResult{{URL: "https://a.com/photo.jpg"}, {URL: "https://a.com/b.jpg"}}
	if h := opacityHint(plain); h != "" {
		t.Errorf("ordinary image URLs produced a resizing hint: %q", h)
	}
}

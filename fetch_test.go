package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mmarting/exifray/sources"
)

func testConfig() *Config {
	return &Config{
		Timeout:         5 * time.Second,
		MaxRetries:      0,
		RetryDelay:      time.Millisecond,
		MaxSize:         50 * 1024 * 1024,
		HostConcurrency: 5,
		RangeFetch:      true,
		ArchiveFallback: true,
		Workers:         4,
	}
}

// minimalPDF returns a small PDF whose /Info is at the end of the file, which
// is where a tail range read expects to find it.
func minimalPDF(author string) []byte {
	return []byte("%PDF-1.4\n1 0 obj\n<< /Author (" + author + ") /Producer (unit-test) >>\nendobj\ntrailer\n<< /Info 1 0 R >>\n%%EOF\n")
}

func TestArchiveFallbackRecoversDeadFile(t *testing.T) {
	// The live host has lost the file; the archive still serves it. This is
	// the majority case for passively-discovered URLs on a mature target.
	var liveHits, archiveHits int32

	live := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&liveHits, 1)
		http.NotFound(w, r)
	}))
	defer live.Close()

	archive := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&archiveHits, 1)
		w.Write(minimalPDF("Recovered Author"))
	}))
	defer archive.Close()

	deadURL := live.URL + "/gone/report.pdf"
	sources.RecordSnapshot(deadURL, "20180101000000")
	t.Cleanup(func() { sources.ResetSnapshotsForTest() })
	sources.SetArchiveBaseForTest(archive.URL)
	t.Cleanup(func() { sources.SetArchiveBaseForTest("") })

	f := newFetcher(testConfig(), live.Client())
	res := extractMetadata(context.Background(), f, deadURL)

	if res.Error != "" {
		t.Fatalf("extractMetadata error = %q, want the archived copy", res.Error)
	}
	if !res.Archived {
		t.Error("Archived = false, want true")
	}
	if got := res.Fields["Author"]; got != "Recovered Author" {
		t.Errorf("Author = %q, want %q", got, "Recovered Author")
	}
	if atomic.LoadInt32(&liveHits) == 0 {
		t.Error("the live host was never tried")
	}
	if atomic.LoadInt32(&archiveHits) == 0 {
		t.Error("the archive was never tried")
	}
}

func TestArchiveFallbackNotUsedWhenLiveSucceeds(t *testing.T) {
	var archiveHits int32
	archive := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&archiveHits, 1)
		w.Write(minimalPDF("Should Not Be Used"))
	}))
	defer archive.Close()

	live := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write(minimalPDF("Live Author"))
	}))
	defer live.Close()

	u := live.URL + "/report.pdf"
	sources.RecordSnapshot(u, "20180101000000")
	t.Cleanup(func() { sources.ResetSnapshotsForTest() })
	sources.SetArchiveBaseForTest(archive.URL)
	t.Cleanup(func() { sources.SetArchiveBaseForTest("") })

	f := newFetcher(testConfig(), live.Client())
	res := extractMetadata(context.Background(), f, u)

	if res.Fields["Author"] != "Live Author" {
		t.Errorf("Author = %q, want the live copy", res.Fields["Author"])
	}
	if res.Archived {
		t.Error("Archived = true, want false, the live host answered")
	}
	if n := atomic.LoadInt32(&archiveHits); n != 0 {
		t.Errorf("archive was hit %d times despite a healthy live host", n)
	}
}

func TestRangedTailReadForPDF(t *testing.T) {
	// A PDF large enough to be worth ranging, with the /Info at the end.
	body := append(make([]byte, 900*1024), minimalPDF("Tail Author")...)
	var ranges []string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rng := r.Header.Get("Range")
		ranges = append(ranges, rng)
		if strings.HasPrefix(rng, "bytes=-") {
			n, _ := strconv.Atoi(strings.TrimPrefix(rng, "bytes=-"))
			if n > len(body) {
				n = len(body)
			}
			start := len(body) - n
			w.Header().Set("Content-Range", "bytes "+strconv.Itoa(start)+"-"+strconv.Itoa(len(body)-1)+"/"+strconv.Itoa(len(body)))
			w.WriteHeader(http.StatusPartialContent)
			w.Write(body[start:])
			return
		}
		w.Write(body)
	}))
	defer srv.Close()

	f := newFetcher(testConfig(), srv.Client())
	res := extractMetadata(context.Background(), f, srv.URL+"/big.pdf")

	if res.Fields["Author"] != "Tail Author" {
		t.Errorf("Author = %q, want %q", res.Fields["Author"], "Tail Author")
	}
	if len(ranges) != 1 || !strings.HasPrefix(ranges[0], "bytes=-") {
		t.Errorf("requests = %v, want exactly one suffix range", ranges)
	}
}

func TestRangeUnawareServerStillWorks(t *testing.T) {
	// A server that ignores Range answers 200 with the whole body. Nothing
	// should be lost against such an origin.
	body := append(make([]byte, 900*1024), minimalPDF("Whole File Author")...)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write(body) // 200, Range ignored
	}))
	defer srv.Close()

	f := newFetcher(testConfig(), srv.Client())
	res := extractMetadata(context.Background(), f, srv.URL+"/big.pdf")
	if res.Fields["Author"] != "Whole File Author" {
		t.Errorf("Author = %q, want %q", res.Fields["Author"], "Whole File Author")
	}
}

func TestHeadRangeFallsBackToFullFetch(t *testing.T) {
	// EXIF-less head, metadata only reachable by reading the whole object:
	// the head probe must not report a false negative.
	tail := minimalPDF("Late Author")
	body := append(make([]byte, 400*1024), tail...)
	var full int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rng := r.Header.Get("Range")
		if strings.HasPrefix(rng, "bytes=0-") {
			parts := strings.SplitN(strings.TrimPrefix(rng, "bytes="), "-", 2)
			end, _ := strconv.Atoi(parts[1])
			if end >= len(body) {
				end = len(body) - 1
			}
			w.Header().Set("Content-Range", "bytes 0-"+strconv.Itoa(end)+"/"+strconv.Itoa(len(body)))
			w.WriteHeader(http.StatusPartialContent)
			w.Write(body[:end+1])
			return
		}
		atomic.AddInt32(&full, 1)
		w.Write(body)
	}))
	defer srv.Close()

	f := newFetcher(testConfig(), srv.Client())
	// .jpg uses the head strategy; the payload is a PDF the head cannot parse.
	res := extractMetadata(context.Background(), f, srv.URL+"/photo.jpg")
	if atomic.LoadInt32(&full) == 0 {
		t.Error("no full fetch after an empty head read; a false negative would be reported")
	}
	_ = res
}

func TestPerHostConcurrencyIsCapped(t *testing.T) {
	const limit = 3
	var mu sync.Mutex
	var inFlight, peak int

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		inFlight++
		if inFlight > peak {
			peak = inFlight
		}
		mu.Unlock()
		time.Sleep(30 * time.Millisecond)
		mu.Lock()
		inFlight--
		mu.Unlock()
		w.Write(minimalPDF("A"))
	}))
	defer srv.Close()

	cfg := testConfig()
	cfg.HostConcurrency = limit
	cfg.Workers = 12
	cfg.RangeFetch = false
	f := newFetcher(cfg, srv.Client())

	urls := make([]string, 24)
	for i := range urls {
		urls[i] = srv.URL + "/f" + strconv.Itoa(i) + ".pdf"
	}
	extractAll(context.Background(), cfg, urls, f, newNoopBar())

	mu.Lock()
	defer mu.Unlock()
	if peak > limit {
		t.Errorf("peak concurrent requests to one host = %d, want at most %d", peak, limit)
	}
}

func TestCancelledScanDoesNotReportUnrunURLsAsReachable(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(2 * time.Second)
		w.Write(minimalPDF("A"))
	}))
	defer srv.Close()

	cfg := testConfig()
	cfg.Workers = 1
	cfg.RangeFetch = false
	f := newFetcher(cfg, srv.Client())

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	urls := []string{srv.URL + "/a.pdf", srv.URL + "/b.pdf", srv.URL + "/c.pdf"}
	results := extractAll(ctx, cfg, urls, f, newNoopBar())

	reachable, _ := reachabilityCounts(results)
	if reachable == len(urls) {
		t.Errorf("reachable = %d of %d after cancellation; un-run URLs must not count as fetched",
			reachable, len(urls))
	}
}

func TestProxyIsNeverIgnored(t *testing.T) {
	for _, ok := range []string{"", "http://127.0.0.1:8080", "socks5://user:pass@127.0.0.1:9050", "SOCKS5://127.0.0.1:9050"} {
		if err := checkProxy(ok); err != nil {
			t.Errorf("%q was refused: %v", ok, err)
		}
	}
	for _, bad := range []string{"127.0.0.1:8080", "localhost:8080", "proxy.example.com", "ftp://127.0.0.1:21", "http://"} {
		if checkProxy(bad) == nil {
			t.Errorf("%q was accepted, and would be a direct connection", bad)
		}
	}
}

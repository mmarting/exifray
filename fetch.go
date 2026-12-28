package main

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/time/rate"

	"github.com/mmarting/exifray/sources"
)

// Fetcher owns everything about getting bytes off the network: per-host
// politeness, byte-range requests, and falling back to the Wayback Machine
// when a file is no longer served live.
type Fetcher struct {
	client *http.Client
	cfg    *Config

	mu       sync.Mutex
	hostSems map[string]chan struct{}

	// cache stores results between runs; nil when caching is disabled.
	cache *Cache

	// archiveLimiter throttles Wayback traffic on its own budget. The archive
	// rate-limits by IP, and the fallback issues one request per dead file,
	// on a domain with tens of thousands of dead URLs, sharing the global
	// rate limit would either throttle the whole scan or get the archive to
	// throttle us.
	archiveLimiter *rate.Limiter
}

func newFetcher(cfg *Config, client *http.Client) *Fetcher {
	f := &Fetcher{
		client:   client,
		cfg:      cfg,
		hostSems: make(map[string]chan struct{}),
	}
	if cfg.ArchiveRateLimit > 0 {
		f.archiveLimiter = rate.NewLimiter(rate.Limit(cfg.ArchiveRateLimit), 1)
	}
	return f
}

// withCache attaches a result cache.
func (f *Fetcher) withCache(c *Cache) *Fetcher {
	f.cache = c
	return f
}

// acquire limits how many requests are in flight against a single host.
// Twenty workers all landing on one origin is both impolite and the fastest
// way to earn a WAF block.
func (f *Fetcher) acquire(ctx context.Context, rawURL string) func() {
	limit := f.cfg.HostConcurrency
	if limit <= 0 {
		return func() {}
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return func() {}
	}
	host := strings.ToLower(u.Host)

	f.mu.Lock()
	sem, ok := f.hostSems[host]
	if !ok {
		sem = make(chan struct{}, limit)
		f.hostSems[host] = sem
	}
	f.mu.Unlock()

	select {
	case sem <- struct{}{}:
		return func() { <-sem }
	case <-ctx.Done():
		return func() {}
	}
}

// fetchResult carries a response body along with what the server said about it.
type fetchResult struct {
	data       []byte
	status     int
	header     http.Header
	partial    bool // server honoured a Range request
	totalSize  int64
	archived   bool
	requestURL string
	retryAfter time.Duration
}

// retryAfter reads the Retry-After header, which servers under load use to say
// how long to wait. Honouring it beats a fixed backoff.
func retryAfter(h http.Header) time.Duration {
	raw := strings.TrimSpace(h.Get("Retry-After"))
	if raw == "" {
		return 0
	}
	if secs, err := strconv.Atoi(raw); err == nil && secs > 0 && secs <= 300 {
		return time.Duration(secs) * time.Second
	}
	if when, err := http.ParseTime(raw); err == nil {
		if d := time.Until(when); d > 0 && d <= 5*time.Minute {
			return d
		}
	}
	return 0
}

// get issues a single GET, optionally for a byte range. A negative start
// requests a suffix range (the last -start bytes), which is how the tail of a
// file is read without first learning its size.
func (f *Fetcher) get(ctx context.Context, rawURL string, start, length int64) (*fetchResult, error) {
	release := f.acquire(ctx, rawURL)
	defer release()

	rctx, cancel := context.WithTimeout(ctx, f.cfg.Timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(rctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", sources.UserAgent())
	req.Header.Set("Accept", "*/*")
	switch {
	case start < 0:
		req.Header.Set("Range", fmt.Sprintf("bytes=-%d", -start))
	case length > 0:
		req.Header.Set("Range", fmt.Sprintf("bytes=%d-%d", start, start+length-1))
	}

	resp, err := f.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	res := &fetchResult{
		status:     resp.StatusCode,
		header:     resp.Header,
		requestURL: rawURL,
		partial:    resp.StatusCode == http.StatusPartialContent,
	}

	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusPartialContent {
		// Carry the server's own backoff request through to the retry loop.
		if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusServiceUnavailable {
			if wait := retryAfter(resp.Header); wait > 0 {
				res.retryAfter = wait
			}
		}
		return res, fmt.Errorf("HTTP %d", resp.StatusCode)
	}

	readCap := f.cfg.MaxSize
	if readCap <= 0 {
		readCap = maxFileSize
	}
	if length > 0 && length < readCap {
		readCap = length
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, readCap))
	if err != nil {
		return res, err
	}
	res.data = data
	res.totalSize = totalSizeFromResponse(resp, int64(len(data)))
	return res, nil
}

// totalSizeFromResponse works out the full object size from Content-Range or
// Content-Length.
func totalSizeFromResponse(resp *http.Response, fallback int64) int64 {
	if cr := resp.Header.Get("Content-Range"); cr != "" {
		if i := strings.LastIndex(cr, "/"); i >= 0 {
			if n, err := strconv.ParseInt(strings.TrimSpace(cr[i+1:]), 10, 64); err == nil {
				return n
			}
		}
	}
	if cl := resp.Header.Get("Content-Length"); cl != "" {
		if n, err := strconv.ParseInt(cl, 10, 64); err == nil && resp.StatusCode == http.StatusOK {
			return n
		}
	}
	return fallback
}

// fetchWithFallback gets a file, retrying against the Wayback Machine when the
// live host no longer serves it.
//
// This is the single change that most affects yield. Passive sources hand back
// URLs that were live years ago; on a mature target most of them 404 now, and
// every one of those was previously counted as "offline" and discarded. The
// document still exists, in the archive, and archived copies are frequently
// the better find, because they predate whoever started stripping metadata.
func (f *Fetcher) fetchWithFallback(ctx context.Context, rawURL string, start, length int64) (*fetchResult, error) {
	var (
		res *fetchResult
		err error
	)

	// In archive-only mode the live host is never asked, not even for a file
	// that the archive does not have.
	if f.cfg.ArchiveOnly {
		err = errNotArchived
	} else {
		res, err = f.get(ctx, rawURL, start, length)
		if err == nil && len(res.data) > 0 {
			return res, nil
		}
	}

	if !f.cfg.ArchiveFallback && !f.cfg.ArchiveOnly {
		return res, err
	}
	ts, ok := sources.SnapshotFor(rawURL)
	if !ok {
		if !f.cfg.ArchiveOnly {
			return res, err
		}
		ts = sources.AnyCapture()
	}

	archiveURL := sources.ArchiveURL(rawURL, ts)
	// The archive is a shared resource and throttles aggressively, so archive
	// traffic waits on its own budget before going out.
	if f.archiveLimiter != nil {
		if werr := f.archiveLimiter.Wait(ctx); werr != nil {
			return res, err
		}
	}
	// A ranged request against a replay URL is unreliable, so ask for the
	// whole object.
	ares, aerr := f.get(ctx, archiveURL, 0, 0)
	if aerr != nil || len(ares.data) == 0 {
		if f.cfg.ArchiveOnly && aerr != nil && (ares == nil || ares.status != http.StatusNotFound) {
			return ares, aerr // the archive failed, which says nothing about the file
		}
		return res, err
	}
	ares.archived = true
	return ares, nil
}

// --- ranged reader for ZIP containers ---------------------------------------

// httpReaderAt presents a remote file as an io.ReaderAt backed by byte-range
// requests, with a block cache so archive/zip's several small reads do not
// become several dozen round trips.
type httpReaderAt struct {
	ctx    context.Context
	f      *Fetcher
	url    string
	size   int64
	mu     sync.Mutex
	blocks map[int64][]byte
	reqs   int
}

const readerBlockSize = 128 * 1024

// maxRangeRequests stops a pathological container from turning into an
// unbounded number of round trips.
const maxRangeRequests = 12

func (h *httpReaderAt) ReadAt(p []byte, off int64) (int, error) {
	if off >= h.size {
		return 0, io.EOF
	}
	n := 0
	for n < len(p) {
		blockIdx := (off + int64(n)) / readerBlockSize
		block, err := h.block(blockIdx)
		if err != nil {
			return n, err
		}
		inner := (off + int64(n)) - blockIdx*readerBlockSize
		if inner >= int64(len(block)) {
			return n, io.EOF
		}
		copied := copy(p[n:], block[inner:])
		if copied == 0 {
			return n, io.EOF
		}
		n += copied
	}
	return n, nil
}

func (h *httpReaderAt) block(idx int64) ([]byte, error) {
	h.mu.Lock()
	if b, ok := h.blocks[idx]; ok {
		h.mu.Unlock()
		return b, nil
	}
	if h.reqs >= maxRangeRequests {
		h.mu.Unlock()
		return nil, fmt.Errorf("range request budget exhausted")
	}
	h.reqs++
	h.mu.Unlock()

	start := idx * readerBlockSize
	length := int64(readerBlockSize)
	if start+length > h.size {
		length = h.size - start
	}
	res, err := h.f.get(h.ctx, h.url, start, length)
	if err != nil {
		return nil, err
	}
	if !res.partial {
		// The server ignored the Range header and sent the whole object, so
		// slice the blocks we need straight out of it.
		h.mu.Lock()
		for i := int64(0); i*readerBlockSize < int64(len(res.data)); i++ {
			lo := i * readerBlockSize
			hi := lo + readerBlockSize
			if hi > int64(len(res.data)) {
				hi = int64(len(res.data))
			}
			h.blocks[i] = res.data[lo:hi]
		}
		b, ok := h.blocks[idx]
		h.mu.Unlock()
		if !ok {
			return nil, io.EOF
		}
		return b, nil
	}

	h.mu.Lock()
	h.blocks[idx] = res.data
	h.mu.Unlock()
	return res.data, nil
}

// --- helpers used by the extractors -----------------------------------------

// seedTail pre-loads a suffix read into the block cache so archive/zip's
// backwards scan for the end-of-central-directory record costs no extra
// request.
func (h *httpReaderAt) seedTail(tail []byte) {
	if len(tail) == 0 || h.size <= 0 {
		return
	}
	start := h.size - int64(len(tail))
	if start < 0 {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	for off := start; off < h.size; {
		idx := off / readerBlockSize
		blockStart := idx * readerBlockSize
		if blockStart < start {
			// Partial block at the front of the tail; skip it rather than
			// caching a short block that would read as EOF.
			off = blockStart + readerBlockSize
			continue
		}
		blockEnd := blockStart + readerBlockSize
		if blockEnd > h.size {
			blockEnd = h.size
		}
		h.blocks[idx] = tail[blockStart-start : blockEnd-start]
		off = blockEnd
	}
}

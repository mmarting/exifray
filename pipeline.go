package main

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"sort"
	"sync"

	"github.com/mmarting/exifray/sources"
)

// harvestKnownPages visits the highest-value pages that discovery turned up
// and returns the file URLs they link to.
func harvestKnownPages(ctx context.Context, cfg *Config, domain string, f *Fetcher, discovered []string) []string {
	if cfg.CrawlKnown <= 0 || cfg.ArchiveOnly {
		return nil
	}

	// Pages, not files: the files are already queued.
	seen := make(map[string]bool)
	var pages []string
	for _, u := range discovered {
		if sources.HasTargetExtension(u) || sources.IsDownload(u) || sources.IsStatic(u) {
			continue
		}
		parsed, err := url.Parse(u)
		if err != nil || !sources.InScope(parsed.Host, domain) {
			continue
		}
		key := normalizeURLKey(u)
		if seen[key] {
			continue
		}
		seen[key] = true
		pages = append(pages, u)
	}
	if len(pages) == 0 {
		return nil
	}

	scores := make(map[string]int, len(pages))
	for _, p := range pages {
		scores[p] = sources.PageScore(p)
	}
	sort.SliceStable(pages, func(i, j int) bool { return scores[pages[i]] > scores[pages[j]] })
	total := len(pages)
	if len(pages) > cfg.CrawlKnown {
		pages = pages[:cfg.CrawlKnown]
	}

	if !cfg.Quiet && !cfg.JSON {
		printSection("Known Pages")
		fmt.Fprintf(os.Stderr, "  Visiting the %d most promising of %d pages discovery already found...\n",
			len(pages), total)
	}

	var (
		mu   sync.Mutex
		out  []string
		wg   sync.WaitGroup
		sem  = make(chan struct{}, minInt(cfg.Workers, 10))
		hits = make(map[string]bool)
	)

	var bar ProgressBar = newNoopBar()
	if !cfg.Quiet && !cfg.JSON {
		bar = newProgressBar(len(pages), "  ")
	}

	for _, p := range pages {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(page string) {
			defer wg.Done()
			defer func() { <-sem }()
			defer bar.Add(1)

			pctx, cancel := context.WithTimeout(ctx, cfg.Timeout*2)
			defer cancel()

			for _, link := range sources.ExtractFileLinks(pctx, f.client, page, domain) {
				mu.Lock()
				if !hits[link] {
					hits[link] = true
					out = append(out, link)
				}
				mu.Unlock()
			}
		}(p)
	}
	wg.Wait()
	bar.Finish()

	if !cfg.Quiet && !cfg.JSON && len(out) > 0 {
		green.Fprintf(os.Stderr, "  ✓ ")
		fmt.Fprintf(os.Stderr, "%d file URLs linked from pages that were previously discarded\n", len(out))
	}
	return out
}

package main

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"sort"
	"strings"
	"sync"

	"github.com/mmarting/exifray/sources"
)

// Harvesting the pages that discovery already found.
//
// Every source returns URLs; the extension filter keeps the files and drops
// everything else. On one site that meant discarding 1,214 sitemap entries
// and 1,783 Common Crawl URLs — around three thousand pages known to exist on
// the target — and then asking the crawler to rediscover the site from the
// root within a 60-page budget.
//
// Those pages are the cheapest lead available: something else has already
// proved they exist, and a page is where a link to a document lives.

// pageWorthVisiting ranks a known page by how likely it is to link to
// documents.
var pageKeywords = []string{
	"report", "annual", "policy", "policies", "publication", "document",
	"download", "resource", "investor", "governance", "compliance", "legal",
	"press", "news", "media", "about", "corporate", "sustainability", "esg",
	"careers", "hr", "tender", "procurement", "finance", "board", "regulatory",
}

func pageScore(rawURL string) int {
	lower := strings.ToLower(rawURL)
	score := 0
	for _, kw := range pageKeywords {
		if strings.Contains(lower, kw) {
			score += 10
		}
	}
	// A shallow path is usually a section index, which links onward.
	depth := strings.Count(strings.TrimSuffix(lower, "/"), "/")
	if depth <= 4 {
		score += 4
	} else if depth >= 7 {
		score -= 3
	}
	return score
}

// harvestKnownPages visits the highest-value pages that discovery turned up
// and returns the file URLs they link to.
func harvestKnownPages(ctx context.Context, cfg *Config, domain string, f *Fetcher, discovered []string) []string {
	if cfg.CrawlKnown <= 0 {
		return nil
	}

	// Pages, not files: the files are already queued.
	seen := make(map[string]bool)
	var pages []string
	for _, u := range discovered {
		if sources.HasTargetExtension(u) {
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
		scores[p] = pageScore(p)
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

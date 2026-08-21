package sources

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

func init() { Register(&CommonCrawl{}) }

// CommonCrawl discovers file URLs via the Common Crawl Index API.
type CommonCrawl struct{}

func (c *CommonCrawl) Name() string  { return "commoncrawl" }
func (c *CommonCrawl) Label() string { return "Common Crawl" }

func (c *CommonCrawl) Discover(ctx context.Context, domain string, client *http.Client) ([]string, error) {
	indexes, err := c.recentIndexes(ctx, client)
	if err != nil {
		return nil, fmt.Errorf("failed to get CC index: %w", err)
	}

	seen := make(map[string]bool)
	var urls []string
	var firstErr error

	// Each Common Crawl index is a separate crawl of the web; querying only
	// the newest one throws away everything the earlier crawls saw. Older
	// crawls are also where documents that have since been unpublished live.
	for _, index := range indexes {
		if ctx.Err() != nil {
			break
		}
		found, err := c.queryIndex(ctx, client, index, domain)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		for _, u := range found {
			if !seen[u] {
				seen[u] = true
				urls = append(urls, u)
			}
		}
	}

	if len(urls) == 0 && firstErr != nil {
		return nil, firstErr
	}
	return urls, nil
}

func (c *CommonCrawl) queryIndex(ctx context.Context, client *http.Client, index, domain string) ([]string, error) {
	apiURL := fmt.Sprintf(
		"https://index.commoncrawl.org/%s-index?url=*.%s&output=json&fl=url",
		index, url.QueryEscape(domain),
	)

	resp, err := doRequest(ctx, client, apiURL, nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		// No captures for this domain in this index.
		return nil, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}

	var urls []string
	scanner := bufio.NewScanner(io.LimitReader(resp.Body, 64*1024*1024))
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		var record struct {
			URL string `json:"url"`
		}
		if err := json.Unmarshal(scanner.Bytes(), &record); err != nil {
			continue
		}
		if record.URL != "" {
			urls = append(urls, record.URL)
		}
	}
	return urls, scanner.Err()
}

// ccIndexCount is how many recent crawls to query.
var ccIndexCount = 3

// SetCommonCrawlIndexes controls how many recent Common Crawl indexes are
// searched.
func SetCommonCrawlIndexes(n int) {
	if n >= 1 {
		ccIndexCount = n
	}
}

func (c *CommonCrawl) recentIndexes(ctx context.Context, client *http.Client) ([]string, error) {
	resp, err := doRequest(ctx, client, "https://index.commoncrawl.org/collinfo.json", nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
	if err != nil {
		return nil, err
	}

	var collections []struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(body, &collections); err != nil {
		return nil, err
	}

	if len(collections) == 0 {
		return []string{"CC-MAIN-2025-08"}, nil // fallback
	}

	var out []string
	for i := 0; i < len(collections) && i < ccIndexCount; i++ {
		out = append(out, strings.TrimSuffix(collections[i].ID, "-index"))
	}
	return out, nil
}

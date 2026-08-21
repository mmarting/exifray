package sources

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
)

func init() { Register(&GoogleSearch{}) }

// GoogleSearch discovers file URLs via Google Custom Search API.
// Requires google_api_key and google_cx in ~/.exifray.conf.
type GoogleSearch struct{}

func (g *GoogleSearch) Name() string  { return "google" }
func (g *GoogleSearch) Label() string { return "Google Search" }

func (g *GoogleSearch) Discover(ctx context.Context, domain string, client *http.Client) ([]string, error) {
	apiKey := GetAPIKey("google_api_key")
	cx := GetAPIKey("google_cx")
	if apiKey == "" || cx == "" {
		return nil, &ErrNeedsConfig{Hint: "requires API key — see ~/.exifray.conf"}
	}

	// Dork one filetype at a time. Prefer the extensions the scan was
	// actually configured for so a custom -e list is honoured here too.
	fileTypes := []string{"pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "odt", "ods", "rtf", "csv"}
	if configured := Extensions(); len(configured) > 0 {
		fileTypes = configured
	}
	if len(fileTypes) > 15 {
		fileTypes = fileTypes[:15]
	}

	var allURLs []string
	seen := make(map[string]bool)

	for _, ft := range fileTypes {
		if ctx.Err() != nil {
			break
		}

		query := fmt.Sprintf("site:%s filetype:%s", domain, ft)
		urls, err := g.search(ctx, client, apiKey, cx, query)
		if err != nil {
			continue
		}
		for _, u := range urls {
			if !seen[u] {
				seen[u] = true
				allURLs = append(allURLs, u)
			}
		}
	}

	return allURLs, nil
}

func (g *GoogleSearch) search(ctx context.Context, client *http.Client, apiKey, cx, query string) ([]string, error) {
	var allURLs []string

	// Paginate through results (max 100 results = 10 pages of 10)
	for start := 1; start <= 91; start += 10 {
		if ctx.Err() != nil {
			break
		}
		urls, more, err := g.searchPage(ctx, client, apiKey, cx, query, start)
		allURLs = append(allURLs, urls...)
		if err != nil {
			return allURLs, err
		}
		if !more {
			break
		}
	}

	return allURLs, nil
}

// searchPage fetches a single page of results and closes its body before
// returning, rather than deferring inside the pagination loop.
func (g *GoogleSearch) searchPage(ctx context.Context, client *http.Client, apiKey, cx, query string, start int) ([]string, bool, error) {
	apiURL := fmt.Sprintf(
		"https://www.googleapis.com/customsearch/v1?key=%s&cx=%s&q=%s&start=%d&num=10",
		url.QueryEscape(apiKey), url.QueryEscape(cx), url.QueryEscape(query), start,
	)

	resp, err := doRequest(ctx, client, apiURL, nil)
	if err != nil {
		return nil, false, err
	}
	defer resp.Body.Close()

	if resp.StatusCode == 429 {
		return nil, false, fmt.Errorf("rate limited")
	}
	if resp.StatusCode != http.StatusOK {
		return nil, false, fmt.Errorf("HTTP %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 8*1024*1024))
	if err != nil {
		return nil, false, err
	}

	var result struct {
		Items []struct {
			Link string `json:"link"`
		} `json:"items"`
	}
	if err := json.Unmarshal(body, &result); err != nil {
		return nil, false, err
	}

	var urls []string
	for _, item := range result.Items {
		if item.Link != "" {
			urls = append(urls, item.Link)
		}
	}
	return urls, len(result.Items) >= 10, nil
}

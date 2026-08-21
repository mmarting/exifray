package sources

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

func init() { Register(&URLScan{}) }

// URLScan discovers file URLs via urlscan.io.
type URLScan struct{}

func (u *URLScan) Name() string  { return "urlscan" }
func (u *URLScan) Label() string { return "URLScan.io" }

func (u *URLScan) Discover(ctx context.Context, domain string, client *http.Client) ([]string, error) {
	seen := make(map[string]bool)
	var urls []string
	searchAfter := ""

	// urlscan caps a single response at 100 (10000 with a key); paging with
	// search_after is the only way to reach the rest of the result set.
	for page := 0; page < 10; page++ {
		if ctx.Err() != nil {
			break
		}
		found, next, err := u.searchPage(ctx, client, domain, searchAfter)
		if err != nil {
			if len(urls) == 0 {
				return nil, err
			}
			break
		}
		for _, f := range found {
			if !seen[f] {
				seen[f] = true
				urls = append(urls, f)
			}
		}
		if next == "" || len(found) == 0 {
			break
		}
		searchAfter = next
	}

	return urls, nil
}

func (u *URLScan) searchPage(ctx context.Context, client *http.Client, domain, searchAfter string) ([]string, string, error) {
	apiURL := fmt.Sprintf(
		"https://urlscan.io/api/v1/search/?q=domain:%s&size=100",
		url.QueryEscape(domain),
	)
	if searchAfter != "" {
		apiURL += "&search_after=" + url.QueryEscape(searchAfter)
	}

	headers := map[string]string{}
	if apiKey := GetAPIKey("urlscan_api_key"); apiKey != "" {
		headers["API-Key"] = apiKey
	}

	resp, err := doRequest(ctx, client, apiURL, headers)
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, "", fmt.Errorf("HTTP %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 32*1024*1024))
	if err != nil {
		return nil, "", err
	}

	var result struct {
		Results []struct {
			Page struct {
				URL    string `json:"url"`
				Domain string `json:"domain"`
			} `json:"page"`
			Sort []interface{} `json:"sort"`
		} `json:"results"`
		HasMore bool `json:"has_more"`
	}
	if err := json.Unmarshal(body, &result); err != nil {
		return nil, "", err
	}

	var urls []string
	var next string
	for i, r := range result.Results {
		if r.Page.URL != "" {
			urls = append(urls, r.Page.URL)
		}
		if r.Page.Domain != "" {
			RecordHost(r.Page.Domain)
		}
		if i == len(result.Results)-1 && len(r.Sort) > 0 {
			parts := make([]string, 0, len(r.Sort))
			for _, v := range r.Sort {
				parts = append(parts, fmt.Sprintf("%v", v))
			}
			next = strings.Join(parts, ",")
		}
	}
	if !result.HasMore {
		next = ""
	}
	return urls, next, nil
}

package sources

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
)

func init() { Register(&VirusTotal{}) }

// VirusTotal discovers file URLs via the VirusTotal API.
// Requires VT_API_KEY environment variable.
type VirusTotal struct{}

func (v *VirusTotal) Name() string  { return "virustotal" }
func (v *VirusTotal) Label() string { return "VirusTotal" }

func (v *VirusTotal) Discover(ctx context.Context, domain string, client *http.Client) ([]string, error) {
	apiKey := GetAPIKey("vt_api_key")
	if apiKey == "" {
		return nil, &ErrNeedsConfig{Hint: "requires API key — see ~/.exifray.conf"}
	}

	var allURLs []string
	cursor := ""

	for i := 0; i < 10; i++ { // max 10 pages
		if ctx.Err() != nil {
			break
		}
		urls, next, err := v.fetchPage(ctx, client, apiKey, domain, cursor)
		if err != nil {
			if len(allURLs) == 0 {
				return nil, err
			}
			break
		}
		allURLs = append(allURLs, urls...)
		if next == "" || len(urls) == 0 {
			break
		}
		cursor = next
	}

	return allURLs, nil
}

// fetchPage retrieves one page, closing its body before returning.
func (v *VirusTotal) fetchPage(ctx context.Context, client *http.Client, apiKey, domain, cursor string) ([]string, string, error) {
	apiURL := fmt.Sprintf("https://www.virustotal.com/api/v3/domains/%s/urls?limit=40", url.PathEscape(domain))
	if cursor != "" {
		apiURL += "&cursor=" + url.QueryEscape(cursor)
	}

	resp, err := doRequest(ctx, client, apiURL, map[string]string{
		"x-apikey": apiKey,
		"Accept":   "application/json",
	})
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()

	switch {
	case resp.StatusCode == 401 || resp.StatusCode == 403:
		return nil, "", fmt.Errorf("invalid API key (HTTP %d)", resp.StatusCode)
	case resp.StatusCode == 429:
		return nil, "", fmt.Errorf("rate limited (HTTP 429)")
	case resp.StatusCode != http.StatusOK:
		return nil, "", fmt.Errorf("HTTP %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 16*1024*1024))
	if err != nil {
		return nil, "", err
	}

	var result struct {
		Data []struct {
			Attributes struct {
				URL string `json:"url"`
			} `json:"attributes"`
		} `json:"data"`
		Meta struct {
			Cursor string `json:"cursor"`
		} `json:"meta"`
	}
	if err := json.Unmarshal(body, &result); err != nil {
		return nil, "", err
	}

	var urls []string
	for _, d := range result.Data {
		if d.Attributes.URL != "" {
			urls = append(urls, d.Attributes.URL)
		}
	}
	return urls, result.Meta.Cursor, nil
}

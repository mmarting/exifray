package sources

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
)

func init() { Register(&OTX{}) }

// OTX discovers file URLs via AlienVault OTX.
type OTX struct{}

func (o *OTX) Name() string  { return "otx" }
func (o *OTX) Label() string { return "AlienVault OTX" }

func (o *OTX) Discover(ctx context.Context, domain string, client *http.Client) ([]string, error) {
	var allURLs []string

	for page := 1; page <= 10; page++ {
		if ctx.Err() != nil {
			break
		}
		urls, hasNext, err := o.fetchPage(ctx, client, domain, page)
		if err != nil {
			if len(allURLs) == 0 {
				return nil, err
			}
			break
		}
		allURLs = append(allURLs, urls...)
		if !hasNext || len(urls) == 0 {
			break
		}
	}

	return allURLs, nil
}

// fetchPage retrieves one page of results. Keeping it in its own function is
// what guarantees the response body is closed per iteration rather than
// accumulating open connections until Discover returns.
func (o *OTX) fetchPage(ctx context.Context, client *http.Client, domain string, page int) ([]string, bool, error) {
	apiURL := fmt.Sprintf(
		"https://otx.alienvault.com/api/v1/indicators/domain/%s/url_list?limit=200&page=%d",
		url.QueryEscape(domain), page,
	)

	headers := map[string]string{}
	if apiKey := GetAPIKey("otx_api_key"); apiKey != "" {
		headers["X-OTX-API-KEY"] = apiKey
	}

	resp, err := doRequest(ctx, client, apiURL, headers)
	if err != nil {
		return nil, false, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, false, fmt.Errorf("HTTP %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 32*1024*1024))
	if err != nil {
		return nil, false, err
	}

	var result struct {
		URLList []struct {
			URL string `json:"url"`
		} `json:"url_list"`
		HasNext bool `json:"has_next"`
	}
	if err := json.Unmarshal(body, &result); err != nil {
		return nil, false, err
	}

	var urls []string
	for _, entry := range result.URLList {
		if entry.URL != "" {
			urls = append(urls, entry.URL)
		}
	}
	return urls, result.HasNext, nil
}

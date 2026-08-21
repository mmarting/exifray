package sources

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
)

func init() { Register(&CertSpotter{}) }

// CertSpotter reads certificate transparency logs via SSLMate's free endpoint.
//
// It exists because crt.sh is unreliable. Across an entire day of testing,
// crt.sh answered 502 to every request — including a direct curl to its own
// front page — while certspotter answered every time. Certificate transparency
// is too useful a source of hostnames to depend on one provider that is down
// more often than it is up, so both are registered and either can carry the
// scan.
type CertSpotter struct{}

func (c *CertSpotter) Name() string  { return "certspotter" }
func (c *CertSpotter) Label() string { return "CertSpotter (CT Logs)" }

func (c *CertSpotter) Discover(ctx context.Context, domain string, client *http.Client) ([]string, error) {
	apiURL := fmt.Sprintf(
		"https://api.certspotter.com/v1/issuances?domain=%s&include_subdomains=true&expand=dns_names",
		url.QueryEscape(domain),
	)

	resp, err := doRequest(ctx, client, apiURL, map[string]string{"Accept": "application/json"})
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	switch resp.StatusCode {
	case http.StatusTooManyRequests:
		// The keyless tier allows a handful of queries an hour.
		return nil, fmt.Errorf("rate limited (HTTP 429)")
	case http.StatusOK:
	default:
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024*1024))
	if err != nil {
		return nil, err
	}

	var issuances []struct {
		DNSNames []string `json:"dns_names"`
	}
	if err := json.Unmarshal(body, &issuances); err != nil {
		return nil, err
	}

	var names []string
	for _, iss := range issuances {
		names = append(names, iss.DNSNames...)
	}
	return hostsToRootURLs(names, domain), nil
}

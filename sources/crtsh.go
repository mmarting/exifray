package sources

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
)

func init() { Register(&CrtSh{}) }

// CrtSh discovers subdomains via crt.sh (Certificate Transparency logs)
// and then probes each for files. It returns URLs built from discovered subdomains.
type CrtSh struct{}

func (c *CrtSh) Name() string  { return "crtsh" }
func (c *CrtSh) Label() string { return "crt.sh (CT Logs)" }

func (c *CrtSh) Discover(ctx context.Context, domain string, client *http.Client) ([]string, error) {
	apiURL := fmt.Sprintf("https://crt.sh/?q=%%25.%s&output=json", domain)

	resp, err := doRequest(ctx, client, apiURL, nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}

	// Decoded as a stream: certificate transparency output for a large
	// organisation runs to tens of megabytes, and buffering into a fixed cap
	// meant the whole response failed to parse.
	dec := json.NewDecoder(io.LimitReader(resp.Body, 256*1024*1024))
	if _, err := dec.Token(); err != nil {
		return nil, err
	}

	seen := make(map[string]bool)
	var subdomains []string
	for dec.More() {
		var r struct {
			NameValue string `json:"name_value"`
		}
		if err := dec.Decode(&r); err != nil {
			break // truncated: keep what we have
		}
		// name_value can contain multiple names separated by newlines
		for _, name := range strings.Split(r.NameValue, "\n") {
			name = strings.TrimSpace(strings.ToLower(name))
			name = strings.TrimPrefix(name, "*.")
			if name == "" || seen[name] {
				continue
			}
			if name == domain || strings.HasSuffix(name, "."+domain) {
				seen[name] = true
				subdomains = append(subdomains, name)
			}
		}
	}

	// Certificate transparency yields hosts, not files. Registering them lets
	// the scan expand each one with the crawling sources; returning bare root
	// URLs on their own was pointless, because the extension filter dropped
	// every one of them before anything was ever fetched.
	var urls []string
	for _, sub := range subdomains {
		RecordHost(sub)
		urls = append(urls, fmt.Sprintf("https://%s/", sub))
	}

	return urls, nil
}

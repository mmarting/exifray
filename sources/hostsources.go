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

func init() {
	Register(&PassiveDNS{})
	Register(&Chaos{})
}

// jonlu.ca's Anubis database was evaluated and left out: the endpoint is
// behind a Cloudflare challenge and answers 403 to any programmatic client.

// Sources that yield hostnames rather than file URLs.
//
// These only became worth having once the scan gained a subdomain expansion
// phase; before that, a host that served documents but was never linked from
// the apex was invisible. Each one feeds the same expansion step that
// certificate transparency does.

// --- AlienVault passive DNS --------------------------------------------------

// PassiveDNS discovers hostnames from AlienVault OTX passive DNS, which is a
// different dataset from the URL list the otx source reads.
type PassiveDNS struct{}

func (p *PassiveDNS) Name() string  { return "passivedns" }
func (p *PassiveDNS) Label() string { return "OTX Passive DNS" }

func (p *PassiveDNS) Discover(ctx context.Context, domain string, client *http.Client) ([]string, error) {
	apiURL := fmt.Sprintf("https://otx.alienvault.com/api/v1/indicators/domain/%s/passive_dns",
		url.PathEscape(domain))

	headers := map[string]string{"Accept": "application/json"}
	if key := GetAPIKey("otx_api_key"); key != "" {
		headers["X-OTX-API-KEY"] = key
	}

	resp, err := doRequest(ctx, client, apiURL, headers)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 32*1024*1024))
	if err != nil {
		return nil, err
	}

	var result struct {
		PassiveDNS []struct {
			Hostname string `json:"hostname"`
		} `json:"passive_dns"`
	}
	if err := json.Unmarshal(body, &result); err != nil {
		return nil, err
	}

	names := make([]string, 0, len(result.PassiveDNS))
	for _, r := range result.PassiveDNS {
		names = append(names, r.Hostname)
	}
	return hostsToRootURLs(names, domain), nil
}

// --- Chaos -------------------------------------------------------------------

// Chaos discovers subdomains via ProjectDiscovery's Chaos dataset.
type Chaos struct{}

func (c *Chaos) Name() string  { return "chaos" }
func (c *Chaos) Label() string { return "Chaos (ProjectDiscovery)" }

func (c *Chaos) Discover(ctx context.Context, domain string, client *http.Client) ([]string, error) {
	key := GetAPIKey("chaos_api_key")
	if key == "" {
		return nil, &ErrNeedsConfig{Hint: "requires API key — see ~/.exifray.conf"}
	}

	apiURL := fmt.Sprintf("https://dns.projectdiscovery.io/dns/%s/subdomains", url.PathEscape(domain))

	resp, err := doRequest(ctx, client, apiURL, map[string]string{
		"Authorization": key,
		"Accept":        "application/json",
	})
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode == 401 || resp.StatusCode == 403 {
		return nil, fmt.Errorf("invalid API key (HTTP %d)", resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 32*1024*1024))
	if err != nil {
		return nil, err
	}

	var result struct {
		Domain     string   `json:"domain"`
		Subdomains []string `json:"subdomains"`
	}
	if err := json.Unmarshal(body, &result); err != nil {
		return nil, err
	}

	// Chaos returns the leftmost labels only.
	names := make([]string, 0, len(result.Subdomains))
	for _, sub := range result.Subdomains {
		sub = strings.TrimSpace(sub)
		if sub == "" {
			continue
		}
		names = append(names, sub+"."+domain)
	}
	return hostsToRootURLs(names, domain), nil
}

// --- shared ------------------------------------------------------------------

// hostsToRootURLs registers in-scope hostnames for the expansion phase and
// returns their root URLs for the record.
func hostsToRootURLs(names []string, domain string) []string {
	seen := make(map[string]bool)
	var out []string
	for _, name := range names {
		name = strings.ToLower(strings.TrimSpace(name))
		name = strings.TrimPrefix(name, "*.")
		name = strings.TrimSuffix(name, ".")
		if name == "" || seen[name] || !InScope(name, domain) {
			continue
		}
		seen[name] = true
		RecordHost(name)
		out = append(out, "https://"+name+"/")
	}
	return out
}

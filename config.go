package main

import (
	"bufio"
	"fmt"
	"os"
	"regexp"
	"strings"
)

// APIConfig holds API keys loaded from the config file.
type APIConfig struct {
	VTAPIKey      string
	URLScanAPIKey string
	OTXAPIKey     string
	GoogleAPIKey  string
	GoogleCX      string
	GitHubToken   string
	ChaosAPIKey   string
	BraveAPIKey   string
}

var apiKeyRegex = regexp.MustCompile(`^[a-zA-Z0-9_\-:]+$`)

const defaultConfigTemplate = `# Exifray config file — API keys for optional sources
# Free sources (wayback, commoncrawl, otx, urlscan, scrape, sitemap,
# hackertarget, crtsh, certspotter, rapiddns) work without any keys.

# VirusTotal — URL discovery via domain endpoint (free: 500 lookups/day)
vt_api_key=""

# URLScan.io — search API (optional, raises rate limits)
urlscan_api_key=""

# AlienVault OTX — URL list and passive DNS. Strongly recommended: the keyless
# tier throttles both endpoints after a handful of queries.
otx_api_key=""

# Google Custom Search — file-type dorking (requires API key + Custom Search Engine ID)
# Get API key: https://console.cloud.google.com/apis/credentials
# Create CSE: https://programmablesearchengine.google.com/
google_api_key=""
google_cx=""

# GitHub — code search for document URLs referenced in public repositories
# Any personal access token with public repo scope works.
github_token=""

# Chaos (ProjectDiscovery) — subdomain dataset
chaos_api_key=""

# Brave Search — file-type dorking against an independent index (free tier)
# DuckDuckGo covers the same ground without a key; Brave adds coverage.
brave_api_key=""
`

func loadAPIConfig(path string) (*APIConfig, error) {
	// Create default config if it doesn't exist
	if _, err := os.Stat(path); os.IsNotExist(err) {
		if err := createDefaultConfig(path); err != nil {
			return &APIConfig{}, nil
		}
		return &APIConfig{}, nil
	}

	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	config := &APIConfig{}
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		idx := strings.Index(line, "=")
		if idx == -1 {
			continue
		}

		key := strings.TrimSpace(line[:idx])
		value := strings.TrimSpace(line[idx+1:])
		value = strings.Trim(value, `"`)

		if value == "" {
			continue
		}
		if !apiKeyRegex.MatchString(value) {
			// Previously dropped in silence, which surfaced only as the source
			// being skipped for no stated reason.
			fmt.Fprintf(os.Stderr, "warning: ignoring %s in %s: value contains unexpected characters\n", key, path)
			continue
		}

		switch key {
		case "vt_api_key":
			config.VTAPIKey = value
		case "urlscan_api_key":
			config.URLScanAPIKey = value
		case "otx_api_key":
			config.OTXAPIKey = value
		case "google_api_key":
			config.GoogleAPIKey = value
		case "google_cx":
			config.GoogleCX = value
		case "github_token":
			config.GitHubToken = value
		case "chaos_api_key":
			config.ChaosAPIKey = value
		case "brave_api_key":
			config.BraveAPIKey = value
		}
	}

	return config, scanner.Err()
}

func createDefaultConfig(path string) error {
	if err := os.WriteFile(path, []byte(defaultConfigTemplate), 0600); err != nil {
		return fmt.Errorf("failed to create config file: %w", err)
	}
	return nil
}

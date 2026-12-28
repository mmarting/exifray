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
	GitHubToken   string
	ChaosAPIKey   string
	BraveAPIKey   string
}

var apiKeyRegex = regexp.MustCompile(`^[a-zA-Z0-9_\-:]+$`)

const defaultConfigTemplate = `# exifray config file. All the keys are optional: most sources work without one.

# VirusTotal, URLs of the domain. Only the keys of VirusTotal Enterprise can
# read them. https://www.virustotal.com/
vt_api_key=""

# URLScan, optional, raises the limits. https://urlscan.io/
urlscan_api_key=""

# AlienVault OTX, URLs and passive DNS. Recommended, and free: without a key it
# stops answering after a few requests. https://otx.alienvault.com/settings
otx_api_key=""

# GitHub, addresses of documents in public repositories. A token with no
# permissions is enough. https://github.com/settings/tokens
github_token=""

# Chaos, list of subdomains of ProjectDiscovery. https://cloud.projectdiscovery.io/
chaos_api_key=""

# Brave Search, a second search engine besides DuckDuckGo.
# https://api-dashboard.search.brave.com/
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

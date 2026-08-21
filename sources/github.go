package sources

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

func init() { Register(&GitHubCode{}) }

// GitHubCode finds document URLs referenced in public source code.
//
// Internal document links leak into repositories constantly — in READMEs,
// deployment scripts, test fixtures, issue templates and CI configuration.
// Those references frequently point at hosts and paths no crawler will reach
// from the public site, which makes this a genuinely different view of the
// target from either an archive or a search index.
type GitHubCode struct{}

func (g *GitHubCode) Name() string  { return "github" }
func (g *GitHubCode) Label() string { return "GitHub Code Search" }

// githubURLPattern extracts absolute URLs from a code fragment.
var githubURLPattern = regexp.MustCompile(`https?://[a-zA-Z0-9._~:/?#\[\]@!$&'()*+,;=%-]{6,400}`)

func (g *GitHubCode) Discover(ctx context.Context, domain string, client *http.Client) ([]string, error) {
	token := GetAPIKey("github_token")
	if token == "" {
		return nil, &ErrNeedsConfig{Hint: "requires a GitHub token — see ~/.exifray.conf"}
	}

	seen := make(map[string]bool)
	var out []string
	var firstErr error

	// Two passes: the domain on its own finds most references, and pairing it
	// with an extension surfaces the document links specifically.
	queries := []string{fmt.Sprintf("%q", domain)}
	for _, ext := range topExtensions(4) {
		queries = append(queries, fmt.Sprintf("%q extension:%s", domain, ext))
	}

	for _, q := range queries {
		if ctx.Err() != nil {
			break
		}
		urls, err := g.search(ctx, client, token, q, domain)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		for _, u := range urls {
			if !seen[u] {
				seen[u] = true
				out = append(out, u)
			}
		}
	}

	if len(out) == 0 && firstErr != nil {
		return nil, firstErr
	}
	return out, nil
}

func (g *GitHubCode) search(ctx context.Context, client *http.Client, token, query, domain string) ([]string, error) {
	apiURL := "https://api.github.com/search/code?per_page=100&q=" + url.QueryEscape(query)

	resp, err := doRequest(ctx, client, apiURL, map[string]string{
		// The text-match media type returns the matching fragments, which is
		// where the URLs are; without it only file paths come back.
		"Accept":               "application/vnd.github.text-match+json",
		"Authorization":        "Bearer " + token,
		"X-GitHub-Api-Version": "2022-11-28",
	})
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	switch {
	case resp.StatusCode == 401:
		return nil, fmt.Errorf("invalid GitHub token (HTTP 401)")
	case resp.StatusCode == 403, resp.StatusCode == 429:
		return nil, fmt.Errorf("rate limited (HTTP %d)", resp.StatusCode)
	case resp.StatusCode != http.StatusOK:
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 32*1024*1024))
	if err != nil {
		return nil, err
	}

	var result struct {
		Items []struct {
			HTMLURL     string `json:"html_url"`
			TextMatches []struct {
				Fragment string `json:"fragment"`
			} `json:"text_matches"`
		} `json:"items"`
	}
	if err := json.Unmarshal(body, &result); err != nil {
		return nil, err
	}

	seen := make(map[string]bool)
	var out []string
	for _, item := range result.Items {
		for _, m := range item.TextMatches {
			for _, candidate := range githubURLPattern.FindAllString(m.Fragment, 40) {
				candidate = strings.TrimRight(candidate, `.,;:'")]}>`)
				u, err := url.Parse(candidate)
				if err != nil || !InScope(u.Host, domain) {
					continue
				}
				if !HasTargetExtension(candidate) || seen[candidate] {
					continue
				}
				seen[candidate] = true
				out = append(out, candidate)
			}
		}
	}
	return out, nil
}

// topExtensions returns the first n configured extensions, preferring
// document types over image types.
func topExtensions(n int) []string {
	configured := Extensions()
	preferred := []string{"pdf", "docx", "xlsx", "pptx", "doc", "xls"}
	set := make(map[string]bool, len(configured))
	for _, e := range configured {
		set[e] = true
	}
	var out []string
	for _, e := range preferred {
		if len(set) == 0 || set[e] {
			out = append(out, e)
		}
		if len(out) >= n {
			break
		}
	}
	return out
}

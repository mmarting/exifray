package sources

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"golang.org/x/net/html"
)

func init() {
	Register(&DuckDuckGo{})
	Register(&Brave{})
}

// Search-engine file-type dorking without an API key.
//
// This complements the passive archives rather than duplicating them: an
// archive knows what a site used to serve, a search index knows what it serves
// now. Documents published last month are in the index and not yet in
// Common Crawl, and documents behind a link no crawler followed are often in
// neither.
//
// DuckDuckGo is used keyless. Bing, Mojeek and Startpage were all measured
// from this code and none of them serve site:+filetype: results to an
// unauthenticated client any more — Bing returns an empty result set and the
// others answer with a captcha — so they are not included. Brave is offered
// instead, behind its own key.
//
// Search engines rate-limit and occasionally serve a challenge page. A failure
// here is reported and the scan continues.

// dorkFileTypes are the extensions worth a separate query. Search operators
// take one filetype at a time.
func dorkFileTypes() []string {
	configured := Extensions()
	// Kept short deliberately. Each entry is one query against a keyless
	// endpoint, and DuckDuckGo starts answering 202 after a handful — so
	// asking for ten filetypes reliably got throttled before finishing.
	preferred := []string{"pdf", "docx", "xlsx", "pptx", "doc"}

	if len(configured) == 0 {
		return preferred
	}
	// Intersect, preserving the preferred order, so a custom -e list is
	// honoured without firing a query per image format.
	set := make(map[string]bool, len(configured))
	for _, e := range configured {
		set[e] = true
	}
	var out []string
	for _, e := range preferred {
		if set[e] {
			out = append(out, e)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// --- DuckDuckGo --------------------------------------------------------------

// DuckDuckGo discovers documents through its keyless HTML endpoint.
type DuckDuckGo struct{}

func (d *DuckDuckGo) Name() string  { return "duckduckgo" }
func (d *DuckDuckGo) Label() string { return "DuckDuckGo" }

func (d *DuckDuckGo) Discover(ctx context.Context, domain string, client *http.Client) ([]string, error) {
	types := dorkFileTypes()
	if len(types) == 0 {
		return nil, nil
	}

	seen := make(map[string]bool)
	var out []string
	var firstErr error

	for _, ft := range types {
		if ctx.Err() != nil {
			break
		}
		q := fmt.Sprintf("site:%s filetype:%s", domain, ft)
		found, err := d.query(ctx, client, q)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			// Once throttled, further queries only deepen the block.
			if strings.Contains(err.Error(), "rate limited") {
				break
			}
			continue
		}
		for _, u := range found {
			if seen[u] || !InScope(hostOf(u), domain) {
				continue
			}
			seen[u] = true
			out = append(out, u)
		}
		politePause(ctx, 1200*time.Millisecond)
	}

	if len(out) == 0 && firstErr != nil {
		// Being throttled by a keyless search endpoint is expected and says
		// nothing about the target, so it is reported as partial rather than
		// as the source failing.
		if strings.Contains(firstErr.Error(), "rate limited") {
			return nil, &ErrPartial{Got: 0, Cause: firstErr}
		}
		return nil, firstErr
	}
	return out, nil
}

func (d *DuckDuckGo) query(ctx context.Context, client *http.Client, q string) ([]string, error) {
	endpoint := "https://html.duckduckgo.com/html/?q=" + url.QueryEscape(q)

	resp, err := doRequest(ctx, client, endpoint, map[string]string{
		"Accept":          "text/html,application/xhtml+xml",
		"Accept-Language": "en-US,en;q=0.9",
		"Referer":         "https://duckduckgo.com/",
	})
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	// DuckDuckGo answers 202 with an anomaly page rather than 429 when it
	// decides a client is automated, so both mean the same thing here.
	if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusAccepted {
		return nil, fmt.Errorf("rate limited (HTTP %d)", resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}

	return parseResultLinks(io.LimitReader(resp.Body, 4*1024*1024), unwrapDuckDuckGo), nil
}

// unwrapDuckDuckGo turns a /l/?uddg=... redirect into the destination URL.
func unwrapDuckDuckGo(raw string) string {
	if !strings.Contains(raw, "/l/?") && !strings.Contains(raw, "uddg=") {
		return raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	if target := u.Query().Get("uddg"); target != "" {
		return target
	}
	return ""
}

// --- shared helpers ----------------------------------------------------------

// parseResultLinks pulls hrefs out of a results page, passing each through an
// engine-specific unwrapper.
func parseResultLinks(r io.Reader, unwrap func(string) string) []string {
	tokenizer := html.NewTokenizer(r)
	seen := make(map[string]bool)
	var out []string

	for {
		tt := tokenizer.Next()
		if tt == html.ErrorToken {
			break
		}
		if tt != html.StartTagToken && tt != html.SelfClosingTagToken {
			continue
		}
		t := tokenizer.Token()
		if strings.ToLower(t.Data) != "a" {
			continue
		}
		for _, a := range t.Attr {
			if !strings.EqualFold(a.Key, "href") {
				continue
			}
			link := strings.TrimSpace(a.Val)
			if strings.HasPrefix(link, "//") {
				link = "https:" + link
			}
			if unwrap != nil {
				link = unwrap(link)
			}
			if link == "" || !strings.HasPrefix(link, "http") || seen[link] {
				continue
			}
			seen[link] = true
			out = append(out, link)
		}
	}
	return out
}

func hostOf(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	return u.Host
}

// politePause waits between queries so a keyless endpoint is not hammered.
func politePause(ctx context.Context, d time.Duration) {
	select {
	case <-time.After(d):
	case <-ctx.Done():
	}
}

// --- Brave ---------------------------------------------------------------------

// Brave queries the Brave Search API, which indexes independently of Google
// and Bing and still serves the operators this needs.
type Brave struct{}

func (b *Brave) Name() string  { return "brave" }
func (b *Brave) Label() string { return "Brave Search" }

func (b *Brave) Discover(ctx context.Context, domain string, client *http.Client) ([]string, error) {
	key := GetAPIKey("brave_api_key")
	if key == "" {
		return nil, &ErrNeedsConfig{Hint: "requires API key — see ~/.exifray.conf"}
	}

	types := dorkFileTypes()
	if len(types) == 0 {
		return nil, nil
	}

	seen := make(map[string]bool)
	var out []string
	var firstErr error

	for _, ft := range types {
		if ctx.Err() != nil {
			break
		}
		q := fmt.Sprintf("site:%s ext:%s", domain, ft)
		found, err := b.query(ctx, client, key, q)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		for _, u := range found {
			if seen[u] || !InScope(hostOf(u), domain) {
				continue
			}
			seen[u] = true
			out = append(out, u)
		}
		// The free tier allows roughly one query per second.
		politePause(ctx, 1100*time.Millisecond)
	}

	if len(out) == 0 && firstErr != nil {
		return nil, firstErr
	}
	return out, nil
}

func (b *Brave) query(ctx context.Context, client *http.Client, key, q string) ([]string, error) {
	endpoint := "https://api.search.brave.com/res/v1/web/search?count=20&q=" + url.QueryEscape(q)

	resp, err := doRequest(ctx, client, endpoint, map[string]string{
		"Accept":               "application/json",
		"X-Subscription-Token": key,
	})
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	switch {
	case resp.StatusCode == 401, resp.StatusCode == 403:
		return nil, fmt.Errorf("invalid API key (HTTP %d)", resp.StatusCode)
	case resp.StatusCode == 429:
		return nil, fmt.Errorf("rate limited (HTTP 429)")
	case resp.StatusCode != http.StatusOK:
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 8*1024*1024))
	if err != nil {
		return nil, err
	}

	var result struct {
		Web struct {
			Results []struct {
				URL string `json:"url"`
			} `json:"results"`
		} `json:"web"`
	}
	if err := json.Unmarshal(body, &result); err != nil {
		return nil, err
	}

	var out []string
	for _, r := range result.Web.Results {
		if r.URL != "" {
			out = append(out, r.URL)
		}
	}
	return out, nil
}

package sources

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
)

func init() { Register(&RobotsHistory{}) }

// RobotsHistory mines every version of the target's robots.txt that the
// archive holds.
//
// A Disallow line is a curated list, written by the organisation, of the paths
// it did not want a crawler to see: admin panels, staging areas, upload
// directories, internal tooling. The current file only shows what is still
// being hidden — the interesting entries are the ones removed years ago, when
// the directory was retired from the site but not from the server.
//
// One CDX query returns every distinct version, so the whole history costs
// about as much as fetching the file once.
type RobotsHistory struct{}

func (r *RobotsHistory) Name() string  { return "robotshistory" }
func (r *RobotsHistory) Label() string { return "robots.txt History" }

// robotsVersionLimit bounds how many distinct versions are fetched.
const robotsVersionLimit = 12

func (r *RobotsHistory) Discover(ctx context.Context, domain string, client *http.Client) ([]string, error) {
	captures, err := r.versions(ctx, client, domain)
	if err != nil {
		return nil, err
	}
	if len(captures) == 0 {
		return nil, nil
	}

	seenPath := make(map[string]bool)
	var out []string

	for _, cap := range captures {
		if ctx.Err() != nil {
			break
		}
		paths := r.fetchVersion(ctx, client, cap, domain)
		for _, p := range paths {
			if seenPath[p] {
				continue
			}
			seenPath[p] = true
			// Record the path itself so the operator sees what was hidden,
			// and queue it for the crawl in case it still serves something.
			RecordDisallowed(domain, p)
			out = append(out, "https://"+domain+p)
		}
	}
	return out, nil
}

// versions lists the distinct robots.txt captures the archive holds.
func (r *RobotsHistory) versions(ctx context.Context, client *http.Client, domain string) ([][2]string, error) {
	v := url.Values{}
	v.Set("url", domain+"/robots.txt")
	v.Set("output", "json")
	v.Set("fl", "timestamp,digest")
	// Collapsing on digest returns one row per distinct file, so a robots.txt
	// captured weekly for ten years yields only the versions that differ.
	v.Set("collapse", "digest")
	v.Set("filter", "statuscode:200")
	v.Set("limit", "200")

	resp, err := doRequest(ctx, client, "https://web.archive.org/cdx/search/cdx?"+v.Encode(), nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 8*1024*1024))
	if err != nil {
		return nil, err
	}

	var rows [][]string
	if err := json.Unmarshal(body, &rows); err != nil {
		return nil, err
	}

	var out [][2]string
	for i, row := range rows {
		if i == 0 || len(row) < 2 {
			continue // header
		}
		out = append(out, [2]string{row[0], row[1]})
		if len(out) >= robotsVersionLimit {
			break
		}
	}
	return out, nil
}

// fetchVersion retrieves one archived robots.txt and returns its disallowed
// paths.
func (r *RobotsHistory) fetchVersion(ctx context.Context, client *http.Client, capture [2]string, domain string) []string {
	replay := ArchiveURL("http://"+domain+"/robots.txt", capture[0])

	resp, err := doRequest(ctx, client, replay, nil)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil
	}

	var paths []string
	scanner := bufio.NewScanner(io.LimitReader(resp.Body, 2*1024*1024))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if i := strings.Index(line, "#"); i >= 0 {
			line = strings.TrimSpace(line[:i])
		}
		lower := strings.ToLower(line)
		if !strings.HasPrefix(lower, "disallow:") && !strings.HasPrefix(lower, "allow:") {
			continue
		}
		p := strings.TrimSpace(line[strings.Index(line, ":")+1:])
		if p == "" || p == "/" {
			continue
		}
		// Wildcards cannot be fetched; keep the literal prefix.
		if i := strings.IndexAny(p, "*$"); i >= 0 {
			p = p[:i]
		}
		p = strings.TrimSpace(p)
		if p == "" || p == "/" || !strings.HasPrefix(p, "/") {
			continue
		}
		if len(p) > 300 {
			continue
		}
		paths = append(paths, p)
		if len(paths) > 500 {
			break
		}
	}
	return paths
}

// --- disallowed path record --------------------------------------------------

var disallowed struct {
	mu sync.Mutex
	m  map[string][]string
}

// RecordDisallowed notes a path the organisation asked crawlers not to visit.
func RecordDisallowed(domain, path string) {
	disallowed.mu.Lock()
	defer disallowed.mu.Unlock()
	if disallowed.m == nil {
		disallowed.m = make(map[string][]string)
	}
	if len(disallowed.m[domain]) < 2000 {
		disallowed.m[domain] = append(disallowed.m[domain], path)
	}
}

// DisallowedPaths returns and clears the paths recorded for a domain.
func DisallowedPaths(domain string) []string {
	disallowed.mu.Lock()
	defer disallowed.mu.Unlock()
	out := disallowed.m[domain]
	delete(disallowed.m, domain)
	return out
}

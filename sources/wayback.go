package sources

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

func init() { Register(&Wayback{}) }

// Wayback discovers file URLs via the Wayback Machine CDX API.
type Wayback struct{}

func (w *Wayback) Name() string  { return "wayback" }
func (w *Wayback) Label() string { return "Wayback Machine" }

// waybackPageLimit bounds how many resume-key pages are followed for one
// domain. Each page is up to waybackPageSize rows.
const (
	waybackPageLimit = 20
	waybackPageSize  = 20000
)

func (w *Wayback) Discover(ctx context.Context, domain string, client *http.Client) ([]string, error) {
	urls, truncated, firstErr := w.sweep(ctx, domain, client, cdxExtensionFilter())

	// A second sweep by recorded content type, for files served without an
	// extension. A site built on a framework that resizes images through an
	// endpoint has no .jpg anywhere: one site has 1,115 archived URLs
	// and not one names an image, while the archive's own mimetype column
	// shows 33 of them.
	if byType, _, err := w.sweep(ctx, domain, client, cdxMimeFilter); err == nil {
		seen := make(map[string]bool, len(urls))
		for _, u := range urls {
			seen[u] = true
		}
		for _, u := range byType {
			if !seen[u] {
				seen[u] = true
				urls = append(urls, u)
			}
		}
	}

	if len(urls) == 0 && firstErr != nil {
		return nil, firstErr
	}
	if truncated {
		cause := firstErr
		if cause == nil {
			cause = fmt.Errorf("page limit of %d reached", waybackPageLimit)
		}
		return urls, &ErrPartial{Got: len(urls), Cause: cause}
	}
	return urls, nil
}

// cdxMimeFilter selects captures the archive recorded as an image, a document
// or a media file, whatever the URL happens to be called.
const cdxMimeFilter = `mimetype:(image|video|audio)/.*|application/(pdf|msword|vnd\.(ms-|openxmlformats|oasis).*)`

// sweep pages through one CDX query.
func (w *Wayback) sweep(ctx context.Context, domain string, client *http.Client, filter string) ([]string, bool, error) {
	var (
		urls      []string
		resumeKey string
		firstErr  error
		truncated bool
	)

	for page := 0; page < waybackPageLimit; page++ {
		if ctx.Err() != nil {
			break
		}

		apiURL := w.buildURL(domain, resumeKey, filter)
		rows, next, err := w.fetchPage(ctx, apiURL, client)
		if err != nil {
			firstErr = err
			truncated = true
			break
		}
		urls = append(urls, rows...)
		if next == "" {
			break
		}
		resumeKey = next
		if page == waybackPageLimit-1 {
			// More pages exist than the budget allows.
			truncated = true
		}
	}

	return urls, truncated, firstErr
}

func (w *Wayback) buildURL(domain, resumeKey, filter string) string {
	v := url.Values{}
	v.Set("url", "*."+domain+"/*")
	v.Set("output", "json")
	// The archive returns all of this in the same response as the URL, so it
	// is free. It is what lets the scan skip a capture that served a redirect,
	// collapse URLs whose content is byte-identical, and rank real documents
	// above stock photography — all before spending a request.
	v.Set("fl", "timestamp,original,mimetype,statuscode,digest,length")
	v.Set("collapse", "urlkey")
	v.Set("limit", fmt.Sprintf("%d", waybackPageSize))
	v.Set("showResumeKey", "true")
	// Filtering server-side is what keeps the response readable. Without it a
	// large domain returns hundreds of megabytes of CDX rows, and the whole
	// set used to be dropped when it exceeded the client-side read cap.
	if filter != "" {
		v.Set("filter", filter)
	}
	if resumeKey != "" {
		v.Set("resumeKey", resumeKey)
	}
	return "https://web.archive.org/cdx/search/cdx?" + v.Encode()
}

// fetchPage streams one CDX page. Streaming rather than buffering matters:
// the previous implementation read into a fixed 10MB buffer and then
// unmarshalled, so any domain whose response exceeded the cap produced
// truncated JSON, failed to parse, and silently yielded zero URLs.
func (w *Wayback) fetchPage(ctx context.Context, apiURL string, client *http.Client) (urls []string, resumeKey string, err error) {
	resp, err := doRequest(ctx, client, apiURL, nil)
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, "", fmt.Errorf("HTTP %d", resp.StatusCode)
	}

	body := io.LimitReader(resp.Body, 512*1024*1024)
	dec := json.NewDecoder(body)

	// The response is a JSON array of arrays. Read it element by element so a
	// truncated or oversized response still yields everything received.
	if _, err := dec.Token(); err != nil {
		return nil, "", err
	}

	first := true
	blankSeen := false
	for dec.More() {
		var row []string
		if err := dec.Decode(&row); err != nil {
			// Truncated mid-stream: keep what we have.
			return urls, "", nil
		}
		if first {
			first = false
			// Header row, e.g. ["timestamp","original"].
			if len(row) > 0 && (row[0] == "timestamp" || row[0] == "urlkey" || row[0] == "original") {
				continue
			}
		}
		// A resume key is returned after a blank row at the end of a page.
		if len(row) == 0 || (len(row) == 1 && strings.TrimSpace(row[0]) == "") {
			blankSeen = true
			continue
		}
		if blankSeen && len(row) == 1 {
			resumeKey = strings.TrimSpace(row[0])
			continue
		}

		switch len(row) {
		case 1:
			if u := strings.TrimSpace(row[0]); u != "" {
				urls = append(urls, u)
			}
		default:
			ts := strings.TrimSpace(row[0])
			u := strings.TrimSpace(row[1])
			if u == "" {
				continue
			}
			urls = append(urls, u)

			c := Capture{Timestamp: ts}
			if len(row) > 2 {
				c.MimeType = strings.TrimSpace(row[2])
			}
			if len(row) > 3 {
				c.Status = strings.TrimSpace(row[3])
			}
			if len(row) > 4 {
				c.Digest = strings.TrimSpace(row[4])
			}
			if len(row) > 5 {
				if n, err := strconv.ParseInt(strings.TrimSpace(row[5]), 10, 64); err == nil {
					c.Length = n
				}
			}
			RecordCapture(u, c)
		}
	}

	return urls, resumeKey, nil
}

func parseLinesURLs(body string) []string {
	var urls []string
	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimSpace(line)
		if line != "" && (strings.HasPrefix(line, "http://") || strings.HasPrefix(line, "https://")) {
			urls = append(urls, line)
		}
	}
	return urls
}

package sources

import (
	"context"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
)

func init() { Register(&Buckets{}) }

// Buckets probes public object storage named after the target.
//
// Organisations park documents in storage buckets constantly, and a bucket
// left world-listable hands over a complete file index — which is a better
// document list than any crawler produces, because nothing has to link to the
// files for them to be found.
//
// Only anonymous listing is attempted, and only on names derived from the
// target's own domain. Nothing is written, and no credentials are used.
type Buckets struct{}

func (b *Buckets) Name() string  { return "buckets" }
func (b *Buckets) Label() string { return "Public Buckets" }

// bucketSuffixes are the naming conventions worth trying.
var bucketSuffixes = []string{
	"", "-assets", "-static", "-media", "-files", "-docs", "-documents",
	"-uploads", "-public", "-content", "-cdn", "-downloads", "-data",
	"-backup", "-backups", "-prod", "-www", "-web",
}

// azureContainers are the container names commonly left public.
var azureContainers = []string{"public", "assets", "media", "files", "documents", "uploads", "static", "$root"}

const bucketProbeLimit = 60

func (b *Buckets) Discover(ctx context.Context, domain string, client *http.Client) ([]string, error) {
	base := bucketBaseName(domain)
	if base == "" {
		return nil, nil
	}

	// Candidate names, capped so a scan never turns into a name-guessing
	// sweep of arbitrary size.
	var names []string
	seenName := make(map[string]bool)
	for _, root := range []string{base, strings.ReplaceAll(domain, ".", "-")} {
		for _, suffix := range bucketSuffixes {
			n := root + suffix
			if n == "" || seenName[n] || len(names) >= bucketProbeLimit {
				continue
			}
			seenName[n] = true
			names = append(names, n)
		}
	}

	var (
		mu   sync.Mutex
		out  []string
		wg   sync.WaitGroup
		sem  = make(chan struct{}, 8)
		seen = make(map[string]bool)
	)

	add := func(urls []string) {
		mu.Lock()
		defer mu.Unlock()
		for _, u := range urls {
			if !seen[u] {
				seen[u] = true
				out = append(out, u)
			}
		}
	}

	for _, name := range names {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(bucket string) {
			defer wg.Done()
			defer func() { <-sem }()

			if urls := probeS3(ctx, client, bucket); len(urls) > 0 {
				add(urls)
			}
			if urls := probeGCS(ctx, client, bucket); len(urls) > 0 {
				add(urls)
			}
			if urls := probeAzure(ctx, client, bucket); len(urls) > 0 {
				add(urls)
			}
		}(name)
	}
	wg.Wait()

	return out, nil
}

// bucketBaseName reduces a domain to the label organisations name buckets
// after: example.co.uk becomes "example".
func bucketBaseName(domain string) string {
	parts := strings.Split(strings.ToLower(domain), ".")
	if len(parts) == 0 {
		return ""
	}
	// Skip a leading "www".
	if parts[0] == "www" && len(parts) > 1 {
		parts = parts[1:]
	}
	name := parts[0]
	for _, r := range name {
		if !(r >= 'a' && r <= 'z') && !(r >= '0' && r <= '9') && r != '-' {
			return ""
		}
	}
	if len(name) < 3 {
		return ""
	}
	return name
}

// s3ListResult is the anonymous ListObjects response shared by S3 and GCS.
type s3ListResult struct {
	XMLName  xml.Name `xml:"ListBucketResult"`
	Name     string   `xml:"Name"`
	Contents []struct {
		Key string `xml:"Key"`
	} `xml:"Contents"`
}

func probeS3(ctx context.Context, client *http.Client, bucket string) []string {
	endpoint := fmt.Sprintf("https://%s.s3.amazonaws.com/?list-type=2&max-keys=1000", url.PathEscape(bucket))
	keys := listXMLKeys(ctx, client, endpoint)
	var out []string
	for _, k := range keys {
		out = append(out, fmt.Sprintf("https://%s.s3.amazonaws.com/%s", bucket, escapeKey(k)))
	}
	return out
}

func probeGCS(ctx context.Context, client *http.Client, bucket string) []string {
	endpoint := fmt.Sprintf("https://storage.googleapis.com/%s?max-keys=1000", url.PathEscape(bucket))
	keys := listXMLKeys(ctx, client, endpoint)
	var out []string
	for _, k := range keys {
		out = append(out, fmt.Sprintf("https://storage.googleapis.com/%s/%s", bucket, escapeKey(k)))
	}
	return out
}

func probeAzure(ctx context.Context, client *http.Client, account string) []string {
	var out []string
	for _, container := range azureContainers {
		if ctx.Err() != nil {
			break
		}
		endpoint := fmt.Sprintf("https://%s.blob.core.windows.net/%s?restype=container&comp=list&maxresults=1000",
			url.PathEscape(account), url.PathEscape(container))

		resp, err := doRequest(ctx, client, endpoint, nil)
		if err != nil {
			continue
		}
		body, rerr := io.ReadAll(io.LimitReader(resp.Body, 8*1024*1024))
		status := resp.StatusCode
		resp.Body.Close()
		if rerr != nil || status != http.StatusOK {
			continue
		}

		var result struct {
			XMLName xml.Name `xml:"EnumerationResults"`
			Blobs   struct {
				Blob []struct {
					Name string `xml:"Name"`
				} `xml:"Blob"`
			} `xml:"Blobs"`
		}
		if err := xml.Unmarshal(body, &result); err != nil {
			continue
		}
		for _, blob := range result.Blobs.Blob {
			if blob.Name == "" {
				continue
			}
			out = append(out, fmt.Sprintf("https://%s.blob.core.windows.net/%s/%s",
				account, container, escapeKey(blob.Name)))
		}
	}
	return out
}

// listXMLKeys performs one anonymous listing and returns the object keys.
func listXMLKeys(ctx context.Context, client *http.Client, endpoint string) []string {
	resp, err := doRequest(ctx, client, endpoint, nil)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()

	// 403 means the bucket exists but is not listable; 404 means it does not
	// exist. Neither is an error worth surfacing.
	if resp.StatusCode != http.StatusOK {
		return nil
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 16*1024*1024))
	if err != nil {
		return nil
	}

	var result s3ListResult
	if err := xml.Unmarshal(body, &result); err != nil {
		return nil
	}

	var keys []string
	for _, c := range result.Contents {
		if c.Key != "" && !strings.HasSuffix(c.Key, "/") {
			keys = append(keys, c.Key)
		}
	}
	return keys
}

// escapeKey percent-encodes an object key while leaving the path separators.
func escapeKey(key string) string {
	parts := strings.Split(key, "/")
	for i, p := range parts {
		parts[i] = url.PathEscape(p)
	}
	return strings.Join(parts, "/")
}

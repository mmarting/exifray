package sources

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"golang.org/x/net/html"
)

func init() { Register(&Scrape{}) }

// Scrape discovers file URLs by crawling the target site's HTML.
type Scrape struct{}

func (s *Scrape) Name() string  { return "scrape" }
func (s *Scrape) Label() string { return "Web Scraping" }

// Crawl bounds. Depth 0 reproduces the original single-page behaviour.
var (
	crawlDepth    = 2
	crawlMaxPages = 60
)

// SetCrawl configures crawl depth and the page budget per host.
func SetCrawl(depth, maxPages int) {
	if depth >= 0 {
		crawlDepth = depth
	}
	if maxPages > 0 {
		crawlMaxPages = maxPages
	}
}

// commonFileDirs are paths worth probing directly; directory listings and
// upload folders are a reliable source of documents that are linked from
// nowhere.
var commonFileDirs = []string{
	"/files/", "/uploads/", "/upload/", "/docs/", "/documents/",
	"/media/", "/assets/", "/download/", "/downloads/", "/pdf/",
	"/wp-content/uploads/", "/sites/default/files/", "/static/docs/",
}

// jsURLPattern pulls quoted paths out of JavaScript bundles. Single-page apps
// routinely keep their document links there and nowhere in the served HTML.
var jsURLPattern = regexp.MustCompile(`["'\x60]((?:https?://|/)[^"'\x60\s<>]{4,300})["'\x60]`)

func (s *Scrape) Discover(ctx context.Context, domain string, client *http.Client) ([]string, error) {
	seenPage := make(map[string]bool)
	seenURL := make(map[string]bool)
	var out []string
	pages := 0

	add := func(u string) {
		if u != "" && !seenURL[u] {
			seenURL[u] = true
			out = append(out, u)
		}
	}

	// Establish which scheme the host answers on before crawling.
	base := fmt.Sprintf("https://%s", domain)
	links, assets, err := s.crawlPage(ctx, base, domain, client)
	if err != nil {
		base = fmt.Sprintf("http://%s", domain)
		links, assets, err = s.crawlPage(ctx, base, domain, client)
		if err != nil {
			return nil, err
		}
	}
	pages++
	seenPage[base] = true
	for _, a := range assets {
		add(a)
	}

	// Breadth-first over in-scope HTML pages. The previous implementation
	// fetched only the root, so the document directories that hang off
	// /about, /press or /investors were never seen.
	frontier := links
	for depth := 0; depth < crawlDepth && pages < crawlMaxPages; depth++ {
		var next []string
		// The page budget rarely covers a whole site, so the pages that look
		// like a list of documents go first.
		sort.SliceStable(frontier, func(i, j int) bool {
			return PageScore(frontier[i]) > PageScore(frontier[j])
		})
		for _, page := range frontier {
			if ctx.Err() != nil || pages >= crawlMaxPages {
				break
			}
			if seenPage[page] || !s.crawlable(page, domain) {
				continue
			}
			seenPage[page] = true
			pages++

			childLinks, childAssets, err := s.crawlPage(ctx, page, domain, client)
			if err != nil {
				continue
			}
			for _, a := range childAssets {
				add(a)
			}
			next = append(next, childLinks...)
		}
		frontier = next
		if len(frontier) == 0 {
			break
		}
	}

	// Probe well-known document directories for listings.
	for _, dir := range commonFileDirs {
		if ctx.Err() != nil {
			break
		}
		probe := strings.TrimSuffix(base, "/") + dir
		if seenPage[probe] {
			continue
		}
		seenPage[probe] = true
		_, assets, err := s.crawlPage(ctx, probe, domain, client)
		if err != nil {
			continue
		}
		for _, a := range assets {
			add(a)
		}
	}

	return out, nil
}

// crawlable reports whether a URL is an in-scope page worth following.
func (s *Scrape) crawlable(rawURL, domain string) bool {
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return false
	}
	if !InScope(u.Host, domain) {
		return false
	}
	// Do not follow links to the files themselves; they are the payload.
	return !HasTargetExtension(rawURL) && !IsDownload(rawURL) && !IsStatic(rawURL)
}

// crawlPage fetches one URL and splits what it finds into pages worth
// following and file URLs worth reporting.
func (s *Scrape) crawlPage(ctx context.Context, pageURL, domain string, client *http.Client) (links, assets []string, err error) {
	resp, err := doRequest(ctx, client, pageURL, map[string]string{
		"Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
	})
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}

	base, err := url.Parse(pageURL)
	if err != nil {
		return nil, nil, err
	}
	// The links of a page are relative to where the redirects ended.
	if resp.Request != nil && resp.Request.URL != nil {
		base = resp.Request.URL
	}

	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	body := io.LimitReader(resp.Body, 8*1024*1024)

	if strings.Contains(ct, "javascript") || strings.HasSuffix(strings.ToLower(base.Path), ".js") {
		data, err := io.ReadAll(body)
		if err != nil {
			return nil, nil, err
		}
		return nil, s.extractFromJS(string(data), base, domain), nil
	}

	return s.extractURLs(body, base, domain)
}

// extractURLs walks the document and returns in-scope page links and in-scope
// file URLs separately.
//
// Scope is enforced here. The original signature took the target domain and
// never used it, so every absolute link on the page, CDNs, partner sites,
// third-party trackers, was returned and subsequently downloaded.
func (s *Scrape) extractURLs(r io.Reader, base *url.URL, domain string) (links, assets []string, err error) {
	tokenizer := html.NewTokenizer(r)
	seen := make(map[string]bool)

	urlAttrs := map[string][]string{
		"a":      {"href"},
		"img":    {"src", "data-src"},
		"link":   {"href"},
		"embed":  {"src"},
		"object": {"data"},
		"source": {"src", "srcset"},
		"video":  {"src", "poster"},
		"audio":  {"src"},
		"iframe": {"src"},
		"script": {"src"},
	}

	// A link without a file extension waits for its text, which can say that it
	// is a document.
	var pending struct {
		url, mime string
		attr      bool
		text      strings.Builder
	}
	settle := func() {
		if pending.url == "" {
			return
		}
		if looksLikeDownload(pending.url, pending.text.String(), pending.mime, pending.attr) {
			MarkDownload(pending.url)
			assets = append(assets, pending.url)
		} else {
			links = append(links, pending.url)
		}
		pending.url = ""
	}

	// embed keeps the addresses found in the data of the page. Code is full of
	// paths that are not pages, so only documents are taken from it.
	embed := func(data string, pages bool) {
		for _, raw := range embeddedLinks(data) {
			resolved := resolveURL(base, raw)
			if resolved == "" || seen[resolved] {
				continue
			}
			u, err := url.Parse(resolved)
			if err != nil || !InScope(u.Host, domain) {
				continue
			}
			if u.Host != base.Host {
				recordLinkedHost(u.Host)
			}
			switch {
			case HasTargetExtension(resolved):
				assets = append(assets, resolved)
			case looksLikeDownload(resolved, "", "", false) && !IsStatic(resolved):
				MarkDownload(resolved)
				assets = append(assets, resolved)
			case pages:
				links = append(links, resolved)
			default:
				continue
			}
			seen[resolved] = true
		}
	}
	script := "" // the type of the script whose text comes next

	for {
		tt := tokenizer.Next()
		if tt == html.ErrorToken {
			break
		}
		if tt == html.TextToken && script != "" {
			embed(string(tokenizer.Text()), strings.Contains(script, "json"))
			script = ""
			continue
		}
		script = ""
		if pending.url != "" {
			if tt == html.TextToken && pending.text.Len() < 400 {
				pending.text.Write(tokenizer.Text())
				pending.text.WriteByte(' ')
				continue
			}
			if tt == html.EndTagToken {
				if name, _ := tokenizer.TagName(); string(name) == "a" {
					settle()
				}
				continue
			}
		}
		if tt != html.StartTagToken && tt != html.SelfClosingTagToken {
			continue
		}

		t := tokenizer.Token()
		tag := strings.ToLower(t.Data)
		if tag == "script" {
			script = "code"
		}
		for _, a := range t.Attr {
			key := strings.ToLower(a.Key)
			if tag == "script" && key == "type" && a.Val != "" {
				script = strings.ToLower(a.Val)
			}
			if strings.HasPrefix(key, "data-") || strings.HasPrefix(strings.TrimSpace(a.Val), "{") {
				embed(a.Val, true)
			}
		}
		attrs, ok := urlAttrs[tag]
		if !ok {
			continue
		}
		if tag == "a" {
			settle()
		}

		for _, attr := range attrs {
			for _, a := range t.Attr {
				if !strings.EqualFold(a.Key, attr) {
					continue
				}
				val := strings.TrimSpace(a.Val)
				if val == "" || val == "#" ||
					strings.HasPrefix(val, "javascript:") ||
					strings.HasPrefix(val, "mailto:") ||
					strings.HasPrefix(val, "tel:") ||
					strings.HasPrefix(val, "data:") {
					continue
				}
				// srcset holds a comma-separated candidate list.
				for _, candidate := range splitSrcset(val) {
					resolved := resolveURL(base, candidate)
					if resolved == "" || seen[resolved] {
						continue
					}
					seen[resolved] = true

					u, err := url.Parse(resolved)
					if err != nil || !InScope(u.Host, domain) {
						continue
					}
					if u.Host != base.Host {
						recordLinkedHost(u.Host)
					}
					switch {
					case HasTargetExtension(resolved):
						assets = append(assets, resolved)
					case tag == "a":
						pending.url, pending.mime, pending.attr = resolved, "", false
						pending.text.Reset()
						for _, x := range t.Attr {
							switch strings.ToLower(x.Key) {
							case "download":
								pending.attr = true
							case "type":
								pending.mime = strings.ToLower(x.Val)
							case "title", "aria-label":
								pending.text.WriteString(x.Val + " ")
							}
						}
					default:
						links = append(links, resolved)
					}
				}
			}
		}
	}

	settle()
	return links, assets, nil
}

// extractFromJS pulls in-scope file URLs out of a JavaScript bundle.
func (s *Scrape) extractFromJS(content string, base *url.URL, domain string) []string {
	var out []string
	seen := make(map[string]bool)
	content = unescapeJSON.Replace(content)
	for _, m := range jsURLPattern.FindAllStringSubmatch(content, 5000) {
		resolved := resolveURL(base, m[1])
		if resolved == "" || seen[resolved] || !HasTargetExtension(resolved) {
			continue
		}
		u, err := url.Parse(resolved)
		if err != nil || !InScope(u.Host, domain) {
			continue
		}
		seen[resolved] = true
		out = append(out, resolved)
	}
	return out
}

func splitSrcset(val string) []string {
	if !strings.Contains(val, ",") {
		return []string{val}
	}
	var out []string
	for _, part := range strings.Split(val, ",") {
		part = strings.TrimSpace(part)
		if i := strings.IndexAny(part, " \t"); i > 0 {
			part = part[:i]
		}
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}

func resolveURL(base *url.URL, rawURL string) string {
	ref, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	resolved := base.ResolveReference(ref)
	if resolved.Scheme != "http" && resolved.Scheme != "https" {
		return ""
	}
	// Strip fragment
	resolved.Fragment = ""
	return resolved.String()
}

// ExtractFileLinks fetches one page and returns the in-scope file URLs it
// links to.
//
// Discovery finds far more pages than files: on one site the sitemap
// returned 1,214 URLs and Common Crawl 1,783, of which none were documents
// because they are all HTML. Those pages were being discarded, when they are
// precisely the pages that link to the documents. Visiting a page that another
// source already proved exists is much cheaper than guessing at paths.
func ExtractFileLinks(ctx context.Context, client *http.Client, pageURL, domain string) []string {
	s := &Scrape{}
	_, assets, err := s.crawlPage(ctx, pageURL, domain, client)
	if err != nil {
		return nil
	}
	return assets
}

package main

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"

	"github.com/mmarting/exifray/sources"
)

// What the operator says about the target: the header that a bug bounty
// program asks for, and the hosts that must not be touched. Both are applied to
// every connection, whatever part of the tool makes it.

type header struct{ name, value string }

// headerFlag collects the values of -H.
type headerFlag []header

func (h *headerFlag) String() string { return "" }

func (h *headerFlag) Set(s string) error {
	name, value, ok := strings.Cut(s, ":")
	name, value = strings.TrimSpace(name), strings.TrimSpace(value)
	if !ok || name == "" || strings.ContainsAny(name, " \t\r\n") || strings.ContainsAny(value, "\r\n") {
		return fmt.Errorf("use \"Name: value\"")
	}
	*h = append(*h, header{name, value})
	return nil
}

// parseExcludes reads the list of --exclude. A leading scheme is accepted
// because that is how many programs write their scope.
func parseExcludes(s string) []string {
	var out []string
	for _, h := range strings.Split(s, ",") {
		h = strings.ToLower(strings.TrimSpace(h))
		if i := strings.Index(h, "://"); i >= 0 {
			h = h[i+3:]
		}
		if h = strings.TrimSuffix(h, "/"); h != "" {
			out = append(out, h)
		}
	}
	return out
}

// wildcard matches text with a pattern where * stands for anything.
func wildcard(pattern, text string) bool {
	parts := strings.Split(pattern, "*")
	if len(parts) == 1 {
		return pattern == text
	}
	if !strings.HasPrefix(text, parts[0]) {
		return false
	}
	text = text[len(parts[0]):]
	for _, p := range parts[1 : len(parts)-1] {
		i := strings.Index(text, p)
		if i < 0 {
			return false
		}
		text = text[i+len(p):]
	}
	return strings.HasSuffix(text, parts[len(parts)-1])
}

// excluded matches a URL with the patterns of --exclude. A pattern with a slash
// is about the path (*/arcgis/*, www.example.com/private/*), and one without it
// is about the host (*.dev.example.com).
func excluded(u *url.URL, patterns []string) bool {
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	full := host + strings.ToLower(u.Path)
	for _, p := range patterns {
		if strings.Contains(p, "/") {
			if wildcard(p, full) || wildcard(p, full+"/") {
				return true
			}
		} else if wildcard(p, host) {
			return true
		}
	}
	return false
}

// dropExcluded removes the files of the hosts that must not be touched. They
// are not read from the archive either, being out of scope.
func dropExcluded(urls, patterns []string) []string {
	if len(patterns) == 0 {
		return urls
	}
	out := urls[:0:0]
	for _, u := range urls {
		if p, err := url.Parse(u); err == nil && excluded(p, patterns) {
			continue
		}
		out = append(out, u)
	}
	return out
}

// inDomains keeps the URLs that belong to the domains.
func inDomains(urls, domains []string) []string {
	t := &targetTransport{domains: domains}
	var out []string
	for _, u := range urls {
		if p, err := url.Parse(u); err == nil && t.owns(p) {
			out = append(out, u)
		}
	}
	return out
}

// hostsOf returns the hosts of a list of URLs.
func hostsOf(urls []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, u := range urls {
		if p, err := url.Parse(u); err == nil && p.Hostname() != "" && !seen[p.Hostname()] {
			seen[p.Hostname()] = true
			out = append(out, strings.ToLower(p.Hostname()))
		}
	}
	return out
}

var (
	errExcluded     = errors.New("excluded by --exclude")
	errLeavesTarget = errors.New("redirects out of the target domain (allow it with --follow-external, or name the domain with -d)")
	errRefused      = errors.New("the site refuses automated requests")
	errArchiveOnly  = errors.New("needs a connection to the site, left out by --archive-only")
	errNotArchived  = errors.New("not in the Wayback Machine")
)

// maxRefusals is how many 403 or 429 in a row mean that a host does not want
// this traffic. Going on would only bother it and return nothing.
const maxRefusals = 10

// maxDomainRefusals is the same for the whole domain, because its hosts are
// often behind one gateway that blocks the visitor on all of them.
const maxDomainRefusals = 25

// refusals counts them for each host of the target.
var refusals = struct {
	sync.Mutex
	inARow  map[string]int
	stopped map[string]bool
}{inARow: map[string]int{}, stopped: map[string]bool{}}

func refusedHosts() []string {
	refusals.Lock()
	defer refusals.Unlock()
	var out []string
	for h := range refusals.stopped {
		out = append(out, h)
	}
	sort.Strings(out)
	return out
}

func hostRefuses(host, domain string) bool {
	refusals.Lock()
	defer refusals.Unlock()
	return refusals.stopped[host] || refusals.stopped["*."+domain]
}

func countRefusal(host, domain string, resp *http.Response) {
	refusals.Lock()
	defer refusals.Unlock()
	all := "*." + domain
	switch {
	case strings.EqualFold(resp.Header.Get("Cf-Mitigated"), "challenge"):
		refusals.stopped[host] = true
	case resp.StatusCode == http.StatusForbidden, resp.StatusCode == http.StatusTooManyRequests:
		if refusals.inARow[host]++; refusals.inARow[host] >= maxRefusals {
			refusals.stopped[host] = true
		}
		if refusals.inARow[all]++; refusals.inARow[all] >= maxDomainRefusals {
			refusals.stopped[all] = true
		}
	default:
		refusals.inARow[host] = 0
		refusals.inARow[all] = 0
	}
}

type targetTransport struct {
	base    http.RoundTripper
	domains []string
	headers []header
	exclude []string
	// archiveOnly refuses every connection to the target.
	archiveOnly bool
}

func (t *targetTransport) owns(u *url.URL) bool { return t.domainOf(u) != "" }

// domainOf returns the domain of the target that a URL belongs to.
func (t *targetTransport) domainOf(u *url.URL) string {
	for _, d := range t.domains {
		if sources.InScope(u.Hostname(), d) {
			return d
		}
	}
	return ""
}

func (t *targetTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if excluded(req.URL, t.exclude) {
		return nil, errExcluded
	}
	host := strings.ToLower(req.URL.Hostname())
	domain := t.domainOf(req.URL)
	own := domain != ""
	if own && t.archiveOnly {
		return nil, errArchiveOnly
	}
	if own && hostRefuses(host, domain) {
		return nil, errRefused
	}
	if len(t.headers) > 0 && own {
		req = req.Clone(req.Context())
		for _, h := range t.headers {
			req.Header.Set(h.name, h.value)
		}
	}
	resp, err := t.base.RoundTrip(req)
	if err == nil && own {
		countRefusal(host, domain, resp)
	}
	return resp, err
}

// notAskedFor reports whether an error is about the options of this run or the
// mood of the site, and says nothing about the file.
func notAskedFor(msg string) bool {
	for _, e := range []error{errExcluded, errLeavesTarget, errRefused, errArchiveOnly, errNotArchived} {
		if strings.Contains(msg, e.Error()) {
			return true
		}
	}
	return false
}

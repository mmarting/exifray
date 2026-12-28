package main

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"path"
	"strings"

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

func parseHosts(s string) []string {
	var out []string
	for _, h := range strings.Split(s, ",") {
		if h = strings.ToLower(strings.TrimSpace(h)); h != "" {
			out = append(out, h)
		}
	}
	return out
}

// hostExcluded matches a host with the names of --exclude, where * stands for
// any text.
func hostExcluded(host string, patterns []string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for _, p := range patterns {
		if ok, err := path.Match(p, host); (err == nil && ok) || host == p {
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
		if p, err := url.Parse(u); err == nil && hostExcluded(p.Hostname(), patterns) {
			continue
		}
		out = append(out, u)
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
	errLeavesTarget = errors.New("redirects out of the target domain")
)

type targetTransport struct {
	base    http.RoundTripper
	domains []string
	headers []header
	exclude []string
}

func (t *targetTransport) owns(u *url.URL) bool {
	for _, d := range t.domains {
		if sources.InScope(u.Hostname(), d) {
			return true
		}
	}
	return false
}

func (t *targetTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if hostExcluded(req.URL.Hostname(), t.exclude) {
		return nil, errExcluded
	}
	if len(t.headers) > 0 && t.owns(req.URL) {
		req = req.Clone(req.Context())
		for _, h := range t.headers {
			req.Header.Set(h.name, h.value)
		}
	}
	return t.base.RoundTrip(req)
}

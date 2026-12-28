package sources

import (
	"context"
	"fmt"
	"net/http"
	"sort"
	"strings"
)

// Source defines the interface every discovery plugin must implement.
type Source interface {
	Name() string
	Label() string
	Discover(ctx context.Context, domain string, client *http.Client) ([]string, error)
}

var registry []Source

// apiKeys holds API keys set from the config file.
var apiKeys = make(map[string]string)

// Register adds a source to the global registry. Called from init() in each source file.
func Register(s Source) {
	registry = append(registry, s)
}

// needsAPI lists source names that require API keys.
var needsAPI = map[string]bool{
	"virustotal": true,
	"github":     true,
	"chaos":      true,
	"brave":      true,
}

// optIn lists sources that are NOT run by "all" and must be named explicitly
// with -s. Membership here is about blast radius, not cost.
//
// Bucket probing guesses object-storage names derived from the target and
// queries AWS, GCS and Azure directly, roughly 360 requests per scan, most of
// them for buckets that belong to somebody else. On an engagement with a
// written scope that is traffic outside it, so it has to be an explicit
// choice rather than something an upgrade turns on.
var optIn = map[string]bool{
	"buckets": true,
}

// IsOptIn reports whether a source must be requested by name.
func IsOptIn(name string) bool { return optIn[name] }

// VisitsTarget reports whether a source connects to the site itself.
func VisitsTarget(name string) bool { return name == "scrape" || name == "sitemap" }

// All returns all registered sources, sorted: free sources first, API sources last.
func All() []Source {
	sorted := make([]Source, len(registry))
	copy(sorted, registry)
	sort.SliceStable(sorted, func(i, j int) bool {
		ai := needsAPI[sorted[i].Name()]
		aj := needsAPI[sorted[j].Name()]
		if ai != aj {
			return !ai
		}
		return false
	})
	return sorted
}

// SetAPIKeys sets API keys that sources can use.
func SetAPIKeys(keys map[string]string) {
	apiKeys = keys
}

// GetAPIKey returns the API key for the given key name.
func GetAPIKey(name string) string {
	return apiKeys[name]
}

// ErrPartial reports that a source returned some results but stopped before
// it was finished, throttled, timed out, or cut off mid-pagination.
//
// This matters more than it looks. The bug this branch set out to fix was
// Wayback silently yielding zero URLs on a large domain; returning 4,600 of
// 31,600 with no indication is the same failure wearing a better disguise,
// because nothing downstream can tell a small domain from a truncated one.
type ErrPartial struct {
	Got   int
	Cause error
}

func (e *ErrPartial) Error() string {
	return fmt.Sprintf("partial results (%d so far): %v", e.Got, e.Cause)
}

func (e *ErrPartial) Unwrap() error { return e.Cause }

// ErrNeedsConfig is returned when a source requires API configuration.
type ErrNeedsConfig struct {
	Hint string
}

func (e *ErrNeedsConfig) Error() string {
	return e.Hint
}

// FilterByName returns only the sources whose Name() matches one of the given names.
// If names contains "all", returns all sources.
func FilterByName(names []string) []Source {
	for _, n := range names {
		if strings.ToLower(n) == "all" {
			var out []Source
			for _, s := range registry {
				if !optIn[s.Name()] {
					out = append(out, s)
				}
			}
			return out
		}
	}
	nameSet := make(map[string]bool)
	for _, n := range names {
		nameSet[strings.ToLower(strings.TrimSpace(n))] = true
	}
	var filtered []Source
	for _, s := range registry {
		if nameSet[s.Name()] {
			filtered = append(filtered, s)
		}
	}
	return filtered
}

// IsEnabled checks if a source name is in the enabled list.
func IsEnabled(name string, enabled []Source) bool {
	for _, s := range enabled {
		if s.Name() == name {
			return true
		}
	}
	return false
}

package sources

import (
	"context"
	"net/http"
)

// Hooks that let the main package exercise source internals without making a
// live request. They exist only for tests and are not used by the scanner.

// ListXMLKeysForTest exposes the anonymous bucket-listing parser.
func ListXMLKeysForTest(ctx context.Context, client *http.Client, endpoint string) []string {
	return listXMLKeys(ctx, client, endpoint)
}

// UnwrapDuckDuckGoForTest exposes the redirect unwrapper.
func UnwrapDuckDuckGoForTest(raw string) string {
	return unwrapDuckDuckGo(raw)
}

// HostsToRootURLsForTest exposes the in-scope host filter.
func HostsToRootURLsForTest(names []string, domain string) []string {
	return hostsToRootURLs(names, domain)
}

// BucketBaseNameForTest exposes the bucket-name derivation.
func BucketBaseNameForTest(domain string) string {
	return bucketBaseName(domain)
}

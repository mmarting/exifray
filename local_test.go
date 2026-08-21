package main

import (
	"context"
	"encoding/xml"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/mmarting/exifray/sources"
)

func TestCollectLocalFilesRespectsExtensionsAndLimit(t *testing.T) {
	root := t.TempDir()
	mustWrite := func(rel string, body []byte) {
		p := filepath.Join(root, rel)
		os.MkdirAll(filepath.Dir(p), 0755)
		if err := os.WriteFile(p, body, 0644); err != nil {
			t.Fatal(err)
		}
	}
	mustWrite("a.pdf", minimalPDF("A"))
	mustWrite("sub/b.pdf", minimalPDF("B"))
	mustWrite("sub/deep/c.docx", []byte("x"))
	mustWrite("ignore.txt", []byte("x"))

	got, err := collectLocalFiles(root, []string{".pdf", ".docx"}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 {
		t.Errorf("collected %d files (%v), want 3", len(got), got)
	}
	for _, p := range got {
		if strings.HasSuffix(p, ".txt") {
			t.Errorf("collected an out-of-scope file: %s", p)
		}
	}

	limited, err := collectLocalFiles(root, []string{".pdf", ".docx"}, 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(limited) != 2 {
		t.Errorf("limit 2 returned %d files", len(limited))
	}
}

func TestExtractLocalFileUsesTheSameParsers(t *testing.T) {
	root := t.TempDir()
	p := filepath.Join(root, "doc.pdf")
	if err := os.WriteFile(p, minimalPDF("Local Author"), 0644); err != nil {
		t.Fatal(err)
	}

	cfg := testConfig()
	res := extractLocalFile(context.Background(), cfg, p)
	if res.Error != "" {
		t.Fatalf("error = %q", res.Error)
	}
	if res.Fields["Author"] != "Local Author" {
		t.Errorf("Author = %q, want %q", res.Fields["Author"], "Local Author")
	}
	if !strings.HasPrefix(res.URL, "file://") {
		t.Errorf("URL = %q, want a file:// identifier", res.URL)
	}
}

func TestExtractLocalFileRejectsOversized(t *testing.T) {
	root := t.TempDir()
	p := filepath.Join(root, "big.pdf")
	if err := os.WriteFile(p, make([]byte, 4096), 0644); err != nil {
		t.Fatal(err)
	}
	cfg := testConfig()
	cfg.MaxSize = 1024
	res := extractLocalFile(context.Background(), cfg, p)
	if res.Error == "" {
		t.Error("an oversized file was read anyway")
	}
}

// --- new sources -------------------------------------------------------------

func TestBucketBaseName(t *testing.T) {
	cases := map[string]string{
		"example.com":     "example",
		"www.example.com": "example",
		"example.co.uk":   "example",
		"ab.com":          "", // too short to be worth probing
		"under_score.com": "", // not a legal bucket name
		"xn--e1afmkfd.rf": "xn--e1afmkfd",
	}
	for in, want := range cases {
		if got := sources.BucketBaseNameForTest(in); got != want {
			t.Errorf("bucketBaseName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestBucketsParsesAListing(t *testing.T) {
	// A world-listable bucket hands over a complete file index.
	type contents struct {
		Key string `xml:"Key"`
	}
	type listing struct {
		XMLName  xml.Name   `xml:"ListBucketResult"`
		Name     string     `xml:"Name"`
		Contents []contents `xml:"Contents"`
	}
	body, _ := xml.Marshal(listing{
		Name: "acme-docs",
		Contents: []contents{
			{Key: "reports/annual 2024.pdf"},
			{Key: "folder/"},
			{Key: "hr/handbook.docx"},
		},
	})

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/xml")
		w.Write(body)
	}))
	defer srv.Close()

	keys := sources.ListXMLKeysForTest(context.Background(), srv.Client(), srv.URL)
	if len(keys) != 2 {
		t.Fatalf("keys = %v, want the two objects and not the directory marker", keys)
	}
	if keys[0] != "reports/annual 2024.pdf" {
		t.Errorf("keys[0] = %q", keys[0])
	}
}

func TestDuckDuckGoUnwrapsRedirects(t *testing.T) {
	got := sources.UnwrapDuckDuckGoForTest("//duckduckgo.com/l/?uddg=https%3A%2F%2Fa.com%2Fx.pdf&rut=abc")
	if got != "https://a.com/x.pdf" {
		t.Errorf("unwrapped = %q, want the destination URL", got)
	}
	if plain := sources.UnwrapDuckDuckGoForTest("https://a.com/y.pdf"); plain != "https://a.com/y.pdf" {
		t.Errorf("a plain URL was altered: %q", plain)
	}
}

func TestHostsToRootURLsFiltersOutOfScope(t *testing.T) {
	t.Cleanup(func() { sources.DiscoveredHosts() })
	got := sources.HostsToRootURLsForTest([]string{
		"a.example.com", "*.b.example.com", "evil.com", "example.com", "",
	}, "example.com")
	if len(got) != 3 {
		t.Errorf("got %v, want the three in-scope hosts", got)
	}
	for _, u := range got {
		if strings.Contains(u, "evil.com") {
			t.Errorf("an out-of-scope host survived: %s", u)
		}
	}
}

// --- report ------------------------------------------------------------------

func TestConfidenceScoring(t *testing.T) {
	cases := []struct {
		f    Finding
		want string
	}{
		{Finding{Category: CategoryGPS}, "high"},
		{Finding{Category: CategoryUser, Details: map[string]string{"Field": "RevisionAuthors", "Value": "Ana Ruiz"}}, "high"},
		{Finding{Category: CategoryUser, Details: map[string]string{"Field": "Creator", "Value": "somehandle"}}, "low"},
		{Finding{Category: CategorySecret, Details: map[string]string{"Field": "Comment"}}, "medium"},
		{Finding{Category: CategoryPath, Details: map[string]string{"Field": "ExternalLinks"}}, "high"},
	}
	for _, tc := range cases {
		if got := confidenceFor(tc.f); got != tc.want {
			t.Errorf("confidenceFor(%v) = %q, want %q", tc.f.Details, got, tc.want)
		}
	}
}

func TestHTMLReportIsEscapedAndSelfContained(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "report.html")
	findings := []Finding{{
		Category: CategoryUser, Severity: SeverityNotable, Confidence: "high",
		Details: map[string]string{"Value": `<script>alert(1)</script>`, "Field": "Author"},
	}}
	intel := &Intel{Identities: []Identity{{Name: `<img src=x onerror=alert(1)>`, Files: 1}}}

	if err := writeHTMLReport(path, `evil<"&>.com`, findings, intel); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	body := string(data)

	// Values come from scanned documents, so they are attacker-influenced.
	if strings.Contains(body, "<script>alert(1)</script>") {
		t.Error("a finding value was injected into the report unescaped")
	}
	if strings.Contains(body, "<img src=x onerror") {
		t.Error("an identity name was injected into the report unescaped")
	}
	if strings.Contains(body, "http://") && strings.Contains(body, "<link rel=\"stylesheet\"") {
		t.Error("the report references an external stylesheet")
	}
	if !strings.Contains(body, "Metadata exposure") {
		t.Error("report body missing")
	}
}

func TestWebhookPostsSummary(t *testing.T) {
	var got []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		buf, _ := io.ReadAll(r.Body)
		got = buf
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	cfg := &Config{Webhook: srv.URL, Quiet: true}
	notifyWebhook(cfg, srv.Client(), "corp.com", sampleFindings(), nil)

	if !strings.Contains(string(got), "corp.com") {
		t.Errorf("webhook payload = %q, want it to name the domain", got)
	}
	if !strings.Contains(string(got), `"text"`) {
		t.Error("payload has no text field for chat receivers")
	}
}

func TestWebhookSilentWithNoFindings(t *testing.T) {
	called := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
	}))
	defer srv.Close()

	notifyWebhook(&Config{Webhook: srv.URL, Quiet: true}, srv.Client(), "corp.com", nil, nil)
	if called {
		t.Error("webhook fired with nothing to report")
	}
}

func TestWebhookUsesTheConfiguredClient(t *testing.T) {
	// --proxy, --insecure and --rate-limit are documented as global. An
	// operator running the scan through a tunnel for attribution reasons must
	// not have the one request carrying staff names leave by another route.
	var used int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	marker := &markerTransport{base: srv.Client().Transport, hit: &used}
	client := &http.Client{Transport: marker}

	notifyWebhook(&Config{Webhook: srv.URL, Quiet: true}, client, "corp.com", sampleFindings(), nil)

	if atomic.LoadInt32(&used) == 0 {
		t.Error("the webhook POST bypassed the client it was given")
	}
}

type markerTransport struct {
	base http.RoundTripper
	hit  *int32
}

func (m *markerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	atomic.AddInt32(m.hit, 1)
	base := m.base
	if base == nil {
		base = http.DefaultTransport
	}
	return base.RoundTrip(r)
}

func TestInScopeRejectsHostConfusion(t *testing.T) {
	// Each of these ends in the target domain as a plain string, but Go's URL
	// parser resolves the request to a different host. A suffix test alone
	// sends the crawl off-scope.
	bypasses := []string{
		"evil.example?x=.target.com",  // query cut before authority
		"evil.example#.target.com",    // fragment cut before authority
		"target.com:9@evil.example",   // reads as userinfo + evil host
		"target.com@evil.example",     // userinfo
		"169.254.169.254#.target.com", // cloud metadata endpoint
		"evil.example/.target.com",    // path
		"evil.example\\.target.com",   // backslash
		"",
		"..target.com",
		"-bad.target.com",
	}
	for _, h := range bypasses {
		if sources.InScope(h, "target.com") {
			t.Errorf("InScope(%q, \"target.com\") = true; the crawl would leave scope", h)
		}
	}

	legitimate := []string{
		"target.com", "www.target.com", "a.b.target.com",
		"TARGET.COM", "www.target.com.", "www.target.com:8443",
	}
	for _, h := range legitimate {
		if !sources.InScope(h, "target.com") {
			t.Errorf("InScope(%q, \"target.com\") = false; a real subdomain was rejected", h)
		}
	}
}

func TestRecordHostRejectsNonHostnames(t *testing.T) {
	t.Cleanup(func() { sources.DiscoveredHosts() })
	sources.DiscoveredHosts() // drain

	for _, h := range []string{
		"evil.example?x=.target.com",
		"target.com:9@evil.example",
		"has space.target.com",
		"under_score.target.com",
		"",
	} {
		sources.RecordHost(h)
	}
	if got := sources.DiscoveredHosts(); len(got) != 0 {
		t.Errorf("RecordHost accepted non-hostnames: %v", got)
	}

	sources.RecordHost("good.target.com")
	sources.RecordHost("*.wild.target.com")
	got := sources.DiscoveredHosts()
	if len(got) != 2 {
		t.Errorf("RecordHost = %v, want the two real hostnames", got)
	}
}

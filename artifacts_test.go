package main

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func sampleFindings() []Finding {
	return []Finding{
		{Category: CategoryUser, Severity: SeverityInteresting, File: "a.com/x.docx",
			Details: map[string]string{"Value": "Ana Ruiz"}},
		{Category: CategoryEmail, Severity: SeverityInteresting, File: "a.com/x.docx",
			Details: map[string]string{"Value": "ana.ruiz@corp.com"}},
		{Category: CategoryGPS, Severity: SeverityNotable, File: "a.com/p.jpg",
			Details: map[string]string{"Latitude": "40.416800", "Longitude": "-3.703800"}},
		{Category: CategoryPath, Severity: SeverityNotable, File: "a.com/y.xlsx",
			Details: map[string]string{"Value": `\\FS01\Finance\budget.xlsx`}},
	}
}

func TestWriteArtifacts(t *testing.T) {
	dir := t.TempDir()
	cfg := &Config{OutputDir: dir, Quiet: true}
	findings := sampleFindings()
	intel := buildIntel("corp.com", nil, findings)

	if err := writeArtifacts(cfg, "corp.com", findings, intel, []string{"https://a.com/x.docx"}); err != nil {
		t.Fatalf("writeArtifacts: %v", err)
	}

	base := filepath.Join(dir, "corp.com")
	want := map[string]string{
		"emails.txt": "ana.ruiz@corp.com",
		"paths.txt":  `\\FS01\Finance\budget.xlsx`,
		"users.txt":  "Ana Ruiz",
		"urls.txt":   "https://a.com/x.docx",
		"gps.kml":    "-3.703800,40.416800",
		"report.md":  "# Metadata exposure — corp.com",
	}
	for name, needle := range want {
		data, err := os.ReadFile(filepath.Join(base, name))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if !strings.Contains(string(data), needle) {
			t.Errorf("%s does not contain %q; got:\n%s", name, needle, data)
		}
	}
}

func TestSanitizeFilenameRejectsTraversal(t *testing.T) {
	// The label can come from a URL, so it must never escape the output dir.
	for _, in := range []string{"../../etc", "a/b", "..", ""} {
		got := sanitizeFilename(in)
		if strings.ContainsAny(got, `/\`) || got == ".." {
			t.Errorf("sanitizeFilename(%q) = %q, which can escape the output directory", in, got)
		}
	}
}

func TestApplyDiffReportsOnlyNewFindings(t *testing.T) {
	dir := t.TempDir()
	prev := JSONOutput{Findings: []Finding{
		{Category: CategoryUser, Details: map[string]string{"Value": "Ana Ruiz"}},
		{Category: CategoryGPS, Details: map[string]string{"Latitude": "40.416800", "Longitude": "-3.703800"}},
	}}
	data, _ := json.Marshal(prev)
	path := filepath.Join(dir, "prev.json")
	if err := os.WriteFile(path, data, 0644); err != nil {
		t.Fatal(err)
	}

	cfg := &Config{DiffFile: path, Quiet: true}
	got := applyDiff(cfg, sampleFindings())

	if len(got) != 2 {
		t.Fatalf("applyDiff kept %d findings, want 2 (the email and the path): %+v", len(got), got)
	}
	for _, f := range got {
		if f.Category == CategoryUser || f.Category == CategoryGPS {
			t.Errorf("previously-seen finding survived the diff: %+v", f)
		}
	}
}

func TestApplyDiffWithNoFileIsIdentity(t *testing.T) {
	cfg := &Config{Quiet: true}
	in := sampleFindings()
	if got := applyDiff(cfg, in); len(got) != len(in) {
		t.Errorf("applyDiff without --diff changed the finding count")
	}
}

func TestJSONOutputKeepsExistingKeys(t *testing.T) {
	// Integrations parse this document; the pre-existing keys must survive
	// verbatim and the additions must be omitted when empty.
	out := JSONOutput{
		Version: Version, Timestamp: "t", Domain: "d",
		URLsDiscovered: 1, FilesAnalyzed: 1,
		Findings: []Finding{}, Metadata: []MetadataResult{}, Sources: map[string]int{"wayback": 1},
	}
	data, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	var generic map[string]json.RawMessage
	if err := json.Unmarshal(data, &generic); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"version", "timestamp", "domain", "urls_discovered", "files_analyzed", "findings", "metadata", "sources"} {
		if _, ok := generic[k]; !ok {
			t.Errorf("key %q missing from JSON output", k)
		}
	}
	if _, ok := generic["intel"]; ok {
		t.Error("intel present when nil; it must be omitempty so existing consumers see no change")
	}

	// And a MetadataResult without the archive flag must not carry it.
	mdata, _ := json.Marshal(MetadataResult{URL: "u", Fields: map[string]string{"A": "b"}})
	if strings.Contains(string(mdata), "archived") {
		t.Error("archived present when false; it must be omitempty")
	}
}

func TestUntrustedValuesAreNeutralisedInArtifacts(t *testing.T) {
	// Every value below arrived in a document downloaded from an untrusted
	// host, so the artifact files must not let one change the shape of the
	// output — a spreadsheet formula, a forged table cell, or a smuggled tag.
	dir := t.TempDir()
	cfg := &Config{OutputDir: dir, Quiet: true}

	findings := []Finding{{
		Category: CategoryUser, Severity: SeverityInteresting,
		Details: map[string]string{"Value": `Ann | 9999 <img src=x onerror=alert(1)>`, "Field": "Author"},
	}}
	intel := &Intel{
		Identities: []Identity{{Name: `Ann | 9999 <img src=x onerror=alert(1)>`, Files: 1}},
		Software: []SoftwareEntry{
			{Product: `=cmd|'/C calc'!A0`, Version: "1.0", Count: 3},
			{Product: `a",=HYPERLINK("http://evil","x"),"b`, Version: "2.0", Count: 1},
			{Product: `@SUM(1+1)*cmd|'/C calc'!A0`, Version: "3.0", Count: 1},
		},
	}

	if err := writeArtifacts(cfg, "corp.com", findings, intel, []string{"https://a.com/x.pdf"}); err != nil {
		t.Fatal(err)
	}

	csvBytes, err := os.ReadFile(filepath.Join(dir, "corp.com", "software.csv"))
	if err != nil {
		t.Fatal(err)
	}
	// Parse it back as real CSV: field boundaries must survive the embedded
	// quotes and commas.
	rows, err := csv.NewReader(bytes.NewReader(csvBytes)).ReadAll()
	if err != nil {
		t.Fatalf("software.csv is not valid CSV: %v\n%s", err, csvBytes)
	}
	if len(rows) != 4 {
		t.Fatalf("got %d rows, want header + 3 entries: %v", len(rows), rows)
	}
	for _, row := range rows[1:] {
		if len(row) != 4 {
			t.Errorf("row has %d fields, want 4 — a value broke the field boundary: %v", len(row), row)
		}
		for _, cell := range row {
			if cell == "" {
				continue
			}
			switch cell[0] {
			case '=', '+', '-', '@':
				t.Errorf("cell %q starts with a formula character; a spreadsheet would evaluate it", cell)
			}
		}
	}

	md, err := os.ReadFile(filepath.Join(dir, "corp.com", "report.md"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(md, []byte("<img src=x onerror")) {
		t.Error("report.md carries a raw HTML tag from scanned metadata")
	}
	if bytes.Contains(md, []byte("Ann | 9999")) {
		t.Error("report.md lets a value forge a table cell with an unescaped pipe")
	}
}

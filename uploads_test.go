package main

import "testing"

func TestUploadFolder(t *testing.T) {
	cases := []struct {
		url, folder string
		sure        bool
	}{
		{"http://staging.example.com:80/uploads/WebCVApplication/2f1c.pdf", "staging.example.com/uploads/WebCVApplication/", true},
		{"https://example.com/wp-content/uploads/gravity_forms/3-9f2e/2024/05/a.pdf", "example.com/wp-content/uploads/gravity_forms/", true},
		{"https://example.com/sites/default/files/webform/contact/12/id.pdf", "example.com/sites/default/files/webform/", true},
		{"https://example.com/files/applicant-documents/a.docx", "example.com/files/applicant-documents/", true},
		{"https://example.edu/staff/cv/ruiz.pdf", "example.edu/staff/cv/", false},
		{"https://example.com/job-applications/form.pdf", "example.com/job-applications/", false},
		// The name of the file is not a folder, and other names only look alike.
		{"https://example.com/uploads/gravity_forms", "", false},
		{"https://example.com/uploads/resume-applications.pdf", "", false},
		{"https://example.com/web-applications/guide.pdf", "", false},
		{"https://example.com/candidates/brochure.pdf", "", false},
		{"https://example.com/resumen/informe.pdf", "", false},
		{"https://example.com/webforms/manual.pdf", "", false},
		{"https://example.com/", "", false},
		{"report.pdf", "", false},
	}
	for _, tc := range cases {
		folder, sure := uploadFolder(tc.url)
		if folder != tc.folder || sure != tc.sure {
			t.Errorf("uploadFolder(%q) = %q, %v, want %q, %v", tc.url, folder, sure, tc.folder, tc.sure)
		}
	}
}

func TestUploadsAreReportedWithoutTheirContent(t *testing.T) {
	results := []MetadataResult{
		{URL: "https://example.com/uploads/WebCVApplication/1.pdf", Fields: map[string]string{"Author": "Laura Sample"}},
		{URL: "https://example.com/uploads/WebCVApplication/2.pdf", Fields: map[string]string{"Author": "Peter Nobody"}},
		{URL: "https://example.com/docs/report.pdf", Fields: map[string]string{"Author": "Ana Ruiz"}},
	}
	withholdUploads(results)
	users, uploads := 0, 0
	for _, f := range analyzeFindings(results) {
		switch f.Category {
		case CategoryUser:
			users++
			if f.Details["Value"] != "Ana Ruiz" {
				t.Errorf("%q applied for a job, it is not staff", f.Details["Value"])
			}
		case CategoryUpload:
			uploads++
			if f.Severity != SeverityNotable {
				t.Errorf("severity = %q, want notable", f.Severity)
			}
		}
	}
	if users != 1 || uploads != 2 {
		t.Errorf("got %d users and %d uploads, want 1 and 2", users, uploads)
	}
}

func TestReplacedDatesAreNotRecoveredContent(t *testing.T) {
	r := MetadataResult{Fields: map[string]string{
		"IncrementalUpdates":    "3",
		"PriorRevisionMetadata": "rev-2 ModDate=D:20230726131508+02'00' | rev-1 CreationDate=D:20230726115924 | rev-1 Producer=Quartz | PDF",
	}}
	got := detectSupersededContent(r, "f")
	if len(got) != 1 || got[0].Severity != SeverityInfo {
		t.Errorf("only dates and programs changed, got %+v", got)
	}
	r.Fields["PriorRevisionMetadata"] += " | rev-1 Title=Draft for the board"
	if got = detectSupersededContent(r, "f"); len(got) != 1 || got[0].Severity != SeverityNotable {
		t.Errorf("a replaced title is worth reading, got %+v", got)
	}
}

func TestWebAddressIsNotAnInternalPath(t *testing.T) {
	for text, want := range map[string]int{
		"https://news.example.com/news/home/20161201006074/en/Launch": 0,
		"https://example.com/home/offers":                             0,
		"saved in /home/aruiz/report.odt":                             1,
		"file:///Users/aruiz/report.pages":                            1,
	} {
		r := MetadataResult{Fields: map[string]string{"DocumentText": text}}
		if got := detectPaths(r, "f"); len(got) != want {
			t.Errorf("detectPaths(%q) = %+v, want %d", text, got, want)
		}
	}
}

func TestUploadsStayOutOfTheCache(t *testing.T) {
	c, _ := newCache(t.TempDir(), 0)
	sent := "https://example.com/uploads/WebCVApplication/1.pdf"
	own := "https://example.com/docs/report.pdf"
	for _, u := range []string{sent, own} {
		c.Put(MetadataResult{URL: u, Fields: map[string]string{"Author": "Laura Sample"}})
	}
	if _, ok := c.Get(sent); ok {
		t.Error("the content of a file that a visitor sent was kept on disk")
	}
	if _, ok := c.Get(own); !ok {
		t.Error("a document of the site was not cached")
	}
}

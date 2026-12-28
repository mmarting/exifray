package main

import (
	"net/url"
	"regexp"
	"strings"
)

// Files that visitors send through a form of the site (a CV, an invoice, an
// identity document) are not meant to be read by others. The folder where they
// are stored gives them away: form plugins always use the same names, and so
// do the applicant forms that companies write for themselves.

// sentFolder matches folders that hold only what visitors send.
var sentFolder = regexp.MustCompile(`^(?:gravity_forms|wpforms|wpcf7[_-]uploads|cfdb7[_-]uploads|ninja[_-]forms|formidable|forminator|fluentform|job-manager-uploads|webform)$|(?:cv|resume)[_-]?(?:applications?|uploads?)|(?:applicants?|candidates?)[_-]?(?:cvs?|resumes?|files|documents|uploads?)$`)

// maybeSentFolder matches folders that can also hold files published on
// purpose, such as the CVs of the staff of a university.
var maybeSentFolder = regexp.MustCompile(`^(?:cvs?|resumes?|curriculums?|curriculos?|bewerbungen|job[_-]?applications?)$`)

// uploadFolder returns the folder of files sent by visitors that rawURL is in,
// and whether its name leaves no doubt.
func uploadFolder(rawURL string) (folder string, sure bool) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		return "", false
	}
	parts := strings.Split(strings.Trim(u.Path, "/"), "/")
	for i, p := range parts[:len(parts)-1] {
		name := strings.ToLower(p)
		sure = sentFolder.MatchString(name)
		if sure || maybeSentFolder.MatchString(name) {
			return u.Hostname() + "/" + strings.Join(parts[:i+1], "/") + "/", sure
		}
	}
	return "", false
}

func detectUploads(r MetadataResult, filePath string) []Finding {
	folder, sure := uploadFolder(r.URL)
	if folder == "" {
		return nil
	}
	f := Finding{
		Category: CategoryUpload, Severity: SeverityInteresting, Confidence: "low",
		File:    filePath,
		Details: map[string]string{"Value": folder, "Field": "URL"},
	}
	if sure {
		f.Severity, f.Confidence = SeverityNotable, "high"
	}
	return []Finding{f}
}

// withholdUploads drops what was read from files that visitors sent. They are
// about people who have nothing to do with the target, and the address of the
// file is all that is needed to report it.
func withholdUploads(results []MetadataResult) {
	if showHidden {
		return
	}
	for i := range results {
		if _, sure := uploadFolder(results[i].URL); sure {
			results[i].Fields, results[i].Hidden = nil, nil
		}
	}
}

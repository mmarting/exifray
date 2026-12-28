package sources

import (
	"net/url"
	"path"
	"regexp"
	"strings"
	"sync"
)

// Many content managers serve their documents from an address with no file
// extension, such as /-/media/1a2b3c4d.ashx or download.aspx?DocumentID=17.
// The link gives them away: its address, its download attribute, or a text
// like "Annual report (PDF, 2.3 MB)".

var (
	downloadPath = regexp.MustCompile(`(?i)/-/media/|\.ashx$|/getmedia/|/getattachment|/bitstream/|/(?:download|get|serve)_?(?:file|document|attachment|media)|/(?:file|document|attachment)_?download|/downloads?(?:\.\w{2,4})?$|/documents/\d+/\d+/|/download/(?:attachments?/|files?/)?[\w-]*\d`)
	downloadArg  = regexp.MustCompile(`(?i)(?:^|&)(?:document_?id|doc_?id|file_?id|attachment_?id|wpdmdl|wpfd_file_id|file_?name)=[^&]`)
	downloadText = regexp.MustCompile(`(?i)[(\[]\s*(?:pdf|docx?|xlsx?|pptx?|od[tsp])\b|\b(?:pdf|docx?|xlsx?|pptx?|od[tsp])\b\s*[)\],|·:-]?\s*\(?\d+(?:[.,]\d+)?\s?[km]i?b\b|^\s*(?:download\s+)?(?:the\s+)?(?:pdf|docx?|xlsx?|pptx?)\s*$|\bdownload\b.*\b(?:pdf|docx?|xlsx?|pptx?)\s*$`)
)

var (
	otherFile = regexp.MustCompile(`^\.[a-z][a-z0-9]{1,4}$`)
	// servesFiles are the programs that hand out a file, whatever its type.
	servesFiles = map[string]bool{".ashx": true, ".aspx": true, ".asp": true, ".axd": true, ".php": true, ".jsp": true, ".do": true,
		".cfm": true, ".cgi": true, ".pl": true, ".dll": true, ".action": true, ".html": true, ".htm": true}
)

// looksLikeDownload reports whether a link leads to a file although its
// address does not end in the name of one.
func looksLikeDownload(link, text, mime string, attr bool) bool {
	u, err := url.Parse(link)
	if err != nil || strings.Trim(u.Path, "/") == "" {
		return false
	}
	// "data.zip" already says that it is something else.
	if ext := strings.ToLower(path.Ext(u.Path)); otherFile.MatchString(ext) && !servesFiles[ext] {
		return false
	}
	return attr || strings.HasPrefix(mime, "application/") ||
		downloadPath.MatchString(u.Path) || downloadArg.MatchString(u.RawQuery) || downloadText.MatchString(text)
}

var downloads sync.Map

// MarkDownload records that a page linked to this URL as a file.
func MarkDownload(rawURL string) { downloads.Store(rawURL, true) }

// IsDownload reports whether a page linked to this URL as a file.
func IsDownload(rawURL string) bool {
	_, ok := downloads.Load(rawURL)
	return ok
}

package sources

import (
	"net/url"
	"path"
	"regexp"
	"strings"
)

// Many sites draw their menus with JavaScript and have the links as data in
// the page, in an attribute such as data-props or in a script with JSON. No
// browser is needed to read them.

// embeddedPath matches a quoted address. The closing quote can be escaped,
// when there is JSON inside a string.
var embeddedPath = regexp.MustCompile(`["'\x60]((?:https?://|/)[\w\-./%?=&,;~+:@#!()]{2,400})(?:\\?["'\x60])`)

var unescapeJSON = strings.NewReplacer(`\/`, `/`, `\u002F`, `/`, `\u002f`, `/`, `\u0026`, `&`, `\u003d`, `=`, `\u003D`, `=`, `\"`, `"`)

// maxEmbedded bounds how many addresses are taken from the data of one page.
const maxEmbedded = 5000

// embeddedLinks returns the addresses in a piece of data.
func embeddedLinks(data string) []string {
	if !strings.Contains(data, "/") {
		return nil
	}
	data = strings.TrimSpace(unescapeJSON.Replace(data))
	if strings.HasPrefix(data, "/") || strings.HasPrefix(data, "http") {
		data = `"` + data + `"` // the whole attribute is the address
	}
	var out []string
	for _, m := range embeddedPath.FindAllStringSubmatch(data, maxEmbedded) {
		out = append(out, m[1])
	}
	return out
}

// staticFiles are what a page is made of. They link to nothing.
var staticFiles = map[string]bool{
	".css": true, ".map": true, ".json": true, ".xml": true, ".rss": true, ".txt": true, ".ico": true,
	".png": true, ".jpg": true, ".jpeg": true, ".gif": true, ".svg": true, ".webp": true, ".avif": true, ".bmp": true,
	".woff": true, ".woff2": true, ".ttf": true, ".otf": true, ".eot": true,
	".mp3": true, ".mp4": true, ".webm": true, ".mov": true, ".avi": true, ".m3u8": true,
	".zip": true, ".gz": true, ".7z": true, ".rar": true, ".exe": true, ".msi": true, ".dmg": true, ".iso": true, ".bin": true,
}

// IsStatic reports whether a URL is a picture, a style or another file that a
// page is made of, and not a page.
func IsStatic(rawURL string) bool {
	u, err := url.Parse(rawURL)
	return err == nil && staticFiles[strings.ToLower(path.Ext(u.Path))]
}

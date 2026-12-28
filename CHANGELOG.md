# Changelog

## v2.0.0

### New

- It finds the content that is in a document but not visible when you open it: hidden sheets, rows and columns, the data behind pivot tables, values from linked workbooks, the workbook behind a chart, hidden slides, deleted text in tracked changes, hidden text, comments, cropped pictures, and text under black boxes in PDFs. Only what the reader cannot see anywhere else is reported.
- The hidden values are masked in every output. `--show-hidden` shows them and `--no-hidden` skips these checks.
- It points out the folders where a site keeps the files that visitors send through its forms, such as CVs. What those files say is left out of the results unless `--show-hidden` is given.
- `--docs` looks only for documents.
- Documents linked without a file extension are found too, such as `/-/media/1f2e3d.ashx` or `download.aspx?DocumentID=17`.
- Links that a page has as data, for menus drawn with JavaScript, are read too.
- The subdomains that the site links to are crawled before the ones that only appear in certificates.
- `-H` adds headers to the requests to the target, and `--exclude` leaves out hosts and paths.
- When a site refuses automated requests, exifray stops asking and says so.
- `--output-dir` also writes `hidden.txt`, and the reports have a section for it.
- `.docm`, `.xlsm` and `.pptm` files are read too.

### Fixed

- The crawler spent part of its pages on pictures and styles.
- The subdomains found by the sources were never visited, so `--expand-hosts` did nothing.
- A file of the target could redirect to a server of another company and exifray followed it. It now stops there, unless `--follow-external` is given.
- `--archive-only` connected to the site for the files that are not in the Wayback Machine. It now never connects to the target, and it works with lists of URLs too.
- A proxy without `http://` or `socks5://` was silently replaced by a direct connection.

### Changed

- It needs Go 1.26 or later, and all the dependencies are up to date.
- Documents are downloaded whole, because hidden content can be anywhere in them. `--no-hidden` goes back to reading only a part.
- The Google source is gone: Google closes that API on 1 January 2027.
- A PDF saved again with nothing new but the date is no longer a notable finding, nor is a web address with `/home/` in it an internal path.
- Paper sizes are no longer listed as printers, nor the libraries that write a file as people.
- Tests run on every pull request.

## v1.2.0

### New

- Files that are gone from the site are read from the Wayback Machine.
- Only the part of the file that has the metadata is downloaded.
- It crawls the site, reads its JavaScript and visits common document folders.
- It reads comment and tracked change authors, linked workbooks, templates and printer settings in Office files, and signers, links and earlier versions in PDFs.
- New formats: MP4, MOV, M4A, HEIC, Windows programs, RTF and email.
- A list of people, the email format, the software in use, working hours and places, all from the metadata.
- `--output-dir`, `--html`, `--stream`, `--diff`, `--webhook`, `--combined`, `--cache-dir`, `--dir`, `--archive-only`, `--limit`, `--min-severity` and `--exit-code`.
- New sources: DuckDuckGo, Brave Search, GitHub, OTX passive DNS, CertSpotter, Chaos, old versions of robots.txt and public buckets.

### Fixed

- Many PDFs gave no metadata, or the title of a bookmark instead of the title of the document.
- Large domains gave no results from the Wayback Machine.
- The crawler followed links to other sites.
- Old Office files (`.doc`, `.xls`, `.ppt`) are read properly.
- It waited forever for input when it ran from cron or a script.

## v1.1.0

- Requests that fail for a passing reason are tried again. `--max-retries` and `--retry-delay`. By [@six2dez](https://github.com/six2dez).
- `-u` takes a list of URLs and skips the search. By [@six2dez](https://github.com/six2dez).
- Large answers from the sources are no longer cut by the timeout.

## v1.0.0

- First version: twelve sources, metadata of images, PDF and Office files, JSON output, proxy and rate limit.

# exifray

[![Go Version](https://img.shields.io/github/go-mod/go-version/mmarting/exifray)](https://go.dev/)
[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](LICENSE.md)

exifray finds the documents that a domain has published and shows what they give away: who wrote them, with what, from which internal path, and the content that is in the file but not on the page.

```
  www.example.com/reports/summary.xlsx
    reader sees  1 sheet: Summary
    file has     hidden sheet "Staff" with 212 rows, 848 values shown nowhere else
    columns      Surname, Email, Salary, IBAN
    data         pay, bank details, people, emails
    sample       l••••@e••••••.c•• | p••••@e••••••.c•• | a••@e••••••.c••
```

Documents are read in memory and nothing is saved to disk. The hidden values are masked unless you ask for them.

Changes between versions are in the [changelog](CHANGELOG.md).

## Install

With Go 1.26 or later:

```sh
go install github.com/mmarting/exifray@latest
```

## Usage

Scan a domain. No API keys needed:

```sh
exifray -d example.com
```

Only documents, no images or video:

```sh
exifray -d example.com --docs
```

Stay inside the rules of a bug bounty program. The first command shows the files without downloading them:

```sh
exifray -d example.com --docs --urls-only
exifray -d example.com --docs --rate-limit 2 -H "X-Bug-Bounty: user" --exclude "status.example.com,*.dev.example.com"
```

Check your own documents before you publish them. Nothing goes to the network:

```sh
exifray --dir ./to-publish
```

Use it with other tools:

```sh
gau example.com | grep -E '\.(pdf|docx|xlsx)$' | exifray -u -
subfinder -d example.com -silent | exifray
exifray -d example.com --json | jq '.metadata[] | select(.hidden)'
```

Show only what is new since the last run:

```sh
exifray -d example.com --json -o last.json
exifray -d example.com --diff last.json --exit-code
```

All the options are in `exifray -h`.

## Hidden content

exifray compares what a document shows with what the file has, and reports only what the reader cannot see anywhere else.

| Document | What it finds |
|---|---|
| Excel and OpenDocument spreadsheets | Hidden and very hidden sheets, rows and columns |
| Excel | The source data that a pivot table keeps, even if its sheet was deleted, and values copied from linked workbooks |
| Word and OpenDocument text | Deleted text that is still in the tracked changes, and text formatted as hidden |
| PowerPoint | Hidden slides |
| Word and PowerPoint | The whole workbook behind a chart, comments, and the cropped part of a picture |
| PDF | Text under a black box, and redactions that were marked and never applied |

It reads `.xlsx`, `.xls`, `.ods`, `.docx`, `.odt`, `.pptx`, `.pdf` and the macro versions. In `.doc` and `.ppt` it only reads the metadata.

A hidden sheet is not a problem by itself. Findings go up in severity when the content looks like credentials, pay, bank details, identity numbers, people or a list of emails. To see the values, use `--show-hidden`. To skip these checks, use `--no-hidden`: documents are then not downloaded whole.

## Metadata

| Category | What it is |
|---|---|
| Users, Emails | Authors, last editors, comment and tracked change authors, signers |
| Paths, Hostnames, URLs | Internal paths and servers, private IPs, attached templates |
| Software, Printers, Serials | Programs and versions, printers, cameras |
| GPS | Coordinates of photos and videos |
| Secrets, Classification | Strings that look like credentials, labels such as "Internal Use Only" |
| Revisions | Metadata that a later save replaced |
| Files sent by visitors | Folders where a form of the site keeps what people send, such as CVs. The files are listed, not what they say |

It also reads images (EXIF, IPTC, XMP), audio and video, Windows programs, RTF and email files.

With all of it, exifray builds a list of people, the email format of the company, the software in use and the working hours. `--output-dir` writes it to files, with a report.

## Where the files come from

Free: Wayback Machine, Common Crawl, AlienVault OTX, URLScan, the site itself, sitemaps, old versions of robots.txt, DuckDuckGo, HackerTarget, CertSpotter, crt.sh and RapidDNS.

With a key in `~/.exifray.conf`: VirusTotal, Brave Search, GitHub and Chaos. URLScan and OTX also take a key, for higher limits.

`-s buckets` looks for public storage buckets with the name of the target. It is off by default because the buckets it asks for can belong to someone else.

A file that is no longer on the site is read from the Wayback Machine.

## Contributors

- [six2dez](https://github.com/six2dez): retries and direct URL input ([#1](https://github.com/mmarting/exifray/pull/1))

## Author

Martín Martín

- Website: https://mmartin.me/
- LinkedIn: https://www.linkedin.com/in/martinmarting/

## License

[GPL v3](LICENSE.md)

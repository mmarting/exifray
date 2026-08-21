# Exifray

[![Go Version](https://img.shields.io/github/go-mod/go-version/mmarting/exifray)](https://go.dev/)
[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](https://www.gnu.org/licenses/gpl-3.0)

Exifray is a Go tool that discovers publicly accessible files on a target domain, extracts their metadata on-the-fly (without saving files to disk), and surfaces interesting findings — usernames, emails, GPS coordinates, internal paths, software versions, printer names, serial numbers, and more.

**Current version: 1.2.0**

## Table of Contents

- [How It Works](#how-it-works)
- [Discovery Sources](#discovery-sources)
- [What It Detects](#what-it-detects)
- [Supported File Types](#supported-file-types)
- [Installation](#installation)
- [Usage](#usage)
- [Options](#options)
- [Examples](#examples)
- [Configuration](#configuration)
- [Correlation Output](#correlation-output)
- [Author](#author)
- [Changelog](#changelog)
- [Contributors](#contributors)
- [License](#license)

## How It Works

1. **Discovery** — Queries multiple sources (passive archives, search engines, web scraping) to find file URLs associated with the target domain. Alternatively, accepts a file with URLs directly via `-u` to skip discovery entirely.
2. **Expansion** — Subdomains found by certificate transparency and passive DNS are crawled for documents, so a CT log becomes a document list rather than a list of names.
3. **Deduplication** — Merges results from all sources, normalises and removes duplicates, and filters by file extension.
4. **Metadata Extraction** — Fetches each file and extracts metadata in memory (EXIF, PDF, OOXML/ODF, XMP, ISO base media, PE, OLE2, HTTP headers), then discards it. Nothing is saved to disk. Where the format allows, only the byte ranges that carry metadata are transferred. Files the live host no longer serves are refetched from the Wayback Machine. Transient errors are retried with linear backoff.
5. **Analysis** — Scans extracted metadata for interesting findings: usernames, email addresses, GPS coordinates, internal paths, software versions, printer models, serial numbers, internal URLs, credential-shaped strings and handling markings.
6. **Correlation** — Clusters name spellings into identities, infers the organisation's email format and projects it over discovered names, builds a software inventory with end-of-life notes, profiles authoring hours and time zones, and clusters GPS coordinates into sites.
7. **Output** — Presents deduplicated findings grouped by category, with optional JSON, NDJSON streaming, per-category artifact files and a Markdown report.

## Discovery Sources

| Source | Type | Description |
|---|---|---|
| Wayback Machine | Free | CDX API — historical URLs from web.archive.org |
| Common Crawl | Free | CC Index API — URLs from Common Crawl datasets |
| AlienVault OTX | Free | URL list for domain (optional API key raises rate limits) |
| URLScan.io | Free | Search API (optional API key raises rate limits) |
| Web Scraping | Free | Crawls the site in scope, reads JavaScript bundles, probes common document directories |
| Sitemap | Free | Parses sitemap.xml and linked sitemaps |
| HackerTarget | Free | Host search API |
| CertSpotter | Free | Certificate Transparency logs (keyless tier: a few queries/hour) |
| crt.sh | Free | Certificate Transparency logs — frequently returns 502; CertSpotter covers the same ground |
| RapidDNS | Free | Subdomain discovery via rapiddns.io |
| VirusTotal | API | URL discovery via domain endpoint (requires API key) |
| DuckDuckGo | Free | File-type dorking, no key required |
| OTX Passive DNS | Free | Hostnames from passive DNS, feeding subdomain expansion |
| Public Buckets | Opt-in | Anonymous listing of S3, GCS and Azure containers named after the target (`-s buckets`) |
| robots.txt History | Free | Every archived version; `Disallow` paths the target wanted hidden |
| Google Search | API | File-type dorking via Custom Search API (requires API key + CSE ID) |
| Brave Search | API | File-type dorking against an independent index |
| GitHub Code Search | API | Document URLs referenced in public repositories |
| Chaos | API | ProjectDiscovery subdomain dataset |

## What It Detects

| Category | Description |
|---|---|
| GPS | Latitude/longitude from EXIF data, with Google Maps link |
| Users | Author names, usernames, last modified by, company names |
| Emails | Email addresses found in any metadata field |
| Software | Applications, camera models, PDF producers, office versions |
| Printers | Printer models and print drivers (LaserJet, Ricoh, etc.) |
| Serials | Camera serial numbers, lens serial numbers |
| Paths | Internal file paths (Windows, Linux, UNC) |
| URLs | Internal domain URLs (.local, .corp, SharePoint, Jira, etc.) |
| Hostnames | Private IPs and internal hostnames |
| Secrets | Credential-shaped strings in comments, keywords and custom properties |
| Classification | Handling markings such as "Internal Use Only" or TLP labels |
| Revisions | Content a later save superseded, and thumbnails that disagree with their image |

## Supported File Types

| Type | Extraction Method |
|---|---|
| JPEG, TIFF | EXIF tags (camera, GPS, software, author, serial numbers) |
| PNG | Text chunks (tEXt, iTXt, zTXt) |
| PDF | Info dictionary (Author, Creator, Producer, dates) |
| DOCX, XLSX, PPTX | OOXML — `docProps/core.xml` and `docProps/app.xml` |
| ODT, ODS, ODP | ODF — `meta.xml` |
| SVG | XML metadata, Dublin Core elements |
| MP3 | ID3 tags (artist, album, comment) |
| DOC, XLS, PPT | OLE2 compound documents — property sets, last-saved-by, template, saved paths |
| GIF, WebP, BMP | Container metadata |
| MP4, MOV, M4A, HEIC | ISO base media atoms — GPS (`©xyz`), make, model, encoder |
| EXE, DLL, MSI | PE VersionInfo and the PDB build path |
| RTF | `\info` group |
| EML | Message headers, including the relay chain |

Also read from images: IPTC IIM (by-line, credit, copyright, location), the
manufacturer MakerNote block (Canon's registered owner and body serial, which
survive most scrubbers), and PNG `eXIf` chunks. An agency credit marks the file
as stock so its photographer is kept out of the people list.

XMP metadata is also extracted from any file type that embeds it. When a container's own metadata disagrees with its XMP packet, both are kept — a PDF's `/Creator` is usually the producing application while XMP `dc:creator` is usually the person.

Beyond core properties, OOXML packages are read for comment authors, tracked-change authors, external workbook links (UNC paths to internal file servers), relationship targets, the attached template, custom properties and embedded printer settings. PDFs are additionally read for signature signer identity, annotation link targets, embedded file names and retained prior revisions.

## Installation

```sh
go install github.com/mmarting/exifray@latest
```

## Usage

```sh
exifray -h
```

## Options

| Flag | Long Flag | Description | Default |
|------|-----------|-------------|---------|
| `-d` | `--domain` | Target domain | **(required unless `-l`, `-u` or stdin)** |
| `-l` | `--list` | File with list of domains | — |
| `-u` | `--urls` | File with list of URLs, or `-` for stdin (skips discovery) | — |
| | `--dir` | Scan files in a local directory instead of the network | — |
| `-s` | `--sources` | Sources to use (comma-separated) | `all` |
| `-e` | `--extensions` | File extensions, replacing the defaults | — |
| | `--ext-add` | File extensions to add to the defaults | — |
| | `--expand-hosts` | Crawl this many discovered subdomains (0 disables) | `25` |
| | `--crawl-depth` | Crawl depth per host | `2` |
| | `--crawl-pages` | Max pages crawled per host | `60` |
| | `--crawl-known` | Visit N pages other sources found, for document links | `150` |
| | `--cc-indexes` | Common Crawl indexes to query | `3` |
| | `--limit` | Max file URLs to analyze (0 = unlimited) | `0` |
| | `--urls-only` | Print discovered file URLs and exit | `false` |
| `-w` | `--workers` | Number of concurrent workers | `20` |
| | `--host-concurrency` | Max simultaneous requests per host | `5` |
| | `--timeout` | HTTP timeout in seconds | `15` |
| | `--max-retries` | Max retries on transient errors | `2` |
| | `--retry-delay` | Retry delay in seconds | `2` |
| | `--max-size` | Max megabytes downloaded per file | `50` |
| | `--range-fetch` | Fetch only the bytes that carry metadata | `true` |
| | `--archive-fallback` | Refetch from the Wayback Machine when a file is gone | `true` |
| | `--no-archive-fallback` | Disable the Wayback Machine fallback | `false` |
| | `--archive-rate-limit` | Max Wayback requests per second (0 = unlimited) | `2` |
| | `--archive-only` | Fetch from the archive without trying the live host | `false` |
| | `--archive-latest` | Use the most recent capture instead of the earliest | `false` |
| | `--cache-dir` | Cache results here so re-runs skip completed work | — |
| | `--cache-ttl` | Expire cached entries after N days (0 = never) | `0` |
| | `--cache-discovery-ttl` | Hours a cached URL list stays usable | `24` |
| | `--rate-limit` | Max HTTP requests per second, 0=unlimited | `0` |
| | `--proxy` | Proxy URL (`http://` or `socks5://`) | — |
| `-k` | `--insecure` | Skip TLS verification (for an intercepting proxy) | `false` |
| `-v` | `--verbose` | Enable verbose output | `false` |
| `-q` | `--quiet` | Silent mode: findings only, one per line | `false` |
| | `--json` | Output results as JSON | `false` |
| | `--stream` | Emit one NDJSON record per result as it completes | `false` |
| `-o` | `--output` | Write results to file (JSON) | — |
| | `--output-dir` | Write per-category artifact files and a report | — |
| | `--show-urls` | Show source file URLs per finding | `false` |
| | `--min-severity` | Minimum severity: `info`, `interesting`, `notable` | `info` |
| | `--diff` | Report only findings absent from a previous JSON run | — |
| | `--no-intel` | Skip the correlation pass | `false` |
| | `--html` | Also write `report.html` into `--output-dir` | `false` |
| | `--webhook` | POST a summary here when findings exist | — |
| | `--combined` | Merge results across all scanned domains | `false` |
| | `--exit-code` | Exit 1 when nothing is found | `false` |
| `-c` | `--config` | Config file path | `$HOME/.exifray.conf` |
| | `--version` | Print version and exit | — |
| `-h` | `--help` | Display help information | — |

## Examples

Scan a domain (free sources only, no API keys needed):

```sh
exifray -d example.com
```

JSON output to file:

```sh
exifray -d example.com --json -o results.json
```

Scan multiple domains from a file:

```sh
exifray -l domains.txt -w 50
```

Use specific sources only:

```sh
exifray -d example.com --sources wayback,scrape,sitemap
```

Custom file extensions:

```sh
exifray -d example.com -e pdf,docx,xlsx
```

Silent mode for automation — outputs findings one per line:

```sh
exifray -q -d example.com
```

Show source file URLs alongside findings:

```sh
exifray -d example.com --show-urls
```

Use a proxy:

```sh
exifray -d example.com --proxy socks5://127.0.0.1:9050
```

Rate-limit requests:

```sh
exifray -d example.com --rate-limit 5
```

Direct URL input (skip discovery, extract metadata only):

```sh
exifray --urls file_urls.txt --show-urls
```

Use URLs from other recon tools:

```sh
gau example.com | grep -E '\.(pdf|docx|xlsx)$' | exifray -u -
```

Increase retries and timeout for slow sources:

```sh
exifray -d example.com --max-retries 3 --timeout 30
```

Write the artifact files an engagement actually consumes:

```sh
exifray -d example.com --output-dir ./loot
# ./loot/example.com/{users,emails,candidate-emails,paths,hosts,urls}.txt
#                   /software.csv  gps.kml  report.md
```

Report only what is new since a previous run — the basis for continuous monitoring:

```sh
exifray -d example.com --json -o today.json
exifray -d example.com --diff today.json --exit-code
```

Only the findings that matter, for a large scan:

```sh
exifray -d example.com --min-severity notable --limit 5000
```

Route through Burp for inspection:

```sh
exifray -d example.com --proxy http://127.0.0.1:8080 -k
```

Use exifray purely as a document-URL discovery tool:

```sh
exifray -d example.com --urls-only > docs.txt
```

Extract metadata from files already on disk, no network:

```sh
exifray --dir ./downloaded-docs --output-dir ./loot --html
```

Cache results so a re-run skips what already succeeded — both the extracted
metadata and the per-source URL lists:

```sh
exifray -d example.com --cache-dir ~/.cache/exifray --output-dir ./loot
# measured on a large site: 172s cold, 33s warm, identical findings
```

Scan an organisation that owns several domains and get one merged people list:

```sh
exifray -l domains.txt --combined --output-dir ./loot
```

Continuous monitoring — only what is new, pushed to Slack:

```sh
exifray -d example.com --diff last.json --webhook "$SLACK_URL" --json -o last.json
```

Disable retries (original behavior):

```sh
exifray -d example.com --max-retries 0
```

### Piping into exifray

Reads domains from stdin when piped, one per line:

```sh
subfinder -d example.com -silent | exifray
```

```sh
cat domains.txt | exifray --json
```

### Piping exifray output

```sh
# Extract only usernames
exifray -q -d target.com | grep "^\[Users\]" | cut -d' ' -f2-

# JSON + jq
exifray -d target.com --json | jq '.findings[] | select(.category == "GPS")'
```

## Configuration

On first run, exifray creates `$HOME/.exifray.conf` with this template:

```ini
# Exifray config file — API keys for optional sources
# Free sources (wayback, commoncrawl, otx, urlscan, scrape, sitemap,
# hackertarget, crtsh, threatminer, rapiddns) work without any keys.

# VirusTotal — URL discovery via domain endpoint (free: 500 lookups/day)
vt_api_key=""

# URLScan.io — search API (optional, raises rate limits)
urlscan_api_key=""

# AlienVault OTX — URL list (optional, raises rate limits)
otx_api_key=""

# Google Custom Search — file-type dorking (requires API key + Custom Search Engine ID)
# Get API key: https://console.cloud.google.com/apis/credentials
# Create CSE: https://programmablesearchengine.google.com/
google_api_key=""
google_cx=""
```

## Correlation output

With the correlation pass enabled (the default), the JSON gains an `intel` object
alongside the existing keys, and the terminal output gains an Intelligence
section:

```jsonc
"intel": {
  "identities":      [ { "name": "John Smith", "aliases": ["jsmith"], "files": 14 } ],
  "email_pattern":   { "pattern": "{first}.{last}@corp.com", "confidence": "high" },
  "candidate_emails": ["peter.jones@corp.com"],
  "software":        [ { "product": "Microsoft Word", "version": "2010", "count": 38,
                         "note": "Office 2010 — end of support Oct 2020" } ],
  "activity":        { "peak_hours": "08:00–17:00 (81% of activity)",
                       "timezones": { "+01:00": 212 } },
  "gps_clusters":    [ { "latitude": 40.4168, "longitude": -3.7038, "count": 9 } ]
}
```

A `warnings` object appears alongside it when a source was throttled,
unavailable or truncated, with `complete: false`. Treat the counts as a lower
bound whenever it is present; it is omitted entirely on a clean scan.

Every pre-existing key keeps its name, position and meaning, so consumers that
ignore `intel` and `warnings` are unaffected.

## Author

**Martin Martin**

- [Website](https://mmartin.me/)
- [LinkedIn](https://www.linkedin.com/in/martinmarting/)
- [GitHub](https://github.com/mmarting)

## Changelog

See [CHANGELOG.md](CHANGELOG.md) for a detailed list of changes between versions.

## Contributors

- [six2dez](https://github.com/six2dez) — Retry with backoff and direct URL input ([#1](https://github.com/mmarting/exifray/pull/1))

## License

Distributed under the [GPL v3 License](LICENSE.md).

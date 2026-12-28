# exifray

[![Go Version](https://img.shields.io/github/go-mod/go-version/mmarting/exifray)](https://go.dev/)
[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](LICENSE.md)

exifray finds the documents that a domain has published and shows what they give away without meaning to.

It looks for content that is in the file but not visible when you open it, such as hidden sheets, deleted text or what is under a black box. It also reads the metadata: who wrote each document, with what program and from which internal path.

```
  www.example.com/reports/summary.xlsx
    reader sees  1 sheet: Summary
    file has     hidden sheet "Staff" with 213 rows, 704 values shown nowhere else
    columns      Surname, Email, Salary, IBAN
    data         pay, bank details, people, emails
    sample       l••••@e••••••.c•• | p•••••@e••••••.c•• | a•••@e••••••.c••
```

Hidden values are masked unless you ask for them. Documents are read in memory and not saved.

exifray visits the site and downloads its files. Use it only where you have permission, or with `--archive-only`, which reads everything from the Wayback Machine and never connects to the target.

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
exifray -d example.com --docs --urls-only --rate-limit 2 -H "X-Bug-Bounty: user" --exclude "status.example.com,*.dev.example.com"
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

## How it works

1. Asks the sources below for the files of the domain. One of them is the site itself: exifray crawls it, reads its JavaScript and tries the usual document folders.
2. Visits the pages that the other sources know, and some of the subdomains, to look for more links to documents.
3. Drops the duplicates, the files that the archive saw empty or with an error, and whatever you `--exclude`. Documents go first.
4. Downloads each file in memory. If it is no longer on the site, reads it from the Wayback Machine.
5. Compares what the document shows with what the file has.
6. Reads the metadata and puts it together: people, email format, software and working hours.

If the site refuses automated requests, exifray stops asking and says so.

Each finding is `notable`, `interesting` or `info`.

### Hidden content

Only what the reader cannot see anywhere else in the document is reported.

| Document | What it finds |
|---|---|
| Excel and OpenDocument spreadsheets | Hidden and very hidden sheets, rows and columns |
| Excel | The source data that a pivot table keeps, even if its sheet was deleted, and values copied from linked workbooks |
| Word and OpenDocument text | Deleted text that is still in the tracked changes, and text formatted as hidden |
| PowerPoint | Hidden slides |
| Word and PowerPoint | The whole workbook behind a chart, comments, and the cropped part of a picture |
| PDF | Text under a black box, and redactions that were marked and never applied |

It reads `.xlsx`, `.xls`, `.ods`, `.docx`, `.odt`, `.pptx`, `.pdf` and the macro versions. In `.doc` and `.ppt` it only reads the metadata.

A hidden sheet is not a problem by itself. A finding is `notable` when the content looks like credentials, pay, bank details, identity numbers, people or a list of emails. Look at it before you report it: exifray does not know if the owner cares.

### Metadata

| Category | What it is |
|---|---|
| Users, Emails | Authors, last editors, comment and tracked change authors, signers |
| Paths, Hostnames, URLs | Internal paths and servers, private IPs, attached templates |
| Software, Printers, Serials | Programs and versions, printers, cameras |
| GPS | Coordinates of photos and videos |
| Secrets, Classification | Strings that look like credentials, labels such as "Internal Use Only" |
| Revisions | Metadata that a later save replaced |

It also reads images (EXIF, IPTC, XMP), audio and video, Windows programs, RTF and email files.

### Files sent by visitors

exifray points out the folders where a site keeps what people send through its forms, such as CVs. It lists the files and leaves out what they say, because they belong to people who have nothing to do with the test. `--show-hidden` includes it.

### Report

`--output-dir` writes a report in Markdown, and in HTML with `--html`, and one file for each kind of data: people, emails, likely emails, paths, hosts, software, coordinates and hidden content.

### Monitoring

`--diff` compares with the results of a previous run and shows only what is new. With `--exit-code`, the run ends with `0` if there is something new and with `1` if there is nothing.

For example, save the results once and check every Monday at 7:00, with an email only when there is something new:

```sh
exifray -d example.com --docs -o $HOME/example.json
```

```sh
0 7 * * 1  exifray -d example.com --docs -q --diff $HOME/example.json --exit-code > $HOME/new.txt && mail -s "New in the documents" you@example.com < $HOME/new.txt
```

## Sources

| Source | Needs |
|---|---|
| The site itself, its sitemaps and old versions of its `robots.txt` | |
| [Wayback Machine](https://web.archive.org/), [Common Crawl](https://commoncrawl.org/) | |
| DuckDuckGo | |
| [crt.sh](https://crt.sh/), [CertSpotter](https://sslmate.com/certspotter/), [RapidDNS](https://rapiddns.io/), [HackerTarget](https://hackertarget.com/) | |
| URLScan, AlienVault OTX | Work without a key, with lower limits |
| Brave Search, GitHub, Chaos | API key |
| VirusTotal | API key of a paid plan |
| Public buckets with the name of the target | `-s buckets`, because they can belong to someone else |
| Your own list of URLs with `-u`, or a local folder with `--dir` | |

The API keys go in `$HOME/.exifray.conf`. exifray creates it on the first run, with a comment next to each key that says where to get it.

## Options

| Flag | What it does | Default |
|---|---|---|
| `-d`, `--domain` | Domain to scan | |
| `-l`, `--list` | File with domains, one per line | |
| `-u`, `--urls` | File with URLs, or `-` for the standard input. Skips the search | |
| `--dir` | Read the files of a local folder, with no network | |
| `--docs` | Only documents, no images or video | |
| `-e`, `--extensions` | File extensions to look for, instead of the usual ones | |
| `--ext-add` | File extensions to add to the usual ones | |
| `-s`, `--sources` | Sources to use, separated by commas | `all` |
| `-H` | Extra header for every request to the target. Can be repeated | |
| `--exclude` | Hosts or paths to leave alone, separated by commas | |
| `--follow-external` | Follow redirects out of the target domain | |
| `--archive-only` | Read everything from the Wayback Machine, with no connection to the target | |
| `--show-hidden` | Show the hidden values, which are masked otherwise | |
| `--no-hidden` | Do not look for hidden content. Documents are then not downloaded whole | |
| `--expand-hosts` | Subdomains to crawl. `0` skips them | `5` |
| `--crawl-depth` | Depth of the crawl in each host | `2` |
| `--crawl-pages` | Pages to crawl in each host | `60` |
| `--crawl-known` | Pages found by other sources to visit. `0` skips them | `150` |
| `--cc-indexes` | Common Crawl indexes to ask | `3` |
| `--limit` | Files to read. `0` is unlimited | `0` |
| `--urls-only` | List the files without downloading them | |
| `--rate-limit` | Requests per second. `0` is unlimited | `0` |
| `-w`, `--workers` | Files at the same time | `20` |
| `--host-concurrency` | Requests to the same host at the same time | `5` |
| `--timeout` | HTTP timeout, in seconds | `15` |
| `--max-retries` | Retries after a passing error | `2` |
| `--retry-delay` | Seconds between retries | `2` |
| `--max-size` | Largest download, in megabytes | `50` |
| `--range-fetch` | Download only the part with the metadata, when that is enough | `true` |
| `--no-archive-fallback` | Do not look in the Wayback Machine for the files that are gone | |
| `--archive-latest` | Use the last archived copy instead of the first one | |
| `--archive-rate-limit` | Requests per second to the Wayback Machine | `2` |
| `--cache-dir` | Keep the results in a folder, to skip finished work in the next run | |
| `--cache-ttl` | Days that a kept result is valid. `0` is forever | `0` |
| `--cache-discovery-ttl` | Hours that a kept list of files is valid | `24` |
| `--proxy` | Proxy for all connections (`http://` or `socks5://`) | |
| `-k`, `--insecure` | Do not check certificates, for a proxy such as Burp | |
| `--min-severity` | Lowest severity to show: `info`, `interesting` or `notable` | `info` |
| `--show-urls` | Show the files behind each finding | |
| `--diff` | Show only what is not in a previous JSON file | |
| `--exit-code` | End with `1` when nothing is found | |
| `--webhook` | Send a summary to this URL when something is found | |
| `--output-dir` | Write a report and one file for each kind of data | |
| `--html` | Add an HTML report to `--output-dir` | |
| `--combined` | Put together the results of all the domains | |
| `--no-intel` | Do not put the metadata together | |
| `--json` | Results as JSON | |
| `--stream` | One JSON line for each file, as it is read | |
| `-o`, `--output` | Write the results to a JSON file | |
| `-q`, `--quiet` | Print only the findings | |
| `-v`, `--verbose` | Show more detail, such as why a file could not be read | |
| `-c`, `--config` | Config file | `$HOME/.exifray.conf` |
| `--version` | Print the version | |
| `-h`, `--help` | Print the help | |

## Cleaning a document

- In Word, Excel and PowerPoint, run the [Document Inspector](https://support.microsoft.com/en-us/office/remove-hidden-data-and-personal-information-by-inspecting-documents-presentations-or-workbooks-356b7b5d-77af-44fe-a07f-9aa4d085966f) on a copy. It warns about the data that a pivot table keeps, but it does not remove it.
- If people only need to read it, publish a PDF.
- In a PDF, delete the text with a redaction tool and apply the changes. A black box drawn on top only covers it.
- Replacing the file is not enough if it was archived. The Wayback Machine explains [how to ask for a removal](https://help.archive.org/help/how-do-i-request-to-remove-something-from-archive-org/).

## Author

**Martín Martín**

- Web: [mmartin.me](https://mmartin.me/)
- LinkedIn: [martinmarting](https://www.linkedin.com/in/martinmarting/)

## License

[GPL v3](LICENSE.md)

# Changelog

All notable changes to this project will be documented in this file.

## [1.2.0] - 2026-08-21

No existing flag changed its name, type, default or meaning, and no key was
removed or renamed in the JSON output. Everything below is either a bug fix or
an addition behind a new flag.

### Fixed

- **PDF parsing rewritten around a real object index** (`pdf.go`). The previous
  substring scan produced four classes of wrong answer, all of which are now
  covered by tests:
  - Literal-string escapes were not decoded, so the octal-escaped UTF-16 names
    written by pdfTeX, Word and Distiller (`\376\377\000D…`) came out as digit
    soup — and were then silently discarded by the garbled-text filter, so real
    author names disappeared without a trace.
  - Fields were taken from the first match anywhere in the file, so bookmark and
    annotation dictionaries routinely supplied the wrong `/Title` and `/Creator`.
    Values now come from the object referenced by the trailer's `/Info`.
  - Indirect references (`/Author 458 0 R`) are resolved. Files written by Word
    on macOS and Quartz PDFContext previously yielded no metadata at all.
  - Compressed object streams (`/ObjStm`, PDF 1.5+) are inflated and indexed.
- **crt.sh and RapidDNS results are no longer discarded.** Both return host root
  URLs, every one of which the extension filter dropped, so two of the twelve
  sources contributed nothing. Discovered hosts now feed a subdomain expansion
  phase that crawls them.
- **Wayback no longer returns zero URLs for large domains.** The CDX response was
  read into a fixed 10MB buffer and then unmarshalled, so any domain exceeding
  the cap produced truncated JSON, failed to parse, fell through to a line parser
  that could not match CDX rows, and reported success with no results. The
  response is now streamed and paged with `resumeKey`, and filtered server-side
  by extension. crt.sh is streamed for the same reason.
- **The crawler now honours its own scope parameter.** `Scrape.extractURLs` took
  the target domain and never used it, so every absolute link on a page —
  including third-party hosts — was resolved, returned and downloaded.
- **stdin is no longer consumed when an input flag was given.** The check tested
  only whether stdin was a terminal, so under cron, CI, systemd or `xargs` the
  tool blocked on a pipe that would never carry data, regardless of `-d`/`-l`/`-u`.
- **Response bodies no longer leak in pagination loops** (OTX, VirusTotal, Google
  Custom Search), where `defer` inside the loop held every page's connection open
  until the function returned.
- **Interrupted scans report accurate reachability.** Un-run URLs had an empty
  error field and were counted as successful fetches.
- **PNG `zTXt` is implemented** — it was documented as supported but absent — and
  the `iTXt` compression flag is honoured rather than ignored, which is where
  large embedded XMP packets live.
- **Legacy Office files are read properly.** `.doc`/`.xls`/`.ppt` now go through
  an OLE2 compound-document reader with property-set decoding, replacing a scan
  for runs of UTF-16 text.
- **Single-byte encodings survive.** Values that are not valid UTF-8 are decoded
  rather than dropped as invalid characters: PDF text strings through
  PDFDocEncoding, other containers through Latin-1. A C1 control never reaches
  the output, which it previously did — a real scan wrote a raw `0x9A` byte
  into `users.txt`.
- **URL deduplication normalises variants.** `http` versus `https`, host case and
  fragments produced separate entries, so the same file was downloaded repeatedly.
- **Product names without a dotted version are no longer classified as people**
  (`Macromedia Fireworks 8` was reported as a user).
- **`--proxy` with a SOCKS5 URL keeps the uTLS fingerprint and HTTP/2** by dialling
  through the proxy rather than delegating to `Transport.Proxy`.
- Config values rejected by the key format check now say so instead of failing
  silently, and the retry log prints the delay actually used.
- **Source failures are reported in JSON mode.** Errors were printed only when
  neither `--json` nor `--quiet` was set, so a source failing outright looked
  identical to a domain with nothing to find. Errors now reach stderr while
  stdout stays exactly as before.

### Added

- **Wayback Machine fallback** (`--archive-fallback`, on by default). Passive
  sources return URLs that were live years ago and mostly 404 today; each one was
  counted as offline and discarded. Files that fail live are refetched from
  `web.archive.org/web/<ts>id_/<url>`, which returns the original bytes.
- **Subdomain expansion** (`--expand-hosts`, default 25). Hosts from certificate
  transparency, passive DNS and discovered URLs are crawled for documents.
- **A real crawler** (`--crawl-depth`, default 2; `--crawl-pages`, default 60).
  The scrape source previously fetched only the site root despite documenting
  otherwise. It now walks in-scope pages, extracts URLs from JavaScript bundles,
  handles `srcset`, and probes common document directories.
- **Byte-range fetching** (`--range-fetch`, on by default). EXIF and PNG text sit
  at the head, a ZIP central directory at the tail, a PDF trailer at the end;
  only those ranges are transferred, with a full download as fallback. OOXML and
  ODF containers are read through `archive/zip` over ranged requests.
- **Deeper OOXML reading**: comment authors, tracked-change authors, external
  workbook links (UNC paths to internal file servers), relationship targets,
  the attached template, custom properties, embedded printer `DEVMODE` device
  names, and macro presence.
- **Deeper PDF reading**: signature signer identity, annotation link targets,
  embedded file names, and detection of retained prior revisions.
- **New formats**: MP4/MOV/M4A/HEIC (including GPS from the `©xyz` atom — these
  extensions were in the default list with no parser behind them), PE
  executables (VersionInfo and the PDB build path), RTF and EML.
- **The correlation pass** (`intel` in JSON, `--no-intel` to skip): identity
  clustering across name spellings, email-format inference with projected
  candidate addresses, a software inventory with end-of-life notes, an authoring
  activity profile with working hours and UTC offsets, and GPS clustering.
- **New finding categories**: `Secrets` (credential-shaped strings in metadata)
  and `Classification` (handling markings such as "Internal Use Only").
- **Output**: `--output-dir` writes `users.txt`, `emails.txt`,
  `candidate-emails.txt`, `software.csv`, `gps.kml`, `urls.txt` and `report.md`;
  `--stream` emits NDJSON per result; `--urls-only` prints discovered URLs;
  `--diff` reports only findings absent from a previous run; `--exit-code` opts
  into a non-zero exit when nothing is found.
- **Other flags**: `--archive-rate-limit`, `--min-severity`, `--limit`, `--max-size`, `--host-concurrency`,
  `--cc-indexes`, `--ext-add`, `-k`/`--insecure`, and `-u -` to read URLs from stdin.
- Common Crawl queries several recent indexes rather than only the newest;
  URLScan pages with `search_after`; sitemaps are gunzipped; User-Agent rotates.
- **Result cache** (`--cache-dir`, `--cache-ttl`, `--cache-discovery-ttl`).
  Scans became large once discovery started working, and a re-run should not
  repeat network work that already succeeded. Both extraction results and
  per-source URL lists are cached; a cached discovery entry replays the hosts
  and archive timestamps that source contributed, so the fallback and the
  expansion phase behave identically on a cache hit. Discovery entries always
  carry a TTL — a file's metadata does not change, but the set of URLs a domain
  exposes does. Transient failures are never cached. Measured on
  a large site: 172 s cold, 33 s warm, identical 127 findings, 261 hits / 0
  misses.
- **Local directory input** (`--dir`). Runs every parser and the correlation
  pass over files already on disk, with no network at all.
- **Archive-only mode** (`--archive-only`). Skips the live host where a
  snapshot exists, which halves requests on a historical corpus and avoids
  touching the target.
- **New sources**: DuckDuckGo file-type dorking (keyless), Brave Search
  (keyed), GitHub code search (keyed), OTX passive DNS, Chaos (keyed), and
  anonymous public-bucket listing for S3, GCS and Azure named after the target.
- **Confidence scoring** on every finding, separate from severity: severity is
  how bad a category is in principle, confidence is how sure we are that this
  value is what it claims to be.
- **HTML report** (`--html`) alongside `report.md`, self-contained and escaped.
- **Webhook notification** (`--webhook`), which pairs with `--diff` to turn a
  cron entry into change monitoring.
- **Combined mode** (`--combined`) merges every domain in one run into a single
  report, so an organisation with several domains yields one people list.
- A test suite covering the repaired parsers, the fetch layer, the cache and the
  report output, plus fuzz targets for the binary formats, and a GitHub Actions
  workflow running build, vet and tests.

- **Prior PDF revisions are recovered, not just detected.** An incrementally
  saved PDF is appended to rather than rewritten, so truncating at an earlier
  `%%EOF` reproduces the document as it was before the last edit. Metadata that
  a later save replaced — an author removed before publication, a DRAFT title —
  is reported under `PriorRevisionMetadata`, and a superseded name is fed to
  the same user detector as a current one.
- **Page text is mined** and run through the existing email, path, host and
  secret detectors. On a 60-file corpus this took findings from 50 to 64,
  recovering 7 private IP addresses and 6 addresses that no metadata field
  contained. Extraction is deliberately shallow — literal strings from the
  text-showing operators, no font or CID decoding — so values derived from it
  are tagged `confidence: low` and carry `Field: DocumentText`, because kerning
  splits tokens and `antifork.org` can arrive as `antifork.or`.
- **EXIF thumbnails are compared against the image that carries them.** A
  thumbnail is not always regenerated when a picture is cropped, so a
  thumbnail whose aspect ratio disagrees with the full image may still show
  what the crop removed.
- **robots.txt history** (`robotshistory`). One CDX query with `collapse=digest`
  returns every distinct version the archive holds; `Disallow` lines are a list,
  written by the target, of what it did not want crawled. The entries removed
  years ago are the interesting ones.
- **The earliest archive capture is preferred** over the most recent, since a
  document is least sanitised the first time the archive saw it.
  `--archive-latest` restores the old behaviour.
- **New finding category `Revisions`** for superseded content and thumbnail
  crop mismatches.

- **Source audit.** Each source was measured on its own against two domains.
  `threatminer` is removed — it answers 522 to its own front page for any
  domain, so the service is gone. `certspotter` is added because `crt.sh`
  returned 502 to every request across a full day of testing, including a
  direct request to its front page.
- **Gateway errors and rate limits are no longer retried.** A 502 means the
  service is down and a 429 means an hourly quota, neither of which two seconds
  of backoff repairs; three attempts only spent the budget faster and printed a
  red error for a condition the operator cannot act on. Both are now reported
  as a skip, and a throttled source names the free key that would lift its
  limit.
- **Requests to APIs that rate-limit a whole host are serialised.** `otx` and
  `passivedns` are two endpoints on one host, and querying them back to back
  earned a 429 on the second every time — the scan was throttling itself and
  reporting it as a source failure.
- **DuckDuckGo asks for five file types instead of ten**, which is what it can
  answer before the keyless endpoint starts returning 202.

- **PNG eXIf chunks are read.** The PNG reader only ever looked at text
  chunks, so a PNG carrying EXIF — including GPS — was silently skipped while
  exiftool read it from the same file.
- **IPTC IIM.** Present in 17% of a sample taken from the scanned targets. It
  carries the by-line, the credit, the copyright notice and the location, and
  it is what picture desks and agencies still emit.
- **Stock photography is recognised and excluded from the people list.** An
  agency credit means the by-line names their photographer, not anyone at the
  target. On the sample this removed four Getty and iStock contributors from
  the Users list while leaving every genuine document author.
- **MakerNotes.** A scrubber that strips GPS usually leaves the manufacturer's
  private block, where Canon writes the camera's registered owner and the body
  serial in plain text.
- **OOXML revision save identifiers.** Word stamps `rsidRoot` when a document
  is created and it survives every later save, so two files sharing one were
  the same document before somebody saved a copy under a new name. Forensic
  work puts the false-positive rate near 2%, so it feeds the shared-origin
  correlation alongside the XMP identifiers.
- **`xl/connections.xml`.** A workbook that pulls from a database keeps the
  connection string: server, instance, catalogue, provider, and often the
  account it connects as.
- **PowerPoint speaker notes.** Written for the presenter rather than the
  audience, and lost when a deck is published as PDF but not as .pptx.

- **Per-person activity windows.** Each identity is dated from the documents
  it authored and marked current, intermittent or dormant relative to the most
  recent document in the corpus. A name alone does not say whether the person
  is still there, and the timestamps were already being extracted and used only
  for an aggregate histogram. On one site, one author last
  wrote anything in 2011 and another in 2025.
- **Metadata hygiene profiling.** Reports what share of documents carry no
  author. This cuts both ways: a target that strips nothing is simply open,
  while one that strips consistently is describing its own maturity — and the
  handful of files that still carry a name are the ones that escaped the
  process, which makes them more interesting rather than less. Only assessed on
  ten documents or more, since fewer says nothing about a process.
- **Shared-template grouping.** A template lives on a share owned by a team, so
  documents built from one usually come from the same department even when the
  authors differ. Word's `Normal.dotm` default is excluded.
- **Discovery runs concurrently.** The nineteen sources were queried one at a
  time, which on one site was 223 seconds of a 670-second scan spent mostly
  idle. Per-host pacing still applies, so no shared API is hit harder. Measured
  on one site: 158s to 80s.
  Attribution of hosts and archive captures moved from a count of the map taken
  before each source ran — already approximate given Go's map ordering, and
  meaningless once sources overlap — to explicit collection sessions.

- **A degraded discovery result is not cached.** A provider that throttles by
  answering 200 with a short list looks like success, and storing that freezes
  the degraded view for the whole TTL. Measured on one site: the same
  command returned 3, 32 and 32 URLs on three consecutive runs, and without
  this the first would have poisoned the next day of scans. Only a drastic drop
  is treated as degradation, so a site that genuinely lost most of its files is
  not pinned to a stale view.
- **`warnings` in the JSON output** (`omitempty`, absent on a clean scan) names
  the sources that were throttled, unavailable or truncated, and sets
  `complete: false`. Without it `urls_discovered` cannot be told apart between
  a small domain and a rate-limited run. A source skipped for want of an API
  key is a configuration choice, not a coverage problem, and does not count.
- **An opaque corpus is reported as a finding about the target.** A modern
  framework that resizes images on demand re-encodes them and the metadata does
  not survive: on one site, 31 of 32 files came through `/_next/image`
  and every one was stripped clean. That reads as a failed scan when it is a
  fact about the site, and it means better discovery will not help — the effort
  belongs on documents.

### Evaluated and not included

- **Orphaned PDF objects.** A naive scan reported 92% and 100% of objects
  unreferenced in two real files, which looked like recoverable deleted
  content. It was not: those objects are `/ObjStm` containers, streams
  referenced from inside compressed containers, and the `/Linearized`
  dictionary, all reached by offset from an xref stream rather than by an
  `N 0 R` reference. Detecting genuine orphans needs full xref and catalogue
  resolution, and the yield after that is doubtful.

- **Photoshop image resource blocks** (20% of the sample) and **ICC profiles**
  (20%): measured and dropped. The IRB held print settings and JPEG quality;
  the ICC profiles were stock sRGB from 1999. Neither identified anything about
  the target.
- **JPEG APP14 and Ducky segments**: encoder parameters only.

- **Bing** and **Mojeek**/**Startpage** keyless dorking: measured directly, and
  none of them serve `site:`+`filetype:` results to an unauthenticated client
  any more — Bing returns an empty result set, the others answer with a
  captcha. Brave is offered instead, behind its own key.
- **jonlu.ca Anubis**: the endpoint sits behind a Cloudflare challenge and
  answers 403 to any programmatic client.

## [1.1.0] - 2026-03-11

### Added
- **Retry with backoff** — Automatic retries with linear backoff for transient errors (timeouts, HTTP 429/502/503/504, connection resets) during both discovery and metadata extraction phases. New flags: `--max-retries` (default: 2) and `--retry-delay` (default: 2s). Use `--max-retries 0` to disable.
- **Direct URL input** — New `-u`/`--urls` flag accepts a file with URLs (one per line), bypassing the discovery phase entirely. Useful when URLs come from external recon tools like gau, waymore, or katana.
- **Per-request timeouts** — Replaced global HTTP client timeout with per-request context timeouts. Discovery sources receive 3x the configured timeout to accommodate large API responses from sources like crt.sh and Wayback Machine.
- Visible `[retry]` log messages on stderr when retries occur.

### Changed
- Global `http.Client.Timeout` removed in favor of context-based timeouts, preventing premature termination of large response body reads.

## [1.0.0] - 2026-03-10

### Added
- Initial public release.
- Discovery from 12 sources: Wayback Machine, Common Crawl, AlienVault OTX, URLScan.io, Web Scraping, Sitemap, HackerTarget, crt.sh, ThreatMiner, RapidDNS, VirusTotal, Google Search.
- Metadata extraction for JPEG, TIFF, PNG, PDF, DOCX, XLSX, PPTX, ODT, ODS, ODP, SVG, MP3, DOC, XLS, PPT, GIF, WebP.
- XMP metadata extraction from any file type.
- Finding categories: GPS, Users, Emails, Software, Printers, Serials, Paths, URLs, Hostnames.
- JSON output, file export, quiet mode, proxy support, rate limiting.
- TLS fingerprinting with uTLS (Chrome profile) and HTTP/2 support.
- API key configuration via `~/.exifray.conf`.

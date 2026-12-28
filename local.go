package main

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// Local-file input.
//
// Plenty of engagements start with documents already on disk, pulled by
// another tool, handed over by the client, or carved out of a capture. Making
// the extractor reachable without the network turns exifray into a batch
// metadata processor as well as a discovery tool, and reuses every parser and
// the whole correlation pass.

const localMaxFileSize = 200 * 1024 * 1024

// collectLocalFiles walks a directory and returns the files whose extension
// the scan is configured for.
func collectLocalFiles(root string, exts []string, limit int) ([]string, error) {
	extSet := make(map[string]bool, len(exts))
	for _, e := range exts {
		e = strings.ToLower(e)
		if !strings.HasPrefix(e, ".") {
			e = "." + e
		}
		extSet[e] = true
	}

	var out []string
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			// An unreadable subtree should not abort the whole walk.
			return nil //nolint:nilerr
		}
		if d.IsDir() {
			return nil
		}
		if !extSet[strings.ToLower(filepath.Ext(path))] {
			return nil
		}
		out = append(out, path)
		if limit > 0 && len(out) >= limit {
			return filepath.SkipAll
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// extractLocalFile reads a file from disk and runs the same extractors the
// network path uses.
func extractLocalFile(ctx context.Context, cfg *Config, path string) MetadataResult {
	result := MetadataResult{
		URL:    "file://" + path,
		Fields: make(map[string]string),
	}
	if ctx.Err() != nil {
		result.Error = "not attempted"
		return result
	}

	f, err := os.Open(path)
	if err != nil {
		result.Error = err.Error()
		return result
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		result.Error = err.Error()
		return result
	}
	readCap := cfg.MaxSize
	if readCap <= 0 || readCap > localMaxFileSize {
		readCap = localMaxFileSize
	}
	if info.Size() > readCap {
		result.Error = fmt.Sprintf("file larger than %d bytes", readCap)
		return result
	}

	data, err := io.ReadAll(io.LimitReader(f, readCap))
	if err != nil {
		result.Error = err.Error()
		return result
	}
	if len(data) == 0 {
		result.Error = "empty file"
		return result
	}

	dispatchExtractor(strings.ToLower(filepath.Ext(path)), data, &result)
	if cfg.Hidden {
		extractHidden(data, &result)
	}
	finishResult(&result)
	return result
}

// processLocalDir runs a scan over a directory tree instead of the network.
func processLocalDir(ctx context.Context, cfg *Config, client *http.Client, root string) int {
	files, err := collectLocalFiles(root, cfg.Extensions, cfg.Limit)
	if err != nil {
		red.Fprintf(os.Stderr, "Error: cannot read %s: %v\n", root, err)
		return 0
	}
	if len(files) == 0 {
		if !cfg.Quiet && !cfg.JSON {
			dim.Fprintf(os.Stderr, "  No matching files under %s\n", root)
		}
		return 0
	}

	label := filepath.Base(strings.TrimRight(root, string(filepath.Separator)))
	if label == "" || label == "." {
		label = "local"
	}

	if cfg.URLsOnly {
		for _, f := range files {
			fmt.Println(f)
		}
		return len(files)
	}

	if !cfg.Quiet && !cfg.JSON {
		printSection("Metadata Extraction")
		fmt.Fprintf(os.Stderr, "  Processing %d local files...\n", len(files))
	}

	var bar ProgressBar
	if !cfg.Quiet && !cfg.JSON {
		bar = newProgressBar(len(files), "  ")
	} else {
		bar = newNoopBar()
	}

	results := extractAllLocal(ctx, cfg, files, bar)
	bar.Finish()

	readable, _ := reachabilityCounts(results)
	if !cfg.Quiet && !cfg.JSON {
		green.Fprintf(os.Stderr, "  ✓ ")
		fmt.Fprintf(os.Stderr, "%d of %s read\n", readable, plural(len(files), "file", "files"))
	}

	findings := filterBySeverity(analyzeFindings(results), cfg.MinSeverity)
	findings = applyDiff(cfg, findings)
	scoreFindings(findings)

	var intel *Intel
	if !cfg.NoIntel {
		intel = buildIntel(label, results, findings)
	}

	outputResults(cfg, label, nil, files, results, findings, intel, nil)
	if err := outputToFile(cfg, label, nil, files, results, findings, intel, nil); err != nil {
		red.Fprintf(os.Stderr, "Error: %v\n", err)
	}
	if err := writeArtifacts(cfg, label, findings, intel, files); err != nil {
		red.Fprintf(os.Stderr, "Error: %v\n", err)
	}
	notifyWebhook(cfg, client, label, findings, intel)
	return len(findings)
}

// extractAllLocal is the worker pool for local files.
func extractAllLocal(ctx context.Context, cfg *Config, paths []string, bar ProgressBar) []MetadataResult {
	results := make([]MetadataResult, len(paths))
	for i, p := range paths {
		results[i] = MetadataResult{URL: "file://" + p, Error: "not attempted"}
	}

	sem := make(chan struct{}, cfg.Workers)
	var wg sync.WaitGroup
	var streamMu sync.Mutex

	for i, p := range paths {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(idx int, path string) {
			defer wg.Done()
			defer func() { <-sem }()
			res := extractLocalFile(ctx, cfg, path)
			results[idx] = res
			if cfg.Stream && res.Error == "" && (len(res.Fields) > 0 || len(res.Hidden) > 0) {
				streamMu.Lock()
				emitStreamRecord(res)
				streamMu.Unlock()
			}
			bar.Add(1)
		}(i, p)
	}
	wg.Wait()
	return results
}

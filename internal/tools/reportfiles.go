// Copyright (C) 2026 Lance Duvall
// Project: <https://github.com/lanz/nessus-mcp>
// SPDX-License-Identifier: GPL-3.0-or-later

package tools

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/lanz/nessus-mcp/internal/report"
)

// cacheSize is how many parsed reports are kept in memory.
const cacheSize = 4

// reportFiles resolves report paths under the configured policy and caches parsed reports.
type reportFiles struct {
	dirs []string // resolved; empty means any .nessus file the user names

	mu    sync.Mutex
	cache map[string]*cachedReport
	order []string // least recently used first
}

type cachedReport struct {
	rep     *report.Report
	size    int64
	modTime time.Time
}

func newReportFiles(dirs []string) (*reportFiles, error) {
	rf := &reportFiles{cache: map[string]*cachedReport{}}
	for _, d := range dirs {
		if strings.TrimSpace(d) == "" {
			continue
		}
		real, err := realPath(d)
		if err != nil {
			return nil, fmt.Errorf("report directory %q: %w", d, err)
		}
		rf.dirs = append(rf.dirs, real)
	}
	return rf, nil
}

func realPath(p string) (string, error) {
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(abs)
}

// resolve checks that p names a readable .nessus file the policy allows, and returns its
// real path.
func (rf *reportFiles) resolve(p string) (string, os.FileInfo, error) {
	if strings.TrimSpace(p) == "" {
		return "", nil, errors.New("path is required")
	}
	if !isNessusName(p) {
		return "", nil, errors.New("only .nessus report files can be read")
	}
	real, err := realPath(p)
	if err != nil {
		return "", nil, fmt.Errorf("can't open %s: file not found or not accessible", filepath.Base(p))
	}
	if !isNessusName(real) { // a .nessus symlink to some other file
		return "", nil, errors.New("only .nessus report files can be read")
	}
	if !rf.allowed(real) {
		return "", nil, fmt.Errorf("%s is outside the report directories this server allows (NESSUS_MCP_REPORT_DIRS)", filepath.Base(p))
	}
	info, err := os.Stat(real)
	if err != nil || !info.Mode().IsRegular() {
		return "", nil, fmt.Errorf("can't open %s: not a regular file", filepath.Base(p))
	}
	return real, info, nil
}

func isNessusName(p string) bool {
	return strings.EqualFold(filepath.Ext(p), ".nessus")
}

func (rf *reportFiles) allowed(real string) bool {
	if len(rf.dirs) == 0 {
		return true
	}
	for _, d := range rf.dirs {
		if within(d, real) {
			return true
		}
	}
	return false
}

func within(dir, p string) bool {
	rel, err := filepath.Rel(dir, p)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel)
}

// load parses a report, or returns the cached copy if the file hasn't changed.
func (rf *reportFiles) load(p string) (*report.Report, string, error) {
	real, info, err := rf.resolve(p)
	if err != nil {
		return nil, "", err
	}
	rf.mu.Lock()
	if c, ok := rf.cache[real]; ok && c.size == info.Size() && c.modTime.Equal(info.ModTime()) {
		rf.touch(real)
		rf.mu.Unlock()
		return c.rep, real, nil
	}
	rf.mu.Unlock()

	f, err := os.Open(real)
	if err != nil {
		return nil, "", fmt.Errorf("can't open %s", filepath.Base(p))
	}
	defer f.Close()
	rep, err := report.Parse(f)
	if errors.Is(err, report.ErrNotNessus) {
		return nil, "", fmt.Errorf("%s isn't a Nessus v2 report", filepath.Base(p))
	}
	if err != nil {
		return nil, "", fmt.Errorf("%s: %w", filepath.Base(p), err)
	}

	rf.mu.Lock()
	defer rf.mu.Unlock()
	rf.cache[real] = &cachedReport{rep: rep, size: info.Size(), modTime: info.ModTime()}
	rf.touch(real)
	for len(rf.order) > cacheSize {
		delete(rf.cache, rf.order[0])
		rf.order = rf.order[1:]
	}
	return rep, real, nil
}

func (rf *reportFiles) touch(real string) {
	rf.order = slices.DeleteFunc(rf.order, func(s string) bool { return s == real })
	rf.order = append(rf.order, real)
}

// list returns the .nessus files directly inside dir, or inside every configured
// directory when dir is empty.
func (rf *reportFiles) list(dir string) ([]string, error) {
	dirs := rf.dirs
	if dir != "" {
		real, err := realPath(dir)
		if err != nil {
			return nil, fmt.Errorf("can't open directory %s", filepath.Base(dir))
		}
		if len(rf.dirs) > 0 && !slices.ContainsFunc(rf.dirs, func(d string) bool { return within(d, real) }) {
			return nil, fmt.Errorf("%s is outside the report directories this server allows (NESSUS_MCP_REPORT_DIRS)", filepath.Base(dir))
		}
		dirs = []string{real}
	}
	if len(dirs) == 0 {
		return nil, errors.New("pass a directory, or set NESSUS_MCP_REPORT_DIRS")
	}
	var out []string
	for _, d := range dirs {
		entries, err := os.ReadDir(d)
		if err != nil {
			return nil, fmt.Errorf("can't read directory %s", filepath.Base(d))
		}
		for _, e := range entries {
			if e.Type().IsRegular() && isNessusName(e.Name()) {
				out = append(out, filepath.Join(d, e.Name()))
			}
		}
	}
	return out, nil
}

// ExportDir resolves the scan_export directory: dir, or the first report directory when
// dir is empty. It must exist, and when report directories are set it must be inside
// one, so the report tools can read what's exported. It returns "" when neither is set.
func ExportDir(dir string, reportDirs []string) (string, error) {
	var nonEmpty []string
	for _, d := range reportDirs {
		if strings.TrimSpace(d) != "" {
			nonEmpty = append(nonEmpty, d)
		}
	}
	if strings.TrimSpace(dir) == "" {
		if len(nonEmpty) == 0 {
			return "", nil
		}
		dir = nonEmpty[0]
	}
	real, err := realPath(dir)
	if err != nil {
		return "", fmt.Errorf("the export directory %s doesn't exist", dir)
	}
	if info, err := os.Stat(real); err != nil || !info.IsDir() {
		return "", fmt.Errorf("the export directory %s isn't a directory", dir)
	}
	if len(nonEmpty) > 0 {
		rf, err := newReportFiles(nonEmpty)
		if err != nil {
			return "", err
		}
		if !rf.allowed(real) {
			return "", errors.New("NESSUS_MCP_EXPORT_DIR must be inside one of NESSUS_MCP_REPORT_DIRS, so the report tools can read the exports")
		}
	}
	return real, nil
}

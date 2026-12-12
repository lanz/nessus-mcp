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
	raw  []string // the same folders as configured, made absolute, for the check before any file access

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
		abs, err := filepath.Abs(d)
		if err != nil {
			return nil, fmt.Errorf("report directory %q: %w", d, err)
		}
		rf.dirs = append(rf.dirs, real)
		rf.raw = append(rf.raw, abs)
	}
	return rf, nil
}

// errOutside is the refusal for a path outside the report folders. It's the same
// whether or not the path exists, so it says nothing about files outside them.
func errOutside(p string) error {
	return fmt.Errorf("%s is outside the report directories this server allows (NESSUS_MCP_REPORT_DIRS)", filepath.Base(p))
}

// precheck refuses a path from its text alone, before anything touches the file system:
// a network or device path (on Windows, opening \\host\share sends the user's
// credentials to that host), unless a report folder is on that share, and a path
// outside the report folders. It returns the absolute path.
func (rf *reportFiles) precheck(p string) (string, error) {
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", fmt.Errorf("can't use the path %s", filepath.Base(p))
	}
	inFolder := slices.ContainsFunc(rf.raw, func(d string) bool { return within(d, abs) }) ||
		slices.ContainsFunc(rf.dirs, func(d string) bool { return within(d, abs) })
	if remotePath(abs) && !inFolder {
		return "", errors.New("network and device paths aren't read; copy the report to this computer, or set NESSUS_MCP_REPORT_DIRS to a folder on that share")
	}
	if len(rf.dirs) > 0 && !inFolder {
		return "", errOutside(p)
	}
	return abs, nil
}

// remotePath reports whether an absolute path is a Windows network (\\host\share) or
// device (\\?\, \\.\) path. Elsewhere, no path is.
func remotePath(abs string) bool {
	v := filepath.VolumeName(abs)
	return strings.HasPrefix(v, `\\`) || strings.HasPrefix(v, "//")
}

// maxLinkDepth bounds how many links linksToRemote follows, as the OS does.
const maxLinkDepth = 40

// linksToRemote reports whether a symbolic link in the path, or one it leads to, points
// at a network or device path that the configured folders don't include. It reads the
// links without following them, so the share is never contacted.
func (rf *reportFiles) linksToRemote(abs string, depth int) bool {
	if depth > maxLinkDepth {
		return true // a loop, or too deep to check: refuse
	}
	vol := filepath.VolumeName(abs)
	parts := strings.Split(strings.TrimPrefix(abs[len(vol):], string(filepath.Separator)), string(filepath.Separator))
	prefix := vol + string(filepath.Separator)
	for _, part := range parts {
		if part == "" {
			continue
		}
		prefix = filepath.Join(prefix, part)
		info, err := os.Lstat(prefix)
		if err != nil {
			return false // the rest doesn't exist; resolving it fails later
		}
		if info.Mode()&os.ModeSymlink == 0 {
			continue
		}
		target, err := os.Readlink(prefix)
		if err != nil {
			return false
		}
		if !filepath.IsAbs(target) && filepath.VolumeName(target) == "" {
			target = filepath.Join(filepath.Dir(prefix), target)
		}
		if remotePath(target) && !(len(rf.dirs) > 0 && rf.allowed(target)) {
			return true
		}
		return rf.linksToRemote(target, depth+1) // the rest of the path is under the target
	}
	return false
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
	abs, err := rf.precheck(p)
	if err != nil {
		return "", nil, err
	}
	// Resolving a link opens what it points to, so a link to a network share is
	// refused before it's followed.
	if rf.linksToRemote(abs, 0) {
		return "", nil, errors.New("network and device paths aren't read; copy the report to this computer")
	}
	real, err := realPath(abs)
	if err != nil {
		return "", nil, fmt.Errorf("can't open %s: file not found or not accessible", filepath.Base(p))
	}
	if !isNessusName(real) { // a .nessus symlink to some other file
		return "", nil, errors.New("only .nessus report files can be read")
	}
	if !rf.allowed(real) {
		return "", nil, errOutside(p)
	}
	if remotePath(real) && len(rf.dirs) == 0 { // a link to a share
		return "", nil, errors.New("network and device paths aren't read; copy the report to this computer")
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
		abs, err := rf.precheck(dir)
		if err != nil {
			return nil, err
		}
		if rf.linksToRemote(abs, 0) {
			return nil, errors.New("network and device paths aren't read; copy the reports to this computer")
		}
		real, err := realPath(abs)
		if err != nil {
			return nil, fmt.Errorf("can't open directory %s", filepath.Base(dir))
		}
		if len(rf.dirs) > 0 && !slices.ContainsFunc(rf.dirs, func(d string) bool { return within(d, real) }) {
			return nil, errOutside(dir)
		}
		if remotePath(real) && len(rf.dirs) == 0 { // a link to a share
			return nil, errors.New("network and device paths aren't read; copy the reports to this computer")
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

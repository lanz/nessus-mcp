// Copyright (C) 2026 Lance Duvall
// Project: <https://github.com/lanz/nessus-mcp>
// SPDX-License-Identifier: GPL-3.0-or-later

package safety

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// AuditLog appends one JSON line per write attempt, whether it succeeded, failed or was
// declined.
type AuditLog struct {
	path string
	mu   sync.Mutex
}

// Entry is one audit record.
type Entry struct {
	Time    string `json:"time"`
	Scanner string `json:"scanner"`
	Tool    string `json:"tool"`
	ScanID  int    `json:"scan_id,omitempty"`
	Targets string `json:"targets,omitempty"`
	Outcome string `json:"outcome"` // done, declined, refused, failed, dry-run
	Detail  string `json:"detail,omitempty"`
}

// OpenAuditLog checks that the log can be written, creating it (owner-only) if needed.
func OpenAuditLog(path string) (*AuditLog, error) {
	if path == "" {
		return nil, fmt.Errorf("no audit log path")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("creating the audit log directory: %w", err)
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return nil, fmt.Errorf("opening the audit log: %w", err)
	}
	if err := f.Close(); err != nil {
		return nil, err
	}
	return &AuditLog{path: path}, nil
}

// Path is where the log is written.
func (l *AuditLog) Path() string { return l.path }

// Record appends e, stamping the time. A failure to record is returned so the caller can
// refuse to proceed.
func (l *AuditLog) Record(e Entry) error {
	e.Time = time.Now().UTC().Format(time.RFC3339)
	line, err := json.Marshal(e)
	if err != nil {
		return err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	f, err := os.OpenFile(l.path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return fmt.Errorf("writing the audit log: %w", err)
	}
	if _, err := f.Write(append(line, '\n')); err != nil {
		_ = f.Close()
		return fmt.Errorf("writing the audit log: %w", err)
	}
	return f.Close()
}

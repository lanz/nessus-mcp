// Copyright (C) 2026 Lance Duvall
// Project: <https://github.com/lanz/nessus-mcp>
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

func TestVersionFlag(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run([]string{"-version"}, noEnv, &out, &errOut); code != 0 {
		t.Fatalf("exit code %d, stderr %q", code, errOut.String())
	}
	if !strings.HasPrefix(out.String(), "nessus-mcp ") {
		t.Errorf("version output = %q", out.String())
	}
}

func TestUnknownFlag(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run([]string{"-nope"}, noEnv, &out, &errOut); code != 2 {
		t.Errorf("exit code %d, want 2", code)
	}
	if out.Len() != 0 {
		t.Errorf("wrote to stdout: %q", out.String())
	}
}

func noEnv(string) string { return "" }

func TestBadPrefix(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run([]string{"-env-prefix", "nessus; rm"}, noEnv, &out, &errOut); code != 2 {
		t.Errorf("exit code %d, want 2", code)
	}
}

func TestConnectReportsConfigProblems(t *testing.T) {
	env := map[string]map[string]string{
		"no URL":       {},
		"http":         {"X_URL": "http://scanner:8834", "X_ACCESS_KEY": "a", "X_SECRET_KEY": "b"},
		"missing keys": {"X_URL": "https://scanner:8834"},
		"bad insecure": {"X_URL": "https://scanner:8834", "X_ACCESS_KEY": "a", "X_SECRET_KEY": "b", "X_INSECURE": "maybe"},
	}
	for name, vars := range env {
		var errOut bytes.Buffer
		sc := connect(context.Background(), "X", func(k string) string { return vars[k] }, &errOut)
		if sc.Client != nil {
			t.Errorf("%s: got a client", name)
		}
		if name != "no URL" && sc.ConfigErr == nil {
			t.Errorf("%s: no config error", name)
		}
		if strings.Contains(errOut.String(), "secret") && name != "missing keys" {
			t.Errorf("%s: stderr %q", name, errOut.String())
		}
	}
}

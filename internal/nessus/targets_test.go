// Copyright (C) 2026 Lance Duvall
// Project: <https://github.com/lanz/nessus-mcp>
// SPDX-License-Identifier: GPL-3.0-or-later

package nessus

import (
	"context"
	"net/http"
	"strings"
	"testing"
)

// A scan that takes targets from anywhere but its text list can't be checked, including
// from a source this client doesn't know.
func TestTargetsRefuseOtherSources(t *testing.T) {
	for _, c := range []struct {
		inputs, want string
	}{
		{`{"id": "text_targets", "default": "192.0.2.5"}, {"id": "description", "default": "x"}`, ""},
		{`{"id": "text_targets", "default": "192.0.2.5"}, {"id": "file_targets", "default": "list.txt"}`, "an uploaded target file"},
		{`{"id": "text_targets", "default": "192.0.2.5"}, {"id": "dynamic_targets", "default": ["a"]}`, "targets from dynamic_targets"},
		{`{"id": "text_targets", "default": "192.0.2.5"}, {"id": "Cloud_Assets", "default": {"x": 1}}`, "Cloud_Assets"},
		{`{"id": "text_targets", "default": "192.0.2.5"}, {"id": "dynamic_targets", "default": ""}`, ""},
	} {
		body := `{"settings": {"basic": {"inputs": [` + c.inputs + `]}}}`
		srv := scanner(t, map[string]http.HandlerFunc{"GET /editor/scan/7": func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(body))
		}})
		got, err := newClient(t, srv, nil).Targets(context.Background(), 7)
		if err != nil {
			t.Fatal(err)
		}
		if got.Text != "192.0.2.5" || !strings.Contains(got.Unverifiable, c.want) || (c.want == "") != (got.Unverifiable == "") {
			t.Errorf("%s: %+v", c.inputs, got)
		}
	}
}

// Inputs nested in the editor's groups and sections are read too, so a source of
// targets there is refused like one at the top level.
func TestTargetsNestedInputs(t *testing.T) {
	for name, body := range map[string]string{
		"in a group": `{"settings": {"basic": {"inputs": [{"id": "text_targets", "default": "192.0.2.5"}],
			"groups": [{"name": "g", "inputs": [{"id": "file_targets", "default": "list.txt"}]}]}}}`,
		"in a group's section": `{"settings": {"basic": {"inputs": [{"id": "text_targets", "default": "192.0.2.5"}],
			"groups": [{"name": "g", "sections": [{"name": "s", "inputs": [{"id": "target_groups", "default": [3]}]}]}]}}}`,
		"text in a group": `{"settings": {"basic": {"groups": [{"inputs": [{"id": "text_targets", "default": "192.0.2.5"},
			{"id": "tag_targets", "default": ["os:linux"]}]}]}}}`,
	} {
		srv := scanner(t, map[string]http.HandlerFunc{"GET /editor/scan/7": func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(body))
		}})
		got, err := newClient(t, srv, nil).Targets(context.Background(), 7)
		if err != nil {
			t.Fatal(err)
		}
		if got.Text != "192.0.2.5" || !got.TextInput || got.Unverifiable == "" {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

// The fingerprint follows the scan's settings, whatever order the editor lists them in.
func TestTargetsFingerprint(t *testing.T) {
	fingerprint := func(body string) string {
		t.Helper()
		srv := scanner(t, map[string]http.HandlerFunc{"GET /editor/scan/7": func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(body))
		}})
		got, err := newClient(t, srv, nil).Targets(context.Background(), 7)
		if err != nil {
			t.Fatal(err)
		}
		return got.Fingerprint
	}
	a := fingerprint(`{"settings": {"basic": {"inputs": [{"id": "text_targets", "default": "192.0.2.5"}]}, "discovery": {"x": 1}}}`)
	b := fingerprint(`{"settings": {"discovery": {"x": 1}, "basic": {"inputs": [{"id": "text_targets", "default": "192.0.2.5"}]}}}`)
	c := fingerprint(`{"settings": {"basic": {"inputs": [{"id": "text_targets", "default": "192.0.2.5"}]}, "discovery": {"x": 2}}}`)
	if a == "" || a != b || a == c {
		t.Errorf("fingerprints %q, %q, %q", a, b, c)
	}
}

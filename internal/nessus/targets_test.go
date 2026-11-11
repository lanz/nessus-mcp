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

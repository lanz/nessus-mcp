// Copyright (C) 2026 Lance Duvall
// Project: <https://github.com/lanz/nessus-mcp>
// SPDX-License-Identifier: GPL-3.0-or-later

package nessus

import (
	"bytes"
	"encoding/json"
	"strconv"
	"strings"
	"time"
)

// Score is a number the API sends either as a JSON number or as a numeric string
// (vpr_score and epss_score arrive as "8.4"), or as null. Nil means absent.
type Score struct{ v *float64 }

// UnmarshalJSON accepts a number, a numeric string, an empty string or null.
func (s *Score) UnmarshalJSON(b []byte) error {
	b = bytes.TrimSpace(b)
	if bytes.Equal(b, []byte("null")) {
		s.v = nil
		return nil
	}
	var text string
	if err := json.Unmarshal(b, &text); err != nil {
		text = string(b)
	}
	f, err := strconv.ParseFloat(strings.TrimSpace(text), 64)
	if err != nil {
		s.v = nil // not a number: treat as absent rather than failing the whole response
		return nil
	}
	s.v = &f
	return nil
}

// Ptr returns the value, or nil when it's absent.
func (s Score) Ptr() *float64 { return s.v }

// Time is a timestamp the API sends either as Unix seconds or, for imported scans, as
// text in the scanner's local time ("Fri Jan  2 10:20:30 2026").
type Time struct {
	Unix int64
	Text string
}

// UnmarshalJSON accepts Unix seconds (number or numeric string), ANSI C text, or null.
func (t *Time) UnmarshalJSON(b []byte) error {
	*t = Time{}
	b = bytes.TrimSpace(b)
	if bytes.Equal(b, []byte("null")) {
		return nil
	}
	var text string
	if err := json.Unmarshal(b, &text); err != nil {
		text = string(b)
	}
	text = strings.TrimSpace(text)
	if n, err := strconv.ParseInt(text, 10, 64); err == nil {
		t.Unix = n
		return nil
	}
	t.Text = text
	return nil
}

// String formats the time as RFC 3339 for Unix seconds. Text times are returned as sent,
// because they're in the scanner's local zone, which the API doesn't state.
func (t Time) String() string {
	if t.Unix > 0 {
		return time.Unix(t.Unix, 0).UTC().Format(time.RFC3339)
	}
	return t.Text
}

// Copyright (C) 2026 Lance Duvall
// Project: <https://github.com/lanz/nessus-mcp>
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"errors"
	"io"
	"strings"
	"testing"
)

func TestMaskedLine(t *testing.T) {
	for _, c := range []struct {
		name, keys, want, echo string
		err                    error
	}{
		{"typed", "abc\r", "abc", "***", nil},
		{"pasted, with bracketed paste", "\x1b[200~0123abcd\x1b[201~\r", "0123abcd", "********", nil},
		{"backspace", "abx\x7fc\r", "abc", "***\b \b*", nil},
		{"backspace on empty", "\x08a\n", "a", "*", nil},
		{"arrow keys ignored", "a\x1b[Db\r", "ab", "**", nil},
		{"Ctrl+U clears", "abc\x15de\r", "de", "***\b \b\b \b\b \b**", nil},
		{"one * per character", "éa\r", "éa", "**", nil},
		{"Ctrl+C", "ab\x03", "", "**", errInterrupted},
		{"Ctrl+D on empty", "\x04", "", "", io.EOF},
		{"end of input after text", "abc", "abc", "***", nil},
	} {
		var echo strings.Builder
		got, err := maskedLine(strings.NewReader(c.keys), &echo)
		if got != c.want || !errors.Is(err, c.err) || echo.String() != c.echo {
			t.Errorf("%s: %q, %v, echo %q; want %q, %v, %q", c.name, got, err, echo.String(), c.want, c.err, c.echo)
		}
	}
}

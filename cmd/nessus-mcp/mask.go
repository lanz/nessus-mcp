// Copyright (C) 2026 Lance Duvall
// Project: <https://github.com/lanz/nessus-mcp>
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"errors"
	"io"
	"os"
	"unicode/utf8"

	"golang.org/x/term"
)

// errInterrupted is returned when Ctrl+C is pressed at a masked prompt.
var errInterrupted = errors.New("interrupted")

// readMasked reads a line from a terminal without echoing it, showing * for each
// character instead, so it's clear the typing (or the paste) arrived.
func readMasked(f *os.File, w io.Writer) (string, error) {
	fd := int(f.Fd())
	state, err := term.MakeRaw(fd)
	if err != nil {
		// No raw mode: fall back to reading with no echo at all.
		b, err := term.ReadPassword(fd)
		return string(b), err
	}
	defer func() { _ = term.Restore(fd, state) }()
	return maskedLine(f, w)
}

// maskedLine reads keys up to Enter, echoing * for each character and erasing one for
// Backspace. Ctrl+U clears the line, Ctrl+C interrupts, Ctrl+D on an empty line is the
// end of input, and escape sequences (arrow keys, bracketed paste) are ignored.
func maskedLine(r io.Reader, w io.Writer) (string, error) {
	var line []byte
	erase := func(n int) {
		for range n {
			_, _ = io.WriteString(w, "\b \b")
		}
	}
	// esc is 0 outside an escape sequence, 1 after ESC, and 2 inside a CSI sequence
	// (ESC [ or ESC O), which ends with a byte from @ to ~.
	esc := 0
	buf := make([]byte, 256)
	for {
		n, err := r.Read(buf)
		for _, c := range buf[:n] {
			switch {
			case esc == 1:
				esc = 0
				if c == '[' || c == 'O' {
					esc = 2
				}
				continue
			case esc == 2:
				if c >= 0x40 && c <= 0x7e {
					esc = 0
				}
				continue
			}
			switch c {
			case '\r', '\n':
				return string(line), nil
			case 3: // Ctrl+C
				return "", errInterrupted
			case 4: // Ctrl+D
				if len(line) == 0 {
					return "", io.EOF
				}
			case 0x1b:
				esc = 1
			case 0x15: // Ctrl+U
				erase(utf8.RuneCount(line))
				line = line[:0]
			case 0x7f, 0x08: // Backspace
				if len(line) > 0 {
					_, size := utf8.DecodeLastRune(line)
					line = line[:len(line)-size]
					erase(1)
				}
			default:
				if c < 0x20 {
					continue // other control keys
				}
				line = append(line, c)
				// One * per character: UTF-8 continuation bytes don't start one.
				if c < 0x80 || c >= 0xc0 {
					_, _ = io.WriteString(w, "*")
				}
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) && len(line) > 0 {
				return string(line), nil
			}
			return "", err
		}
	}
}

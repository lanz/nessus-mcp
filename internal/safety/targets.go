// Copyright (C) 2026 Lance Duvall
// Project: <https://github.com/lanz/nessus-mcp>
// SPDX-License-Identifier: GPL-3.0-or-later

// Package safety holds the guards around the tools that change a scanner: the target
// allowlist and the audit log.
package safety

import (
	"cmp"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// Allowlist is the set of targets the write tools may scan. Every target of a scan must
// fall entirely inside it; anything that can't be parsed is refused.
type Allowlist struct {
	spans    []span   // merged address intervals, IPv4 and IPv6
	hosts    []string // exact host names, lower case
	suffixes []string // ".example.com" for "*.example.com"
}

type span struct{ lo, hi netip.Addr }

// maxAllowOctets bounds how many ranges one octet-range entry may stand for, such as
// 10.0-255.0-255.1-20; a larger set is better written as CIDR blocks.
const maxAllowOctets = 4096

// ParseAllowlist reads a comma-, semicolon-, or whitespace-separated list of IP
// addresses, CIDR blocks, address ranges (192.0.2.1-192.0.2.20 or 192.0.2.1-20), IPv4
// octet ranges (192.0.2-3.1-20, 192.0.2/3.1-20, or 192.0.2.*), host names, and wildcard
// domains (*.lab.example.com). Dashes typed or pasted as en or em dashes count as
// hyphens, and spaces around a range's hyphen are ignored.
//
// The octet forms are for the allowlist only: a scan's own targets are checked in the
// forms Nessus accepts.
func ParseAllowlist(s string) (*Allowlist, error) {
	a := &Allowlist{}
	for _, entry := range split(normalizeList(s)) {
		if strings.HasPrefix(entry, "*.") {
			// A trailing dot (a fully qualified name) means the same domain.
			domain := strings.ToLower(strings.TrimSuffix(entry[1:], "."))
			if len(domain) < 2 || !validHost(domain[1:]) {
				return nil, fmt.Errorf("allowlist entry %q isn't a valid wildcard domain", entry)
			}
			a.suffixes = append(a.suffixes, domain)
			continue
		}
		sp, ok, err := addrSpan(entry)
		if ok {
			a.spans = append(a.spans, sp)
			continue
		}
		if spans, octetOK, octetErr := allowOctets(entry); octetOK {
			if octetErr != nil {
				return nil, fmt.Errorf("allowlist entry %q: %w", entry, octetErr)
			}
			a.spans = append(a.spans, spans...)
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("allowlist entry %q: %w; %s", entry, err, formats)
		}
		if !validHost(entry) {
			return nil, fmt.Errorf("allowlist entry %q isn't an IP address, CIDR block, range, or host name; %s", entry, formats)
		}
		// Targets are compared without a trailing dot, so the allowlist drops it too.
		a.hosts = append(a.hosts, strings.ToLower(strings.TrimSuffix(entry, ".")))
	}
	if a.Empty() {
		return nil, errors.New("the target allowlist is empty")
	}
	a.spans = merge(a.spans)
	return a, nil
}

// formats lists the allowlist's forms, for errors.
const formats = "use forms such as 192.0.2.0/24, 192.0.2.1-192.0.2.20, 192.0.2.1-20, 192.0.2-3.1-20, 192.0.2.*, " +
	"scanner.example.com, or *.lab.example.com"

// normalizeList turns the dashes word processors and chat apps substitute for hyphens
// into hyphens, semicolons into commas, and "a - b" into "a-b", so a pasted list reads as
// typed.
func normalizeList(s string) string {
	s = strings.NewReplacer("‐", "-", "‑", "-", "‒", "-", "–", "-", "—", "-", "−", "-",
		";", ",").Replace(s)
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '-' {
			// Drop the spaces on both sides of the hyphen.
			trimmed := strings.TrimRight(b.String(), " \t")
			b.Reset()
			b.WriteString(trimmed)
			b.WriteByte('-')
			for i+1 < len(s) && (s[i+1] == ' ' || s[i+1] == '\t') {
				i++
			}
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// allowOctets parses an IPv4 address whose octets may be ranges (2-3), lists of
// alternatives (2/3, in the first three octets only, since a slash in the last is a CIDR
// block), or * for any. ok is false when s isn't in that form at all.
func allowOctets(s string) (spans []span, ok bool, err error) {
	parts := strings.Split(s, ".")
	if len(parts) != 4 || strings.Trim(s, "0123456789.-/*") != "" || !strings.ContainsAny(s, "-/*") {
		return nil, false, nil
	}
	var octets [4][][2]int
	for i, part := range parts {
		alternatives := []string{part}
		if i < 3 {
			alternatives = strings.Split(part, "/")
		} else if strings.Contains(part, "/") {
			return nil, false, nil
		}
		for _, alt := range alternatives {
			lo, hi, err := octetRange(alt)
			if err != nil {
				return nil, true, fmt.Errorf("octet %q: %w", part, err)
			}
			octets[i] = append(octets[i], [2]int{lo, hi})
		}
	}
	// One span for each combination of the first three octets, across the last.
	count := 1
	for i := range 3 {
		n := 0
		for _, r := range octets[i] {
			n += r[1] - r[0] + 1
		}
		count *= n
		if count*len(octets[3]) > maxAllowOctets {
			return nil, true, errors.New("too many addresses for one entry; use CIDR blocks")
		}
	}
	var walk func(i int, prefix [4]byte)
	walk = func(i int, prefix [4]byte) {
		if i == 3 {
			for _, r := range octets[3] {
				lo, hi := prefix, prefix
				lo[3], hi[3] = byte(r[0]), byte(r[1])
				spans = append(spans, span{netip.AddrFrom4(lo), netip.AddrFrom4(hi)})
			}
			return
		}
		for _, r := range octets[i] {
			for v := r[0]; v <= r[1]; v++ {
				prefix[i] = byte(v)
				walk(i+1, prefix)
			}
		}
	}
	walk(0, [4]byte{})
	return spans, true, nil
}

// octetRange parses one octet: a number, lo-hi, or *.
func octetRange(s string) (int, int, error) {
	if s == "*" {
		return 0, 255, nil
	}
	num := func(v string) (int, error) {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 || n > 255 || strconv.Itoa(n) != v {
			return 0, fmt.Errorf("%q isn't a number from 0 to 255", v)
		}
		return n, nil
	}
	loText, hiText, isRange := strings.Cut(s, "-")
	lo, err := num(loText)
	if err != nil {
		return 0, 0, err
	}
	if !isRange {
		return lo, lo, nil
	}
	hi, err := num(hiText)
	if err != nil {
		return 0, 0, err
	}
	if hi < lo {
		return 0, 0, fmt.Errorf("the range %s ends before it starts", s)
	}
	return lo, hi, nil
}

// String lists the allowlist as it was read: merged address ranges, written as a CIDR
// block or a single address where they are one, then host names, then wildcard domains.
// ParseAllowlist reads it back as the same allowlist.
func (a *Allowlist) String() string {
	if a == nil {
		return ""
	}
	var out []string
	for _, s := range a.spans {
		switch {
		case s.lo == s.hi:
			out = append(out, s.lo.String())
		case isPrefix(s):
			out = append(out, netip.PrefixFrom(s.lo, prefixBits(s)).String())
		case s.lo.Is4() && sameFirstThree(s.lo.As4(), s.hi.As4()):
			// The short form: 192.0.2.1-20.
			out = append(out, fmt.Sprintf("%s-%d", s.lo, s.hi.As4()[3]))
		default:
			out = append(out, s.lo.String()+"-"+s.hi.String())
		}
	}
	out = append(out, a.hosts...)
	for _, suffix := range a.suffixes {
		out = append(out, "*"+suffix)
	}
	return strings.Join(out, ", ")
}

// prefixBits is the length of the CIDR block that starts at s.lo and is as large as s,
// if s is one.
func prefixBits(s span) int {
	for bits := 0; bits <= s.lo.BitLen(); bits++ {
		if p := netip.PrefixFrom(s.lo, bits); p.Masked().Addr() == s.lo && lastAddr(p) == s.hi {
			return bits
		}
	}
	return -1
}

func isPrefix(s span) bool { return prefixBits(s) >= 0 }

func sameFirstThree(a, b [4]byte) bool { return a[0] == b[0] && a[1] == b[1] && a[2] == b[2] }

// Empty reports whether the allowlist permits nothing.
func (a *Allowlist) Empty() bool {
	return a == nil || len(a.spans)+len(a.hosts)+len(a.suffixes) == 0
}

// Check returns an error naming every target, in a Nessus target list, that isn't
// entirely inside the allowlist or can't be parsed. An empty list is refused too: a scan
// whose targets can't be seen can't be checked.
func (a *Allowlist) Check(targets string) error {
	list := split(targets)
	if len(list) == 0 {
		return errors.New("no targets to check")
	}
	var bad []string
	for _, t := range list {
		if !a.allows(t) {
			bad = append(bad, t)
		}
	}
	if len(bad) > 0 {
		if len(bad) > 10 {
			bad = append(bad[:10], fmt.Sprintf("and %d more", len(bad)-10))
		}
		return fmt.Errorf("targets outside the allowlist (NESSUS_MCP_ALLOWED_TARGETS): %s", strings.Join(bad, ", "))
	}
	return nil
}

func (a *Allowlist) allows(target string) bool {
	if a.Empty() {
		return false
	}
	sp, ok, err := addrSpan(target)
	if err != nil {
		return false
	}
	if ok {
		if embedsIPv4(sp) {
			return false
		}
		for _, s := range a.spans {
			if s.lo.BitLen() == sp.lo.BitLen() && s.lo.Compare(sp.lo) <= 0 && sp.hi.Compare(s.hi) <= 0 {
				return true
			}
		}
		return false
	}
	if !validHost(target) {
		return false
	}
	host := strings.ToLower(strings.TrimSuffix(target, "."))
	if slices.Contains(a.hosts, host) {
		return true
	}
	for _, suffix := range a.suffixes {
		if strings.HasSuffix(host, suffix) && len(host) > len(suffix) {
			return true
		}
	}
	return false
}

// split breaks a target list on commas and whitespace.
func split(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' || r == '\n' || r == '\r' })
}

// addrSpan parses an IP, CIDR or range. ok is false when s isn't address-shaped at all
// (it may be a host name); err is set when it looks like an address but is invalid.
func addrSpan(s string) (span, bool, error) {
	// An IPv6 zone (fe80::1%eth0) can hold any bytes, which netip accepts without
	// checking, so text after the % could carry a CIDR length, a range, or another
	// target that Nessus might read. No allowlist or scan target needs one.
	if strings.Contains(s, "%") {
		return span{}, false, errors.New("IPv6 zones (%) aren't accepted; write the address without one")
	}
	if p, err := netip.ParsePrefix(s); err == nil {
		p = p.Masked()
		return span{p.Addr(), lastAddr(p)}, true, nil
	} else if strings.Contains(s, "/") && looksNumeric(s) {
		return span{}, false, errors.New("invalid CIDR block")
	}
	if a, err := netip.ParseAddr(s); err == nil {
		return span{a, a}, true, nil
	}
	if lo, hi, found := strings.Cut(s, "-"); found && looksNumeric(lo) {
		start, err := netip.ParseAddr(lo)
		if err != nil {
			return span{}, false, errors.New("invalid range start")
		}
		end, err := netip.ParseAddr(hi)
		if err != nil && start.Is4() && !strings.Contains(hi, ".") {
			// Short form: 192.0.2.1-20 ends at 192.0.2.20.
			octets := start.As4()
			var n int
			if _, scanErr := fmt.Sscanf(hi, "%d", &n); scanErr != nil || n < 0 || n > 255 || fmt.Sprint(n) != hi {
				return span{}, false, errors.New("invalid range end")
			}
			octets[3] = byte(n)
			end, err = netip.AddrFrom4(octets), nil
		}
		if err != nil || end.BitLen() != start.BitLen() || end.Less(start) {
			return span{}, false, errors.New("invalid range")
		}
		return span{start, end}, true, nil
	}
	if looksNumeric(s) {
		return span{}, false, errors.New("invalid IP address")
	}
	return span{}, false, nil
}

// embedded4 are the IPv6 blocks that carry an IPv4 address: mapped (::ffff:a.b.c.d) and
// the old compatible form (::a.b.c.d), and the NAT64 prefixes. Nessus, or a NAT64
// gateway, may reach the IPv4 address inside, so a target in them would get past an
// allowlist that only has IPv6 entries.
var embedded4 = []netip.Prefix{
	netip.MustParsePrefix("::ffff:0:0/96"), netip.MustParsePrefix("::/96"),
	// NAT64 (RFC 6052 and RFC 8215): a gateway turns these into the IPv4 address inside.
	netip.MustParsePrefix("64:ff9b::/96"), netip.MustParsePrefix("64:ff9b:1::/48"),
}

// embedsIPv4 reports whether a target's span reaches into embedded4, other than :: and
// ::1 on their own. Such targets are refused: write them as IPv4.
func embedsIPv4(sp span) bool {
	if !sp.lo.Is6() {
		return false
	}
	if sp.lo == sp.hi && (sp.lo == netip.IPv6Unspecified() || sp.lo == netip.IPv6Loopback()) {
		return false
	}
	for _, p := range embedded4 {
		if sp.lo.Compare(lastAddr(p)) <= 0 && p.Addr().Compare(sp.hi) <= 0 {
			return true
		}
	}
	return false
}

func looksNumeric(s string) bool {
	return s != "" && strings.Trim(s, "0123456789.:/abcdefABCDEF-") == "" && strings.ContainsAny(s, ".:") && strings.ContainsAny(s[:1], "0123456789:")
}

func lastAddr(p netip.Prefix) netip.Addr {
	b := p.Addr().AsSlice()
	for i := p.Bits(); i < len(b)*8; i++ {
		b[i/8] |= 1 << (7 - uint(i%8))
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}

func merge(spans []span) []span {
	slices.SortFunc(spans, func(x, y span) int {
		return cmp.Or(cmp.Compare(x.lo.BitLen(), y.lo.BitLen()), x.lo.Compare(y.lo))
	})
	var out []span
	for _, s := range spans {
		if n := len(out); n > 0 && out[n-1].lo.BitLen() == s.lo.BitLen() &&
			(s.lo.Compare(out[n-1].hi) <= 0 || (out[n-1].hi.Next().IsValid() && s.lo == out[n-1].hi.Next())) {
			if out[n-1].hi.Less(s.hi) {
				out[n-1].hi = s.hi
			}
			continue
		}
		out = append(out, s)
	}
	return out
}

// validHost reports whether s is a plausible DNS host name.
func validHost(s string) bool {
	s = strings.TrimSuffix(s, ".")
	if s == "" || len(s) > 253 {
		return false
	}
	for _, label := range strings.Split(s, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if !(r == '-' || r == '_' || r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z') {
				return false
			}
		}
	}
	// All-numeric dotted names are malformed addresses, not hosts.
	return strings.Trim(s, "0123456789.") != ""
}

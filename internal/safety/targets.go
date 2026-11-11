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

// ParseAllowlist reads a comma- or whitespace-separated list of IP addresses, CIDR
// blocks, address ranges (192.0.2.1-192.0.2.20 or 192.0.2.1-20), host names and
// wildcard domains (*.lab.example.com).
func ParseAllowlist(s string) (*Allowlist, error) {
	a := &Allowlist{}
	for _, entry := range split(s) {
		if strings.HasPrefix(entry, "*.") {
			domain := strings.ToLower(entry[1:])
			if !validHost(domain[1:]) {
				return nil, fmt.Errorf("allowlist entry %q isn't a valid wildcard domain", entry)
			}
			a.suffixes = append(a.suffixes, domain)
			continue
		}
		if sp, ok, err := addrSpan(entry); err != nil {
			return nil, fmt.Errorf("allowlist entry %q: %w", entry, err)
		} else if ok {
			a.spans = append(a.spans, sp)
			continue
		}
		if !validHost(entry) {
			return nil, fmt.Errorf("allowlist entry %q isn't an IP address, CIDR block, range or host name", entry)
		}
		a.hosts = append(a.hosts, strings.ToLower(entry))
	}
	if a.Empty() {
		return nil, errors.New("the target allowlist is empty")
	}
	a.spans = merge(a.spans)
	return a, nil
}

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
// the old compatible form (::a.b.c.d). Nessus may scan the IPv4 address inside, so a
// target in them would get past an allowlist that only has IPv6 entries.
var embedded4 = []netip.Prefix{netip.MustParsePrefix("::ffff:0:0/96"), netip.MustParsePrefix("::/96")}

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

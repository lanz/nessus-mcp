// Copyright (C) 2026 Lance Duvall
// Project: <https://github.com/lanz/nessus-mcp>
// SPDX-License-Identifier: GPL-3.0-or-later

package safety

import (
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

// Target kinds, from ParseTarget.
const (
	KindAddress      = "address"       // an IP, CIDR block, netmask, range or octet range
	KindHostname     = "hostname"      // a DNS name
	KindHostnameMask = "hostname-mask" // www.example.com/24: the network depends on DNS
	KindLink6        = "link6"         // IPv6 link-local discovery on an interface
	KindUnknown      = "unknown"       // anything else
)

// maxOctetSpans caps how many intervals an octet range (192.0.0-255.1-20) expands to.
// Larger ones are matched by their bounding interval and marked approximate.
const maxOctetSpans = 4096

var (
	bracketRE  = regexp.MustCompile(`^(.*)\[([^\]]+)\]$`)
	ipv4PortRE = regexp.MustCompile(`^(\d{1,3}(?:\.\d{1,3}){3}):\d{1,5}$`)
	octetRE    = regexp.MustCompile(`^(\d{1,3}(?:-\d{1,3})?)\.(\d{1,3}(?:-\d{1,3})?)\.(\d{1,3}(?:-\d{1,3})?)\.(\d{1,3}(?:-\d{1,3})?)$`)
	hostMaskRE = regexp.MustCompile(`^([A-Za-z0-9_.-]+)/(\d{1,3}|\d{1,3}(?:\.\d{1,3}){3})$`)
)

// Target is one entry of a Nessus target list, parsed for matching.
type Target struct {
	Raw         string
	Kind        string
	Host        string // lower case, for host names
	Approximate bool   // a very large octet range, matched by its bounds
	spans       []span
}

// SplitTargets breaks a Nessus target list on commas and whitespace.
func SplitTargets(s string) []string { return split(s) }

// ParseTarget classifies one target in the formats Nessus accepts: IPv4 and IPv6
// addresses, CIDR blocks, netmasks (192.0.2.0/255.255.255.0), ranges (192.0.2.1-20 or
// 192.0.2.1-192.0.2.20), octet ranges (192.0.2-3.1-20), host names, quoted host names,
// host names with a mask, "label[address]", an IPv4 address with a port, and link6.
func ParseTarget(raw string) Target {
	token := strings.TrimSpace(raw)
	t := Target{Raw: raw, Kind: KindUnknown}
	if len(token) > 2 && token[0] == '\'' && token[len(token)-1] == '\'' {
		// Quoting makes Nessus treat the target as a host name.
		if host := token[1 : len(token)-1]; validHost(host) {
			t.Kind, t.Host = KindHostname, strings.ToLower(strings.TrimSuffix(host, "."))
		}
		return t
	}
	if m := bracketRE.FindStringSubmatch(token); m != nil {
		inner := ParseTarget(m[2])
		inner.Raw = raw
		return inner
	}
	if strings.HasPrefix(strings.ToLower(token), "link6") {
		t.Kind = KindLink6
		return t
	}
	if m := ipv4PortRE.FindStringSubmatch(token); m != nil {
		token = m[1]
	}
	if sp, ok := netmaskSpan(token); ok {
		t.Kind, t.spans = KindAddress, []span{sp}
		return t
	}
	if sp, ok, err := addrSpan(token); err == nil && ok {
		t.Kind, t.spans = KindAddress, []span{sp}
		return t
	}
	if spans, approx, ok := octetSpans(token); ok {
		t.Kind, t.spans, t.Approximate = KindAddress, merge(spans), approx
		return t
	}
	if !strings.ContainsFunc(token, func(r rune) bool { return r == '_' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' }) {
		return t // digits, dots and dashes only: a malformed address, not a host
	}
	if m := hostMaskRE.FindStringSubmatch(token); m != nil && validHost(m[1]) {
		t.Kind, t.Host = KindHostnameMask, strings.ToLower(strings.TrimSuffix(m[1], "."))
		return t
	}
	if validHost(token) {
		t.Kind, t.Host = KindHostname, strings.ToLower(strings.TrimSuffix(token, "."))
	}
	return t
}

// Match relations, strongest first.
const (
	MatchExact    = "exact"         // the same address, interval or host name
	MatchContains = "contains"      // the scan target includes all of the query
	MatchWithin   = "within"        // the scan target is part of the query
	MatchOverlaps = "overlaps"      // some addresses are shared
	MatchPossible = "possible"      // the same short host name, and one side has no domain
	MatchHostMask = "possible-mask" // a host name with a mask; the network depends on DNS
)

// Match reports how a scan target relates to a query target, or "" when it doesn't.
// Addresses match addresses, and host names match host names: nothing is resolved.
func Match(query, target Target) string {
	switch {
	case query.Kind == KindAddress && target.Kind == KindAddress:
		return matchSpans(query.spans, target.spans)
	case query.Kind == KindHostname && target.Kind == KindHostname:
		return matchHost(query.Host, target.Host)
	case query.Kind == KindHostname && target.Kind == KindHostnameMask:
		if matchHost(query.Host, target.Host) != "" {
			return MatchHostMask
		}
	}
	return ""
}

func matchHost(q, t string) string {
	switch {
	case q == t:
		return MatchExact
	case (!strings.Contains(q, ".") || !strings.Contains(t, ".")) && strings.SplitN(q, ".", 2)[0] == strings.SplitN(t, ".", 2)[0]:
		return MatchPossible
	}
	return ""
}

// matchSpans compares two targets' intervals, which ParseTarget has already merged. It
// doesn't modify them, so one parsed query can be matched from several goroutines.
func matchSpans(q, t []span) string {
	overlap := false
	for _, a := range q {
		for _, b := range t {
			if a.lo.BitLen() == b.lo.BitLen() && a.lo.Compare(b.hi) <= 0 && b.lo.Compare(a.hi) <= 0 {
				overlap = true
			}
		}
	}
	switch {
	case !overlap:
		return ""
	case len(q) == len(t) && equalSpans(q, t):
		return MatchExact
	case covers(t, q):
		return MatchContains
	case covers(q, t):
		return MatchWithin
	}
	return MatchOverlaps
}

func equalSpans(a, b []span) bool {
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// covers reports whether every interval in inner lies inside one interval of outer. Both
// are merged, so an interval can't straddle two outer ones without leaving a gap.
func covers(outer, inner []span) bool {
	for _, in := range inner {
		ok := false
		for _, out := range outer {
			if out.lo.BitLen() == in.lo.BitLen() && out.lo.Compare(in.lo) <= 0 && in.hi.Compare(out.hi) <= 0 {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	return true
}

// netmaskSpan parses 192.0.2.0/255.255.255.0.
func netmaskSpan(s string) (span, bool) {
	addr, mask, found := strings.Cut(s, "/")
	if !found || !strings.Contains(mask, ".") {
		return span{}, false
	}
	a, err1 := netip.ParseAddr(addr)
	m, err2 := netip.ParseAddr(mask)
	if err1 != nil || err2 != nil || !a.Is4() || !m.Is4() {
		return span{}, false
	}
	b := m.As4()
	bits := 0
	v := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
	for v&0x80000000 != 0 {
		bits++
		v <<= 1
	}
	if v != 0 {
		return span{}, false // not a contiguous mask
	}
	p := netip.PrefixFrom(a, bits).Masked()
	return span{p.Addr(), lastAddr(p)}, true
}

// octetSpans expands 192.0.2-3.1-20 into one interval per combination of the first three
// octets.
func octetSpans(s string) ([]span, bool, bool) {
	m := octetRE.FindStringSubmatch(s)
	if m == nil {
		return nil, false, false
	}
	var lo, hi [4]int
	for i, part := range m[1:] {
		a, b, found := strings.Cut(part, "-")
		x, err := strconv.Atoi(a)
		if err != nil || x > 255 {
			return nil, false, false
		}
		y := x
		if found {
			if y, err = strconv.Atoi(b); err != nil || y > 255 || y < x {
				return nil, false, false
			}
		}
		lo[i], hi[i] = x, y
	}
	addr := func(a, b, c, d int) netip.Addr { return netip.AddrFrom4([4]byte{byte(a), byte(b), byte(c), byte(d)}) }
	if (hi[0]-lo[0]+1)*(hi[1]-lo[1]+1)*(hi[2]-lo[2]+1) > maxOctetSpans {
		return []span{{addr(lo[0], lo[1], lo[2], lo[3]), addr(hi[0], hi[1], hi[2], hi[3])}}, true, true
	}
	var out []span
	for a := lo[0]; a <= hi[0]; a++ {
		for b := lo[1]; b <= hi[1]; b++ {
			for c := lo[2]; c <= hi[2]; c++ {
				out = append(out, span{addr(a, b, c, lo[3]), addr(a, b, c, hi[3])})
			}
		}
	}
	return out, false, true
}

package firewall

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// Address and port texts, read the same way for a vendor's rules and for
// the test rules of a what-if.

// isAny reports whether a rule field means "any".
func isAny(s string) bool { return s == "" || strings.EqualFold(s, "any") }

// ParsePrefix accepts a CIDR or a single address.
func ParsePrefix(s string) (netip.Prefix, bool) {
	s = strings.TrimSpace(s)
	if p, err := netip.ParsePrefix(s); err == nil {
		return p.Masked(), true
	}
	if a, err := netip.ParseAddr(s); err == nil {
		return netip.PrefixFrom(a, a.BitLen()), true
	}
	return netip.Prefix{}, false
}

// ParsePorts reads "any", "443", "1024-65535" or "80, 443"; any is nil.
func ParsePorts(s string) ([]PortRange, error) {
	s = strings.TrimSpace(s)
	if isAny(s) {
		return nil, nil
	}
	var out []PortRange
	for _, t := range strings.Split(s, ",") {
		a, b, isRange := strings.Cut(strings.TrimSpace(t), "-")
		if !isRange {
			b = a
		}
		from, err1 := strconv.ParseUint(strings.TrimSpace(a), 10, 16)
		to, err2 := strconv.ParseUint(strings.TrimSpace(b), 10, 16)
		if err1 != nil || err2 != nil || to < from {
			return nil, fmt.Errorf("port %q", t)
		}
		out = append(out, PortRange{From: uint16(from), To: uint16(to)})
	}
	return out, nil
}

package meraki

import (
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/akvarelo/akvokluzo/internal/firewall"
)

// The MX logs the condition of the rule that decided, not its number:
//
//	allow ((src 192.0.2.0/24 || src 198.51.100.0/24))
//	allow udp && ((dst 192.0.2.0/24 || dst 198.51.100.0/24))
//	allow tcp && dst port >= 1024 && dst port <= 65535 && dst 192.0.2.5
//	deny all
//
// Inbound lines write 0 (allow) or 1 (deny) instead of the word.

// cond is a parsed pattern, comparable with a rule.
type cond struct {
	action   string
	protos   []string // empty when the pattern names none; "(tcp || udp)" gives two
	src, dst []netip.Prefix
	sports   []firewall.PortRange
	dports   []firewall.PortRange
}

// parsePattern reads a pattern; ok is false for text it does not know.
func parsePattern(p string) (c cond, ok bool) {
	word, rest, _ := strings.Cut(strings.TrimSpace(p), " ")
	switch word {
	case "allow", "0":
		c.action = "allow"
	case "deny", "1":
		c.action = "deny"
	default:
		return c, false
	}
	rest = strings.TrimSpace(rest)
	if rest == "" || rest == "all" {
		return c, true
	}
	var lo, hi map[string]uint16 = map[string]uint16{}, map[string]uint16{}
	for _, atom := range leaves(rest) {
		f := strings.Fields(atom)
		switch {
		case len(f) == 1 && (f[0] == "all" || f[0] == "true" || f[0] == "false"):
			// "|| false" pads some inbound patterns
		case len(f) == 1:
			c.protos = append(c.protos, f[0])
		case len(f) == 2 && (f[0] == "src" || f[0] == "dst"):
			pfx, ok := parsePrefix(f[1])
			if !ok {
				return c, false
			}
			if f[0] == "src" {
				c.src = append(c.src, pfx)
			} else {
				c.dst = append(c.dst, pfx)
			}
		case len(f) == 3 && f[1] == "port": // "dst port 443"
			n, err := strconv.ParseUint(f[2], 10, 16)
			if err != nil {
				return c, false
			}
			r := firewall.PortRange{From: uint16(n), To: uint16(n)}
			if f[0] == "src" {
				c.sports = append(c.sports, r)
			} else {
				c.dports = append(c.dports, r)
			}
		case len(f) == 4 && f[1] == "port" && (f[2] == ">=" || f[2] == "<="): // "dst port >= 1024"
			n, err := strconv.ParseUint(f[3], 10, 16)
			if err != nil {
				return c, false
			}
			if f[2] == ">=" {
				lo[f[0]] = uint16(n)
			} else {
				hi[f[0]] = uint16(n)
			}
		default:
			return c, false
		}
	}
	for side, from := range lo {
		to, ok := hi[side]
		if !ok {
			to = 65535
		}
		r := firewall.PortRange{From: from, To: to}
		if side == "src" {
			c.sports = append(c.sports, r)
		} else {
			c.dports = append(c.dports, r)
		}
	}
	for side, to := range hi {
		if _, ok := lo[side]; ok {
			continue
		}
		r := firewall.PortRange{From: 0, To: to}
		if side == "src" {
			c.sports = append(c.sports, r)
		} else {
			c.dports = append(c.dports, r)
		}
	}
	return c, true
}

// leaves flattens a condition into its atoms ("tcp", "dst 192.0.2.0/24",
// "dst port 443"). The MX writes an AND of ORs, so flat sets per field keep
// its meaning.
func leaves(expr string) []string {
	expr = strip(expr)
	for _, op := range []string{"&&", "||"} {
		if parts := splitTop(expr, op); len(parts) > 1 {
			var out []string
			for _, p := range parts {
				out = append(out, leaves(p)...)
			}
			return out
		}
	}
	return []string{expr}
}

// strip removes the brackets around a term.
func strip(s string) string {
	s = strings.TrimSpace(s)
	for len(s) >= 2 && s[0] == '(' && s[len(s)-1] == ')' && closes(s) {
		s = strings.TrimSpace(s[1 : len(s)-1])
	}
	return s
}

// closes reports whether the bracket at s[0] closes at the end.
func closes(s string) bool {
	depth := 0
	for i, ch := range s {
		switch ch {
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 && i != len(s)-1 {
				return false
			}
		}
	}
	return depth == 0
}

// splitTop splits at sep outside brackets.
func splitTop(s, sep string) []string {
	var out []string
	depth, start := 0, 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '(':
			depth++
		case ')':
			depth--
		}
		if depth == 0 && strings.HasPrefix(s[i:], sep) {
			out = append(out, s[start:i])
			start = i + len(sep)
			i += len(sep) - 1
		}
	}
	return append(out, s[start:])
}

// protocol is the single protocol of the pattern, "any" for none, "" for
// several (no outbound rule has several).
func (c cond) protocol() string {
	switch len(c.protos) {
	case 0:
		return "any"
	case 1:
		return c.protos[0]
	}
	return ""
}

// same reports whether the rule has exactly the condition of the pattern.
func (c cond) same(r firewall.Rule) bool {
	return r.Action == c.action && r.Protocol == c.protocol() &&
		samePrefixes(r.Src, c.src) && samePrefixes(r.Dst, c.dst) &&
		samePorts(r.SrcPorts, c.sports) && samePorts(r.DstPorts, c.dports)
}

func samePrefixes(a, b []netip.Prefix) bool {
	norm := func(l []netip.Prefix) []string {
		out := make([]string, 0, len(l))
		for _, p := range l {
			out = append(out, p.Masked().String())
		}
		slices.Sort(out)
		return slices.Compact(out)
	}
	return slices.Equal(norm(a), norm(b))
}

func samePorts(a, b []firewall.PortRange) bool {
	norm := func(l []firewall.PortRange) []firewall.PortRange {
		out := slices.Clone(l)
		slices.SortFunc(out, func(x, y firewall.PortRange) int { return int(x.From) - int(y.From) })
		return slices.Compact(out)
	}
	return slices.Equal(norm(a), norm(b))
}

// RuleFor finds the rule a log line came from: the first rule with exactly
// the logged condition; failing that, the first rule with the logged action
// that matches the line's connection.
func (p *Plugin) RuleFor(ev firewall.Event, rs firewall.RuleSet) (string, bool) {
	kinds := []string{firewall.Outbound}
	if ev.Direction == firewall.Inbound {
		kinds = []string{firewall.Inbound, firewall.Forward, firewall.ToFirewall}
	}
	var rules []firewall.Rule
	for _, k := range kinds {
		rules = append(rules, rs.Kind(k)...)
	}
	if c, ok := parsePattern(ev.Pattern); ok {
		for _, r := range rules {
			if c.same(r) {
				return r.Ref, true
			}
		}
		// Port forwarding: the line names the public address and port.
		if ev.Direction == firewall.Inbound && c.action == "allow" {
			if ref := inboundFor(c, ev.Conn, append(rs.Kind(firewall.Forward), rs.Kind(firewall.ToFirewall)...)); ref != "" {
				return ref, true
			}
		}
		if len(c.protos) == 0 && len(c.src)+len(c.dst)+len(c.sports)+len(c.dports) == 0 {
			for _, r := range rules {
				if r.Default && r.Action == c.action {
					return r.Ref, true
				}
			}
		}
	}
	for _, r := range rules {
		if r.Action == ev.Action && r.Matches(ev.Conn) {
			return r.Ref, false
		}
	}
	return "", false
}

// inboundFor finds the forward or service rule of an inbound allow line.
// Such lines name the public end: the firewall's or a NAT address, and the
// public port.
func inboundFor(c cond, conn firewall.Conn, rules []firewall.Rule) string {
	dsts := c.dst
	if len(dsts) == 0 && conn.Dst.IsValid() {
		dsts = []netip.Prefix{netip.PrefixFrom(conn.Dst, conn.Dst.BitLen())}
	}
	for _, r := range rules {
		if r.Action != "allow" {
			continue
		}
		if r.Protocol != "any" && len(c.protos) > 0 && !slices.Contains(c.protos, r.Protocol) {
			continue
		}
		if len(r.Public) > 0 && !allIn(dsts, r.Public) {
			continue
		}
		if len(r.PublicPorts) > 0 && (len(c.dports) == 0 || !portsIn(c.dports, r.PublicPorts)) {
			continue
		}
		if len(r.Src) > 0 && conn.Src.IsValid() && !containsAddr(r.Src, conn.Src) {
			continue
		}
		return r.Ref
	}
	return ""
}

// allIn reports whether every prefix lies in one of list.
func allIn(ps, list []netip.Prefix) bool {
	for _, p := range ps {
		ok := false
		for _, l := range list {
			if l.Bits() <= p.Bits() && l.Contains(p.Addr()) {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	return len(ps) > 0
}

// portsIn reports whether every range lies in one of list.
func portsIn(rs, list []firewall.PortRange) bool {
	for _, r := range rs {
		ok := false
		for _, l := range list {
			if r.From >= l.From && r.To <= l.To {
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

func inRange(list []firewall.PortRange, p uint16) bool {
	for _, r := range list {
		if p >= r.From && p <= r.To {
			return true
		}
	}
	return false
}

func containsAddr(list []netip.Prefix, a netip.Addr) bool {
	for _, p := range list {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

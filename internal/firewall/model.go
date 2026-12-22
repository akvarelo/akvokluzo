// Package firewall is the firewall service: it syncs the rules of a
// firewall through a vendor plugin, keeps their history, ties log lines and
// NetFlow to rules and answers what-if questions. Only the plugin knows the
// vendor; everything here works on the normalised model below.
package firewall

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"time"
)

// Rule kinds.
const (
	Outbound   = "outbound" // L3 rules: LAN to internet and between VLANs
	Inbound    = "inbound"  // rules for traffic from the internet
	Forward    = "forward"  // port forwarding and NAT to an internal host
	ToFirewall = "service"  // traffic to the firewall itself (ping, VPN, …)
)

// PortRange is an inclusive range of ports.
type PortRange struct {
	From uint16 `json:"from"`
	To   uint16 `json:"to"`
}

// Rule is one firewall rule, normalised. Empty Src, Dst or port lists mean
// "any", unless the matching Unresolved side says the vendor's text could
// not be turned into addresses (then the side matches nothing).
type Rule struct {
	Ref      string         `json:"ref"`      // stable within a rule set: kind and position
	Kind     string         `json:"kind"`     // Outbound, Inbound, Forward
	Position int            `json:"position"` // 1-based within the kind, as in the vendor's UI
	Action   string         `json:"action"`   // "allow" or "deny"
	Protocol string         `json:"protocol"` // "any", "tcp", "udp", "icmp", "icmp6"
	Src      []netip.Prefix `json:"src,omitempty"`
	Dst      []netip.Prefix `json:"dst,omitempty"`
	SrcPorts []PortRange    `json:"src_ports,omitempty"`
	DstPorts []PortRange    `json:"dst_ports,omitempty"`
	// Public and PublicPorts are where the internet reaches a forward or
	// service rule: the firewall's own or a NAT address. Dst and DstPorts
	// are the inside end.
	Public      []netip.Prefix `json:"public,omitempty"`
	PublicPorts []PortRange    `json:"public_ports,omitempty"`
	// SrcText and DstText are the vendor's wording with object names
	// filled in, for display.
	SrcText    string          `json:"src_text"`
	DstText    string          `json:"dst_text"`
	PortText   string          `json:"port_text"`
	Comment    string          `json:"comment,omitempty"`
	Logging    bool            `json:"logging"`
	Default    bool            `json:"default,omitempty"`    // the catch-all rule at the end
	Unresolved []string        `json:"unresolved,omitempty"` // "src: …" / "dst: …" parts without addresses
	Raw        json.RawMessage `json:"raw,omitempty"`        // as the vendor sent it
}

// RuleSet is the rule set of one firewall at one point in time.
type RuleSet struct {
	Firewall string    `json:"firewall"`
	Vendor   string    `json:"vendor"`
	Fetched  time.Time `json:"fetched"`
	Hash     string    `json:"hash"`
	Rules    []Rule    `json:"rules"`
}

// Kind returns the rules of one kind in their order.
func (rs RuleSet) Kind(kind string) []Rule {
	var out []Rule
	for _, r := range rs.Rules {
		if r.Kind == kind {
			out = append(out, r)
		}
	}
	return out
}

// SetHash computes the hash over the rules, so a sync can tell whether
// anything changed.
func (rs *RuleSet) SetHash() {
	b, _ := json.Marshal(rs.Rules)
	sum := sha256.Sum256(b)
	rs.Hash = hex.EncodeToString(sum[:8])
}

// Conn is a connection as the rules see it: client to server, with how
// often it was seen.
type Conn struct {
	Src   netip.Addr `json:"src"`
	Dst   netip.Addr `json:"dst"`
	Proto string     `json:"proto"`
	SPort uint16     `json:"sport,omitempty"`
	DPort uint16     `json:"dport"`
	Count uint64     `json:"count"`
	Bytes uint64     `json:"bytes,omitempty"`
	Last  time.Time  `json:"last,omitzero"` // newest log line, when from syslog
	// Bidir: the direction is unknown (ICMP in NetFlow); the pair counts
	// as allowed when either direction is.
	Bidir bool `json:"bidir,omitempty"`
}

// unresolved reports whether a side had parts without addresses.
func (r Rule) unresolved(side string) bool {
	for _, u := range r.Unresolved {
		if len(u) > len(side) && u[:len(side)] == side {
			return true
		}
	}
	return false
}

// Matches reports whether the rule applies to the connection.
func (r Rule) Matches(c Conn) bool {
	if r.Protocol != "any" && r.Protocol != c.Proto {
		return false
	}
	if !matchAddr(r.Src, r.unresolved("src"), c.Src) || !matchAddr(r.Dst, r.unresolved("dst"), c.Dst) {
		return false
	}
	ported := c.Proto == "tcp" || c.Proto == "udp"
	if len(r.SrcPorts) > 0 && (!ported || !inRanges(r.SrcPorts, c.SPort)) {
		return false
	}
	if len(r.DstPorts) > 0 && (!ported || !inRanges(r.DstPorts, c.DPort)) {
		return false
	}
	return true
}

func matchAddr(list []netip.Prefix, unresolved bool, a netip.Addr) bool {
	if len(list) == 0 {
		return !unresolved
	}
	for _, p := range list {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

func inRanges(list []PortRange, p uint16) bool {
	for _, r := range list {
		if p >= r.From && p <= r.To {
			return true
		}
	}
	return false
}

// ProtoName names an IP protocol number the way rules do.
func ProtoName(n uint8) string {
	switch n {
	case 1:
		return "icmp"
	case 6:
		return "tcp"
	case 17:
		return "udp"
	case 58:
		return "icmp6"
	}
	return "other"
}

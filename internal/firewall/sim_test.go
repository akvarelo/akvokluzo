package firewall

import (
	"net/netip"
	"testing"
)

func pfx(s ...string) []netip.Prefix {
	var out []netip.Prefix
	for _, x := range s {
		out = append(out, netip.MustParsePrefix(x))
	}
	return out
}

func testRules() []Rule {
	return []Rule{
		{Ref: "out-1", Kind: Outbound, Position: 1, Action: "allow", Protocol: "any", Src: pfx("10.0.0.0/8")},
		{Ref: "out-2", Kind: Outbound, Position: 2, Action: "deny", Protocol: "tcp", Src: pfx("10.0.1.0/24"), DstPorts: []PortRange{{22, 22}}},
		{Ref: "out-3", Kind: Outbound, Position: 3, Action: "allow", Protocol: "tcp", Src: pfx("10.0.1.0/24"), DstPorts: []PortRange{{443, 443}}},
		{Ref: "out-4", Kind: Outbound, Position: 4, Action: "deny", Protocol: "any", Default: true},
	}
}

func c(src, dst, proto string, dport uint16, count uint64) Conn {
	return Conn{Src: netip.MustParseAddr(src), Dst: netip.MustParseAddr(dst), Proto: proto, DPort: dport, Count: count}
}

func TestWhatIfWithoutFirstRule(t *testing.T) {
	conns := []Conn{
		c("10.0.1.5", "10.0.2.1", "tcp", 22, 5),      // rule 1 now; rule 2 (deny) without it
		c("10.0.1.5", "203.0.113.53", "tcp", 443, 7), // rule 1 now; rule 3 (allow) without it
		c("10.0.9.5", "203.0.113.53", "udp", 53, 3),  // rule 1 now; default deny without it
		c("192.0.2.1", "10.0.1.5", "tcp", 80, 1),     // default deny either way
	}
	o := WhatIf{Skip: []string{"out-1"}}.Run(testRules(), conns)
	if o.Before["out-1"].Count != 15 || o.After["out-3"].Count != 7 {
		t.Errorf("hits: before %+v after %+v", o.Before, o.After)
	}
	if len(o.Changed) != 2 || o.Blocked.Count != 8 || o.Changed[0].Conn.Count != 5 || o.Changed[0].After.Ref != "out-2" {
		t.Errorf("changed: %+v blocked %+v", o.Changed, o.Blocked)
	}
	// Default rule switched to allow: nothing is blocked any more.
	o = WhatIf{Skip: []string{"out-1"}, Default: "allow"}.Run(testRules(), conns)
	if o.Blocked.Count != 5 || o.Allowed.Count != 1 {
		t.Errorf("default allow: blocked %+v allowed %+v", o.Blocked, o.Allowed)
	}
}

func TestWhatIfAddRule(t *testing.T) {
	w := WhatIf{Add: []Rule{{Position: 2, Action: "deny", Protocol: "udp", DstPorts: []PortRange{{53, 53}}}, {Action: "allow"}}}
	got := w.Apply(testRules())
	var refs []string
	for _, r := range got {
		refs = append(refs, r.Ref)
	}
	want := []string{"out-1", "test-1", "out-2", "out-3", "test-2", "out-4"}
	if len(refs) != len(want) {
		t.Fatalf("order: %v", refs)
	}
	for i := range want {
		if refs[i] != want[i] {
			t.Fatalf("order: %v, want %v", refs, want)
		}
	}
}

func TestShadowed(t *testing.T) {
	s := Shadowed(testRules())
	if s["out-2"].By != "out-1" || s["out-2"].Redundant {
		t.Errorf("rule 2 is dead behind rule 1: %+v", s)
	}
	if s["out-3"].By != "out-1" || !s["out-3"].Redundant {
		t.Errorf("rule 3 is redundant behind rule 1: %+v", s)
	}
	if _, ok := s["out-4"]; ok {
		t.Error("the default rule is never reported")
	}
}

func TestBidirICMP(t *testing.T) {
	rules := []Rule{
		{Ref: "out-1", Position: 1, Action: "allow", Protocol: "icmp", Src: pfx("10.0.1.0/24")},
		{Ref: "out-2", Position: 2, Action: "deny", Protocol: "any", Default: true},
	}
	// Folded with the reply side first: still allowed by rule 1.
	pair := Conn{Src: netip.MustParseAddr("10.0.2.5"), Dst: netip.MustParseAddr("10.0.1.5"), Proto: "icmp", Count: 2, Bidir: true}
	if d := decideConn(rules, pair, nil, ""); d.Ref != "out-1" {
		t.Errorf("pair: %+v", d)
	}
	pair.Bidir = false
	if d := decideConn(rules, pair, nil, ""); d.Ref != "out-2" {
		t.Errorf("one way: %+v", d)
	}
}

func TestShadowedForwards(t *testing.T) {
	fwd := func(ref string, public uint16) Rule {
		return Rule{Ref: ref, Kind: Forward, Action: "allow", Protocol: "tcp", Dst: pfx("10.0.0.5/32"),
			DstPorts: []PortRange{{443, 443}}, PublicPorts: []PortRange{{public, public}}}
	}
	s := Shadowed([]Rule{fwd("fwd-1", 443), fwd("fwd-2", 8443), fwd("fwd-3", 443)})
	if _, ok := s["fwd-2"]; ok {
		t.Error("another public port to the same host is no duplicate")
	}
	if s["fwd-3"].By != "fwd-1" || !s["fwd-3"].Redundant {
		t.Errorf("the same forward twice is redundant: %+v", s)
	}
}

func TestParsePorts(t *testing.T) {
	got, err := ParsePorts("80, 1024 - 2048")
	if err != nil || len(got) != 2 || got[1] != (PortRange{1024, 2048}) {
		t.Errorf("got %v, %v", got, err)
	}
	if got, err := ParsePorts("Any"); got != nil || err != nil {
		t.Errorf("any: %v, %v", got, err)
	}
	for _, bad := range []string{"x", "70000", "20-10", "80,"} {
		if _, err := ParsePorts(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

package firewall

import (
	"net/netip"
	"testing"
)

func TestMatches(t *testing.T) {
	web := Rule{Protocol: "tcp", Src: pfx("10.0.1.0/24"), Dst: pfx("10.0.2.10/32", "2001:db8::/32"), DstPorts: []PortRange{{443, 443}, {8000, 8100}}}
	for _, x := range []struct {
		what string
		rule Rule
		conn Conn
		want bool
	}{
		{"fits", web, c("10.0.1.5", "10.0.2.10", "tcp", 443, 1), true},
		{"last port of the range", web, c("10.0.1.5", "10.0.2.10", "tcp", 8100, 1), true},
		{"port after the range", web, c("10.0.1.5", "10.0.2.10", "tcp", 8101, 1), false},
		{"second destination, IPv6", web, c("10.0.1.5", "2001:db8::1", "tcp", 443, 1), true},
		{"other protocol", web, c("10.0.1.5", "10.0.2.10", "udp", 443, 1), false},
		{"other source", web, c("10.0.3.5", "10.0.2.10", "tcp", 443, 1), false},
		{"any protocol, no ports in ICMP", Rule{Protocol: "any", DstPorts: []PortRange{{443, 443}}}, c("10.0.1.5", "10.0.2.10", "icmp", 0, 1), false},
		{"empty is any", Rule{Protocol: "any"}, c("192.0.2.1", "203.0.113.1", "udp", 53, 1), true},
		{"source that could not be resolved is not any", Rule{Protocol: "any", Unresolved: []string{"src: OBJ(7)"}}, c("192.0.2.1", "203.0.113.1", "udp", 53, 1), false},
		{"unresolved destination leaves the source alone", Rule{Protocol: "any", Dst: pfx("203.0.113.0/24"), Unresolved: []string{"dst: OBJ(7)"}}, c("192.0.2.1", "203.0.113.1", "udp", 53, 1), true},
	} {
		if got := x.rule.Matches(x.conn); got != x.want {
			t.Errorf("%s: %v", x.what, got)
		}
	}
	r := Rule{Protocol: "tcp", SrcPorts: []PortRange{{1024, 65535}}}
	if r.Matches(Conn{Src: netip.MustParseAddr("10.0.1.5"), Dst: netip.MustParseAddr("10.0.2.1"), Proto: "tcp", SPort: 22}) {
		t.Error("source port outside the range matched")
	}
}

func TestCovers(t *testing.T) {
	for _, x := range []struct {
		e, r []netip.Prefix
		want bool
	}{
		{nil, pfx("10.0.0.0/8"), true},
		{pfx("10.0.0.0/8"), nil, false},
		{pfx("10.0.0.0/8"), pfx("10.0.1.0/24", "10.2.0.0/16"), true},
		{pfx("10.0.1.0/24"), pfx("10.0.0.0/16"), false},
		{pfx("10.0.0.0/8"), pfx("10.0.1.0/24", "192.0.2.0/24"), false},
		{pfx("10.0.0.0/8"), pfx("2001:db8::/32"), false},
	} {
		if got := CoversNets(x.e, x.r); got != x.want {
			t.Errorf("%v covers %v: %v", x.e, x.r, got)
		}
	}
	for _, x := range []struct {
		e, r []PortRange
		want bool
	}{
		{nil, []PortRange{{443, 443}}, true},
		{[]PortRange{{443, 443}}, nil, false},
		{[]PortRange{{1, 1024}}, []PortRange{{80, 80}, {443, 443}}, true},
		{[]PortRange{{80, 90}}, []PortRange{{85, 95}}, false},
	} {
		if got := CoversPorts(x.e, x.r); got != x.want {
			t.Errorf("ports %v cover %v: %v", x.e, x.r, got)
		}
	}
}

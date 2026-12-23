package meraki

import (
	"encoding/json"
	"net/netip"
	"testing"

	"github.com/akvarelo/akvokluzo/internal/firewall"
)

func testInput(t *testing.T) input {
	t.Helper()
	var in input
	in.objects = []object{
		{ID: "1", Name: "Clients", Type: "cidr", CIDR: "10.0.1.0/24"},
		{ID: "2", Name: "Servers", Type: "cidr", CIDR: "10.0.2.0/24"},
		{ID: "3", Name: "Updates", Type: "fqdn", FQDN: "updates.example.com"},
	}
	in.groups = []group{{ID: "9", Name: "LANs", ObjectIDs: []string{"1", "2"}}}
	in.vlans = json.RawMessage(`[{"id": 20, "name": "Voice", "subnet": "10.0.20.0/24"}]`)
	rules := []l3Rule{
		{Comment: "lan to dns", Policy: "allow", Protocol: "udp", SrcPort: "Any", SrcCidr: "GRP(9)", DestPort: "53", DestCidr: "10.0.2.10"},
		{Comment: "voice", Policy: "deny", Protocol: "tcp", SrcPort: "Any", SrcCidr: "VLAN(20).*", DestPort: "1024-65535", DestCidr: "OBJ(2)"},
		{Comment: "fqdn", Policy: "allow", Protocol: "tcp", SrcPort: "Any", SrcCidr: "Any", DestPort: "443", DestCidr: "OBJ(3)"},
		{Comment: "Default rule", Policy: "allow", Protocol: "Any", SrcPort: "Any", SrcCidr: "Any", DestPort: "Any", DestCidr: "Any"},
	}
	for _, r := range rules {
		b, _ := json.Marshal(r)
		in.l3.Rules = append(in.l3.Rules, b)
	}
	fw, _ := json.Marshal(forwardRule{Name: "web", LanIP: "10.0.2.80", Protocol: "tcp", PublicPort: "443", LocalPort: "8443", AllowedIPs: []string{"any"}})
	in.forwards.Rules = append(in.forwards.Rules, fw)
	in.oneToOne.Rules = append(in.oneToOne.Rules, json.RawMessage(`{"name": "mail", "publicIp": "198.51.100.10", "lanIp": "10.0.2.25",
		"allowedInbound": [{"protocol": "tcp", "destinationPorts": ["1024-65535"], "allowedIps": ["any"]}]}`))
	in.oneToMany.Rules = append(in.oneToMany.Rules, json.RawMessage(`{"publicIp": "198.51.100.11", "portRules": [
		{"name": "ssh", "protocol": "tcp", "publicPort": "22", "localIp": "10.0.2.22", "localPort": "22", "allowedIps": ["any"]}]}`))
	in.services = []service{{Service: "ICMP", Access: "unrestricted"}, {Service: "SNMP", Access: "blocked"}}
	_ = json.Unmarshal([]byte(`[{"networkId": "N1", "uplinks": [{"interface": "wan1", "ip": "198.51.100.1", "publicIp": "198.51.100.1"},
		{"interface": "wan2", "ip": "192.0.2.2", "publicIp": "203.0.113.200"}]}]`), &in.uplinks)
	in.warmSpare.Enabled, in.warmSpare.UplinkMode, in.warmSpare.WAN2.IP = true, "virtual", "203.0.113.201"
	return in
}

func TestNormalise(t *testing.T) {
	rs := testInput(t).normalise()
	out := rs.Kind(firewall.Outbound)
	if len(out) != 4 {
		t.Fatalf("outbound: %d rules", len(out))
	}
	if r := out[0]; len(r.Src) != 2 || r.SrcText != "LANs" || r.DstPorts[0].From != 53 || r.Dst[0].String() != "10.0.2.10/32" {
		t.Errorf("rule 1: %+v", r)
	}
	if r := out[1]; r.Src[0].String() != "10.0.20.0/24" || r.SrcText != "VLAN Voice" || r.DstPorts[0] != (firewall.PortRange{From: 1024, To: 65535}) {
		t.Errorf("rule 2: %+v", r)
	}
	if r := out[2]; len(r.Unresolved) != 1 || r.Matches(conn("10.0.1.5", "192.0.2.44", "tcp", 443)) {
		t.Errorf("an FQDN object matches nothing: %+v", r)
	}
	if !out[3].Default {
		t.Error("last rule is the default")
	}
	in := rs.Kind(firewall.Inbound)
	if len(in) != 1 || !in[0].Default || in[0].Action != "deny" {
		t.Errorf("implicit inbound default deny: %+v", in)
	}
	if f := rs.Kind(firewall.Forward); len(f) != 3 || f[0].DstPorts[0].From != 8443 || f[0].PublicPorts[0].From != 443 || f[0].Src != nil || len(f[0].Public) != 4 {
		t.Errorf("forward: %+v", f)
	}
	if s := rs.Kind(firewall.ToFirewall); len(s) != 2 || s[0].Ref != "svc-icmp" || s[1].Ref != "svc-other" {
		t.Errorf("services (SNMP is blocked): %+v", s)
	}
}

func conn(src, dst, proto string, dport uint16) firewall.Conn {
	return firewall.Conn{Src: netip.MustParseAddr(src), Dst: netip.MustParseAddr(dst), Proto: proto, DPort: dport, SPort: 50000, Count: 1}
}

func TestRuleFor(t *testing.T) {
	rs := testInput(t).normalise()
	p := New()
	for _, tc := range []struct {
		pattern, dir, action string
		c                    firewall.Conn
		want                 string
		ok                   bool
	}{
		{"allow udp && ((src 10.0.1.0/24 || src 10.0.2.0/24)) && dst port 53 && dst 10.0.2.10", "outbound", "allow", conn("10.0.1.5", "10.0.2.10", "udp", 53), "out-1", true},
		{"deny tcp && dst port >= 1024 && dst port <= 65535 && (src 10.0.20.0/24) && (dst 10.0.2.0/24)", "outbound", "deny", conn("10.0.20.7", "10.0.2.9", "tcp", 3389), "out-2", true},
		{"allow all", "outbound", "allow", conn("10.0.9.9", "203.0.113.53", "udp", 123), "out-4", true},
		{"0 tcp && dst port 443 && dst 198.51.100.1", "inbound", "allow", conn("203.0.113.9", "198.51.100.1", "tcp", 443), "fwd-1", true},
		{"0 tcp && dst port 443 && dst 192.0.2.99", "inbound", "allow", conn("203.0.113.9", "192.0.2.99", "tcp", 443), "", false},
		{"0 tcp && dst port >= 1024 && dst port <= 65535 && dst 198.51.100.10", "inbound", "allow", conn("192.0.2.7", "198.51.100.10", "tcp", 3000), "nat1-1-1", true},
		{"0 tcp && dst port 22 && dst 198.51.100.11", "inbound", "allow", conn("192.0.2.7", "198.51.100.11", "tcp", 22), "natn-1-1", true},
		{"0 icmp && (dst 198.51.100.1 || dst 203.0.113.200)", "inbound", "allow", conn("192.0.2.7", "198.51.100.1", "icmp", 0), "svc-icmp", true},
		{"0 (tcp || udp) && dst port 4433 && ((dst 198.51.100.1 || dst 203.0.113.200) || false)", "inbound", "allow", conn("192.0.2.7", "198.51.100.1", "udp", 4433), "svc-other", true},
		{"0 udp && (dst port 500 || dst port 4500) && (dst 198.51.100.1 || dst 203.0.113.201)", "inbound", "allow", conn("192.0.2.7", "198.51.100.1", "udp", 500), "svc-other", true},
		{"1 all", "inbound", "deny", conn("203.0.113.9", "198.51.100.1", "tcp", 22), "in-1", true},
		// text from an older rule set, and a deny the API does not list
		{"allow udp && ((src 10.0.1.0/25))", "outbound", "allow", conn("10.0.1.5", "10.0.2.10", "udp", 53), "", false},
		{"1 dst 198.51.100.10", "inbound", "deny", conn("203.0.113.9", "198.51.100.10", "tcp", 23), "", false},
	} {
		ref, ok := p.RuleFor(firewall.Event{Direction: tc.dir, Action: tc.action, Pattern: tc.pattern, Conn: tc.c}, rs)
		if ref != tc.want || ok != tc.ok {
			t.Errorf("%q: got %s ok=%v, want %s ok=%v", tc.pattern, ref, ok, tc.want, tc.ok)
		}
	}
}

func TestParsePattern(t *testing.T) {
	c, ok := parsePattern("0 tcp && dst port 443 && dst 192.0.2.10")
	if !ok || c.action != "allow" || c.protocol() != "tcp" || c.dports[0].From != 443 || c.dst[0].String() != "192.0.2.10/32" {
		t.Errorf("inbound allow: %+v %v", c, ok)
	}
	if _, ok := parsePattern("maybe all"); ok {
		t.Error("unknown action must fail")
	}
}

// Lines of a NAT address: allowed ports land on their forward, the rest on
// the inbound default, not on "other traffic to the firewall".
func TestReplayInbound(t *testing.T) {
	rs := testInput(t).normalise()
	at := func(logged string, c firewall.Conn) firewall.Landing {
		t.Helper()
		l := firewall.ReplayLines(rs, firewall.Inbound, logged, []firewall.Conn{c})
		if len(l) != 1 || l[0].Count != 1 || len(l[0].Top) != 1 {
			t.Fatalf("landings %+v", l)
		}
		return l[0]
	}
	if l := at("deny", conn("203.0.113.9", "198.51.100.10", "tcp", 23)); l.Ref != "in-1" || l.Action != "deny" || l.Differs {
		t.Errorf("closed port of a NAT address: %+v", l)
	}
	if l := at("deny", conn("203.0.113.9", "198.51.100.10", "tcp", 3000)); l.Ref != "nat1-1-1" || !l.Differs {
		t.Errorf("open port logged as denied: %+v", l)
	}
	if l := at("deny", conn("203.0.113.9", "198.51.100.1", "tcp", 23)); l.Ref != "in-1" {
		t.Errorf("closed port of the firewall: %+v", l)
	}
	if l := at("allow", conn("203.0.113.9", "198.51.100.1", "icmp", 0)); l.Ref != "svc-icmp" || l.Differs {
		t.Errorf("ping: %+v", l)
	}
}

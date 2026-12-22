package meraki

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"

	"github.com/akvarelo/akvokluzo/internal/firewall"
)

// input is what Rules fetched, as the Dashboard sends it.
type input struct {
	l3        struct{ Rules []json.RawMessage }
	inbound   struct{ Rules []json.RawMessage }
	forwards  struct{ Rules []json.RawMessage }
	oneToOne  struct{ Rules []json.RawMessage }
	oneToMany struct{ Rules []json.RawMessage }
	services  []service
	uplinks   []uplinkStatus
	warmSpare warmSpare
	vlans     json.RawMessage // a list, or one object on some networks
	objects   []object
	groups    []group
}

type object struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Type string `json:"type"` // "cidr" or "fqdn"
	CIDR string `json:"cidr"`
	FQDN string `json:"fqdn"`
}

type group struct {
	ID        string   `json:"id"`
	Name      string   `json:"name"`
	ObjectIDs []string `json:"objectIds"`
}

type vlan struct {
	ID     json.Number `json:"id"`
	Name   string      `json:"name"`
	Subnet string      `json:"subnet"`
}

type l3Rule struct {
	Comment       string `json:"comment"`
	Policy        string `json:"policy"`
	Protocol      string `json:"protocol"`
	SrcPort       string `json:"srcPort"`
	SrcCidr       string `json:"srcCidr"`
	DestPort      string `json:"destPort"`
	DestCidr      string `json:"destCidr"`
	SyslogEnabled bool   `json:"syslogEnabled"`
}

type forwardRule struct {
	Name       string   `json:"name"`
	LanIP      string   `json:"lanIp"`
	Protocol   string   `json:"protocol"`
	PublicPort string   `json:"publicPort"`
	LocalPort  string   `json:"localPort"`
	AllowedIPs []string `json:"allowedIps"`
	Uplink     string   `json:"uplink"`
}

// resolver turns Meraki address words into prefixes and display text.
type resolver struct {
	objects map[string]object
	groups  map[string]group
	vlans   map[string]vlan
}

var (
	objRE  = regexp.MustCompile(`^(OBJ|GRP)\((\d+)\)$`)
	vlanRE = regexp.MustCompile(`^VLAN\((\d+)\)\.(.+)$`)
)

// addrs resolves a srcCidr/destCidr value. any reports "Any"; unresolved
// lists the words without addresses (FQDN objects, unknown ids).
func (r resolver) addrs(s string) (out []netip.Prefix, text string, any bool, unresolved []string) {
	s = strings.TrimSpace(s)
	if s == "" || strings.EqualFold(s, "any") {
		return nil, "any", true, nil
	}
	var names []string
	for _, t := range strings.Split(s, ",") {
		t = strings.TrimSpace(t)
		if m := objRE.FindStringSubmatch(t); m != nil {
			if m[1] == "OBJ" {
				o, ok := r.objects[m[2]]
				names = append(names, nameOr(o.Name, t))
				if p, ok2 := parsePrefix(o.CIDR); ok && ok2 {
					out = append(out, p)
				} else {
					unresolved = append(unresolved, nameOr(o.Name, t)+fqdnNote(o))
				}
				continue
			}
			g, ok := r.groups[m[2]]
			names = append(names, nameOr(g.Name, t))
			if !ok {
				unresolved = append(unresolved, t)
				continue
			}
			for _, id := range g.ObjectIDs {
				o := r.objects[id]
				if p, ok := parsePrefix(o.CIDR); ok {
					out = append(out, p)
				} else {
					unresolved = append(unresolved, nameOr(o.Name, "OBJ("+id+")")+fqdnNote(o))
				}
			}
			continue
		}
		if m := vlanRE.FindStringSubmatch(t); m != nil {
			v, ok := r.vlans[m[1]]
			names = append(names, "VLAN "+nameOr(v.Name, m[1]))
			if p, ok2 := parsePrefix(v.Subnet); ok && ok2 && m[2] == "*" {
				out = append(out, p)
			} else {
				unresolved = append(unresolved, t)
			}
			continue
		}
		names = append(names, t)
		if p, ok := parsePrefix(t); ok {
			out = append(out, p)
		} else {
			unresolved = append(unresolved, t)
		}
	}
	return out, strings.Join(names, ", "), false, unresolved
}

func nameOr(name, fallback string) string {
	if name != "" {
		return name
	}
	return fallback
}

func fqdnNote(o object) string {
	if o.FQDN != "" {
		return " (" + o.FQDN + ")"
	}
	return ""
}

// parsePrefix accepts a CIDR or a single address.
func parsePrefix(s string) (netip.Prefix, bool) {
	s = strings.TrimSpace(s)
	if p, err := netip.ParsePrefix(s); err == nil {
		return p.Masked(), true
	}
	if a, err := netip.ParseAddr(s); err == nil {
		return netip.PrefixFrom(a, a.BitLen()), true
	}
	return netip.Prefix{}, false
}

// ports parses "Any", "443", "1024-65535", "80,443".
func ports(s string) ([]firewall.PortRange, error) {
	s = strings.TrimSpace(s)
	if s == "" || strings.EqualFold(s, "any") {
		return nil, nil
	}
	var out []firewall.PortRange
	for _, t := range strings.Split(s, ",") {
		a, b, isRange := strings.Cut(strings.TrimSpace(t), "-")
		from, err := strconv.ParseUint(strings.TrimSpace(a), 10, 16)
		if err != nil {
			return nil, fmt.Errorf("port %q", t)
		}
		to := from
		if isRange {
			if to, err = strconv.ParseUint(strings.TrimSpace(b), 10, 16); err != nil {
				return nil, fmt.Errorf("port %q", t)
			}
		}
		out = append(out, firewall.PortRange{From: uint16(from), To: uint16(to)})
	}
	return out, nil
}

func protocol(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" {
		return "any"
	}
	return s
}

func (in input) resolver() resolver {
	r := resolver{objects: map[string]object{}, groups: map[string]group{}, vlans: map[string]vlan{}}
	for _, o := range in.objects {
		r.objects[o.ID] = o
	}
	for _, g := range in.groups {
		r.groups[g.ID] = g
	}
	var list []vlan
	if len(in.vlans) > 0 && json.Unmarshal(in.vlans, &list) != nil {
		var one vlan
		if json.Unmarshal(in.vlans, &one) == nil {
			list = []vlan{one}
		}
	}
	for _, v := range list {
		r.vlans[v.ID.String()] = v
	}
	return r
}

// normalise turns the Dashboard's rules into the firewall model.
func (in input) normalise() firewall.RuleSet {
	res := in.resolver()
	var rs firewall.RuleSet
	l3 := func(kind, prefix string, raws []json.RawMessage, defaultAction string) {
		for i, raw := range raws {
			var m l3Rule
			_ = json.Unmarshal(raw, &m)
			r := firewall.Rule{
				Ref: fmt.Sprintf("%s-%d", prefix, i+1), Kind: kind, Position: i + 1,
				Action: strings.ToLower(m.Policy), Protocol: protocol(m.Protocol),
				Comment: m.Comment, Logging: m.SyslogEnabled, Raw: raw,
			}
			r.Src, r.SrcText, _, r.Unresolved = res.addrs(m.SrcCidr)
			var un []string
			r.Dst, r.DstText, _, un = res.addrs(m.DestCidr)
			r.Unresolved = sides(r.Unresolved, un)
			var err error
			if r.SrcPorts, err = ports(m.SrcPort); err != nil {
				r.Unresolved = append(r.Unresolved, "src: "+err.Error())
			}
			if r.DstPorts, err = ports(m.DestPort); err != nil {
				r.Unresolved = append(r.Unresolved, "dst: "+err.Error())
			}
			r.PortText = portText(m.SrcPort, m.DestPort)
			// The last rule is the catch-all ("Default rule").
			r.Default = i == len(raws)-1 && strings.EqualFold(m.Comment, "Default rule")
			rs.Rules = append(rs.Rules, r)
		}
		if n := len(raws); n == 0 || !rs.Rules[len(rs.Rules)-1].Default {
			// Not sent by the API: the implicit catch-all.
			rs.Rules = append(rs.Rules, firewall.Rule{
				Ref: fmt.Sprintf("%s-%d", prefix, n+1), Kind: kind, Position: n + 1,
				Action: defaultAction, Protocol: "any", SrcText: "any", DstText: "any", PortText: "any",
				Comment: "Default rule", Default: true,
			})
		}
	}
	l3(firewall.Outbound, "out", in.l3.Rules, "allow")
	l3(firewall.Inbound, "in", in.inbound.Rules, "deny")

	rs.Rules = append(rs.Rules, in.natRules(res)...)
	rs.Rules = append(rs.Rules, in.serviceRules()...)
	return rs
}

// sides prefixes the unresolved words with the side they belong to.
func sides(src, dst []string) []string {
	var out []string
	for _, s := range src {
		out = append(out, "src: "+s)
	}
	for _, d := range dst {
		out = append(out, "dst: "+d)
	}
	return out
}

func portText(src, dst string) string {
	isAny := func(s string) bool { s = strings.TrimSpace(s); return s == "" || strings.EqualFold(s, "any") }
	switch {
	case isAny(src) && isAny(dst):
		return "any"
	case isAny(src):
		return dst
	default:
		return "src " + src + " → " + nameOr(strings.TrimSpace(dst), "any")
	}
}

package meraki

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"strings"

	"github.com/akvarelo/akvokluzo/internal/firewall"
)

type oneToOneRule struct {
	Name           string `json:"name"`
	PublicIP       string `json:"publicIp"`
	LanIP          string `json:"lanIp"`
	AllowedInbound []struct {
		Protocol         string   `json:"protocol"`
		DestinationPorts []string `json:"destinationPorts"`
		AllowedIPs       []string `json:"allowedIps"`
	} `json:"allowedInbound"`
}

type oneToManyRule struct {
	PublicIP  string `json:"publicIp"`
	PortRules []struct {
		Name       string   `json:"name"`
		Protocol   string   `json:"protocol"`
		PublicPort string   `json:"publicPort"`
		LocalIP    string   `json:"localIp"`
		LocalPort  string   `json:"localPort"`
		AllowedIPs []string `json:"allowedIps"`
	} `json:"portRules"`
}

// service is an appliance service (ICMP, web, SNMP) and who may reach it.
type service struct {
	Service    string   `json:"service"`
	Access     string   `json:"access"` // blocked, restricted, unrestricted
	AllowedIPs []string `json:"allowedIps"`
}

type uplinkStatus struct {
	NetworkID string `json:"networkId"`
	Uplinks   []struct {
		Interface string `json:"interface"`
		IP        string `json:"ip"`
		PublicIP  string `json:"publicIp"`
	} `json:"uplinks"`
}

// warmSpare is the HA setting; with virtual uplinks the pair answers on
// the virtual addresses, not on the devices' own.
type warmSpare struct {
	Enabled    bool   `json:"enabled"`
	UplinkMode string `json:"uplinkMode"`
	WAN1       struct {
		IP string `json:"ip"`
	} `json:"wan1"`
	WAN2 struct {
		IP string `json:"ip"`
	} `json:"wan2"`
}

// own returns the firewall's addresses on the internet side.
func (in input) own() []netip.Prefix {
	var out []netip.Prefix
	seen := map[netip.Prefix]bool{}
	if in.warmSpare.Enabled && in.warmSpare.UplinkMode == "virtual" {
		for _, a := range []string{in.warmSpare.WAN1.IP, in.warmSpare.WAN2.IP} {
			if p, ok := firewall.ParsePrefix(a); ok && !seen[p] {
				seen[p] = true
				out = append(out, p)
			}
		}
	}
	for _, u := range in.uplinks {
		for _, l := range u.Uplinks {
			for _, a := range []string{l.PublicIP, l.IP} {
				if p, ok := firewall.ParsePrefix(a); ok && !seen[p] {
					seen[p] = true
					out = append(out, p)
				}
			}
		}
	}
	return out
}

func prefixText(list []netip.Prefix) string {
	parts := make([]string, 0, len(list))
	for _, p := range list {
		if p.IsSingleIP() {
			parts = append(parts, p.Addr().String())
		} else {
			parts = append(parts, p.String())
		}
	}
	if len(parts) == 0 {
		return "the firewall"
	}
	return strings.Join(parts, ", ")
}

// allowed parses allowedIps ("any" or CIDRs) into the source of a rule.
func allowed(r *firewall.Rule, list []string) {
	var text []string
	for _, a := range list {
		a = strings.TrimSpace(a)
		if strings.EqualFold(a, "any") {
			r.Src, text = nil, []string{"any"}
			break
		}
		text = append(text, a)
		if p, ok := firewall.ParsePrefix(a); ok {
			r.Src = append(r.Src, p)
		} else {
			r.Unresolved = append(r.Unresolved, "src: "+a)
		}
	}
	if len(text) == 0 {
		text = []string{"any"}
	}
	r.SrcText = strings.Join(text, ", ")
}

func portList(list []string) ([]firewall.PortRange, string, error) {
	var out []firewall.PortRange
	for _, s := range list {
		p, err := firewall.ParsePorts(s)
		if err != nil {
			return nil, "", err
		}
		if p == nil { // "any"
			return nil, "any", nil
		}
		out = append(out, p...)
	}
	if len(out) == 0 {
		return nil, "any", nil
	}
	return out, strings.Join(list, ", "), nil
}

// natRules turns port forwarding, 1:1 NAT and 1:many NAT into forward
// rules: the internet reaches Public/PublicPorts, the host is Dst/DstPorts.
func (in input) natRules() []firewall.Rule {
	var out []firewall.Rule
	own := in.own()
	pos := 0
	add := func(r firewall.Rule) {
		pos++
		r.Kind, r.Position, r.Action = firewall.Forward, pos, "allow"
		if r.Protocol == "" {
			r.Protocol = "any"
		}
		out = append(out, r)
	}
	inside := func(r *firewall.Rule, ip string) {
		if p, ok := firewall.ParsePrefix(ip); ok {
			r.Dst = []netip.Prefix{p}
		} else {
			r.Unresolved = append(r.Unresolved, "dst: "+ip)
		}
	}

	for i, raw := range in.forwards.Rules {
		var f forwardRule
		_ = json.Unmarshal(raw, &f)
		r := firewall.Rule{Ref: fmt.Sprintf("fwd-%d", i+1), Protocol: protocol(f.Protocol), Comment: f.Name, Raw: raw, Public: own}
		inside(&r, f.LanIP)
		allowed(&r, f.AllowedIPs)
		var err error
		if r.PublicPorts, err = firewall.ParsePorts(f.PublicPort); err != nil {
			r.Unresolved = append(r.Unresolved, "dst: "+err.Error())
		}
		if r.DstPorts, err = firewall.ParsePorts(f.LocalPort); err != nil {
			r.Unresolved = append(r.Unresolved, "dst: "+err.Error())
		}
		r.DstText = prefixText(own) + " → " + f.LanIP
		r.PortText = portMap(f.PublicPort, f.LocalPort)
		add(r)
	}

	for i, raw := range in.oneToOne.Rules {
		var n oneToOneRule
		_ = json.Unmarshal(raw, &n)
		pub, _ := firewall.ParsePrefix(n.PublicIP)
		for j, a := range n.AllowedInbound {
			r := firewall.Rule{Ref: fmt.Sprintf("nat1-%d-%d", i+1, j+1), Protocol: protocol(a.Protocol), Comment: "1:1 NAT " + n.Name, Raw: raw}
			if pub.IsValid() {
				r.Public = []netip.Prefix{pub}
			}
			inside(&r, n.LanIP)
			allowed(&r, a.AllowedIPs)
			p, text, err := portList(a.DestinationPorts)
			if err != nil {
				r.Unresolved = append(r.Unresolved, "dst: "+err.Error())
			}
			r.PublicPorts, r.DstPorts, r.PortText = p, p, text
			r.DstText = n.PublicIP + " → " + n.LanIP
			add(r)
		}
	}

	for i, raw := range in.oneToMany.Rules {
		var n oneToManyRule
		_ = json.Unmarshal(raw, &n)
		pub, _ := firewall.ParsePrefix(n.PublicIP)
		for j, pr := range n.PortRules {
			r := firewall.Rule{Ref: fmt.Sprintf("natn-%d-%d", i+1, j+1), Protocol: protocol(pr.Protocol), Comment: "1:many NAT " + pr.Name, Raw: raw}
			if pub.IsValid() {
				r.Public = []netip.Prefix{pub}
			}
			inside(&r, pr.LocalIP)
			allowed(&r, pr.AllowedIPs)
			var err error
			if r.PublicPorts, err = firewall.ParsePorts(pr.PublicPort); err != nil {
				r.Unresolved = append(r.Unresolved, "dst: "+err.Error())
			}
			if r.DstPorts, err = firewall.ParsePorts(pr.LocalPort); err != nil {
				r.Unresolved = append(r.Unresolved, "dst: "+err.Error())
			}
			r.DstText = n.PublicIP + " → " + pr.LocalIP
			r.PortText = portMap(pr.PublicPort, pr.LocalPort)
			add(r)
		}
	}
	return out
}

func portMap(public, local string) string {
	if public == local || local == "" {
		return public
	}
	return public + " → " + local
}

// serviceRules are the firewall's own services the internet may reach,
// plus a last rule for everything else addressed to the firewall (VPN and
// the like), which the API does not list.
func (in input) serviceRules() []firewall.Rule {
	own := in.own()
	var out []firewall.Rule
	pos := 0
	for _, s := range in.services {
		if strings.EqualFold(s.Access, "blocked") {
			continue
		}
		pos++
		r := firewall.Rule{
			Ref: "svc-" + strings.ToLower(s.Service), Kind: firewall.ToFirewall, Position: pos, Action: "allow",
			Public: own, Dst: own, DstText: prefixText(own), Comment: "Appliance service " + s.Service,
		}
		switch strings.ToLower(s.Service) {
		case "icmp":
			r.Protocol, r.PortText = "icmp", "any"
		case "web":
			r.Protocol, r.PortText = "tcp", "80, 443"
			r.PublicPorts = []firewall.PortRange{{From: 80, To: 80}, {From: 443, To: 443}}
		case "snmp":
			r.Protocol, r.PortText = "udp", "161"
			r.PublicPorts = []firewall.PortRange{{From: 161, To: 161}}
		default:
			r.Protocol, r.PortText = "any", "any"
		}
		r.DstPorts = r.PublicPorts
		if strings.EqualFold(s.Access, "restricted") {
			allowed(&r, s.AllowedIPs)
		} else {
			r.SrcText = "any"
		}
		out = append(out, r)
	}
	if len(own) > 0 {
		out = append(out, firewall.Rule{
			Ref: "svc-other", Kind: firewall.ToFirewall, Position: pos + 1, Action: "allow", Protocol: "any",
			Public: own, Dst: own, SrcText: "any", DstText: prefixText(own), PortText: "any",
			Comment: "Other traffic to the firewall itself (VPN, …): not listed by the API",
		})
	}
	return out
}

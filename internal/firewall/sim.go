package firewall

import (
	"fmt"
	"net/netip"
	"sort"
)

// Decision is the rule a connection hits and what it does.
type Decision struct {
	Ref    string `json:"ref"` // "" when no rule matched
	Action string `json:"action"`
}

// decide walks rules in order; the first one that matches wins.
func decide(rules []Rule, c Conn, skip map[string]bool, def string) Decision {
	for _, r := range rules {
		if skip[r.Ref] || !r.Matches(c) {
			continue
		}
		action := r.Action
		if r.Default && def != "" {
			action = def
		}
		return Decision{Ref: r.Ref, Action: action}
	}
	// No rule at all (no catch-all synced): the vendor default applies.
	if def != "" {
		return Decision{Action: def}
	}
	return Decision{Action: "allow"}
}

// decideConn is decide for a connection; a pair without known direction
// takes the decision of the direction that gets through, if any.
func decideConn(rules []Rule, c Conn, skip map[string]bool, def string) Decision {
	d := decide(rules, c, skip, def)
	if !c.Bidir || d.Action == "allow" {
		return d
	}
	r := c
	r.Src, r.Dst = c.Dst, c.Src
	if back := decide(rules, r, skip, def); back.Action == "allow" {
		return back
	}
	return d
}

// Hits counts connections per rule.
type Hits struct {
	Conns uint64 `json:"conns"` // distinct connections
	Count uint64 `json:"count"` // flows or log lines
	Bytes uint64 `json:"bytes"`
}

func (h *Hits) add(c Conn) {
	h.Conns++
	h.Count += c.Count
	h.Bytes += c.Bytes
}

// Replay runs the connections through the rules as they are.
func Replay(rules []Rule, conns []Conn) map[string]*Hits {
	hits := map[string]*Hits{}
	for _, c := range conns {
		d := decideConn(rules, c, nil, "")
		if hits[d.Ref] == nil {
			hits[d.Ref] = &Hits{}
		}
		hits[d.Ref].add(c)
	}
	return hits
}

// WhatIf describes a changed rule set: rules left out, test rules added and
// the catch-all rule's action changed.
type WhatIf struct {
	Skip    []string `json:"skip"`
	Add     []Rule   `json:"add"`     // Position: inserted before that rule; 0 or past the end: before the catch-all
	Default string   `json:"default"` // "", "allow" or "deny"
}

// Change is a connection that is decided differently in the what-if.
type Change struct {
	Conn   Conn     `json:"conn"`
	Before Decision `json:"before"`
	After  Decision `json:"after"`
}

// Outcome is the answer to a what-if.
type Outcome struct {
	Before  map[string]*Hits `json:"before"`
	After   map[string]*Hits `json:"after"`
	Changed []Change         `json:"changed"` // biggest first
	Blocked Hits             `json:"blocked"` // allowed before, denied after
	Allowed Hits             `json:"allowed"` // denied before, allowed after
	Total   Hits             `json:"total"`
}

// Apply builds the what-if rule list from the rules of one kind. A test
// rule goes in front of the rule at its Position; without a Position, or
// past the last rule, it goes in front of the catch-all rule.
func (w WhatIf) Apply(rules []Rule) []Rule {
	before := map[int][]Rule{} // position -> test rules in front of it
	var tail []Rule            // in front of the catch-all, or at the end
	last := 0
	for _, r := range rules {
		if !r.Default && r.Position > last {
			last = r.Position
		}
	}
	for i, t := range w.Add {
		t.Ref = fmt.Sprintf("test-%d", i+1)
		if t.Protocol == "" {
			t.Protocol = "any"
		}
		if t.Position >= 1 && t.Position <= last {
			before[t.Position] = append(before[t.Position], t)
		} else {
			tail = append(tail, t)
		}
	}
	out := make([]Rule, 0, len(rules)+len(w.Add))
	placed := false
	for _, r := range rules {
		if r.Default && !placed {
			out = append(out, tail...)
			placed = true
		}
		out = append(out, before[r.Position]...)
		out = append(out, r)
	}
	if !placed {
		out = append(out, tail...)
	}
	return out
}

// Run answers the what-if for the connections.
func (w WhatIf) Run(rules []Rule, conns []Conn) Outcome {
	changed := w.Apply(rules)
	skip := map[string]bool{}
	for _, s := range w.Skip {
		skip[s] = true
	}
	o := Outcome{Before: map[string]*Hits{}, After: map[string]*Hits{}, Changed: []Change{}}
	tally := func(m map[string]*Hits, ref string, c Conn) {
		if m[ref] == nil {
			m[ref] = &Hits{}
		}
		m[ref].add(c)
	}
	for _, c := range conns {
		b := decideConn(rules, c, nil, "")
		a := decideConn(changed, c, skip, w.Default)
		o.Total.add(c)
		tally(o.Before, b.Ref, c)
		tally(o.After, a.Ref, c)
		if a.Action != b.Action {
			o.Changed = append(o.Changed, Change{Conn: c, Before: b, After: a})
			if a.Action == "deny" {
				o.Blocked.add(c)
			} else {
				o.Allowed.add(c)
			}
		}
	}
	sort.Slice(o.Changed, func(i, j int) bool {
		if o.Changed[i].Conn.Count != o.Changed[j].Conn.Count {
			return o.Changed[i].Conn.Count > o.Changed[j].Conn.Count
		}
		return o.Changed[i].Conn.Bytes > o.Changed[j].Conn.Bytes
	})
	return o
}

// Shadow says that an earlier rule covers a rule completely, so the rule
// never decides anything.
type Shadow struct {
	By        string `json:"by"`        // ref of the earlier rule
	Redundant bool   `json:"redundant"` // same action: the rule can go; else it is dead and maybe a mistake
}

// Shadowed finds the rules (of one kind) that an earlier rule covers.
func Shadowed(rules []Rule) map[string]Shadow {
	out := map[string]Shadow{}
	for i, r := range rules {
		if r.Default {
			continue
		}
		for _, e := range rules[:i] {
			if covers(e, r) {
				out[r.Ref] = Shadow{By: e.Ref, Redundant: e.Action == r.Action}
				break
			}
		}
	}
	return out
}

// covers reports whether every connection r matches also matches e.
func covers(e, r Rule) bool {
	if e.Protocol != "any" && e.Protocol != r.Protocol {
		return false
	}
	if len(e.Unresolved) > 0 || len(r.Unresolved) > 0 {
		return false // unknown address sets: no claim
	}
	// Forwards are told apart by the public end: two of them may lead to the
	// same host and port inside.
	return CoversNets(e.Src, r.Src) && CoversNets(e.Dst, r.Dst) &&
		CoversPorts(e.SrcPorts, r.SrcPorts) && CoversPorts(e.DstPorts, r.DstPorts) &&
		CoversNets(e.Public, r.Public) && CoversPorts(e.PublicPorts, r.PublicPorts)
}

// CoversNets reports whether every prefix of r lies in one of e; empty
// means any.
func CoversNets(e, r []netip.Prefix) bool {
	if len(e) == 0 {
		return true
	}
	if len(r) == 0 {
		return false
	}
	for _, x := range r {
		ok := false
		for _, y := range e {
			if y.Bits() <= x.Bits() && y.Contains(x.Addr()) {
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

// CoversPorts reports whether every range of r lies in one of e; empty
// means any.
func CoversPorts(e, r []PortRange) bool {
	if len(e) == 0 {
		return true
	}
	if len(r) == 0 {
		return false
	}
	for _, x := range r {
		ok := false
		for _, y := range e {
			if x.From >= y.From && x.To <= y.To {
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

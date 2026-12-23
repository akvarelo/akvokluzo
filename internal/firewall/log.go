package firewall

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
)

// ---- replay of log lines ----------------------------------------------------

// Landing is where lines of the log end up when their connections run
// through the rules.
type Landing struct {
	Decision
	Hits
	Differs bool   `json:"differs"` // the firewall logged the other action
	Top     []Conn `json:"top"`     // busiest first
}

// ReplayLines runs the logged connections of one direction through the
// rules and groups them by the rule that decides. logged is the action the
// firewall wrote into the lines.
func ReplayLines(rs RuleSet, direction, logged string, conns []Conn) []Landing {
	const top = 20
	rules := rs.Kind(Outbound)
	def := ""
	if direction == Inbound {
		rules, def = inboundOrder(rs), "deny"
	}
	at := map[Decision]int{}
	out := []Landing{}
	for _, c := range conns {
		d := decide(rules, c, nil, "")
		if d.Ref == "" && def != "" {
			d.Action = def
		}
		i, ok := at[d]
		if !ok {
			i = len(out)
			at[d] = i
			out = append(out, Landing{Decision: d, Differs: d.Action != logged})
		}
		out[i].add(c)
		if len(out[i].Top) < top {
			out[i].Top = append(out[i].Top, c)
		}
	}
	slices.SortStableFunc(out, func(a, b Landing) int { return int(int64(b.Count) - int64(a.Count)) })
	return out
}

// inboundOrder lists what decides on traffic from the internet: forwards and
// the firewall's services by their public end, then the inbound rules. The
// service rule for "everything else" is left out: it stands for services the
// vendor does not list and would allow anything.
func inboundOrder(rs RuleSet) []Rule {
	var out []Rule
	for _, r := range append(rs.Kind(Forward), rs.Kind(ToFirewall)...) {
		if len(r.Public) == 0 || r.Kind == ToFirewall && r.Protocol == "any" && len(r.PublicPorts) == 0 {
			continue
		}
		r.Dst, r.DstPorts = r.Public, r.PublicPorts
		out = append(out, r)
	}
	return append(out, rs.Kind(Inbound)...)
}

type replayView struct {
	Lines    uint64    `json:"lines"`
	Conns    int       `json:"conns"`
	Cut      bool      `json:"cut"` // more connections than MaxConns
	Landings []Landing `json:"landings"`
}

// handleReplay answers where the lines with one rule text land:
// ?direction=&action=&pattern= and the window and version of the rules page.
func (s *Service) handleReplay(w http.ResponseWriter, r *http.Request) {
	from, to, _, err := parseWindow(r)
	q := r.URL.Query()
	direction, action, pattern := q.Get("direction"), q.Get("action"), q.Get("pattern")
	if err == nil && (pattern == "" || direction != Inbound && direction != Outbound) {
		err = errors.New("pattern and direction (inbound or outbound) are needed")
	}
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	_, rs, ok := s.ruleSet(w, r)
	if !ok {
		return
	}
	conns, err := s.ch.PatternConns(r.Context(), from, to, []string{pattern}, MaxConns)
	if err != nil {
		writeError(w, http.StatusBadGateway, err)
		return
	}
	out := replayView{Conns: len(conns), Cut: len(conns) >= MaxConns, Landings: ReplayLines(rs, direction, action, conns)}
	for _, l := range out.Landings {
		out.Lines += l.Count
	}
	writeJSON(w, http.StatusOK, out)
}

// ---- browsing the log ---------------------------------------------------------

// LogFilter picks log lines; zero fields do not filter.
type LogFilter struct {
	From, To                          time.Time
	Src, Dst                          netip.Prefix
	Port                              uint16 // destination port
	Proto, Action, Direction, Pattern string
	Text                              string // part of the line, any case
}

// LogLine is one syslog line as stored.
type LogLine struct {
	Time      time.Time `json:"time"`
	Firewall  string    `json:"firewall"`
	Direction string    `json:"direction"`
	Action    string    `json:"action"`
	Src       string    `json:"src"`
	Dst       string    `json:"dst"`
	Proto     string    `json:"proto"`
	SPort     uint16    `json:"sport"`
	DPort     uint16    `json:"dport"`
	Pattern   string    `json:"pattern"`
	Message   string    `json:"message"`       // as received; empty for lines stored before the column was there
	Ref       string    `json:"ref,omitempty"` // the rule with exactly this text
}

// where turns the filter into a condition and its parameters.
func (f LogFilter) where() (string, map[string]string) {
	p := window(f.From, f.To)
	cond := []string{"timestamp >= toDateTime({from:UInt32})", "timestamp < toDateTime({to:UInt32})"}
	add := func(name, value, sql string) {
		if value != "" {
			p[name] = value
			cond = append(cond, sql)
		}
	}
	for col, pfx := range map[string]netip.Prefix{"src": f.Src, "dst": f.Dst} {
		switch {
		case !pfx.IsValid():
		case pfx.IsSingleIP():
			add(col, pfx.Addr().String(), col+" = {"+col+":String}")
		default:
			// the function fails on text that is no address
			add(col, pfx.Masked().String(), "if(isIPv4String("+col+") OR isIPv6String("+col+"), isIPAddressInRange("+col+", {"+col+":String}), 0)")
		}
	}
	if f.Port != 0 {
		add("port", strconv.Itoa(int(f.Port)), "dport = {port:UInt16}")
	}
	add("proto", f.Proto, "protocol = {proto:String}")
	add("action", f.Action, "action = {action:String}")
	add("dir", f.Direction, "direction = {dir:String}")
	add("pat", escapeParam(f.Pattern), "pattern = {pat:String}")
	add("text", escapeParam(f.Text), "(positionCaseInsensitiveUTF8(message, {text:String}) > 0 OR positionCaseInsensitiveUTF8(pattern, {text:String}) > 0)")
	return strings.Join(cond, " AND "), p
}

// escapeParam escapes a String query parameter: ClickHouse reads it as TSV.
func escapeParam(s string) string {
	return strings.NewReplacer(`\`, `\\`, "\t", `\t`, "\n", `\n`).Replace(s)
}

// Lines returns the newest matching lines after offset.
func (c *CH) Lines(ctx context.Context, f LogFilter, limit, offset int) ([]LogLine, error) {
	where, p := f.where()
	out := []LogLine{}
	err := c.do(ctx, fmt.Sprintf(`SELECT toUnixTimestamp64Milli(timestamp) AS ms, firewall, direction, action, src, dst,
  protocol AS proto, sport, dport, pattern, message
FROM fw_events WHERE %s
ORDER BY timestamp DESC, src, dst, sport, dport
LIMIT %d OFFSET %d
FORMAT JSONEachRow`, where, limit, offset), p, func(b []byte) error {
		var r struct {
			LogLine
			Ms int64
		}
		if err := json.Unmarshal(b, &r); err != nil {
			return err
		}
		r.Time = time.UnixMilli(r.Ms).UTC()
		out = append(out, r.LogLine)
		return nil
	})
	return out, err
}

// CountLines counts the matching lines.
func (c *CH) CountLines(ctx context.Context, f LogFilter) (uint64, error) {
	where, p := f.where()
	var r struct{ Total uint64 }
	err := c.do(ctx, "SELECT count() AS total FROM fw_events WHERE "+where+" FORMAT JSONEachRow", p, func(b []byte) error {
		return json.Unmarshal(b, &r)
	})
	return r.Total, err
}

type logView struct {
	To    int64     `json:"to"` // end of the window; send it back for the next page
	Total uint64    `json:"total"`
	Lines []LogLine `json:"lines"`
}

const (
	logPage = 200
	// maxOffset keeps paging cheap; narrow the filter instead.
	maxOffset = 10000
)

// handleLog lists syslog lines, newest first, 200 at a time (?offset=).
func (s *Service) handleLog(w http.ResponseWriter, r *http.Request) {
	ctx, q := r.Context(), r.URL.Query()
	f, offset, err := parseLogFilter(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	out := logView{To: f.To.Unix()}
	if out.Lines, err = s.ch.Lines(ctx, f, logPage, offset); err == nil && q.Get("offset") == "" {
		out.Total, err = s.ch.CountLines(ctx, f)
	}
	if err != nil {
		writeError(w, http.StatusBadGateway, err)
		return
	}
	// Name the rule of each line; without synced rules there is none.
	if cfg, err := s.store.Config(ctx); err == nil {
		if rs, ok, err := s.store.RuleSet(ctx, cfg.Firewall.Name, 0); err == nil && ok {
			for i := range out.Lines {
				l := &out.Lines[i]
				l.Ref, _ = s.plugin.RuleFor(l.event(), rs)
			}
		}
	}
	writeJSON(w, http.StatusOK, out)
}

func (l LogLine) event() Event {
	e := Event{Direction: l.Direction, Action: l.Action, Pattern: l.Pattern}
	e.Conn.Src, _ = netip.ParseAddr(l.Src)
	e.Conn.Dst, _ = netip.ParseAddr(l.Dst)
	e.Conn.Proto, e.Conn.SPort, e.Conn.DPort = l.Proto, l.SPort, l.DPort
	return e
}

func parseLogFilter(r *http.Request) (f LogFilter, offset int, err error) {
	q := r.URL.Query()
	var span time.Duration
	if f.From, f.To, span, err = parseWindow(r); err != nil {
		return f, 0, err
	}
	if t := q.Get("to"); t != "" { // a later page: the same window again
		sec, err := strconv.ParseInt(t, 10, 64)
		if err != nil {
			return f, 0, fmt.Errorf("to %q: seconds since 1970", t)
		}
		f.To = time.Unix(sec, 0).UTC()
		f.From = f.To.Add(-span)
	}
	for name, p := range map[string]*netip.Prefix{"src": &f.Src, "dst": &f.Dst} {
		if v := strings.TrimSpace(q.Get(name)); v != "" {
			var ok bool
			if *p, ok = ParsePrefix(v); !ok {
				return f, 0, fmt.Errorf("%s %q: an address or a prefix like 192.0.2.0/24", name, v)
			}
		}
	}
	if v := strings.TrimSpace(q.Get("port")); v != "" {
		n, err := strconv.ParseUint(v, 10, 16)
		if err != nil || n == 0 {
			return f, 0, fmt.Errorf("port %q: 1 to 65535", v)
		}
		f.Port = uint16(n)
	}
	if v := q.Get("offset"); v != "" {
		if offset, err = strconv.Atoi(v); err != nil || offset < 0 || offset > maxOffset {
			return f, 0, fmt.Errorf("offset %q: 0 to %d, narrow the filter for older lines", v, maxOffset)
		}
	}
	f.Proto, f.Action, f.Direction = q.Get("proto"), q.Get("action"), q.Get("direction")
	f.Pattern, f.Text = q.Get("pattern"), strings.TrimSpace(q.Get("text"))
	return f, offset, nil
}

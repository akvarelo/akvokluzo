package firewall

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// Handler serves /api/.
func (s *Service) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/status", s.handleStatus)
	mux.HandleFunc("POST /api/check", s.handleCheck)
	mux.HandleFunc("PUT /api/config", s.handlePutConfig)
	mux.HandleFunc("POST /api/sync", s.handleSync)
	mux.HandleFunc("GET /api/exporters", s.handleExporters)
	mux.HandleFunc("GET /api/rules", s.handleRules)
	mux.HandleFunc("GET /api/rules/{ref}/hits", s.handleRuleHits)
	mux.HandleFunc("GET /api/history", s.handleHistory)
	mux.HandleFunc("POST /api/whatif", s.handleWhatIf)
	return mux
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, code int, err error) {
	writeJSON(w, code, map[string]string{"error": err.Error()})
}

func readJSON(r *http.Request, v any) error {
	b, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

// parseWindow reads ?window= (1h, 24h, 7d …), default 24h, at most 30 days.
func parseWindow(r *http.Request) (time.Time, time.Time, time.Duration, error) {
	raw := r.URL.Query().Get("window")
	if raw == "" {
		raw = "24h"
	}
	var d time.Duration
	var err error
	if n, ok := strings.CutSuffix(raw, "d"); ok {
		var days int
		days, err = strconv.Atoi(n)
		d = time.Duration(days) * 24 * time.Hour
	} else {
		d, err = time.ParseDuration(raw)
	}
	if err != nil || d <= 0 || d > 30*24*time.Hour {
		return time.Time{}, time.Time{}, 0, fmt.Errorf("window %q: use e.g. 1h, 24h or 7d, at most 30d", raw)
	}
	to := time.Now().UTC()
	return to.Add(-d), to, d, nil
}

type statusView struct {
	Status
	Vendor     string   `json:"vendor"`
	KeySet     bool     `json:"key_set"`
	Firewall   Firewall `json:"firewall"`
	Exporter   string   `json:"exporter"`
	NetFlow    bool     `json:"netflow"` // a flow table is configured
	Configured bool     `json:"configured"`
}

func (s *Service) handleStatus(w http.ResponseWriter, r *http.Request) {
	cfg, err := s.store.Config(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, statusView{
		Status: s.Status(), Vendor: s.plugin.Vendor(), KeySet: cfg.APIKey != "",
		Firewall: cfg.Firewall, Exporter: cfg.Exporter, NetFlow: s.ch.NetFlow(), Configured: cfg.APIKey != "" && cfg.Firewall.ID != "",
	})
}

// handleCheck lists the firewalls a key reaches: the key from the body, or
// the stored one.
func (s *Service) handleCheck(w http.ResponseWriter, r *http.Request) {
	var in struct {
		APIKey string `json:"api_key"`
	}
	_ = readJSON(r, &in)
	if in.APIKey == "" {
		cfg, err := s.store.Config(r.Context())
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		in.APIKey = cfg.APIKey
	}
	fws, err := s.plugin.Check(r.Context(), Settings{APIKey: strings.TrimSpace(in.APIKey)})
	if err != nil {
		writeError(w, http.StatusBadGateway, err)
		return
	}
	writeJSON(w, http.StatusOK, fws)
}

// handlePutConfig stores the settings; an empty API key keeps the stored
// one. A sync follows right away.
func (s *Service) handlePutConfig(w http.ResponseWriter, r *http.Request) {
	var in Config
	if err := readJSON(r, &in); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	cfg, err := s.store.Config(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	if k := strings.TrimSpace(in.APIKey); k != "" {
		cfg.APIKey = k
	}
	if in.Firewall.ID != "" {
		cfg.Firewall = in.Firewall
	}
	cfg.Exporter = in.Exporter
	if err := s.store.PutConfig(r.Context(), cfg); err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	s.RequestSync(true)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Service) handleSync(w http.ResponseWriter, r *http.Request) {
	if err := s.Sync(r.Context()); err != nil {
		writeError(w, http.StatusBadGateway, err)
		return
	}
	writeJSON(w, http.StatusOK, s.Status())
}

func (s *Service) handleExporters(w http.ResponseWriter, r *http.Request) {
	list, err := s.ch.Exporters(r.Context())
	if err != nil {
		writeError(w, http.StatusBadGateway, err)
		return
	}
	writeJSON(w, http.StatusOK, list)
}

func (s *Service) handleHistory(w http.ResponseWriter, r *http.Request) {
	cfg, err := s.store.Config(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	list, err := s.store.History(r.Context(), cfg.Firewall.Name)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, list)
}

// LogHits is how often a rule shows up in the log.
type LogHits struct {
	Count  uint64    `json:"count"`
	Last   time.Time `json:"last"`
	Approx uint64    `json:"approx,omitempty"` // lines tied by replay, not by their text
}

type ruleView struct {
	Rule
	Log    *LogHits `json:"log,omitempty"`
	Flow   *Hits    `json:"flow,omitempty"`
	Shadow *Shadow  `json:"shadow,omitempty"`
}

type rulesView struct {
	Firewall  string        `json:"firewall"`
	Vendor    string        `json:"vendor"`
	Version   Version       `json:"version"`
	Window    string        `json:"window"`
	Rules     []ruleView    `json:"rules"`
	Unmatched []PatternHits `json:"unmatched"`
	LogLines  uint64        `json:"log_lines"`
	Exporter  string        `json:"exporter"`
	FlowConns int           `json:"flow_conns"`
	FlowCut   bool          `json:"flow_cut"` // more connections than MaxConns
	Errors    []string      `json:"errors,omitempty"`
}

// handleRules returns a rule set with its hits in the window: log lines tied
// to rules, and the firewall's NetFlow replayed through the outbound rules.
func (s *Service) handleRules(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	from, to, span, err := parseWindow(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	cfg, err := s.store.Config(ctx)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	id, _ := strconv.ParseInt(r.URL.Query().Get("version"), 10, 64)
	rs, ok, err := s.store.RuleSet(ctx, cfg.Firewall.Name, id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	if !ok {
		writeError(w, http.StatusNotFound, errors.New("no rules synced yet"))
		return
	}
	out := rulesView{Firewall: rs.Firewall, Vendor: rs.Vendor, Window: r.URL.Query().Get("window"), Exporter: s.exporter(cfg), Unmatched: []PatternHits{}}
	out.Version = Version{ID: id, Fetched: rs.Fetched, Hash: rs.Hash, Rules: len(rs.Rules)}
	views := make([]ruleView, len(rs.Rules))
	byRef := map[string]*ruleView{}
	for i, rule := range rs.Rules {
		views[i].Rule = rule
		byRef[rule.Ref] = &views[i]
	}
	for _, kind := range []string{Outbound, Inbound, Forward} {
		for ref, sh := range Shadowed(rs.Kind(kind)) {
			byRef[ref].Shadow = &sh
		}
	}

	// Log lines, tied to rules by their text.
	pats, err := s.ch.Patterns(ctx, from, to)
	if err != nil {
		out.Errors = append(out.Errors, "log lines: "+err.Error())
	}
	newest := time.Time{}
	for _, p := range pats {
		out.LogLines += p.Count
		ref, exact := s.plugin.RuleFor(Event{Direction: p.Direction, Action: p.Action, Pattern: p.Pattern, Conn: p.Sample}, rs)
		v := byRef[ref]
		if v == nil {
			out.Unmatched = append(out.Unmatched, p)
			if p.Last.After(newest) {
				newest = p.Last
			}
			continue
		}
		if v.Log == nil {
			v.Log = &LogHits{}
		}
		v.Log.Count += p.Count
		if !exact {
			v.Log.Approx += p.Count
		}
		if p.Last.After(v.Log.Last) {
			v.Log.Last = p.Last
		}
	}
	// Lines newer than the last sync that fit no rule: the rules changed.
	if id == 0 && newest.After(s.Status().LastSync) {
		s.RequestSync(false)
	}

	// NetFlow of the firewall, through the outbound rules.
	if exp := s.exporter(cfg); exp != "" {
		conns, err := s.flowConns(ctx, exp, from, to, span)
		if err != nil {
			out.Errors = append(out.Errors, "netflow: "+err.Error())
		}
		out.FlowConns, out.FlowCut = len(conns), len(conns) >= MaxConns
		for ref, h := range Replay(rs.Kind(Outbound), outboundOnly(conns)) {
			if v := byRef[ref]; v != nil {
				v.Flow = h
			}
		}
	}
	out.Rules = views
	writeJSON(w, http.StatusOK, out)
}

// outboundOnly keeps the connections the outbound rules decide: started
// from a private address. Connections from the internet to us are inbound.
func outboundOnly(conns []Conn) []Conn {
	out := make([]Conn, 0, len(conns))
	for _, c := range conns {
		if c.Src.IsPrivate() || (c.Bidir && c.Dst.IsPrivate()) {
			out = append(out, c)
		}
	}
	return out
}

// RuleInput is a test rule as the UI sends it.
type RuleInput struct {
	Position int    `json:"position"`
	Action   string `json:"action"`
	Protocol string `json:"protocol"`
	Src      string `json:"src"`
	Dst      string `json:"dst"`
	DstPort  string `json:"dst_port"`
	Comment  string `json:"comment"`
}

// rule turns the input into a rule; empty fields mean any.
func (in RuleInput) rule() (Rule, error) {
	r := Rule{Kind: Outbound, Position: in.Position, Action: strings.ToLower(in.Action), Protocol: strings.ToLower(strings.TrimSpace(in.Protocol)), Comment: in.Comment}
	if r.Action != "allow" && r.Action != "deny" {
		return r, fmt.Errorf("action %q: allow or deny", in.Action)
	}
	if r.Protocol == "" {
		r.Protocol = "any"
	}
	var err error
	if r.Src, r.SrcText, err = prefixes(in.Src); err != nil {
		return r, err
	}
	if r.Dst, r.DstText, err = prefixes(in.Dst); err != nil {
		return r, err
	}
	r.PortText = "any"
	if p := strings.TrimSpace(in.DstPort); p != "" && !strings.EqualFold(p, "any") {
		r.PortText = p
		for _, t := range strings.Split(p, ",") {
			a, b, isRange := strings.Cut(strings.TrimSpace(t), "-")
			from, err1 := strconv.ParseUint(a, 10, 16)
			to := from
			var err2 error
			if isRange {
				to, err2 = strconv.ParseUint(b, 10, 16)
			}
			if err1 != nil || err2 != nil || to < from {
				return r, fmt.Errorf("port %q", t)
			}
			r.DstPorts = append(r.DstPorts, PortRange{uint16(from), uint16(to)})
		}
	}
	return r, nil
}

func prefixes(s string) ([]netip.Prefix, string, error) {
	s = strings.TrimSpace(s)
	if s == "" || strings.EqualFold(s, "any") {
		return nil, "any", nil
	}
	var out []netip.Prefix
	for _, t := range strings.Split(s, ",") {
		t = strings.TrimSpace(t)
		if p, err := netip.ParsePrefix(t); err == nil {
			out = append(out, p.Masked())
		} else if a, err := netip.ParseAddr(t); err == nil {
			out = append(out, netip.PrefixFrom(a, a.BitLen()))
		} else {
			return nil, "", fmt.Errorf("address %q: a prefix like 192.0.2.0/24 or an address", t)
		}
	}
	return out, s, nil
}

type whatIfRequest struct {
	Source  string      `json:"source"` // "netflow" or "logs"
	Window  string      `json:"window"`
	Version int64       `json:"version"`
	Skip    []string    `json:"skip"`
	Add     []RuleInput `json:"add"`
	Default string      `json:"default"`
}

type whatIfView struct {
	Outcome
	ChangedTotal int    `json:"changed_total"`
	Conns        int    `json:"conns"`
	Source       string `json:"source"`
}

// handleWhatIf replays connections of the window through the outbound
// rules as they are and as changed.
func (s *Service) handleWhatIf(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var in whatIfRequest
	if err := readJSON(r, &in); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	q := r.URL.Query()
	q.Set("window", in.Window)
	r.URL.RawQuery = q.Encode()
	from, to, span, err := parseWindow(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	if in.Default != "" && in.Default != "allow" && in.Default != "deny" {
		writeError(w, http.StatusBadRequest, fmt.Errorf("default %q: allow, deny or empty", in.Default))
		return
	}
	wi := WhatIf{Skip: in.Skip, Default: in.Default}
	for _, a := range in.Add {
		rule, err := a.rule()
		if err != nil {
			writeError(w, http.StatusBadRequest, fmt.Errorf("test rule: %w", err))
			return
		}
		wi.Add = append(wi.Add, rule)
	}
	cfg, err := s.store.Config(ctx)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	rs, ok, err := s.store.RuleSet(ctx, cfg.Firewall.Name, in.Version)
	if err != nil || !ok {
		writeError(w, http.StatusNotFound, errors.New("no rules synced yet"))
		return
	}
	var conns []Conn
	switch in.Source {
	case "logs":
		conns, err = s.ch.LoggedConns(ctx, from, to, Outbound, MaxConns)
	default:
		if s.exporter(cfg) == "" {
			writeError(w, http.StatusBadRequest, errors.New("pick the firewall's NetFlow exporter first"))
			return
		}
		in.Source = "netflow"
		conns, err = s.flowConns(ctx, cfg.Exporter, from, to, span)
		conns = outboundOnly(conns)
	}
	if err != nil {
		writeError(w, http.StatusBadGateway, err)
		return
	}
	o := wi.Run(rs.Kind(Outbound), conns)
	out := whatIfView{Outcome: o, ChangedTotal: len(o.Changed), Conns: len(conns), Source: in.Source}
	if len(out.Changed) > 1000 {
		out.Changed = out.Changed[:1000]
	}
	writeJSON(w, http.StatusOK, out)
}

// ruleHits are the logged connections of one rule in the window: what the
// firewall itself decided, the base for analysing a rule.
type ruleHits struct {
	Ref    string   `json:"ref"`
	Log    []Conn   `json:"log"`
	Errors []string `json:"errors,omitempty"`
}

// handleRuleHits lists the logged connections behind a rule's hits.
func (s *Service) handleRuleHits(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	from, to, _, err := parseWindow(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	cfg, err := s.store.Config(ctx)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	id, _ := strconv.ParseInt(r.URL.Query().Get("version"), 10, 64)
	rs, ok, err := s.store.RuleSet(ctx, cfg.Firewall.Name, id)
	if err != nil || !ok {
		writeError(w, http.StatusNotFound, errors.New("no rules synced yet"))
		return
	}
	ref := r.PathValue("ref")
	var rule *Rule
	for i := range rs.Rules {
		if rs.Rules[i].Ref == ref {
			rule = &rs.Rules[i]
		}
	}
	if rule == nil {
		writeError(w, http.StatusNotFound, fmt.Errorf("no rule %q", ref))
		return
	}
	const show = 300
	out := ruleHits{Ref: ref, Log: []Conn{}}

	pats, err := s.ch.Patterns(ctx, from, to)
	if err != nil {
		out.Errors = append(out.Errors, "log lines: "+err.Error())
	}
	var mine []string
	for _, p := range pats {
		if got, _ := s.plugin.RuleFor(Event{Direction: p.Direction, Action: p.Action, Pattern: p.Pattern, Conn: p.Sample}, rs); got == ref {
			mine = append(mine, p.Pattern)
		}
	}
	if logged, err := s.ch.PatternConns(ctx, from, to, mine, show); err != nil {
		out.Errors = append(out.Errors, "log lines: "+err.Error())
	} else if logged != nil {
		out.Log = logged
	}
	writeJSON(w, http.StatusOK, out)
}

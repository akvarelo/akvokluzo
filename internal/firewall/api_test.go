package firewall_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/akvarelo/akvokluzo/internal/firewall/fwtest"
)

// client calls the API of one service.
type client struct {
	t *testing.T
	h http.Handler
}

func (c client) do(method, path, body string, status int, out any) {
	c.t.Helper()
	w := httptest.NewRecorder()
	c.h.ServeHTTP(w, httptest.NewRequest(method, path, strings.NewReader(body)))
	if w.Code != status {
		c.t.Fatalf("%s %s: %d, want %d: %s", method, path, w.Code, status, w.Body)
	}
	if out != nil {
		if err := json.Unmarshal(w.Body.Bytes(), out); err != nil {
			c.t.Fatalf("%s %s: %v: %s", method, path, err, w.Body)
		}
	}
}

func connected(t *testing.T) client {
	t.Helper()
	c := client{t, fwtest.New(t).Handler()}
	c.do("PUT", "/api/config", fwtest.Config, 204, nil)
	c.do("POST", "/api/sync", "", 200, nil)
	return c
}

func TestConnect(t *testing.T) {
	c := client{t, fwtest.New(t).Handler()}
	c.do("GET", "/api/rules", "", 404, nil)
	c.do("POST", "/api/check", `{"api_key": "wrong"}`, 502, nil)
	var fws []struct{ ID, Name string }
	c.do("POST", "/api/check", `{"api_key": "`+fwtest.Key+`"}`, 200, &fws)
	if len(fws) != 1 || fws[0].ID != "N1" {
		t.Errorf("firewalls %+v, want only the network with an MX", fws)
	}
	c.do("PUT", "/api/config", fwtest.Config, 204, nil)
	c.do("POST", "/api/sync", "", 200, nil)

	// an empty key keeps the stored one, and it is never sent back
	c.do("PUT", "/api/config", `{"exporter": "fw01"}`, 204, nil)
	w := httptest.NewRecorder()
	c.h.ServeHTTP(w, httptest.NewRequest("GET", "/api/status", nil))
	if s := w.Body.String(); !strings.Contains(s, `"key_set":true`) || !strings.Contains(s, `"configured":true`) || strings.Contains(s, fwtest.Key) {
		t.Errorf("status %s", s)
	}
	// the same rules again are no new version
	c.do("POST", "/api/sync", "", 200, nil)
	var versions []any
	c.do("GET", "/api/history", "", 200, &versions)
	if len(versions) != 1 {
		t.Errorf("%d versions after two syncs of the same rules", len(versions))
	}
}

func TestRules(t *testing.T) {
	c := connected(t)
	var v struct {
		Rules []struct {
			Ref, Comment string
			Log          *struct{ Count, Approx uint64 }
			Flow         *struct{ Count uint64 }
			Shadow       *struct {
				By        string
				Redundant bool
			}
		}
		Unmatched []struct{ Pattern string }
		LogLines  uint64 `json:"log_lines"`
		Errors    []string
	}
	c.do("GET", "/api/rules?window=1h", "", 200, &v)
	if len(v.Errors) > 0 || v.LogLines != 163 {
		t.Errorf("errors %v, %d log lines", v.Errors, v.LogLines)
	}
	got := map[string]int{}
	for i, r := range v.Rules { // the outbound rules come first
		if _, ok := got[r.Comment]; !ok {
			got[r.Comment] = i
		}
	}
	ssh, lans, dns, smb, def := v.Rules[got["no ssh from clients"]], v.Rules[got["lans anywhere"]], v.Rules[got["dns"]], v.Rules[got["no smb"]], v.Rules[got["Default rule"]]
	if ssh.Log == nil || ssh.Log.Count != 120 || ssh.Log.Approx != 0 || ssh.Flow == nil || ssh.Flow.Count != 7 {
		t.Errorf("ssh: log %+v flow %+v", ssh.Log, ssh.Flow)
	}
	// 40 https flows; the one from the internet is not an outbound one
	if lans.Flow == nil || lans.Flow.Count != 40 || lans.Shadow != nil {
		t.Errorf("lans: flow %+v shadow %+v", lans.Flow, lans.Shadow)
	}
	if dns.Shadow == nil || dns.Shadow.By != lans.Ref || !dns.Shadow.Redundant {
		t.Errorf("dns is redundant behind lans: %+v", dns.Shadow)
	}
	if smb.Shadow == nil || smb.Shadow.By != lans.Ref || smb.Shadow.Redundant {
		t.Errorf("smb never applies behind lans: %+v", smb.Shadow)
	}
	if def.Log == nil || def.Log.Count < 40 || def.Shadow != nil {
		t.Errorf("default rule: log %+v shadow %+v", def.Log, def.Shadow)
	}

	var hits struct{ Log []struct{ Count uint64 } }
	c.do("GET", "/api/rules/"+ssh.Ref+"/hits?window=1h", "", 200, &hits)
	if len(hits.Log) != 1 || hits.Log[0].Count != 120 {
		t.Errorf("hits %+v", hits)
	}
	c.do("GET", "/api/rules/nope/hits", "", 404, nil)
	for _, bad := range []string{"x", "-1h", "31d", "0d"} {
		c.do("GET", "/api/rules?window="+bad, "", 400, nil)
	}
}

func TestWhatIf(t *testing.T) {
	c := connected(t)
	type result struct {
		Blocked, Allowed struct{ Count uint64 }
		Conns            int
		Source           string
		Changed          int `json:"changed_total"`
	}
	run := func(body string) (r result) {
		t.Helper()
		c.do("POST", "/api/whatif", body, 200, &r)
		return r
	}
	if r := run(`{"window": "1h"}`); r.Changed != 0 || r.Conns != 41 || r.Source != "netflow" {
		t.Errorf("no change: %+v", r)
	}
	if r := run(`{"window": "1h", "add": [{"position": 1, "action": "deny", "protocol": "tcp", "src": "10.0.1.0/24", "dst_port": "443"}]}`); r.Blocked.Count != 40 || r.Allowed.Count != 0 {
		t.Errorf("https denied: %+v", r)
	}
	var v struct {
		Rules []struct{ Ref, Comment string }
	}
	c.do("GET", "/api/rules", "", 200, &v)
	if r := run(`{"window": "1h", "source": "logs", "skip": ["` + v.Rules[0].Ref + `"]}`); r.Allowed.Count != 120 || r.Source != "logs" {
		t.Errorf("without the ssh rule: %+v", r)
	}
	for _, bad := range []string{`{`, `{"default": "maybe"}`, `{"add": [{"action": "drop"}]}`,
		`{"add": [{"action": "deny", "src": "10.0.0.0/33"}]}`, `{"add": [{"action": "deny", "dst_port": "99999"}]}`} {
		c.do("POST", "/api/whatif", bad, 400, nil)
	}
}

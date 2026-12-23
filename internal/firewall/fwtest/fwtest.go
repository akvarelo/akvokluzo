// Package fwtest is a firewall service for tests: the Meraki plugin against
// a made-up Dashboard, and a ClickHouse that answers each query with fixed
// rows. Addresses and names are examples.
package fwtest

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/akvarelo/akvokluzo/internal/firewall"
	"github.com/akvarelo/akvokluzo/internal/firewall/meraki"
)

// Key is the API key the Dashboard accepts.
const Key = "good-key"

type m = map[string]any

// New returns the service, not connected to a firewall yet.
func New(t testing.TB) *firewall.Service {
	t.Helper()
	dash := httptest.NewServer(http.HandlerFunc(dashboard))
	t.Cleanup(dash.Close)
	ch := httptest.NewServer(http.HandlerFunc(clickhouse))
	t.Cleanup(ch.Close)
	store, err := firewall.OpenStore(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	plugin := meraki.New()
	plugin.Base = dash.URL
	return firewall.NewService(store, firewall.NewCH(strings.TrimPrefix(ch.URL, "http://"), "flows"), plugin,
		slog.New(slog.DiscardHandler))
}

// Config is the body of PUT /api/config that connects the service.
const Config = `{"api_key": "` + Key + `", "firewall": {"id": "N1", "name": "HQ", "org": "o1"}, "exporter": "fw01"}`

func dashboard(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") != "Bearer "+Key {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	rule := func(comment, policy, proto, src, dst, port string) m {
		return m{"comment": comment, "policy": policy, "protocol": proto, "srcCidr": src, "srcPort": "Any",
			"destCidr": dst, "destPort": port, "syslogEnabled": true}
	}
	var v any
	p := r.URL.Path
	switch {
	case p == "/organizations":
		v = []m{{"id": "o1", "name": "Example"}}
	case strings.HasSuffix(p, "/networks"):
		v = []m{{"id": "N1", "name": "HQ", "productTypes": []string{"appliance", "switch"}},
			{"id": "N2", "name": "WiFi", "productTypes": []string{"wireless"}}}
	case strings.HasSuffix(p, "l3FirewallRules"):
		v = m{"rules": []m{
			rule("no ssh from clients", "deny", "tcp", "OBJ(1)", "Any", "22"),
			rule("lans anywhere", "allow", "any", "GRP(9)", "Any", "Any"),
			rule("dns", "allow", "udp", "10.0.1.0/24", "10.0.2.10", "53"),
			rule("no smb", "deny", "tcp", "10.0.2.0/24", "Any", "445"),
			rule("Default rule", "deny", "Any", "Any", "Any", "Any"),
		}}
	case strings.HasSuffix(p, "portForwardingRules"):
		v = m{"rules": []m{{"name": "web", "lanIp": "10.0.2.80", "protocol": "tcp", "publicPort": "443",
			"localPort": "443", "allowedIps": []string{"any"}}}}
	case strings.HasSuffix(p, "inboundFirewallRules"):
		v = m{"rules": []m{}}
	case strings.HasSuffix(p, "vlans"):
		v = []m{{"id": 10, "name": "Clients", "subnet": "10.0.1.0/24"}}
	case strings.HasSuffix(p, "policyObjects/groups"):
		v = []m{{"id": "9", "name": "LANs", "objectIds": []string{"1", "2"}}}
	case strings.HasSuffix(p, "policyObjects"):
		v = []m{{"id": "1", "name": "Clients", "type": "cidr", "cidr": "10.0.1.0/24"},
			{"id": "2", "name": "Servers", "type": "cidr", "cidr": "10.0.2.0/24"}}
	default:
		w.WriteHeader(http.StatusNotFound)
		return
	}
	json.NewEncoder(w).Encode(v)
}

func clickhouse(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(r.Body)
	q, now := string(b), time.Now().Unix()
	out := json.NewEncoder(w) // one object per line
	line := func(dir, action, pattern string, n int, src, dst, proto string, dport int) {
		out.Encode(m{"direction": dir, "action": action, "pattern": pattern, "n": n, "last": now - 60,
			"src": src, "dst": dst, "proto": proto, "sport": 50000, "dport": dport})
	}
	switch {
	case strings.Contains(q, "count() AS total"):
		out.Encode(m{"total": 201})
	case strings.Contains(q, "AS ms"):
		if strings.Contains(q, "OFFSET 200") {
			return
		}
		for i := range 200 {
			out.Encode(m{"ms": (now - int64(i)) * 1000, "firewall": "fw01", "direction": "outbound", "action": "deny", "src": "10.0.1.5", "dst": "10.0.2.9",
				"proto": "tcp", "sport": 50000, "dport": 22, "pattern": "deny tcp && dst port 22 && (src 10.0.1.0/24)",
				"message": "<134>1 1797501955.72 fw01 firewall src=10.0.1.5 dst=10.0.2.9 mac=00:00:5E:00:53:01 protocol=tcp sport=50000 dport=22 pattern: deny tcp && dst port 22 && (src 10.0.1.0/24)"})
		}
	case strings.Contains(q, "GROUP BY direction, action, pattern"):
		line(firewall.Outbound, "deny", "deny tcp && dst port 22 && (src 10.0.1.0/24)", 120, "10.0.1.5", "10.0.2.9", "tcp", 22)
		line(firewall.Outbound, "deny", "deny all", 40, "10.0.7.7", "203.0.113.53", "tcp", 443)
		line(firewall.Outbound, "allow", "allow tcp && dst port 8443", 3, "10.9.9.9", "203.0.113.44", "tcp", 8443)
	case strings.Contains(q, "ExporterName AS name"):
		out.Encode(m{"name": "fw01", "addr": "192.0.2.1", "flows": 26000})
	case strings.Contains(q, "FROM flows"):
		for i := range 40 {
			out.Encode(m{"src": fmt.Sprintf("10.0.1.%d", i+2), "dst": "198.51.100.80", "proto": 6, "dport": 443, "n": 1, "bytes": 1000})
		}
		out.Encode(m{"src": "10.0.1.5", "dst": "10.0.2.9", "proto": 6, "dport": 22, "n": 7, "bytes": 5000})
		out.Encode(m{"src": "203.0.113.9", "dst": "10.0.2.80", "proto": 6, "dport": 443, "n": 99, "bytes": 9000}) // inbound
	case strings.Contains(r.URL.Query().Get("param_pats"), "8443"):
		out.Encode(m{"src": "10.0.1.6", "dst": "203.0.113.44", "proto": "tcp", "dport": 8443, "n": 2})
		out.Encode(m{"src": "10.9.9.9", "dst": "203.0.113.44", "proto": "tcp", "dport": 8443, "n": 1})
	case strings.Contains(q, "FROM fw_events"):
		out.Encode(m{"src": "10.0.1.5", "dst": "10.0.2.9", "proto": "tcp", "dport": 22, "n": 120})
	}
}

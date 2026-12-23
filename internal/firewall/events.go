package firewall

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// CH is the firewall service's access to ClickHouse: it owns fw_events
// (filled by Vector) and, when configured, reads the flow table.
type CH struct {
	endpoint string
	flows    string // flow table; "" = no NetFlow
	client   *http.Client
}

// NewCH connects to ClickHouse's HTTP interface at host:port. flows names
// the flow table (Akvorado's layout) in the same database; empty leaves NetFlow out.
func NewCH(addr, flows string) *CH {
	return &CH{endpoint: "http://" + addr + "/", flows: flows, client: &http.Client{Timeout: 60 * time.Second}}
}

// NetFlow reports whether a flow table is configured.
func (c *CH) NetFlow() bool { return c.flows != "" }

// errNoFlows is returned by the NetFlow queries without a flow table.
var errNoFlows = errors.New("no NetFlow source configured")

func (c *CH) do(ctx context.Context, sql string, params map[string]string, fn func([]byte) error) error {
	v := url.Values{}
	v.Set("output_format_json_quote_64bit_integers", "0")
	for k, p := range params {
		v.Set("param_"+k, p)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint+"?"+v.Encode(), strings.NewReader(sql))
	if err != nil {
		return err
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return fmt.Errorf("clickhouse: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		return fmt.Errorf("clickhouse: %s: %s", resp.Status, strings.TrimSpace(string(msg)))
	}
	if fn == nil {
		_, err = io.Copy(io.Discard, resp.Body)
		return err
	}
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for sc.Scan() {
		if len(sc.Bytes()) > 0 {
			if err := fn(sc.Bytes()); err != nil {
				return err
			}
		}
	}
	return sc.Err()
}

// EnsureTable creates fw_events, or adds what an older one lacks; Vector
// writes into it.
func (c *CH) EnsureTable(ctx context.Context) error {
	if err := c.do(ctx, `CREATE TABLE IF NOT EXISTS fw_events (
  timestamp DateTime64(3),
  firewall LowCardinality(String),
  exporter LowCardinality(String),
  action LowCardinality(String),
  direction LowCardinality(String),
  protocol LowCardinality(String),
  src String,
  dst String,
  sport UInt16,
  dport UInt16,
  pattern LowCardinality(String),
  message String CODEC(ZSTD(3))
) ENGINE = MergeTree
PARTITION BY toYYYYMMDD(timestamp)
ORDER BY (firewall, timestamp)
TTL toDateTime(timestamp) + INTERVAL 30 DAY`, nil, nil); err != nil {
		return err
	}
	return c.do(ctx, `ALTER TABLE fw_events ADD COLUMN IF NOT EXISTS message String CODEC(ZSTD(3))`, nil, nil)
}

func window(from, to time.Time) map[string]string {
	return map[string]string{"from": strconv.FormatInt(from.Unix(), 10), "to": strconv.FormatInt(to.Unix(), 10)}
}

// PatternHits is how often one logged rule text was seen.
type PatternHits struct {
	Direction string    `json:"direction"`
	Action    string    `json:"action"`
	Pattern   string    `json:"pattern"`
	Count     uint64    `json:"count"`
	Conns     uint64    `json:"conns"` // distinct connections, estimated
	Last      time.Time `json:"last"`
	Sample    Conn      `json:"sample"` // one connection of these lines
}

// Patterns groups the log lines of the window by rule text.
func (c *CH) Patterns(ctx context.Context, from, to time.Time) ([]PatternHits, error) {
	var out []PatternHits
	err := c.do(ctx, `SELECT direction, action, pattern, count() AS n, uniq(fw_events.src, fw_events.dst, fw_events.protocol, fw_events.dport) AS conns, toUnixTimestamp(max(timestamp)) AS last,
  any(src) AS src, any(dst) AS dst, any(protocol) AS proto, any(sport) AS sport, any(dport) AS dport
FROM fw_events
WHERE timestamp >= toDateTime({from:UInt32}) AND timestamp < toDateTime({to:UInt32})
GROUP BY direction, action, pattern
ORDER BY n DESC
LIMIT 5000
FORMAT JSONEachRow`, window(from, to), func(b []byte) error {
		var r struct {
			Direction, Action, Pattern, Src, Dst, Proto string
			N, Conns, Last                              int64
			Sport, Dport                                uint16
		}
		if err := json.Unmarshal(b, &r); err != nil {
			return err
		}
		h := PatternHits{Direction: r.Direction, Action: r.Action, Pattern: r.Pattern, Count: uint64(r.N), Conns: uint64(r.Conns), Last: time.Unix(r.Last, 0).UTC()}
		h.Sample.Src, _ = netip.ParseAddr(r.Src)
		h.Sample.Dst, _ = netip.ParseAddr(r.Dst)
		h.Sample.Proto, h.Sample.SPort, h.Sample.DPort, h.Sample.Count = r.Proto, r.Sport, r.Dport, uint64(r.N)
		out = append(out, h)
		return nil
	})
	return out, err
}

// LoggedConns returns the logged connections of the window (outbound or
// inbound), for a what-if on log lines.
func (c *CH) LoggedConns(ctx context.Context, from, to time.Time, direction string, limit int) ([]Conn, error) {
	p := window(from, to)
	p["dir"] = direction
	var out []Conn
	err := c.do(ctx, fmt.Sprintf(`SELECT src, dst, protocol AS proto, dport, count() AS n
FROM fw_events
WHERE timestamp >= toDateTime({from:UInt32}) AND timestamp < toDateTime({to:UInt32}) AND direction = {dir:String}
GROUP BY src, dst, proto, dport
ORDER BY n DESC
LIMIT %d
FORMAT JSONEachRow`, limit), p, func(b []byte) error {
		var r struct {
			Src, Dst, Proto string
			Dport           uint16
			N               uint64
		}
		if err := json.Unmarshal(b, &r); err != nil {
			return err
		}
		if conn, ok := newConn(r.Src, r.Dst, r.Proto, r.Dport, r.N, 0); ok {
			out = append(out, conn)
		}
		return nil
	})
	return out, err
}

// PatternConns returns the logged connections of the window whose rule
// text is one of patterns: the lines of one rule.
func (c *CH) PatternConns(ctx context.Context, from, to time.Time, patterns []string, limit int) ([]Conn, error) {
	if len(patterns) == 0 {
		return nil, nil
	}
	p := window(from, to)
	p["pats"] = chArray(patterns)
	var out []Conn
	err := c.do(ctx, fmt.Sprintf(`SELECT src, dst, protocol AS proto, dport, count() AS n, toUnixTimestamp(max(timestamp)) AS last
FROM fw_events
WHERE timestamp >= toDateTime({from:UInt32}) AND timestamp < toDateTime({to:UInt32}) AND pattern IN {pats:Array(String)}
GROUP BY src, dst, proto, dport
ORDER BY n DESC
LIMIT %d
FORMAT JSONEachRow`, limit), p, func(b []byte) error {
		var r struct {
			Src, Dst, Proto string
			Dport           uint16
			N               uint64
			Last            int64
		}
		if err := json.Unmarshal(b, &r); err != nil {
			return err
		}
		s, err1 := netip.ParseAddr(r.Src)
		d, err2 := netip.ParseAddr(r.Dst)
		if err1 == nil && err2 == nil {
			c := Conn{Src: s.Unmap(), Dst: d.Unmap(), Proto: r.Proto, DPort: r.Dport, Count: r.N}
			if r.Last > 0 {
				c.Last = time.Unix(r.Last, 0).UTC()
			}
			out = append(out, c)
		}
		return nil
	})
	return out, err
}

// chArray writes strings as a ClickHouse array parameter.
func chArray(list []string) string {
	q := make([]string, len(list))
	for i, s := range list {
		q[i] = "'" + strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace(s) + "'"
	}
	return "[" + strings.Join(q, ",") + "]"
}

// FlowConns returns the connections the firewall's NetFlow saw in the
// window. Both directions of a connection fold into one, client to server:
// the side with the higher port rank (well-known > registered > ephemeral)
// is the server, as in the graph. Without ports (ICMP) the direction is
// unknown: both fold into one pair, marked Bidir.
func (c *CH) FlowConns(ctx context.Context, from, to time.Time, exporter string, limit int) ([]Conn, error) {
	if c.flows == "" {
		return nil, errNoFlows
	}
	p := window(from, to)
	p["exp"] = exporter
	var out []Conn
	err := c.do(ctx, fmt.Sprintf(`WITH
  replaceOne(IPv6NumToString(SrcAddr), '::ffff:', '') AS sa,
  replaceOne(IPv6NumToString(DstAddr), '::ffff:', '') AS da,
  isIPAddressInRange(sa, '10.0.0.0/8') OR isIPAddressInRange(sa, '172.16.0.0/12') OR isIPAddressInRange(sa, '192.168.0.0/16') OR isIPAddressInRange(sa, 'fc00::/7') AS sp,
  isIPAddressInRange(da, '10.0.0.0/8') OR isIPAddressInRange(da, '172.16.0.0/12') OR isIPAddressInRange(da, '192.168.0.0/16') OR isIPAddressInRange(da, 'fc00::/7') AS dp,
  if(SrcPort < 1024, 2, if(SrcPort < 32768, 1, 0)) AS sr,
  if(DstPort < 1024, 2, if(DstPort < 32768, 1, 0)) AS dr,
  -- swap: the source is the server. Ports decide when they can; else the
  -- inside (private) end is the client; else the address order.
  if(Proto IN (6, 17) AND sr != dr, sr > dr,
    if(sp != dp, dp, if(Proto IN (6, 17), SrcPort < DstPort, SrcAddr > DstAddr))) AS swap
SELECT
  if(swap, da, sa) AS src,
  if(swap, sa, da) AS dst,
  Proto AS proto,
  if(Proto IN (6, 17), if(swap, SrcPort, DstPort), 0) AS dport,
  max(sp != dp) AS known,
  count() AS n,
  sum(Bytes * SamplingRate) AS bytes
FROM %s
WHERE TimeReceived >= toDateTime({from:UInt32}) AND TimeReceived < toDateTime({to:UInt32})
  AND ExporterName = {exp:String}
GROUP BY src, dst, proto, dport
ORDER BY n DESC
LIMIT %d
FORMAT JSONEachRow`, c.flows, limit), p, func(b []byte) error {
		var r struct {
			Src, Dst string
			Proto    uint8
			Dport    uint16
			N, Bytes uint64
			Known    uint8
		}
		if err := json.Unmarshal(b, &r); err != nil {
			return err
		}
		if conn, ok := newConn(r.Src, r.Dst, ProtoName(r.Proto), r.Dport, r.N, r.Bytes); ok {
			// Without ports and with both ends inside or both outside, the
			// direction stays unknown.
			conn.Bidir = r.Proto != 6 && r.Proto != 17 && r.Known == 0
			out = append(out, conn)
		}
		return nil
	})
	return out, err
}

// newConn builds a connection, leaving out traffic no rule sees:
// link-local, multicast, broadcast, unspecified.
func newConn(src, dst, proto string, dport uint16, n, bytes uint64) (Conn, bool) {
	s, err1 := netip.ParseAddr(src)
	d, err2 := netip.ParseAddr(dst)
	if err1 != nil || err2 != nil {
		return Conn{}, false
	}
	s, d = s.Unmap(), d.Unmap()
	for _, a := range []netip.Addr{s, d} {
		if a.IsLinkLocalUnicast() || a.IsMulticast() || a.IsUnspecified() || a == broadcast || a.IsLinkLocalMulticast() {
			return Conn{}, false
		}
	}
	return Conn{Src: s, Dst: d, Proto: proto, DPort: dport, Count: n, Bytes: bytes}, true
}

var broadcast = netip.MustParseAddr("255.255.255.255")

// Exporter is a NetFlow exporter seen lately.
type Exporter struct {
	Name  string `json:"name"`
	Addr  string `json:"addr"`
	Flows uint64 `json:"flows"`
}

// Exporters lists the NetFlow exporters of the last hour, to pick the
// firewall's.
func (c *CH) Exporters(ctx context.Context) ([]Exporter, error) {
	out := []Exporter{}
	if c.flows == "" {
		return out, nil
	}
	err := c.do(ctx, `SELECT ExporterName AS name, replaceOne(IPv6NumToString(any(ExporterAddress)), '::ffff:', '') AS addr, count() AS flows
FROM `+c.flows+` WHERE TimeReceived > now() - INTERVAL 1 HOUR
GROUP BY name ORDER BY flows DESC
FORMAT JSONEachRow`, nil, func(b []byte) error {
		var e Exporter
		if err := json.Unmarshal(b, &e); err != nil {
			return err
		}
		out = append(out, e)
		return nil
	})
	return out, err
}

package meraki

import "strings"

// VectorConfig turns MX syslog (role "Flows") into fw_events rows. Lines:
//
//	<134>1 1797501955.72 fw01 firewall src=192.0.2.5 dst=203.0.113.53 mac=… protocol=udp sport=5000 dport=53 pattern: allow all
//	<134>1 1797501955.72 fw01 firewall src=… pattern: 1 all     (inbound: 1 deny, 0 allow)
//
// Only lines with a pattern are kept: ip_flow_start/end lines carry NAT, no
// rule decision.
// clickhouse is the HTTP base URL Vector writes to.
func (p *Plugin) VectorConfig(clickhouse string) string {
	return strings.ReplaceAll(vectorConfig, "{{clickhouse}}", clickhouse)
}

const vectorConfig = `# Written by akvokluzo (Meraki plugin). Changes are overwritten.
sources:
  syslog_udp:
    type: socket
    mode: udp
    address: 0.0.0.0:5514
  syslog_tcp:
    type: socket
    mode: tcp
    address: 0.0.0.0:5514

transforms:
  meraki:
    type: remap
    inputs: [syslog_udp, syslog_tcp]
    drop_on_abort: true
    source: |
      line = strip_whitespace(string!(.message)) # some senders end it with a newline
      m, err = parse_regex(line, r'^\s*(?:<\d+>)?(?:1 )?(?P<ts>\d{9,}(?:\.\d+)?) (?P<device>\S+) (?P<type>\S+)\s*(?P<rest>.*)$')
      if err != null { abort }
      if m.type != "firewall" && m.type != "flows" { abort }
      parts = split(string!(m.rest), " pattern: ", limit: 2)
      if length(parts) != 2 { abort }
      kv, err = parse_key_value(string!(parts[0]), key_value_delimiter: "=", field_delimiter: " ")
      if err != null || !exists(kv.src) || !exists(kv.dst) { abort }
      pattern = strip_whitespace(string!(parts[1]))
      first = split(pattern, " ", limit: 2)[0]
      action = "deny"
      if first == "allow" || first == "0" { action = "allow" }
      direction = "outbound"
      if first == "0" || first == "1" { direction = "inbound" }
      ms = to_int(to_float!(m.ts) * 1000.0)
      . = {
        "timestamp": from_unix_timestamp!(ms, unit: "milliseconds"),
        "firewall": m.device,
        "exporter": .host,
        "action": action,
        "direction": direction,
        "protocol": downcase(string(kv.protocol) ?? ""),
        "src": kv.src,
        "dst": kv.dst,
        "sport": to_int(kv.sport) ?? 0,
        "dport": to_int(kv.dport) ?? 0,
        "pattern": pattern,
        "message": line
      }

sinks:
  clickhouse:
    type: clickhouse
    inputs: [meraki]
    endpoint: {{clickhouse}}
    database: default
    table: fw_events
    skip_unknown_fields: true
    date_time_best_effort: true
    batch:
      timeout_secs: 5
`

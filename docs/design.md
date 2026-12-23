# Design

Shows the rules of a firewall, how often each rule is hit, and what changes
when rules are removed or added. Only Meraki MX for now; the plugin
interface below is the only place that knows the vendor.

```mermaid
flowchart LR
  FW[Firewall] -->|syslog| V[Vector]
  V -->|fw_events| CH[(ClickHouse)]
  AK["flow collector"] -.->|flows, optional| CH
  K[Akvokluzo] -->|read| CH
  K -->|Dashboard API| API[Vendor cloud]
  K --- DB[(akvokluzo.db)]
  K -.->|device names, optional| AV[Akvarelo]
  B[Browser] -->|HTTP| K
```

## Parts

- `internal/firewall`: model, simulation, shadowed rules, SQLite store
  (settings incl. API key, rule history), ClickHouse access, HTTP API.
- `internal/firewall/meraki`: the Meraki plugin.
- `cmd/akvokluzo`: the server, `:8091`: web UI at `/`, API at `/api/`.
- `web/`: connection, rules with hits, what-if.
- Vector (a separate container): syslog on UDP 514 and UDP/TCP 1514 →
  `fw_events`. Akvokluzo writes Vector's config from the plugin
  (`-vector-config`, or `-print-vector-config` for a ConfigMap); Vector
  runs with `--watch-config`.

## Optional sources

- **NetFlow** (`-flows`): a flow table in Akvorado's layout in the same
  ClickHouse (the appliance's goflow2 collector writes one).
  Without it, hits and what-if come from syslog only and the UI hides
  everything NetFlow.
- **Device names** (`-names`): an Akvarelo instance; its `/api/devices`
  is read by the server (cached five minutes) and shown next to addresses.
- **Launcher** (`-home`): a URL listing all tools, shown as an apps icon
  in the header. All URLs of the UI are relative, so it also runs below a
  path (`/akvokluzo/` on the appliance).

## Plugin interface

```go
type Plugin interface {
	Vendor() string
	// Check validates the settings and returns the firewalls they reach.
	Check(ctx context.Context, s Settings) ([]Firewall, error)
	// Rules fetches the current rule set of one firewall, normalised.
	Rules(ctx context.Context, s Settings, fw Firewall) (RuleSet, error)
	// RuleFor finds the rule a logged line came from by the rule text in it.
	RuleFor(ev Event, rs RuleSet) (ref string, ok bool)
	// VectorConfig turns this vendor's syslog lines into fw_events rows,
	// written to ClickHouse at the given HTTP base URL.
	VectorConfig(clickhouse string) string
}
```

The normalised `Rule` (see `model.go`) has kind (outbound, inbound,
forward), position, action, protocol, source and destination prefixes and
ports (empty = any), display texts, comment, logging flag, a default flag
for the catch-all rule, and the vendor's JSON. Address words that resolve
to no prefix (FQDN objects, unknown ids) are kept in `Unresolved`; such a
side matches nothing in a replay and the UI says so.

## Hits

- **Log lines**: grouped by rule text and tied to rules by the plugin, only
  when the text is exactly the rule's condition. The rules page shows the
  texts behind each rule.
- **Lines without a rule** are listed by rule text. A text seen for the
  first time triggers a sync (at most every 5 minutes): the rules may have
  changed. Some texts never fit, see Meraki below.
- **Replay** of such a text (on request) runs all its connections through
  the rules, first match wins, and shows how many lines land on which rule
  and where the result differs from what the firewall logged. Inbound:
  forwards and services by their public end, then the inbound rules. It is
  a guess about the firewall, so it never counts as hits. Source ports are
  one sample per connection.
- **Syslog page**: the stored lines with a filter (`/api/log`), 200 at a
  time, up to 10 000 lines deep. `message` holds the line as received.
- **NetFlow replay** (with `-flows`): the firewall's own flows (exporter picked in the UI)
  run through the outbound rules. Both directions of a connection fold into
  one, client to server: the side with the higher port rank (well-known >
  registered > ephemeral) is the server, as in the graph. When the ports
  do not decide (same rank, or ICMP without ports), the inside (private)
  end is the client and the outside end the server. ICMP between two inside
  or two outside ends stays a pair without direction, which counts as
  allowed when either direction is (request and reply look alike in the
  MX's NetFlow). A clear server port wins over inside/outside, so inbound
  NAT connections are not replayed as outbound. Only connections
  from a private address are replayed; the rest is inbound. The busiest
  200 000 connections per window count; the UI says when it cut.
- **Shadowed rules**: a rule is covered when an earlier rule matches all
  its traffic (protocol, prefixes, ports). Same action → redundant;
  different action → never applies.

All lines of a window are tied to the rule set picked in the UI (current by
default), not to the one active when each line was written.

## What-if

Input: rules to skip, test rules (inserted before a position, or before the
default rule), the default rule's action, the window, and the source
(NetFlow or syslog lines). Output: hits per rule before and after, and the
connections decided differently, busiest first, with the totals that would
be blocked and newly allowed. Only outbound rules for now.

## Rule history

Every sync (15 minutes, on save, on "Sync now", on unknown log lines) stores
the rule set when its hash changed. The UI can show an older rule set.

## Meraki MX

- **Rules**: Dashboard API v1, read-only key. `l3FirewallRules`,
  `inboundFirewallRules`, `portForwardingRules`, `vlans` (list, or one
  object on networks without VLANs; resolves `VLAN(id).*`), organisation
  `policyObjects` and `policyObjects/groups` (`OBJ(id)` / `GRP(id)`).
  Protocol words come in any case (`Any`). The last L3 rule is the default
  rule; when the API sends none (inbound), an implicit one is added
  (outbound allow, inbound deny).
- **Inbound allows**: port forwarding, `oneToOneNatRules` (per allowed
  inbound entry) and `oneToManyNatRules` (per port rule) become forward
  rules with a public end (`Public`, `PublicPorts`: uplink or NAT address)
  and an inside end (`Dst`, `DstPorts`). `firewalledServices` (ICMP, web,
  SNMP, unless blocked) and one last rule "other traffic to the firewall
  itself" (VPN on 500/4500, AnyConnect, …, which the API does not list)
  become rules of kind `service`, on the uplink addresses from
  `organizations/{id}/appliance/uplink/statuses` plus the virtual
  addresses of a warm spare pair (`appliance/warmSpare`). Inbound allow lines name
  the public end, so they are matched by public address, public port,
  protocol and allowed sources.
- **Syslog**: role *Flows*. The MX sends to UDP 514. Lines:
  `<134>1 1797000573.48 fw01 firewall src=192.0.2.5 dst=203.0.113.53 mac=… protocol=udp sport=54969 dport=53 pattern: allow udp && ((dst 192.0.2.0/24 || dst 198.51.100.0/24))`.
  Inbound lines write `0` (allow) or `1` (deny) instead of the word, e.g.
  `0 tcp && dst port 443 && dst 192.0.2.10`, `1 all`, and nested forms
  like `0 (tcp || udp) && dst port 4433 && ((dst A || dst B) || false)`. Ranges look like
  `dst port >= 1024 && dst port <= 65535`; hosts have no `/32`.
  `ip_flow_start` / `ip_flow_end` lines (NAT) are dropped by Vector.
- **Tying a line to a rule**: the MX logs the rule's *condition*, not its
  number. The pattern is parsed into action, protocol, prefixes and ports and
  compared with each rule; the first equal one wins, `allow all` / `deny all`
  is the default rule.
- **Denies without a rule**: traffic to a NAT address that none of its
  allowed ports covers is logged as `1 dst <public address>`. The API lists no
  such rule; a replay lands on the inbound default.
- **Only rules with logging on produce lines** (in practice few). The rules
  view marks the others; their hits come from NetFlow (when configured).
- **MX NetFlow is pre-NAT**: internal addresses on both sides, so the replay
  works for outbound rules.

## fw_events (ClickHouse)

| column | type |
| --- | --- |
| timestamp | DateTime64(3) |
| firewall, exporter | LowCardinality(String) |
| action, direction, protocol | LowCardinality(String) |
| src, dst | String |
| sport, dport | UInt16 |
| pattern | LowCardinality(String) |
| message | String, the line as received |

TTL 30 days. Created by Akvokluzo on start, filled by Vector.

## Open questions

- What-if for inbound rules (now outbound only).
- More vendors (FortiGate, Sophos, SonicWall, ASA) through the plugin
  interface.

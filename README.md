# Akvokluzo

Checks firewall rules against the traffic that really flows. Single Go
binary, web UI included.

- **Hits:** which rules are used, by what and when, from the firewall's syslog
  and optionally NetFlow.
- **Lines without a rule:** log lines whose rule text fits no rule, grouped by
  that text; a replay shows where they would land.
- **Syslog search:** find a connection in the log, down to the raw line.
- **Dead rules:** which rules never apply because an earlier rule covers them.
- **What-if:** what would be blocked or allowed if a rule were removed or added.
- **History:** every rule set that was synced, with its hits.

It only reads: rules come from the vendor's API, nothing is changed on the
firewall. Supported today: **Cisco Meraki MX**. Other vendors fit in through
the plugin interface ([docs/design.md](docs/design.md)).

> *Akvokluzo* is Esperanto for a water lock (sluice): it decides what passes.
> Every line of code in this repository was written by Claude Code.

Akvokluzo is one of three separate projects that work together but do not
need each other:

| Project | Does | Needs |
| --- | --- | --- |
| [Akvarelo](https://github.com/akvarelo/akvarelo) | NetFlow graph, diagrams, device names, network list | ClickHouse with a `flows` table |
| **Akvokluzo** (this one) | firewall rules checked against syslog, hits, what-if | ClickHouse; NetFlow optional |
| [Appliance](https://github.com/akvarelo/appliance) | Flatcar VM with the flow collector, both tools, Caddy and Authelia | – |

## How it fits together

```mermaid
flowchart LR
  F[Firewall] -->|syslog| V[Vector]
  V --> C[(ClickHouse)]
  N["flow collector<br>(optional)"] -.->|NetFlow| C
  K[Akvokluzo] -->|SQL| C
  K -->|"rules, read-only"| M[Vendor API]
  B[Browser] -->|HTTP| K

  style K stroke-width:2px
```

## Network connections

```mermaid
flowchart LR
  F[Firewall] -->|"syslog<br>514, 1514"| V[Vector]
  V -->|"8123/tcp"| C[(ClickHouse)]
  B[Browser] -->|"8091/tcp"| K[Akvokluzo]
  K -->|"8123/tcp"| C
  K -->|"443/tcp"| M["Meraki Dashboard API<br>(internet)"]
```

| From | To | Port | For |
| --- | --- | --- | --- |
| browser or reverse proxy | Akvokluzo | 8091/tcp | web UI (`-listen`) |
| firewall | Vector | 514/udp, 1514/udp, 1514/tcp | syslog; the ports of the appliance |
| Akvokluzo, Vector | ClickHouse | 8123/tcp | log lines, flows |

**Internet: outgoing rules**

| From | To | Port | For |
| --- | --- | --- | --- |
| Akvokluzo | `api.meraki.com`, `*.meraki.com` | 443/tcp | reading the rules; the API redirects to a shard such as `n123.meraki.com` |

Nothing on the internet needs to reach Akvokluzo. All rules of the
appliance:
[network.md](https://github.com/akvarelo/appliance/blob/main/docs/network.md).

## Quick start

Needs a ClickHouse.

```bash
nix develop
go run ./cmd/akvokluzo -clickhouse localhost:8123      # http://localhost:8091
```

1. In the UI: paste a read-only API key, pick the network, save.
2. Run Vector with the configuration Akvokluzo writes:

   ```bash
   akvokluzo -print-vector-config -clickhouse clickhouse:8123 > vector.yaml
   vector --config vector.yaml --watch-config
   ```
3. Point the firewall's syslog at Vector (Meraki: role *Flows*).

## Running it

One container, one port, one replica: everything it stores is in one SQLite
file, keep `/data` on a volume. It creates its table `fw_events` in
ClickHouse itself. Ready to use in [`deploy/`](deploy):

| File | Starts |
| --- | --- |
| [`compose.yaml`](deploy/compose.yaml) | Akvokluzo, Vector and ClickHouse on one Docker host |
| [`kubernetes.yaml`](deploy/kubernetes.yaml) | Akvokluzo and Vector in a cluster that has ClickHouse |

NetFlow is optional: with a `flows` table in the same ClickHouse
([Akvarelo](https://github.com/akvarelo/akvarelo#running-it) creates one, or
Akvorado) add `-flows=flows`. The buttons for all apps and logging out appear
only with `-home` and `-logout`.

**Security**

- Akvokluzo has **no login of its own**: put it behind a proxy that does
  authentication.
- The API key is stored **unencrypted** in the SQLite file and never sent back
  to the browser. Use a read-only key and protect the file and its backups.

## Flags

| Flag | Default | Meaning |
| --- | --- | --- |
| `-listen` | `:8091` | HTTP listen address |
| `-db` | `akvokluzo.db` | SQLite file: settings incl. API key, rule history |
| `-clickhouse` | `clickhouse:8123` | ClickHouse HTTP address |
| `-flows` | – | flow table in Akvorado's layout (e.g. `flows`, from the appliance's collector or Akvorado) for NetFlow replay; empty: syslog only |
| `-sync` | `15m` | rule sync interval |
| `-vector-config` | – | write Vector's configuration to this file on start |
| `-print-vector-config` | – | print Vector's configuration and exit |
| `-names` | – | base URL of an Akvarelo instance for device names |
| `-home` | – | URL of a launcher with all tools (on the appliance `/`), shown as an apps icon in the header |
| `-logout` | – | logout URL of the login proxy in front (on the appliance `/auth/logout`), shown as a button in the header |
| `-web` | – | serve the frontend from disk (development) |
| `-version` | – | print the version and exit |

## API

| Endpoint | Purpose |
| --- | --- |
| `GET /api/status` | connection, last sync, NetFlow on/off |
| `POST /api/check` | firewalls an API key reaches |
| `PUT /api/config` | API key, firewall, NetFlow exporter |
| `POST /api/sync` | sync the rules now |
| `GET /api/rules` | rules with hits and shadowing for a window and rule version |
| `GET /api/rules/{ref}/hits` | syslog connections behind one rule |
| `GET /api/ruleset` | rules alone, without hits |
| `GET /api/replay` | where the log lines of one rule text land in the rules |
| `GET /api/log` | search the stored syslog lines |
| `GET /api/history` | stored rule versions |
| `POST /api/whatif` | replay with skipped, added or changed rules |
| `GET /api/exporters` | NetFlow exporters (with `-flows`) |
| `GET /api/names` | device names from Akvarelo (with `-names`) |
| `GET /api/health` | version, launcher and logout URL |

## Development

```bash
nix develop
go test ./...
go run ./cmd/akvokluzo -web ./web     # frontend from disk
nix build .#image                     # container image
```

```
cmd/akvokluzo/              main, flags, device names
internal/firewall/          model, simulation, store, ClickHouse, API
internal/firewall/fwtest/   made-up Meraki API and ClickHouse for tests
internal/firewall/meraki/   Meraki plugin: API, normalising, syslog patterns, Vector config
web/                        frontend, embedded into the binary
```

The shared look (`kit.css`, `kit.js`) comes from the Go module
[webkit](https://github.com/akvarelo/webkit) and is embedded too.

`go test ./...` also opens the pages in a headless Chromium when one is in
`PATH`, against a made-up Meraki API and ClickHouse (`fwtest`); without it
these tests are skipped.

GitHub runs these tests and `govulncheck` on every push. A tag `v1.2.3` also
builds the container image and publishes it as
`ghcr.io/akvarelo/akvokluzo:1.2.3` (linux/amd64).

## Built on

| Project | Role | Licence |
| --- | --- | --- |
| [ClickHouse](https://github.com/ClickHouse/ClickHouse) | stores syslog and flows (separate service) | Apache-2.0 |
| [Vector](https://github.com/vectordotdev/vector) | receives and parses syslog (separate service) | MPL-2.0 |
| [modernc.org/sqlite](https://gitlab.com/cznic/sqlite) | SQLite without cgo, for settings and rule history | BSD-3-Clause |
| [distroless](https://github.com/GoogleContainerTools/distroless) | container base image | Apache-2.0 |
| Go standard library | HTTP server and client, embedding | BSD-3-Clause |

Cisco and Meraki are trademarks of Cisco Systems; this project is not
affiliated with them.

## Licence

MIT, see [LICENSE](LICENSE).

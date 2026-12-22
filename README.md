# Akvokluzo

Checks firewall rules against the traffic that really flows: the rules come
from the vendor's API, the hits from the firewall's syslog (and optionally
NetFlow). It shows which rules are hit, which never apply because an earlier
rule covers them, and what would change when a rule is removed or added.
Single Go binary, web UI included.

> *Akvokluzo* is Esperanto for a water lock (sluice): it decides what passes.

Akvokluzo is one of three separate projects that work together but do not
need each other:

| Project | Does | Needs |
| --- | --- | --- |
| [Akvarelo](https://github.com/akvarelo/akvarelo) | NetFlow graph, diagrams, device names, network list | ClickHouse with a `flows` table |
| **Akvokluzo** (this one) | firewall rules checked against syslog, hits, what-if | ClickHouse; NetFlow optional |
| [Appliance](https://github.com/akvarelo/appliance) | Flatcar VM with the flow collector, both tools, Caddy and Authelia | – |

Firewalls: Cisco Meraki MX. Others can follow through the plugin interface
([docs/design.md](docs/design.md)).

## Quick start

```bash
nix develop
go run ./cmd/akvokluzo -clickhouse localhost:8123      # http://localhost:8091
```

Then in the UI: paste a read-only API key, pick the network, save. Point the
firewall's syslog (Meraki: role *Flows*) at Vector, which runs with the
configuration Akvokluzo writes:

```bash
akvokluzo -print-vector-config -clickhouse clickhouse:8123 > vector.yaml
vector --config vector.yaml --watch-config
```

## Running it

One container, one port. Everything it stores (API key, rule history) is in
one SQLite file; keep it on a volume.

```yaml
# docker compose, next to a ClickHouse
services:
  akvokluzo:
    image: akvokluzo:local          # nix build .#image, or podman build .
    command: [-db=/data/akvokluzo.db, -clickhouse=clickhouse:8123, -vector-config=/vector/vector.yaml]
    ports: ["8091:8091"]
    volumes: [akvokluzo-data:/data, syslog-config:/vector]
  syslog:
    image: docker.io/timberio/vector:0.46.1-alpine
    command: [--config, /etc/vector/vector.yaml, --watch-config]
    ports: ["514:5514/udp"]
    volumes: [syslog-config:/etc/vector:ro]
volumes:
  akvokluzo-data:
  syslog-config:
```

In Kubernetes the same: a Deployment with a PersistentVolumeClaim for
`/data`, Vector with the output of `-print-vector-config` as ConfigMap.

Akvokluzo has no login of its own: put it behind a proxy that does
authentication. The API key is stored in the database and never sent back
to the browser.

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
| `-home` | – | URL of a launcher with all tools (on the appliance `/`); shown as an apps icon in the header |
| `-logout` | – | logout URL of the login proxy in front (on the appliance `/auth/logout`), shown as a button in the header |
| `-web` | – | serve the frontend from disk (development) |

## API

| Endpoint | Purpose |
| --- | --- |
| `GET /api/status` | connection, last sync, NetFlow on/off |
| `POST /api/check` | firewalls an API key reaches |
| `PUT /api/config` | API key, firewall, NetFlow exporter |
| `POST /api/sync` | sync the rules now |
| `GET /api/rules` | rules with hits and shadowing for a window and rule version |
| `GET /api/rules/{ref}/hits` | syslog connections behind one rule |
| `GET /api/history` | stored rule versions |
| `POST /api/whatif` | replay with skipped, added or changed rules |
| `GET /api/exporters` | NetFlow exporters (with `-flows`) |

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
internal/firewall/meraki/   Meraki plugin: API, normalising, syslog patterns, Vector config
web/                        frontend, embedded into the binary
```

## Licence

MIT — see [LICENSE](LICENSE).

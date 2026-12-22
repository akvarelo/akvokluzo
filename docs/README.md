# Akvokluzo documentation

| Document | What it covers |
| --- | --- |
| [design.md](design.md) | Parts, plugin interface, hits, what-if, Meraki MX, `fw_events` |

Rules for this folder:

- Docs describe *what* and *why*. Code and configuration stay short.
- One topic per file. When a decision changes, change the doc in the same
  commit.
- Examples use the documentation addresses of RFC 5737 (`192.0.2.0/24`,
  `198.51.100.0/24`, `203.0.113.0/24`) and generic names
  (`fw01`, `dc01`, `example.com`). Private ranges only where the code has to
  tell internal from external: tests and demo data.

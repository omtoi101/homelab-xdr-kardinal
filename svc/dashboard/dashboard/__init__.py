"""lab-dashboard: the lab's single read-only web front door.

Glue only (stdlib, Python 3.8+). It owns no state and changes no host: it reads the JSON the lab already
produces -- the event spool (`lab.event/1`), the XDR read API, cve-intel's read API -- and health-checks every
service, then shows it all on one page with links out to Grafana / cve-intel / OmniRoute for their own UIs.
See README.md. Invariants it keeps: read-only (no write or approve route), LAN/WireGuard bind only, and it never
re-expands what a producer redacted (it reads events-*.jsonl, never actions-*.jsonl).
"""
__version__ = "1.0"

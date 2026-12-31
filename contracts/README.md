# Contracts

Services never import each other; they exchange these JSON documents (files, a spool directory, or HTTP later).

| Schema | Producer | Consumer | Purpose |
|---|---|---|---|
| `lab.audit/1` | `svc/xdr/audit`, `bridge cve`, `bridge scan` | bridge (`watchlist`, `events`, `packet`, `actions`), humans/Claude | host facts, **software inventory**, **listeners**, findings with stable ids (optional: `technique` ATT&CK ids, `sources`, the producer's `groups`; added 2026-12-03, additive) |
| `lab.event/1` | bridge (`events`), backup, xdr (`control`: action.proposed/approved/executed/failed/rejected, alert.raised) | anything that wants to react (notifier, memory writer, control plane) | JSONL in `$LAB_SPOOL/events-YYYYMMDD.jsonl`; counts/status only, no paths; ids unique per event |
| `lab.action/1` | `bridge actions` (rules); `svc/xdr` adds `home_key` for `~` paths and `rollback_of` for rollbacks | `svc/xdr` labagent, after human approval bound to the action's digest (`config.change` runs only through a named `args.playbook`) | a *proposal*; tier 2 needs human approval; no tier 3 exists |

Versioning: the `/1` is part of the name. Additive fields are fine; a breaking change makes `/2` and both run side by side.
Validate: `python3 bridge/labbridge.py validate FILE audit|event|action` (a document, a list, or JSON lines).
Producer rules: one `os.write` of one short line on an `O_APPEND` file (concurrent producers cannot interleave; `tests/e2e/stress.py` checks it),
id = 16 hex that is unique per event (time_ns + nonce, not just the 1-second `ts`), `ts` in UTC. The bridge accepts any ISO-8601 `ts`
(`Z`, `+hh:mm`, fractions). Consumers skip lines that do not validate.

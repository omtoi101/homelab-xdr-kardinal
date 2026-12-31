# lab-dashboard

The lab's **single read-only web front door**. One page that answers "is the lab healthy, what happened, and what
needs me?" by aggregating the JSON the lab already produces — then links out to Grafana, cve-intel and OmniRoute for
their own UIs. Python 3.8+, **standard library only**. It owns no state and changes nothing.

The page has a KPI row, service health, hosts and findings, the approval queue, the event feed and the XDR activity
log. It refreshes every 20 s, is dark whatever the system prefers, and on a phone each table row becomes a
wrapped block.

## What it shows

| Panel | Source | Contract |
|---|---|---|
| KPI row (services up, hosts, HIGH/MED findings, awaiting approval, open actions) | derived | — |
| **Services** (up/down + latency, links to each UI) | a bounded health GET of each service | — |
| **Hosts & findings** (per host, agent/report-only/silent, finding badges; a host whose agent has not polled for `agent_silent_minutes`, or that the XDR flags offline, reads *silent* with its age, and is counted in the KPI) | XDR read API `GET /api/v1/summary` | — |
| **Needs a human** (open action queue: host, verb, tier, the finding, and the **next step** for its state: approve in chat or with `lab-xdr approve`, fix by hand, or wait for the agent) | XDR read API `GET /api/v1/summary` → `open_actions` | `lab.action/1` |
| **CVE watchlist** (watched totals by priority tier; optional) | cve-intel `GET /api/vulnerabilities?watched=true` | — |
| **Event feed** (every producer, newest first, filterable by source) | the spool dirs: `<spool>/events-YYYYMMDD.jsonl` | `lab.event/1` |
| **XDR activity log** | XDR read API `GET /api/v1/activity` | — |

Everything degrades independently. Upstream JSON is treated as untrusted input and normalised to the shape the page uses, so a read API that changes shape costs one panel, never the page: if the XDR controller is down the host/finding/action panels say so and the rest
of the page still renders from the spool. A service that is down reads as a person would say it:
*not running (name does not resolve)*, *not answering (connection refused)*, *timed out*. You never see an errno.

The approval **code** is never on this page or in the read API it uses. The read API also serves Hermes, an AI agent,
and the code makes sure a human who saw the request is the one approving.

## Why it is glue, not another service

It follows the lab's rules (see [`docs/ARCHITECTURE.md`](../../docs/ARCHITECTURE.md)):

- **Read-only.** There is no route that changes anything — no `POST`, no approve, no execute. The approval queue
  shows the exact `lab-xdr approve <id> --code <code>` command to run; approvals still happen in Discord/Slack or on
  the controller, never here (invariants 1 and 6). `POST`/`PUT`/`DELETE`/`PATCH` all return `405`.
- **It consumes contracts; it never imports a service.** The spool is read as files (the documented consumer
  pattern); everything else is read over each service's own read API. Any of those services can be rewritten or
  replaced and the dashboard is unaffected, as long as the JSON keeps its shape.
- **Redaction stays at the producer.** It reads only `events-*.jsonl`, which the producers already scrubbed of paths
  and secrets — never `actions-*.jsonl`, which keeps full paths for the executor.
- **LAN/WireGuard only.** It binds a specific address (never `0.0.0.0`); the default is loopback.

## Run it

```bash
# straight from a checkout (stdlib only, nothing to install)
LAB_SPOOL=/var/lib/lab/spool python3 svc/dashboard/lab-dashboard check      # validate config + reach every service
LAB_SPOOL=/var/lib/lab/spool python3 svc/dashboard/lab-dashboard serve      # then open the listen address
```

In the lab it runs in the unified compose stack (see [`deploy/`](../../deploy/README.md)); there it is reachable at
`http://<LAB_BIND>:8089`. The commands:

| Command | What it does |
|---|---|
| `serve` | run the HTTP server (default) |
| `overview` | print the aggregated overview JSON once and exit (what the page fetches) |
| `metrics` | print the Prometheus exposition once and exit |
| `check` | validate the config, every spool dir (and that each events file is readable), and GET every service's health URL. A wildcard `listen` is refused unless `LAB_DASHBOARD_PUBLISHED_ON` names the one address it is published on (the compose stack sets it) |

## Configure

One JSON file, `--config` or `$LAB_DASHBOARD_CONFIG` (default `/etc/lab-dashboard/config.json`), merged over the
defaults in [`dashboard/config.py`](dashboard/config.py). Secrets are **never** in the file — the `*_token_env` keys
name an environment variable instead.

```json
{
  "listen": "192.168.1.10:8089",
  "spool": "/var/lib/lab/spool",
  "xdr":  { "base": "http://192.168.1.10:8787", "read_token_env": "LABXDR_READ_TOKEN" },
  "cve":  { "enabled": true, "base": "http://192.168.1.10:8080", "token_env": "CVE_INTEL_TOKEN" },
  "services": [
    { "name": "XDR controller",  "kind": "labxdr",     "health": "http://192.168.1.10:8787/healthz",    "url": null },
    { "name": "CVE intelligence","kind": "cve-intel",  "health": "http://192.168.1.10:8080/api/health", "url": "http://192.168.1.10:8080" },
    { "name": "Grafana",         "kind": "grafana",    "health": "http://192.168.1.10:3000/api/health", "url": "http://192.168.1.10:3000" }
  ]
}
```

- `health` is fetched **server-side** (so in compose it can be a container DNS name like `http://labxdr:8787/healthz`).
- `url` is the link the **browser** opens (so it must be a LAN address the user can reach), or `null` for a service
  with no web UI.
- A service that answers `401`/`403` is shown as **up** (it is enforcing auth), which is what you want.
- `spool` is one directory or a list of them, one per writer. The compose stack reads `["/var/lib/lab/spool",
  "/var/lib/lab/spool-host"]`: the XDR's spool and this host's producers. Never let two writers share one directory:
  the day's file belongs to whoever creates it first, and the other writer is then locked out.
- `$LAB_DASHBOARD_CONFIG_OVERRIDE` (set by the compose stack) names a JSON file the admin panel writes. It is merged
  over the config for `refresh_seconds`, `event_window_days`, `event_limit`, `upstream_timeout`,
  `agent_silent_minutes`, `cve.enabled` and `services` only. Its strings are never `${VAR}`-expanded, so a tile cannot
  pull a token into a link. A broken file is ignored.
- `agent_silent_minutes` (15, the XDR's own offline threshold) is how long an agent may stay quiet before its host
  reads *silent*. `refresh_seconds` (at least 5), `upstream_timeout` (1-30 s) and `event_limit` (1-5000) are clamped
  to those ranges.
- `${NAME}` anywhere in a string value is expanded from the environment, and an unknown name is left as it is. The
  compose stack uses this for its links, e.g. `"url": "${LAB_URL_GRAFANA}"` (a URL's trailing slash is dropped). Never put a token
  in the file: the `*_token_env` keys name a variable instead.

### Tokens

| Variable | For |
|---|---|
| `LABXDR_READ_TOKEN` | the bearer the dashboard uses to read the XDR API (`read_token_env`) — the same value the controller has |
| `CVE_INTEL_TOKEN` | the bearer for cve-intel's read API, only if the CVE panel is enabled |
| `LAB_DASHBOARD_TOKEN` | **optional**, protects the dashboard's *own* `/api/*` and `/metrics`. Unset → open (the LAN bind is the control, like Grafana/cve-intel). Set → required as `Authorization: Bearer`, `X-Dashboard-Token`, or `?token=` (so a bookmarked URL carries it). `/healthz` and `/` stay open. |

## HTTP API

| Route | Auth | Returns |
|---|---|---|
| `GET /` | open | the page |
| `GET /healthz` | open | `{ok, service, version, time}` (container healthcheck) |
| `GET /api/overview` | token if set | the whole page payload (services, hosts, actions, cve, events, headline KPIs) |
| `GET /api/events?source=&type=&host=&severity=&since=&n=` | token if set | recent spool events, newest first, + stats |
| `GET /api/activity?host=&kind=&severity=&since=&n=` | token if set | the XDR activity log, proxied |
| `GET /api/health` | token if set | just the service-health tiles |
| `GET /metrics` | token if set | Prometheus: `dashboard_up`, `dashboard_service_up`, `dashboard_events_today`, `dashboard_findings` |

## Test

```bash
bash svc/dashboard/tests/run_tests.sh
```

The suite covers:
- compile;
- 35 unit and HTTP-server tests against a mock XDR and cve-intel, including malformed upstream JSON, the shared overview and a 405 for every non-read method: auth, read-only methods, degradation, readable
  errors, the spool reader's handling of corrupt lines, several days, filters and limits, unicode, the "never reads
  `actions-*.jsonl`" invariant, `${VAR}` config expansion, the `check` listen rules, and bad config files;
- a stress and fuzz pass (`tests/stress_dashboard.py`, `LAB_STRESS=N` scales it):
  - a 60 000-line spool with corrupt, binary and oversized lines;
  - 24 concurrent clients;
  - a hung upstream, while `/healthz` stays at about 1 ms;
  - nine malformed upstream answers;
  - 400 fuzzed requests: no 5xx, no traceback;
  - bounded memory;
- static guards: stdlib only, no write route, no approve or execute verb, a loopback default bind, and no
  secret-looking literal in the page.

It also runs under Python 3.8 in CI. In the compose stack, `deploy/smoke.sh` checks the page against real services,
and the page was checked in a browser at desktop and phone width, with no console errors.

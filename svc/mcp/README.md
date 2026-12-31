# svc/mcp: the lab as MCP tools

`lab-mcp` is an [MCP](https://modelcontextprotocol.io) server that lets any AI client (Claude Code, Hermes, Open
WebUI, anything that speaks MCP) look at the lab. It can also ask the lab's own models, and ask Claude when a
question is graded as needing it. It runs in the [`deploy/`](../../deploy/README.md) stack under the profile `mcp`
(also in `full`), and you turn it on and off in the lab console like `hermes-omni`.

Stdlib-only Python. Transport: MCP Streamable HTTP on `http://LAB_BIND:8095/mcp` (JSON responses, stateless; protocol
2025-11-25 down to 2024-11-05), or stdio (`lab-mcp stdio`).

## Tools

| Tool | What it returns | Reads |
|---|---|---|
| `lab_summary` | every host: online, last audit, findings per severity, backups, open actions | labxdr `/api/v1/summary` |
| `lab_findings` | findings filtered by host, severity, area, text; most severe first | labxdr `/api/v1/findings` |
| `lab_review` | proposed fixes and their state (read-only: decisions stay in the console) | labxdr `/api/v1/review` |
| `lab_resources` | disks (days to full), memory, top users, bloat recommendations | labxdr `/api/v1/resources` |
| `lab_activity` | the XDR activity log (detections, alerts, actions, backups) | labxdr `/api/v1/activity` |
| `lab_attack` | MITRE ATT&CK techniques per host (XDR and Wazuh, 30 days) and attack chains | labxdr `/api/v1/attack`, `/findings` |
| `lab_alerts` | Prometheus alerts firing or pending | Prometheus `/api/v1/alerts` |
| `lab_services` | the compose stack's services: running, healthy, optional, memory | Prometheus `lab_stack_*` |
| `lab_query` | any instant PromQL query (500 chars max) | Prometheus `/api/v1/query` |
| `gateway_models` | the combos and models OmniRoute offers | OmniRoute `/v1/models` |
| `ask_local` | an answer from a **local** combo: `t2-brain`, `t0-fast`, `t1-long`, `log-parse`, `lab-local` | OmniRoute |
| `escalate` | an answer from Claude, graded and budgeted (below) | OmniRoute `t3-haiku` / `t3-sonnet` |
| `escalation_budget` | Claude calls and estimated dollars spent today, and what is left | its ledger |

**What it cannot do:** approve, reject, run, restart, delete or change anything. It has no Docker access and never
calls labxdr's `/api/v1/ops`. Its labxdr token is the read token. Approval codes and secrets never appear in an
answer. Every string in a result is redacted (bearer tokens, `key=value` secrets, private keys, webhooks) before it
leaves, and before a prompt reaches a model.

## `escalate`: Claude, sparingly

```
question (+ context, + what was tried) ──► t2-brain grades it 1-5 (local, free)
   why=check|summary, or difficulty 1-3  ──► t3-haiku              e.g. "does this audit summary match its findings?"
   why=stuck|review|hard and 4-5         ──► t3-sonnet (effort medium, the lab's ceiling: never Opus)
```

- The brief is capped at 12 000 characters (about 3K tokens): the question, three bullets of context, what was
  tried, and at most 40 lines of evidence. Long logs go through `ask_local` (`log-parse`) first.
- Checks and summaries are not graded: they go straight to Haiku. If grading fails (the local models are down or
  busy), the call takes the cheap side, Haiku. `cap: "haiku"` keeps any call on Haiku.
- The budget is per UTC day: `LAB_MCP_CLAUDE_DAILY_CALLS` (default 20) and `LAB_MCP_CLAUDE_DAILY_USD` (default
  $1.50, estimated from token counts at $0.10/$0.50 per Mtok for Haiku 5.5 and $2/$10 for Sonnet 5.5, OmniRoute's table; set with
  `LAB_MCP_PRICE_HAIKU` / `_SONNET`). Once it is spent, the tool refuses before calling anything. OmniRoute's own
  per-key cap (`lab-omniroute.py --key-policy`: $2/day) is the hard limit behind it.
- The ledger (`/var/lib/lab-mcp/escalations.jsonl`) holds client, reason, grade, tier, tokens and cost. It never holds
  prompt text. The audit log (`audit.jsonl`) holds client, tool, ok and duration, never arguments.

## Set it up

1. Tokens: `cd deploy && ./gen-secrets.sh`. It issues one token per client (`claude-code`, `hermes`, `openwebui`;
   more with `LAB_MCP_CLIENTS="claude-code hermes openwebui kali"`) into `deploy/secrets/lab_mcp_clients` (mode 600,
   `name=token`), and writes their hashes to `secrets/lab_mcp_tokens`, the only file lab-mcp sees. The three defaults are
   issued once; later runs add only the names in `LAB_MCP_CLIENTS`. To revoke a client, delete its line and run it again
   (lab-mcp re-reads the file within 10 s).
2. The model tools need an OmniRoute client key of lab-mcp's own. In OmniRoute's dashboard, open **API Keys** and
   create `lab-mcp`. Put it in `deploy/.env` as `LAB_MCP_OMNIROUTE_KEY=`, then fence it:
   `python3 -I svc/gateway/lab-omniroute.py --url http://LAB_BIND:20128 --key-policy`. Without the key, the lab tools
   work and `ask_local` / `escalate` say they are not configured.
3. `cd deploy && docker compose --profile mcp up -d mcp` (or add `mcp` to `COMPOSE_PROFILES`). After that, use the
   console's **Turn on / Turn off**. It is an optional service, so off is not an alarm.
4. Check it: `curl -s http://LAB_BIND:8095/healthz`.

## Connect a client

The examples use `192.168.1.10` and the default port. `https://mcp.home.lan/mcp` is the same server for a client
that trusts your CA (Claude Code: `NODE_EXTRA_CA_CERTS`). Each client uses its own token from
`deploy/secrets/lab_mcp_clients`. Never commit one.

### Claude Code (this assistant)

```bash
claude mcp add --transport http --scope user lab http://192.168.1.10:8095/mcp \
  --header "Authorization: Bearer $(grep '^claude-code=' ~/lab/deploy/secrets/lab_mcp_clients | cut -d= -f2-)"
claude mcp list            # lab: http://192.168.1.10:8095/mcp - ✓ Connected
```

Inside a session, `/mcp` shows the server and its tools, and the tools appear as `mcp__lab__lab_summary` and so on.
For a project instead of your user, keep the token out of the repo: put
`{"mcpServers": {"lab": {"type": "http", "url": "http://192.168.1.10:8095/mcp", "headers": {"Authorization": "Bearer ${LAB_MCP_TOKEN}"}}}}`
in `.mcp.json` and export `LAB_MCP_TOKEN` in your shell. Claude Code expands `${VAR}` in `.mcp.json`.

### Hermes

In the Hermes data dir's `config.yaml` (`hermes config edit`), next to any other `mcp_servers`:

```yaml
mcp_servers:
  lab:
    enabled: true
    url: "http://192.168.1.10:8095/mcp"
    headers:
      Authorization: "Bearer ${LAB_MCP_TOKEN}"
    timeout: 300            # escalate and ask_local wait for a model
    connect_timeout: 30
```

Put `LAB_MCP_TOKEN=<the hermes token>` in that Hermes' `.env` and restart it. Hermes lists the tools at start.

**hermes-omni is not connected, on purpose.** Its only network is internal and reaches just OmniRoute (through its
relay) and the public web (through its proxy). Giving it the lab's findings would widen what a manage-scoped agent
can see. A Hermes on another host (kali, the desktop) connects as above.

### Open WebUI

Open WebUI 0.6.31 or later speaks MCP Streamable HTTP directly. Go to **Admin Panel → Settings → External Tools → +
(Add Server)** and set:

| Field | Value |
|---|---|
| Type | MCP (Streamable HTTP) |
| URL | `http://192.168.1.10:8095/mcp` |
| Auth | Bearer, key = the `openwebui` token |

Save it, then enable the tools on a model (**Workspace → Models → edit → Tools**) or per chat. Open WebUI calls MCP
from its backend, so it needs no `LAB_MCP_ALLOWED_ORIGINS`. That variable is only for a browser-based client, and
lab-mcp refuses any request carrying an Origin header that is not on it, as protection against DNS rebinding.
Older Open WebUI versions can reach it through [mcpo](https://github.com/open-webui/mcpo).

### Anything else (stdio)

On a host with the repo: `LABXDR_URL=http://192.168.1.10:8787 LABXDR_READ_TOKEN=... PROMETHEUS_URL=http://127.0.0.1:9090
svc/mcp/lab-mcp stdio`. Prometheus listens on the lab host's loopback only, so stdio clients on other hosts get every tool
but `lab_alerts`, `lab_services` and `lab_query`. Stdio has no token check: the process is the client.

## Files

| Path | What |
|---|---|
| `lab-mcp` | CLI: `serve`, `stdio`, `hash NAME` (a token on stdin gives the tokens-file line) |
| `labmcp/server.py` | JSON-RPC, the HTTP transport (bearer, Origin, body limits, audit), stdio |
| `labmcp/tools.py` | the tools, redaction of results |
| `labmcp/escalate.py` | grading, tier choice, budget ledger |
| `labmcp/backends.py` | labxdr, Prometheus and OmniRoute over HTTP; the redaction patterns |
| `tests/` | `bash tests/run_tests.sh mcp`: against fakes of labxdr, Prometheus and OmniRoute |

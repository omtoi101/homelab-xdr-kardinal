# Architecture: how the services interact

Every service lives under `svc/<name>/` on `main`; `contracts/`, `bridge/` and the spool are what connects them. They never import each other. They exchange small JSON documents ([`contracts/`](../contracts/README.md)), so any one can be rewritten, replaced by a premade tool, or run on a different machine.

```mermaid
flowchart LR
  subgraph hosts["Every host"]
    AU["svc/xdr/audit<br/>lab-audit.sh / .ps1 (Windows 11)<br/>facts, load, software, listeners, findings"]
  end
  PT["your own scans<br/>masscan / nuclei output"]
  CV["svc/cve-intel<br/>CVE feeds, watchlist, tiers P0-P3"]
  GW["svc/gateway<br/>OmniRoute > llama / Claude"]
  BK["svc/backup<br/>capture / restore / TUI"]
  TL["svc/tldr<br/>log digests"]
  BR(("main: bridge<br/>labbridge.py"))
  SP[["spool<br/>lab.event/1 JSONL"]]
  CT["svc/xdr controller (labxdr)<br/>diff, CVE, proposals, approvals,<br/>ledger, /metrics"]
  AGT["svc/xdr labagent (every host)<br/>audit 1-3 h, stats, fixed playbooks"]
  PG["Prometheus + Grafana<br/>+ Alertmanager"]
  ME[("shared memory<br/>(not built)")]
  YOU(("you<br/>phone / Grafana"))

  AU -- "lab.audit/1" --> BR
  PT -- "masscan / nuclei JSON" --> BR
  CV -- "GET /api/vulnerabilities (bearer, read-only)" --> BR
  BR -- "watchlist.yaml (software you run)" --> CV
  BR -- "brief for t2 triage" --> GW
  GW -- "verdict / summary" --> BR
  BR --> SP
  BR -- "lab.action/1 proposals" --> CT
  SP --> ME
  SP --> YOU
  AGT -- "signed report / poll / result" --> CT
  CT -- "approved job (digest-bound)" --> AGT
  CT -- "approval request ✅/❌ (Discord/Slack)" --> YOU
  CT -- "advisory triage" --> GW
  CT -- "activity log (Loki)" --> PG
  PG -- "scrape /metrics" --> CT
  CT --> SP
  BK -- "backup.* events" --> SP
  BB -- "recon.completed" --> SP
  SH -- "alert.raised (counts only)" --> SP
  BB -- "nuclei JSONL" --> BR
  AU -- "report.md" --> TL
  DB["svc/dashboard<br/>read-only front door"]
  SP -- "events-*.jsonl (read-only)" --> DB
  CT -- "summary + activity (read token)" --> DB
  CV -- "watched CVEs (read token)" --> DB
  DB -- "one page" --> YOU
  CT -. "compose stack: generated watchlist (shared volume)" .-> CV
```

## Interaction table

| # | From -> to | Medium | Contract | Status |
|---|---|---|---|---|
| 1 | audit -> cve-intel | `bridge watchlist` writes `entries:` in the format cve-intel seeds from `config/watchlist.yaml` (Linux and Windows inventories) | `lab.audit/1` `.software` | **built + tested live**: the output is validated by cve-intel's own `WatchlistFile` model and makes its matcher report `watched` |
| 2 | cve-intel -> audit findings | `bridge cve` pages through `GET /api/vulnerabilities?watched=true` (bearer token is accepted for reads only) and matches hosts by `matched_watchlist`, product and vendor (+ aliases); one finding per host + CVE, id keyed on the CVE | `lab.audit/1` out | **built + tested live** (`scripts/e2e.sh`: real pipeline, real API, unauthenticated read refused) |
| 3 | pentest -> audit | `bridge scan` groups masscan records per IP (masscan writes one record per port) and compares them with each host's `.listeners` by proto + port: open-but-unlisted, loopback-but-reachable, sensitive ports, firewalled-as-intended | `lab.audit/1` out | **built + tested** (real `-oJ` format incl. trailing comma, `-oL`, JSONL) |
| 4 | audit run N -> run N+1 | `bridge events` diffs stable finding ids (merged across every source per host) into opened/resolved/changed events; paths are scrubbed from event text | `lab.event/1` | **built + tested** |
| 5 | findings -> gateway | `bridge packet` builds a ~1 KB brief per host for `labtools ask` -> `t2-brain`; Claude (t3/t4) only on escalation | plain text | **built**; needs the `gateway` profile |
| 6 | findings -> control plane | `bridge actions` maps findings to *proposals* by a rule table; no tier 3 exists. `svc/xdr` asks a human for every change (tier >= 1 by default) and its agent executes only named playbooks | `lab.action/1` | **built + tested** (`svc/xdr`, see #12-#15) |
| 7 | backup -> events -> audit | `svc/backup` emits `backup.completed`/`backup.failed` into the spool (opt-in, never fails a run); `bridge backup SPOOL` turns never/stale/failed into per-host findings. Core tests validate real events against `contracts/` and fail if a vendored schema copy drifts | `lab.event/1` -> `lab.audit/1` | **built + tested** end to end |
| 9 | nuclei -> audit | `bridge nuclei FILE [--audit A]` maps nuclei JSONL or `-json-export` arrays to per-host findings (IPs mapped to audited host names) that flow into `events`/`actions` | `lab.audit/1` | **built + tested** |
| 10 | any log / audit report -> tldr -> manager | `lab-tldr` reads a log, redacts, keeps essential lines (`max_in` 6000 tokens), and has the smallest fitting llama endpoint (each with its own context budget) write a ~120-word digest; direct to the llama servers, no gateway needed | plain text | **built + tested** against mock servers with hard context limits, also in `scripts/e2e.sh` on a real audit report;  |
| 8 | spool -> memory / Grafana / phone | consumers tail `$LAB_SPOOL/events-*.jsonl` | `lab.event/1` | Grafana/phone: via `svc/xdr` (#14) and its digest; memory: not built |
| 12 | labagent <-> labxdr | agent polls outbound every 60 s: HMAC-signed `poll` (stats, capabilities), `report` (lab.audit/1 per audited home), `result`; responses signed and bound to the request nonce; no port opens on any host | JSON over HTTP(S) | **built + tested** (real HTTP; replay, skew, tamper, 120-agent stress, fuzz) |
| 13 | labxdr -> you -> labxdr | approval request in Discord/Slack (bot REST, reactions polled; only allowlisted user ids count); `lab-xdr approve ID --code` on the controller; approval bound to sha256(host, verb, tier, args) | chat | **built + tested** against mocks of the documented REST shapes |
| 14 | labxdr -> Prometheus/Grafana | `/metrics`: `lab_*` host/GPU stats relayed by agents (Windows and Proxmox included), `labxdr_*` findings/actions/approvals/executions/verification; dashboard + alert rules in `svc/xdr/telemetry/` | Prometheus text | **built + tested** (dashboard metrics checked against the exporter) |
| 15 | labxdr -> gateway/llama | advisory triage (priority, risk, recommend, note) through OmniRoute `t2-brain` (then `t3-haiku`) or any OpenAI-compatible endpoint; parsed into bounded fields; cannot change an action | OpenAI chat | **built + tested** (mock; prompt-injection test) |
| 16 | labagent -> labxdr -> Prometheus/Grafana | each poll carries the agent's process view: every process grouped into a service (systemd unit, container, Proxmox CT/VM, `user:command`), host counters (forks/s, OOM kills, net/disk) and evidence (miner names/args/pool connections, temp-dir/fileless/deleted binaries); exposed as `lab_service_*` / `lab_host_*` | poll JSON -> Prometheus text | **built + tested** (synthetic /proc + real processes on Linux; Windows view checked in CI) |
| 17 | labxdr runtime detections -> findings -> approvals | `Detector` raises/clears with persistence; active detections are `lab.audit/1` findings (area `runtime`, `_runtime.json`) so bridge rules propose `container.stop` / `service.stop` (tier 2) for a miner/temp-dir binary/fork bomb in a container or unit | `lab.audit/1` -> `lab.action/1`; `alert.raised` (state raised/cleared) | **built + tested** end to end |
| 18 | labxdr -> activity log -> Loki/Grafana | one readable entry per agent/audit/finding/detection/container/unit/OOM/approval/action; `activity.jsonl` (rotated), `lab-xdr log`, `/api/v1/activity`, Loki push API (bounded retry queue) | JSONL, Loki push | **built + tested** (mock Loki incl. outage, 120-host stress) |
| 19 | spool + labxdr + cve-intel -> dashboard -> you | `svc/dashboard` reads `events-*.jsonl` from one or more spool dirs through read-only mounts (never `actions-*.jsonl`), the XDR read API (`/api/v1/summary`, `/activity`; the approval code is not in it) and cve-intel's read API, plus a bounded health GET of each service; one page, a JSON API and `/metrics`. GET/HEAD only: no route writes, approves or executes | `lab.event/1` + read APIs | **built + tested** (43 tests vs mock XDR/cve-intel, a stress + fuzz suite; live in the compose stack with a real agent) |
| 20 | labxdr -> cve-intel (compose stack) | labxdr writes `labbridge watchlist` output to the `lab-watchlist` volume; cve-intel's lab entrypoint (`svc/cve-intel/deploy/lab-entrypoint.py`) merges it into the shipped list at start (dedupe on kind + name, validated with cve-intel's own `WatchlistFile`, never blocking start), so the lab's own software is *watched* and `bridge cve` can match it. cve-intel scores a record when it ingests it, so records stored before the merge stay unwatched until a source re-delivers them: merge before cve-intel's first start | watchlist YAML | **built + tested** (6 tests under cve-intel's model; live: a real agent's inventory reached cve-intel) |
| 22 | admin panel -> the stack (compose, profile `admin`) | `svc/admin` writes validated, versioned settings to the `lab-overrides` volume, which labxdr and the dashboard merge over their config, each enforcing its own key allowlist and bounds (never the approval gate, endpoints, binds or secret names). It starts, stops and restarts the stack's containers and reads their state, stats, logs and events through `docker-proxy`, an HAProxy allowlist that refuses inspect, exec, create, images and volumes. It queues an XDR cycle or host audit through labxdr's `POST /api/v1/ops` (bearer `LABXDR_OPS_TOKEN`, `cycle`/`audit` only). It exports `lab_stack_*` health for every service to Prometheus, which feeds the *Lab stack* dashboard and the stack's alert rules. Every action goes to a hash-chained audit log | override JSON, Docker API, `/api/v1/ops`, Prometheus text | **built + tested** (24 admin tests over HTTP vs fake Docker/Prometheus/XDR, stress + fuzz; the schema cross-checked against both services in the core suite; live in `smoke.sh` against the real proxy) |
| 21 | `lab-xdr` CLI <-> the running controller | one data dir, two processes: the service holds `serve.lock`; CLI `cycle`/`ingest` become queued commands for it; every ledger append re-reads the chain head under an flock; a second `serve` is refused | files + flock | **built + tested** (two writers, 6 processes x 40 appends, CLI delegation; found live: `enroll` beside the service had broken `ledger-verify`) |
| 26 | labxdr -> new hosts and agents (the client files) | `GET /install.sh`, `/install.ps1` for Windows (public, hash pinned by the pasted line), `POST /api/v1/agent/enroll` (signed with a one-time token from the console's Add client or `lab-xdr install-command`; the host secret returns sealed), `POST /api/v1/agent/client` (host-signed): the files of `svc/xdr/deploy/client-files.txt`, baked into the image. Agents whose policy says `auto_update` replace their own files when the version in the poll response differs: hash, parse, self-test, switch, roll back if they cannot poll | signed JSON | **built + tested** (`svc/xdr/tests/bootstrap_test.sh`: real line, real installers, a running agent updating itself; `windows_install_test.py`: the same line on real Windows) |
| 23 | Alertmanager -> labxdr -> chat | Alertmanager's webhook receiver posts to `POST /api/v1/alerts` (bearer `LABXDR_ALERTS_TOKEN`); labxdr logs each alert (activity kind `alert`) and posts one message through the chat backend the approvals use, from a bounded background queue. Notify-only: it cannot propose, approve or execute, so Alertmanager needs no Discord webhook | Alertmanager webhook v4 | **built + tested** (auth, bounds, mention scrubbing, storm cap; `smoke.sh --full` end to end) |
| 25 | labxdr + Wazuh findings + cve-intel -> cardinal -> labxdr -> you | `svc/cardinal` reads labxdr's review (manual / failed / still-present actions) and findings (Wazuh rule lines), cve-intel's newest records and labxdr's inventory; builds de-duplicated cases (one per problem, CVEs per software, fingerprinted), asks OmniRoute tiers (`fast` relevance + reports, `plan` fixes, `escalate` Claude only for HIGH after two local failures, masked, capped) and caches verdicts; writes tasks (steps, risk, report) and ONE outbox file of `lab.action/1` proposals limited to the agents' playbooks. labxdr reads it each cycle (`cardinal.inbox`, read-only mount), re-validates (verb/tier/playbook/host/contract/content-bound id), never auto-approves, withdraws what the cardinal drops. The console's *Fixes (AI)* page shows tasks; decisions and Reverse (roll-back + approve) go through `/api/xdr/decide`, password per `approval.console_password_from_tier`. Chat: one concise line through labxdr's alert relay | outbox JSON (`cardinal.outbox/1` of `lab.action/1`), read APIs, OpenAI chat | **built + tested** (cardinal 13 tests vs fakes; labxdr `CardinalInbox`; console `Decisions`; core `CardinalToXdr`) |
| 24 | admin panel -> labxdr -> agent -> backup server | per-host backup switches (`backup.hosts`: claude / full / desktop / sync, each on or on its own schedule) and what they include (sync folders, excludes, retention: the action's approved `options`) saved by the panel; each cycle labxdr compares them with what each agent reports scheduled and proposes `config.change` / `backup.schedule` (tier 1) through the normal approval gate. After a ✅ the agent writes a fixed systemd timer running `svc/backup/lab-backup MODE` as the home's owner. Runs store into restic on the stack's rest-server (`--private-repos`); logins and repo passwords are derived from the host secret on both sides (never sent); labxdr writes rest-server's htpasswd. Desktop sync: the source (`backup.desktop_source`, picked in the console; none by default) publishes, clients take only the set whose sha256 the source's agent reported. Home sync: every sync host merges the others' sets (only hashes their agents reported; three-way, never deleting, conflicts kept as copies) and publishes its own. The console reads `/api/v1/backups` and lists snapshots through labxdr (restic, derived keys, ops bearer, read-only). Results come back in the poll: activity, `backup.completed/failed` events, `lab_backup_*` metrics, dashboard, `LabBackupFailed/Stale` alerts | `lab.action/1` (existing verb + playbook), poll JSON, restic | **built + tested** (agent + controller loop with mock chat; `lab-backup` against real restic incl. poisoned archives; `smoke.sh --full` against real rest-server + restic) |

| 27 | phone/laptop -> t3code -> OmniRoute (-> t3-sandbox) | T3 Code (paired devices; the pairing link is the credential and never reaches a log) runs Claude Code with one instance per tier over its own fenced OmniRoute key (`lab-omniroute.py --client-key t3code`). Sandboxed instances (`sbx-*`, opt-in profile `t3-sandbox`) run `t3-sandbox`, which starts each session in a container on a separate rootless Docker-in-Docker daemon (its daemon and sessions are uid 1000 on the host; TLS, client cert held by t3code only, its own network) with only that project mounted; t3code itself has no Docker socket. Codex (Responses API) and OpenCode (OpenAI-compatible) use the same key; T3's subscription sign-ins are off. The console's *Coding (T3)* page reads `GET t3code:8098/status` (no secret; re-validated, since its agents share the container); pairing stays on the host | HTTP/WebSocket; Anthropic Messages, OpenAI Responses and Chat via OmniRoute; Docker API over TLS; status JSON | **live on gpu1** (all three agents answered through OmniRoute on `t3-haiku`; fake docker/t3 tests; isolated rootless dind trial) |
| 28 | t3code -> lab-hermes-acp -> hermes-acp-bridge (:9180) -> `hermes -p PROFILE acp` | Hermes agents as T3 agents (ACP, newline JSON-RPC over stdio, relayed over TCP). The first line is a handshake: the agent's own token (`secrets/t3_hermes_token`, `secrets/t3_hermes_omni_token`), the profile (checked against Hermes' list) and, for `t3-hermes` only, T3 Code's forge logins (written to a tmpfs git credential file). `t3-hermes` (opt-in) shares `/work` with T3; `hermes-omni` (only with `HERMES_OMNI_T3=1`) keeps its own box and is reached on the internal network `t3-hermes-omni`. Each profile keeps its config, memory, skills and chats; T3 imports a chat from Hermes' session list. |
| 29 | t3code / t3-hermes -> forgejo (:3001) | the lab's git server: `lab-t3code` makes the bot `t3code` a scoped token from its password (no admin scope), stores it for `fj` (T3's Forgejo provider) and answers git's credential requests for that host only; Hermes gets the same login per session. Login-only, SSH off. |
| 30 | t3code (`omni-t2-brain`) -> ssh `hexstrike@kali` -> `hexstrike_mcp` -> 127.0.0.1:8888 | HexStrike's tools for T3 Code's desktop tier (MCP over an SSH session). Its API has no login, so it stays on kali's loopback; the key's forced command starts the MCP client or prints its status, only from the lab server. `T3CODE_HEXSTRIKE`; kali's side is `svc/t3code/hexstrike/kali-setup.sh` | 
| 31 | VS Code -> t3code (:2222, SSH) | T3's "Open in VS Code": keys only, the server's own read-only `authorized_keys`; `sshd` runs as `t3` and is off without a key |
| 32 | browser -> console's assistant -> OmniRoute; -> card -> your click -> labxdr / cardinal / settings / services | The chat panel of `svc/admin`. The model (its own fenced key `lab-admin`; local by default, Claude Haiku / Sonnet on request, masked and capped) gets read tools and *propose* tools, as JSON in its text. A proposal is a card the server writes from the data after its guardrails (`chatguard.py`, `guard.py`); a click makes the console's own handlers do exactly the stored card, with the guardrails again, the CSRF token, the password where it is needed and the audit entry. A new fix goes to `POST cardinal:8097/api/v1/proposals` (dry run for the card, real on the click), so labxdr re-validates it and asks for approval like any other | OpenAI chat API; JSON over HTTP | **built + tested** (scripted model, injection, swapped and replayed cards) |
| 33 | labxdr + Prometheus + the services -> homepage -> browser | the start page (`svc/homepage`, opt-in profile `home`). It reads labxdr's `GET /api/v1/listeners` (read bearer: ports, process, container and image per host, from the audits; findings stay in labxdr), asks each port on the host's own private address once for its front page (one GET, no credential, 64 kB at most) and names the app from its catalogue; one fixed Prometheus query gives the hosts' load. An optional scan (`LAB_HOME_SCAN`, private networks only) covers machines without an agent. GET/HEAD only and no login: names, addresses and up/down, nothing else |

## Invariants

1. **Read paths are automatic, write paths are proposals.** Nothing in the bridge changes a host. `lab.action/1` has tiers 0-2 only; deletes, arbitrary commands and credential changes cannot be expressed.
2. **Redaction happens at the producer.** Reports leave a host already redacted; consumers never see secrets, and the bridge never re-adds them. Spool **events** carry no paths either: `bridge events` scrubs absolute POSIX/Windows paths to their last component (`.../.env`); only `actions-*.jsonl` keeps full paths, because an executor needs them.
3. **Stable ids.** A finding's id is a hash of host + area + text, so the same problem on the next run is the same finding. That is what makes diffs, events and "resolved" meaningful.
4. **Loose coupling by shape, not code.** A service is replaceable if it reads/writes the same JSON. cve-intel stays upstream-clean: the only coupling is its existing watchlist file and read API.
5. **LAN/WireGuard only.** No service gets a public listener. Control actions use per-host HMAC secrets and are logged in a hash-chained ledger (`svc/xdr`).
6. **A human approves every change.** The XDR agent executes only fixed playbooks, only for an approval bound to the exact action, and its local policy can forbid any verb. Decisions are made in the lab console (`svc/admin`, the one web UI): each one asks for the admin password again, goes through labxdr's `POST /api/v1/ops`, and is refused unless labxdr's own config file sets `approval.console`. Chat stays for concise notifications, with ✅ for urgent (HIGH) requests only (`chat.reaction_approvals`), and `lab-xdr approve --code` works on the controller. The console also restarts containers and edits operational settings, every action audited; it cannot change who approves, from which tier, or whether it may decide, cannot run a command, and cannot read a secret or an approval code. The dashboard is its internal, read-only data source with no published port.
7. **One writer per piece of state.** The spool is append-only lines. Producers running as the same user may share a spool directory; producers with different owners never do, because the day's file belongs to whoever creates it first (in compose the XDR's spool and the host producers' spool are separate directories, and the dashboard reads both). Everything else has one owner: the XDR's data dir belongs to the running controller (the CLI hands it work), cve-intel's database to cve-intel. A consumer such as the dashboard gets read-only access to exactly what it shows (in compose: a read-only mount and a group, never the XDR's host secrets).

## External formats the bridge reads (checked against the writers' source)

| Input | Shape | Handled |
|---|---|---|
| masscan `-oJ` | `[` + one record per **port** (`"ports": [ {one} ]`), `",\n"` separators, `]`; older builds leave a trailing comma; banner records have `service` instead of `status` | grouped per IP, trailing comma tolerated, banners count as open; `-oL` and JSONL also accepted |
| nuclei `-jsonl` / `-json-export` | one object per line / one JSON array; keys `template-id`, `info.name`, `info.severity`, `host`, `port`, `ip`, `url`, `matched-at` | both; junk lines skipped |
| `lab-audit.ps1` sidecar | Windows PowerShell 5.1 `Set-Content -Encoding UTF8` writes a BOM | v1.2 writes UTF-8 without a BOM; the bridge reads `utf-8-sig` anyway |
| cve-intel `/api/vulnerabilities` | `{items, total, limit<=500, offset, has_more}`; `vendor`/`product` may be empty until enrichment, `matched_watchlist` is set at first sight | paged; correlates on `matched_watchlist` too |
| any `lab.audit/1` | must validate; an invalid document is skipped with a warning, never fatal | every command |

## Test prod (`scripts/e2e.sh`)

Builds a throwaway lab in a temp dir and drives every interaction above the way production does: two audit runs (with a fix between them) plus a
Windows sidecar, the backup emitters writing to one spool, cve-intel's real pipeline and API (bearer token), masscan
and nuclei inputs in their real formats, then `watchlist`, `cve`, `scan`, `nuclei`, `backup`, `events`, `actions`, `packet`, `status` and
lab-tldr on the report. Every document produced is validated against `contracts/`, and the spool is checked for leaked paths or secrets.
`--stress` adds `tests/e2e/stress.py`: 12 producer processes appending to one spool file (no torn lines, no lost or duplicate ids), fleet-scale
audits, 18 000 masscan records, 20 000 nuclei lines with junk, a 50 000-event spool with corrupt lines, and a fuzz pass of truncated/mangled
documents through every bridge command (a clean error is fine, a traceback fails).

## Repo layout and workflow

```
main
  contracts/  bridge/  docs/  tests/  scripts/test-all.sh  .github/workflows/ci.yml
  svc/tldr/                 log tl;dr with your own llama-servers, context-budgeted, TUI + .env keys
  svc/gateway/              lab-omniroute.py (sets up the stack's OmniRoute, profile gateway), omniroute-layout.json, labtools, ROUTING.md
  svc/cve-intel/            CVE intelligence platform
  svc/backup/               scheduled backups per host, desktop sync, workstation capture/restore, TUI
  svc/backup/claude/        snapshot/redeploy a Claude Code workstation, incl. memory
  svc/xdr/                  lab XDR: labagent (every host) + labxdr controller, Discord/Slack approvals, telemetry, alert relay
  svc/xdr/audit/            the host audit the agent runs: lab-audit.sh, lab-audit.ps1, fleet runner, tests
  svc/dashboard/            the lab's read-only web front door (spool + read APIs + health), stdlib
  svc/hermes-omni/          opt-in OmniRoute admin agent (Hermes, manage-scoped key, isolated; toggled in the console)
  svc/admin/                the admin panel: settings, container control via an allowlisting socket proxy, health of every service, audit log
  svc/cardinal/             the AI fixer: plans fixes for what the XDR, Wazuh and cve-intel report; proposes only, you approve
  svc/t3code/               T3 Code: coding-agent workspaces (Claude Code, Codex, OpenCode, Hermes over ACP) over OmniRoute, paired devices only; opt-in rootless Docker-in-Docker sandboxes
  svc/forgejo/              Forgejo: the lab's git server (login-only), T3 Code's and Hermes' forge
  svc/homepage/             the start page: every service in the lab on one page, found by itself; opt-in
  deploy/                   the whole server side as one compose stack; gen-secrets.sh, ingest.sh, smoke.sh, tests
  scripts/e2e.sh tests/e2e/ test prod: all services wired together, stress, Windows sidecar checker
```
`main` is the source of truth.
Rules: a service changes only in its own `svc/<name>/` (via PR); contracts/bridge change on their own PR with a schema version bump if breaking; CI runs `tests/run_tests.sh` core + each service suite, `scripts/e2e.sh --stress`, the bridge on Python 3.8, and `lab-audit.ps1` on Windows.

## The example lab

Host names and addresses in the docs and tests are this invented lab. Nothing in the code assumes them.

| Host | Address | Runs |
|---|---|---|
| `homeserver` | 192.168.1.10 | the `deploy/` stack: labxdr :8787, the console, OmniRoute :20128, Prometheus, Grafana, Loki, cve-intel; Wazuh |
| `gpu1` | 192.168.1.20 | a llama-server on a small GPU |
| `pve` | 192.168.1.30 | Proxmox, and a llama-server with a long context |
| `desktop` (Windows 11) | 192.168.1.40 | a llama-server with the largest model; not always on |
| `kali` | 192.168.1.50 | a VM for authorised security testing |
| `fileserver` | 192.168.1.60 | an SMB share, optional home of the backups |
| `laptop1`, `laptop2` | by DHCP | workstations: backups, home sync, desktop sync |

Every host runs `labagent` (outbound only) and, if you use Wazuh, its agent.

### Browser addresses

On `127.0.0.1` you use `http://127.0.0.1:PORT`; on any other address `install.sh` switches on profile `https` ([deploy/README.md](../deploy/README.md#https)) and your DNS
pointing at the server you can have names instead, such as `lab.home.lan` (the console), `grafana.home.lan`,
`wazuh.home.lan` and `git.home.lan`. Names are for people. Machine links stay on IPs, so they need neither DNS nor your CA:
agents to labxdr, restic to the backup server, clients to OmniRoute and lab-mcp, OmniRoute to the llama-servers.

## Not reinventing

Wazuh (detection, active response), Prometheus/Grafana (metrics), Trivy/debsecan (CVEs for images/hosts), upstream masscan/httpx/nuclei/xray (scanning), and a premade memory server (not built yet) do the real work. This repo owns the contracts, the glue, and the policy (tiers).

# svc/admin: the lab console

The lab's one web UI and its control plane: review and decide everything here. Discord is for on-the-go: concise
notifications, audit digests and urgent requests, each linking back here. It runs in the
[`deploy/`](../../deploy/README.md) stack (profile `admin`, on by default) on `https://LAB_BIND:8090`, behind a login page
(user `admin` + password, an optional read-only `viewer`, or the access token for scripts). It is dark by default,
whatever the device prefers; the *Light* button beside *Sign out* switches it, remembered per browser.

| Page | What you see and do |
|---|---|
| **Status** | The main page: every host's current temperatures (sensors and GPU), CPU, memory, fullest disk, uptime, findings and backups, from the agents' latest reports; what needs you; alerts firing; services. No charts here: each host links to its graphs in Grafana (*Lab hosts*, *Lab server*) |
| **Hosts** | The same as a table (search, sort), *Audit now* per host, and *Run an analysis cycle*. Each host has its own page: current values, findings, what waits for you, its CVEs, backups, recent activity and its Grafana graphs |
| **Resources** | Storage, RAM and bloat on every host (labxdr's `/api/v1/resources`): what can be freed in total, the next disk to fill up, and the host with the least RAM. Then one table of recommendations across hosts, each with its severity, the space it frees, its risk (safe / review / careful) and the command to run yourself (a copy button). Per host: disks with a full-in-N-days forecast, RAM and swap, the top memory holders and every place measured. It never deletes anything; MED and HIGH also wait in *Needs you* |
| **Lab changes** | What *you* changed in the console and a host still has to carry out (today: Backups), in plain words, with the same password, **Approve and run**, **Reject** and **Undo**. A change that is set again later is asked again. Kept apart from security fixes by what caused it (`lane` in labxdr's review), never by severity or verb |
| **Needs you** | Security fixes only: every XDR fix waiting for a decision, in full: the finding, the exact change, why, how it is undone, the advisory AI note. **Approve and run**, **Reject** or **Roll back** here: each decision asks for your password again. Below, what was decided in the last 7 days and how it went |
| **Activity** | The XDR activity log (filter by host, kind, severity) and the lab.event/1 feed of every producer |
| **Security** | *Findings*: every finding on every host (filter by severity, search, sort). *CVEs*: cve-intel's database (search, tier, severity, known exploited, watched only; each CVE's description, scores, affected versions and fix, sources), and which watched CVEs match a host's software. *CVE sources*: each cve-intel source's state and, when misconfigured, why. cve-intel's own UI is not needed |
| **Backups** | Per host: Claude Code, full home, desktop look and home sync (off, on, or on a schedule of its own) with each host's state; **Make source** picks the host whose desktop look the others copy; what's included (sync folders, excludes); schedules and retention; sizes (home, sync folders, last runs, each repository on the server); a read-only explorer of every snapshot (admin role, every folder opened is audited) |
| **Coding (T3)** | [T3 Code](../t3code/README.md): every coding-agent instance (Claude Code per OmniRoute tier, Codex, OpenCode, the Hermes agents) with T3's own check of it, the sandbox, the default model, and a link to open T3 Code. A *Hermes agents* card (each agent's bridge and its profiles, a link to Hermes' dashboard) and a *Git server* card (Forgejo: whether T3 Code is signed in, a link to it). Read-only: pairing a device prints a login link, so it stays on the host (`docker compose exec t3code lab-t3code pair`), and T3 Code is turned on or off on *Services* |
| **Services** | Restart, stop and start each service of the stack, and read its recent logs (secrets redacted). Optional services (e.g. `hermes-omni`) have **Turn on** / **Turn off**: off is a choice, never a problem or an alert, and turning one on starts its companions first |
| **Settings** | labxdr's and the dashboard's operational settings: where each value comes from, preview, save, save and restart, history, restore |
| **Audit log** | Everything anyone did here (sign-ins, decisions, saves, restarts, denied attempts), hash-chained |

## Accessibility

Every page meets WCAG 2.2 A and AA in both themes and at phone width, and `tests/browser.mjs` keeps it so (axe-core in a real
browser, plus the keyboard, focus and announcements). When you change the page: a control is a `button` or a link with a
name; what opens a table row is the button in its first cell (`rowButton`); results go through `msg()`, which also announces
them; the 20 s refresh must give the focus back.

```bash
npm i --no-save playwright-core axe-core && node svc/admin/tests/browser.mjs      # CHROMIUM=/path/to/chromium
```

## The assistant

*Assistant* in the top bar opens a chat beside whatever page you are on (over it on a phone). Ask about hosts, findings, CVEs,
the AI fixer's tasks, resources, backups, activity, logs or settings, or say what to change:

- "what needs my attention?", "does CVE-2026-0001 affect me?", "why did the backup on laptop1 fail?"
- "approve the shadow fix on gpu1", "restart jellyfin on gpu1", "audit every hour", "keep 30 daily snapshots"

**It cannot change anything.** A change it suggests becomes a card with exactly what would happen, written by the console from
the data; the model only adds the reason. Your click does it, through the same code as the pages, and it is audited as yours.

| Card | What the click does | Password |
|---|---|---|
| a new fix on a host | hands it to the XDR through the cardinal; the card then offers **Approve and run** | for the approval, as labxdr's config says |
| approve, reject or reverse a change | the decision itself | as labxdr's config says |
| settings | saves and restarts the service (refused if someone saved in between) | when a change makes the lab see or keep less |
| start, stop, restart a service | does it | to stop one |
| analysis, audit, scheduled backup, the AI fixer's tasks | queues it | no |

The guardrails are code, not instructions to the model. They run when the card is made and again on the click:

- **Hosts** ([`guard.py`](admin/guard.py), the same file as in the cardinal and labxdr): only the agents' fixed playbooks, and never
  stopping SSH, the network, DNS, the firewall, login, storage, Docker, monitoring, Proxmox or the lab itself; no file mode that
  locks its owner out; no rule on a Windows remote-access port. This also covers approving a change somebody else proposed.
- **Settings and services** ([`chatguard.py`](admin/chatguard.py)): only the settings below, without the dashboard's tiles and the chat
  channel; never zero backup retention; never stopping labxdr, the dashboard, OmniRoute or the backup server. What the console's
  own config or labxdr's approval gate forbids stays forbidden.
- **Cards** work once, for 30 minutes, and only as shown: the browser sends a card's id, never its content. If the change behind it is
  no longer the same, the click is refused. At most five per message.
- Text from logs, findings and CVE feeds reaches the model as data. If something in there talks the model into a proposal, it is still
  a card that passed the rules above and that you read first.

What is refused here can still be done by hand on the pages, or on the host.

A small local model can still misunderstand, or word an answer badly ("it is set") when nothing happened. So the panel says it itself: a
waiting card says *Nothing has changed yet*, a refused proposal is shown with its reason, and an answer given without a look-up is marked.
Go by the card, not by the prose.

**Models** are reached only through OmniRoute, on a key of the console's own. *Local* (the default) stays on your LAN. *Claude Haiku*
and *Claude Sonnet* get home paths, IP and mail addresses masked and share a daily cap. Secrets are removed from everything a model
reads. Make the key, then recreate the console:

```bash
python3 svc/gateway/lab-omniroute.py --client-key lab-admin --key-env LAB_ADMIN_OMNIROUTE_KEY
```

New fixes on hosts also need the profile `cardinal`. Only the admin role sees the assistant. Conversations are kept in the console's
state volume (the newest 50); the audit log records that a message was sent and what was proposed and done, not the text.

## Where the data comes from

The lab's hosts, findings, actions, CVEs and events from [`svc/dashboard`](../dashboard/README.md)'s
read API (internal, no published port); the detail of each action and finding from labxdr's read API; current
temperatures and usage from Prometheus; services from Docker through the socket proxy; CVEs from cve-intel's read API
(`/api/cve`, `/api/cve/list`, `/api/cve/item`: the console sends `CVE_INTEL_TOKEN`, a read-only bearer, from the server;
the browser never sees it, only whitelisted query parameters go on, and only projected fields and http(s) links come back);
T3 Code's instances from its status page (`/api/t3code`, `GET t3code:8098/status`, no token either way: it carries
no secret. Its coding agents share its container and could answer in its place, so the console keeps only known
fields, types and lengths (Hermes: the agents `code` and `omni` only, at most 32 profile names; Forgejo: its state only), and the links to T3 Code, Hermes and Forgejo and the pairing command are its own, from its config).

Everything that looks clickable leads somewhere: a KPI card opens its page (filtered), a host card or row opens the
host's page, a waiting fix opens its decision, a service opens Services with that row highlighted, a finding naming a
CVE opens the CVE, a CVE id anywhere (a fix, the activity log) opens its page, and an ATT&CK technique id opens
attack.mitre.org. Tables have sticky headers, search and sort; on a phone they become stacked cards.

The [*Lab stack*](telemetry/dashboards/lab-stack.json) Grafana dashboard shows the same thing over time: running
and health timelines per service, CPU, memory, exits, OOM kills, scrape targets, and the panel's own activity.
[Alert rules](telemetry/rules/lab-stack.rules.yml) raise a stopped, unhealthy, crash-looping or OOM-killed service,
a health check that fails while its container runs, an unreachable Docker proxy, an edited audit log, and any scrape
target that stays down.

## Sign in

```bash
grep ^LAB_ADMIN_TOKEN= deploy/.env
```

Open the console (`https://lab.home.lan`, or `https://LAB_BIND:8090`) and paste the token. The name you give is only for the audit log. `gen-secrets.sh`
creates the token. For read-only access (monitoring, settings, history, the audit log; no change of any kind), set
`LAB_ADMIN_VIEW_TOKEN` too, then run `docker compose up -d admin`.

Scripts can skip the cookie and send `Authorization: Bearer TOKEN`:

```bash
curl -s -H "Authorization: Bearer $LAB_ADMIN_TOKEN" https://LAB_BIND:8090/api/overview   # or https://lab.home.lan, once the host trusts its CA
```

## What it may do, and what it may not

The panel can change things, so its limits are part of its design. Each one is enforced in more than one place.

| It may | It may not, by design |
|---|---|
| approve, reject or roll back an XDR action, **after the admin password again** for each decision (`/api/xdr/decide`), and only while labxdr's own config file sets `approval.console` | approve with a session alone (a stolen cookie cannot change a host), switch `approval.console` on, choose which chat reactions may approve, or see an approval code |
| set the operational settings below, validated against an allowlist with bounds | touch the XDR approval gate: who approves, or from which tier a change needs a human. A stolen session must not be able to make itself an approver |
| | set endpoints, binds, paths or secret names. labxdr and the dashboard enforce their own allowlist when they load the override, whatever wrote it |
| start, stop and restart the stack's own containers | stop itself or its Docker proxy (they are protected), or touch another compose project's containers. It never controls T3 Code's privileged sandbox daemon `t3-sandbox` either (dropped from `controls` whatever the config says): that is turned on deliberately, on the host |
| show T3 Code's agents and their state | pair a device or show a pairing link (a login), or read T3 Code's settings (they hold its OmniRoute key) |
| list containers, read their stats, logs and events | inspect a container (that returns every container's environment, i.e. the stack's secrets), exec, create, pull, or touch volumes and networks. The socket proxy refuses all of these, so a bug or a compromise in the panel cannot reach them either |
| queue an XDR cycle or host audit through labxdr's `/api/v1/ops` | run anything else there: labxdr accepts only `cycle`, `audit`, `backup_run` (already-scheduled backups), the three decisions and `enroll_token` |
| create a one-time install line for a host (*Add client*: always with the admin password again; audited, the line never logged) | read a host's key: labxdr never returns one |
| show settings and logs | show a secret: tokens stay in `.env`, and log lines are redacted |

**The Docker socket proxy** is [`tecnativa/docker-socket-proxy`](https://github.com/Tecnativa/docker-socket-proxy)
(HAProxy) run with [`deploy/haproxy.cfg`](deploy/haproxy.cfg), an exact allowlist instead of the image's env
switches. Those switches cannot list containers without also allowing `create`, and cannot hide `inspect`. The
proxy is the only container that mounts `/var/run/docker.sock`, and it publishes no port.

**Sessions** are random, HttpOnly, `SameSite=Strict` cookies that expire after `session_hours` (8 by default).
Every change needs the session's CSRF token, a same-origin request and a JSON body. After 5 failed sign-ins from one
address, that address waits 30 s, then 60 s, and so on up to 15 min. A wrong token or password is never logged, and wrong passwords on decisions count toward the same lockout.

It serves plain HTTP on the LAN bind, like every service of the stack, or HTTPS through Caddy with profile `https`
([deploy/README.md](../../deploy/README.md#https)). From anywhere less trusted, use WireGuard. The lockout counts per client address. With `LAB_BIND=127.0.0.1`, Docker's
userland proxy makes every browser share one address, so a run of wrong tokens from one tab briefly locks out the
others too. On a LAN bind, addresses are kept.

**Every change is audited**: sign-ins (failed ones too), saves, restores, restarts, stops, starts, log views, XDR
operations and denied attempts. The log is hash-chained: `lab-admin verify-audit` and the *Audit log* tab say whether
anyone edited it, and so does the `LabAdminAuditChainBroken` alert.

## Settings

| Target | Applied by | You can set |
|---|---|---|
| `labxdr` | restarting labxdr (under 1 s, state is flushed) | cycle, audit, poll and debounce times; approval request lifetimes, re-ask and snooze; requests per cycle; disabled verbs; chat backend and channel; AI triage on/off, model, timeout and tokens; the CVE pass, its interval and minimum priority; GPU, disk and memory alert thresholds and cooldown; activity log size |
| `labxdr` backups (the **Backups** page) | restarting labxdr | per host: Claude Code, full home, desktop look, home sync, each off / on / on its own schedule; the sync folders and excludes, extra full-backup excludes, schedules, retention, the desktop source host. Each change becomes a request labxdr asks you to approve before the host's agent changes anything; the page shows each host's state from labxdr and Prometheus |
| `dashboard` | restarting the dashboard | refresh, event window and limit, upstream timeout, when an agent reads *silent*, the CVE panel, the service tiles |

A save writes an override file to the `lab-overrides` volume, which both services mount read-only. Your edited
config files are untouched, so the panel's values sit on top of them, and *reset* goes back to them. Each save is a
new version, and the newest 200 are kept. If someone else saved after you loaded the page, your save is refused
(*reload and try again*), not merged silently. On start, labxdr writes the override it loaded, and anything it
refused, to its activity log, so the change is visible on the dashboard and in Grafana too.

## Configure

[`deploy/config/admin.config.json`](../../deploy/config/admin.config.json) is mounted read-only, so the panel cannot
widen its own permissions. Edit it on the host to change, for example, which services may be stopped:

```json
{ "controls": { "restart": ["dashboard", "labxdr", "grafana"], "stop": ["cve-intel", "omniroute"], "start": ["cve-intel", "omniroute"] } }
```

| Key | Default | Meaning |
|---|---|---|
| `controls.restart` / `stop` / `start` | every service of the stack | which services each verb may act on |
| `protected` | `admin`, `docker-proxy` | never controlled from the panel |
| `optional` | `hermes-omni` and its sidecars, `cardinal`, `t3code`, `t3-sandbox` | on or off by choice: stopped shows as *off*, is not counted as a problem, and is left out of `LabStackServiceStopped` (`lab_stack_container_optional`) |
| `companions` | `hermes-omni`: its proxy and relay | `{service: [services]}`: started before it, stopped after it (a restart leaves them alone), each only where that verb is allowed for it too; never a protected service |
| `health` | the stack's health URLs | what the panel checks over HTTP |
| `links` | none | buttons on the Overview: name to browser URL (`${LAB_URL_GRAFANA}`, `${LAB_URL_T3CODE}`, `${LAB_URL_T3_HERMES}`, `${LAB_URL_FORGEJO}` and `${LAB_BIND}` expand: compose sets each to the `*_PUBLIC_URL` in `.env`, else `LAB_SCHEME://LAB_BIND:port`). `T3 Code` is also the Coding page's *Open T3 Code* button |
| `t3code.base` | `http://t3code:8098` | T3 Code's status page (blank: the Coding page says it is off) |
| `session_hours`, `cache_seconds`, `upstream_timeout`, `log_tail` | 8, 10, 5, 200 | clamped to sane ranges |
| `chat.enabled` | `true` | the assistant |
| `chat.tiers`, `chat.default_tier` | `local` (`t2-brain`, then `t1-long`), `haiku`, `sonnet` | the models offered, tried in order. `lan: false` = mask, and count toward the Claude cap: set it for anything that leaves your LAN |
| `chat.daily_calls`, `chat.claude_daily_calls` | 400, 40 | model calls per UTC day (one message takes a few) |
| `chat.max_steps`, `max_tokens`, `max_input_chars`, `timeout`, `keep` | 8, 2000, 28000, 180, 50 | rounds of look-ups per message, answer length, context sent, seconds per call, conversations kept |
| `docker.project` | read from its own container's label | the compose project it manages |

| Variable | For |
|---|---|
| `LAB_ADMIN_TOKEN` | full access. Required: at least 24 characters (`gen-secrets.sh` makes 64) |
| `LAB_ADMIN_VIEW_TOKEN` | optional read-only access |
| `LAB_ADMIN_METRICS_TOKEN` | Prometheus' bearer for `/metrics` (`gen-secrets.sh` writes it to `secrets/admin_metrics`) |
| `LABXDR_OPS_TOKEN` | the bearer the panel sends to labxdr's `/api/v1/ops`. It is shared with labxdr |
| `LAB_ADMIN_OMNIROUTE_KEY` | the assistant's OmniRoute client key (`LAB_ADMIN_OMNIROUTE_URL` when OmniRoute is elsewhere). Unset: the panel says how to make one |
| `CVE_INTEL_TOKEN` | cve-intel's read-only bearer (its `API_TOKEN`), for the Security page's CVE view. Unset: that view says so |

## CLI

```bash
docker compose exec admin lab-admin check           # token, overrides dir, Docker proxy, Prometheus, XDR ops token
docker compose exec admin lab-admin verify-audit    # the audit log's hash chain
docker compose exec admin lab-admin audit -n 20     # the newest audit entries
docker compose exec admin lab-admin overview        # the monitoring JSON once
```

## Metrics

`/metrics` (bearer `LAB_ADMIN_METRICS_TOKEN`) gives every service a health series, including those without a
`/metrics` of their own:
- `lab_stack_container_running`, `lab_stack_container_healthy`
- `lab_stack_container_cpu_cores`, `lab_stack_container_memory_bytes`, `lab_stack_container_memory_limit_bytes`
- `lab_stack_container_events_total{event=die|oom|restart|start}`
- `lab_stack_http_up`, `lab_stack_docker_up`
- the panel's own `lab_admin_*` counters: changes, actions, sign-ins, whether the audit chain verifies, whether
  settings can be saved

Prometheus finds the panel by DNS (`dns_sd_configs`), so without the `admin` profile there is no target at all,
rather than one that is always down.

## Tests

```bash
bash svc/admin/tests/run_tests.sh
```

What it covers:
- authentication on every route, sign-in lockout, CSRF, Origin and content type;
- what the viewer role can and cannot do;
- validation, including attempts to reach the approval gate, endpoints, bad values, and `${VAR}` in a tile;
- saves, versions, conflicts, reset and restore;
- save and apply, which touches only that service and never another project's;
- protected and unlisted services, and a Docker outage;
- the monitoring verdicts, CPU, memory and events, and untrusted Prometheus answers;
- single-flight caching, log redaction, XDR ops, and metrics against their dashboard and rules;
- audit-chain tampering;
- the assistant, against a scripted model: every look-up, every kind of card, what the guardrails refuse, poisoned logs, swapped, replayed
  and double-clicked cards, masking and secrets, budgets, and that an answer cannot bring markup or outside links into the page;
- a stress test (16 browsers racing saves) and a fuzz test (400 malformed requests).

Static guards check that the assistant's modules hold nothing that acts, that the panel never runs a command, never has an approve route, and calls only allowed Docker
endpoints. They also check that `haproxy.cfg` allows exactly the intended calls.

`tests/test_integration.py` (the core suite) checks that the panel's schema stays inside what labxdr and the
dashboard accept: the same keys, bounds, choices and defaults. It also checks that everything the panel writes loads
with nothing ignored. `deploy/smoke.sh` runs it all for real against the live proxy.

# The lab in one compose stack

Everything the lab runs on its server, from one directory and one `docker compose up`:

- the **lab dashboard**, one read-only page for the whole lab;
- the **XDR controller**, which agents on every host report to and which asks you before it changes anything;
- **Prometheus, Grafana and Loki**, with the lab's dashboards and alert rules already provisioned;
- optionally **cve-intel**, **Alertmanager** and the **OmniRoute** LLM gateway.

The host agents (`labagent`) and the per-host tools (audit, backup) are not containers. They run on the
hosts they watch and report in to this stack (see [Connect your hosts](#3-connect-your-hosts)).

```mermaid
flowchart LR
  subgraph hosts["every host (outside compose)"]
    AG["labagent<br/>audits, stats, approved playbooks"]
    PR["producers: backup<br/>(lab.event/1)"]
  end
  subgraph stack["deploy/docker-compose.yml on LAB_BIND"]
    D["dashboard (internal)<br/>read-only data source"]
    X["labxdr :8787"]
    P["prometheus :9090"] --> G["grafana :3000"]
    L["loki :3100"] --> G
    C["cve-intel<br/>(profile cve, no published port)"]
    A["alertmanager :9093<br/>(profile alerts)"]
    O["omniroute :20128<br/>(profile gateway)"]
    AD["the lab console :8090<br/>login, review + decide"]
    DP["docker-proxy<br/>allowlist, no port"]
  end
  AD -- "list / stats / logs / events, start / stop / restart" --> DP
  AD -- "settings (override volume)" --> X & D
  AD -- "ops: cycle / audit (token)" --> X
  P -- "scrape (bearer)" --> AD
  AG -- "signed poll / report (HMAC)" --> X
  X -- "activity log" --> L
  P -- "scrape /metrics (bearer)" --> X
  P --> A
  X -- "watchlist (shared volume)" --> C
  X -- "CVE matches (read token)" --> C
  D -- "summary + activity (read token)" --> X
  D -- "events (read-only)" --> SP[("XDR spool<br/>lab.event/1")]
  X --> SP
  PR -. "LAB_HOST_SPOOL_DIR" .-> HS[("host spool<br/>lab.event/1")]
  D -- "events (read-only)" --> HS
  D -- "health" --> C & G & P & L & O
```

| Service | Port | Profile | What it is | Source |
|---|---|---|---|---|
| `dashboard` | (internal) | core | the lab on one page: service health, hosts and findings, actions waiting for you, CVE watchlist, event feed, activity log | [`svc/dashboard`](../svc/dashboard/README.md) |
| `labxdr` | 8787 | core | XDR controller: agents connect here; diff, proposals, approvals, ledger, `/metrics` | [`svc/xdr`](../svc/xdr/README.md) |
| `prometheus` | 9090 | core | scrapes labxdr (every host's stats, relayed by the agents) and the dashboard; the lab's alert rules | `svc/xdr/telemetry` |
| `grafana` | 3000 | core | *Lab activity* (home) and *Lab XDR* dashboards, provisioned | `svc/xdr/telemetry` |
| `loki` | 3100 | core | the XDR activity log, for Grafana | `svc/xdr/telemetry` |
| `cve-intel` | none (internal) | `cve` | CVE feeds and scoring; watches the software your hosts actually run. Its UI is the console's **Security** page (the console reads its API with `CVE_INTEL_TOKEN`); its own web UI is not published | [`svc/cve-intel`](../svc/cve-intel/README.md) |
| `alertmanager` | 9093 | `alerts` | sends the Prometheus alerts (agent down, GPU hot, disk full...) through labxdr's relay to the same Discord/Slack bot that asks for approvals | `deploy/alertmanager` |
| `hermes-omni` + `-egress` + `-relay` | none | `hermes-omni` (not in `full`) | an AI agent that manages OmniRoute, turned on / off in the console; temporary | [`svc/hermes-omni`](../svc/hermes-omni/README.md) |
| `omniroute` + `redis` | 20128 | `gateway` | the LLM gateway (only if it does not already run elsewhere) | [`svc/gateway`](../svc/gateway/README.md) |
| `backup-server` | 8110 | `backup` | restic's rest-server: every host's scheduled backups (Claude Code, full home, desktop look, home sync), switched on per host in the console. One private repository per host; data on the fileserver if you like | [`svc/backup`](../svc/backup/README.md) |
| `admin` + `docker-proxy` | 8090 | `home` | the start page ([`svc/homepage`](../svc/homepage/README.md)): every service in the lab on one page, port `LAB_PORT_HOME` (8091) | nothing. It has no login: anyone who can open the port sees names, addresses and up/down states. `LAB_HOME_SCAN` also looks for services on machines without an agent |
| `admin` | the admin panel: change settings, restart / stop / start services, monitor every service, queue XDR work, audit log. The proxy is the only container with the Docker socket, and allows only what the panel needs | [`svc/admin`](../svc/admin/README.md) |

Every port is published on `LAB_BIND` only, never on `0.0.0.0`. You can change each one (see
[Ports](#ports-and-hosts-that-already-run-things)).

## 1. Quick start

The installer does all of this and asks what it needs: `./install.sh` in the repository's root ([docs/INSTALL.md](../docs/INSTALL.md)). By hand:

```bash
git clone https://github.com/omtoi101/homelab-xdr-kardinal && cd homelab-xdr-kardinal/deploy
cp .env.example .env && chmod 600 .env     # set GRAFANA_ADMIN_PASSWORD; leave LAB_BIND=127.0.0.1 for now
./gen-secrets.sh
docker compose up -d
```

You need Docker Engine with the compose plugin (`docker compose version`), and Python 3 to generate the tokens.

Open the **lab console** on <http://127.0.0.1:8090>: user `admin`, and the password gen-secrets.sh made:

```bash
cat secrets/admin_password
```

It is the one web UI: the status of every host (temperatures, usage, findings, backups), what needs you (review each
fix in full, then approve or reject it: it asks for your password again each time), activity, security, backups,
services (restart / stop / start, logs), settings and the audit log. Graphs are in Grafana on
<http://127.0.0.1:3000> (user `admin`): *Lab hosts* (every client), *Lab server* (this host and the stack's
containers), *Lab activity*, *Lab XDR* and *Lab stack*; each host in the console links to its graphs. Discord gets
concise notifications, audit digests and urgent requests, each linking back to the console.

The same view over time is the *Lab stack* dashboard in Grafana. It runs because `.env` has
`COMPOSE_PROFILES=admin`. Blank that line to run the core only. Add more profiles the same way, comma-separated.
[svc/admin/README.md](../svc/admin/README.md) says what the panel may and may not do.

`gen-secrets.sh` fills the blank or missing tokens in `.env` (including the admin panel's) and writes the files
Prometheus and Alertmanager read (`secrets/labxdr_metrics`, `secrets/dashboard_metrics`, `secrets/admin_metrics`, and
`secrets/labxdr_alerts`, Alertmanager's bearer for labxdr's alert relay). It is safe to re-run: it never replaces a token that is already set.
After a `git pull` that adds a token, compose says *required variable ... is missing: run ./gen-secrets.sh first*:
re-running it adds the new line to your `.env`.

To check everything at once, run `./smoke.sh`. It builds and starts a separate copy of the stack (compose project
`lab-smoke`, its own env file, secrets and volumes, ports +20000 on 127.0.0.1), probes every service and the links
between them, then removes that copy. It never touches your own stack, its `.env`, `secrets/` or volumes, so it is
safe on a host where the stack already runs. With `--full` it covers every profile, `-k` leaves the copy running,
and `SMOKE_BUILD=0` reuses the images you already built instead of building `:smoke` ones.

### Put it on the LAN

1. Set `LAB_BIND` in `.env` to the host's LAN or WireGuard address (e.g. `192.168.1.10`).
2. Run `docker compose up -d` again.

The address agents are told to use comes from `LAB_BIND` too, so set it before you enroll hosts. Never use `0.0.0.0`.
Nothing in this stack should face the internet.

## 2. Optional services (profiles)

| Profile | Brings up | Before you enable it |
|---|---|---|
| `cve` | cve-intel | `SECRET_KEY` (gen-secrets.sh sets it). `CVE_INTEL_TOKEN` (gen-secrets.sh) lets the console, the dashboard and the XDR read it. For the CVE List feed, set `CVE_GITHUB_TOKEN` (a fine-grained GitHub token with no permissions is enough), then `docker compose up -d cve-intel`. Discord webhooks are optional, and `DISCORD_DRY_RUN=true` only logs them. |
| `alerts` | Alertmanager | set up the XDR's chat bot (see *Approvals* below): Alertmanager hands every alert to labxdr (`POST /api/v1/alerts`, bearer `LABXDR_ALERTS_TOKEN`, which gen-secrets.sh sets), and labxdr posts it with that bot. No webhook needed. With `chat.backend: console` the alerts only reach labxdr's log and activity feed. |
| `hermes-omni` | the OmniRoute admin agent | opt-in, never part of `full`. Set `HERMES_OMNI_KEY` (an OmniRoute key with the `manage` scope, made for it alone), run `docker compose --profile hermes-omni up -d` once, then turn it on and off in the console (Services). [`svc/hermes-omni`](../svc/hermes-omni/README.md) |
| `gateway` | OmniRoute + Redis | only if OmniRoute does not already run elsewhere. First start it on loopback (`LAB_BIND=127.0.0.1 docker compose --profile gateway up -d omniroute`), run [`svc/gateway/lab-omniroute.py`](../svc/gateway/README.md#lab-stack-one-command) (dashboard password, the llama endpoints, the tier combos, labxdr's key), then `docker compose up -d omniroute` for the LAN bind. |
| `cardinal` | the AI fixer ([`svc/cardinal`](../svc/cardinal/README.md)): plans fixes for what labxdr, Wazuh and cve-intel report, proposes, you approve on the console's *Fixes (AI)* page | `CARDINAL_READ_TOKEN`/`CARDINAL_OPS_TOKEN` (gen-secrets.sh) and `CARDINAL_OMNIROUTE_KEY` (an OmniRoute key; `lab-omniroute.py --key-policy` fences a key named `cardinal` to local + Haiku). labxdr's config enables `cardinal.inbox`; recreate labxdr and admin after the first start |
| `t3code` | T3 Code ([`svc/t3code`](../svc/t3code/README.md)): coding-agent workspaces (Claude Code, Codex, OpenCode) you drive from a phone or laptop, one Claude instance per OmniRoute tier, Codex and OpenCode on the same key, port `LAB_PORT_T3CODE` (8097); the console's *Coding (T3)* page | `T3CODE_OMNIROUTE_KEY`: `python3 ../svc/gateway/lab-omniroute.py --client-key t3code --key-env T3CODE_OMNIROUTE_KEY --env-file .env` issues and fences it. Pair a device: `docker compose exec t3code lab-t3code pair` |
| `t3-sandbox` | the T3 Code sandbox: a rootless Docker-in-Docker daemon that runs each sandboxed session in its own container | opt-in, never part of `full`: the outer container runs privileged (rootless Docker needs it for its user namespaces); the daemon and every session are uid 1000 on the host. No published port, its own network, TLS to t3code only. The lab audit reports it as privileged: reject that proposal if you keep it |
| `t3-hermes` | the Hermes coding agent for T3 Code ([`svc/t3code`](../svc/t3code/README.md#hermes-in-t3-code)): Hermes with T3's projects at `/work`, on T3 Code's OmniRoute key; every Hermes profile is a T3 agent; its dashboard on `LAB_PORT_T3_HERMES` (9119) | opt-in, not in `full`. `gen-secrets.sh` (the bridge token, `T3_HERMES_DASHBOARD_PASSWORD`), `T3CODE_HERMES=code` in `.env`, then `docker compose --profile t3-hermes up -d t3-hermes` and recreate `t3code`. `hermes-omni` joins T3 with `HERMES_OMNI_T3=1` and `T3CODE_HERMES=code,omni` |
| `git` | Forgejo ([`svc/forgejo`](../svc/forgejo/README.md)), the lab's git server, port `LAB_PORT_FORGEJO` (3001) | `gen-secrets.sh` (`FORGEJO_SECRET_KEY`, the admin's and the bot's passwords in `secrets/`). Sign in as `LAB_FORGEJO_ADMIN` (default `labadmin`) with `secrets/forgejo_admin_password`. T3 Code signs in on its own |
| `admin` | the admin panel + its Docker socket proxy (on by default: `COMPOSE_PROFILES=admin` in `.env`) | nothing: `gen-secrets.sh` sets its tokens. It mounts `/var/run/docker.sock` into the proxy only (see the security model below) |
| `backup` | the backup server | nothing to generate: labxdr writes its users. Choose where the data goes (*Backups* below), and have `restic` on the hosts |
| `https` | Caddy: everything over HTTPS with the lab's own certificate authority (*HTTPS* below) | opt-in, not in `full` (it takes the web UIs' ports). Set `LAB_SCHEME=https` and `LAB_UI_BIND=127.0.0.1` in `.env`, then trust the CA on each device |
| `full` | all of the above but `hermes-omni`, `t3-sandbox`, `t3-hermes` and `https` | |

```bash
docker compose --profile cve up -d
```

cve-intel's own web UI and its login (`ADMIN_PASSWORD_HASH`) are not used in the lab: the stack publishes no port
for it, and the console's **Security** page shows its CVEs and the state of its sources.

### Make cve-intel watch what your hosts run

cve-intel ranks a CVE higher when it affects software on its watchlist, and the XDR only asks it for watched
vulnerabilities. The stack connects the two:

1. Enroll your hosts and let each agent send its first report ([Connect your hosts](#3-connect-your-hosts)).
2. On its next cycle, labxdr writes every software product your hosts reported into the shared `lab-watchlist`
   volume. Its digest then says *"cve-intel watchlist updated: restart cve-intel to load it"*.
3. Start cve-intel: `docker compose --profile cve up -d` (or `docker compose restart cve-intel` when it already
   runs). Its lab entrypoint ([`svc/cve-intel/deploy/lab-entrypoint.py`](../svc/cve-intel/deploy/lab-entrypoint.py))
   merges that list into cve-intel's shipped one and logs `lab-entrypoint: merged N lab entries`. A missing or broken
   lab file never stops cve-intel: it starts on its shipped list instead.

cve-intel matches everything it has stored against the merged list each time it starts, so restart it after the list changed.

## 3. Connect your hosts

Open the console, **Hosts -> Add client**, name the host, enter your password, and paste the line it gives you into a
terminal on that host:

```bash
sudo bash -c 'f=$(mktemp) && curl -fsSLk https://LAB_BIND:18787/install.sh -o $f && echo "SHA256  $f" | sha256sum -c --quiet && bash $f --token ...'
```

It needs no checkout and no config file. It installs what is missing (python3, perl, restic), enrolls the host, sets up
the agent, its policy, its service and the Wazuh agent, and is safe to run again. The token works once, for an hour, for
that host name; the line pins the script's hash (so `-k`, on a host that does not know the lab's certificate yet, is safe), and the host's key comes back encrypted with the token's key, so none of
it depends on the LAN being quiet. On a name that is enrolled already, the host keeps its key and its backups. A machine
that works under another name refuses the line (`--replace` renames it). The same line from a shell on the stack host:

```bash
docker compose exec labxdr lab-xdr install-command gpu1      # every other controller command: docker compose exec labxdr lab-xdr ...
```

For a Windows PC choose *Windows* on that page (or add `--windows`) and paste the line into PowerShell as administrator. It works the
same way, except that a Windows client does not update itself: [docs/INSTALL.md](../docs/INSTALL.md#windows).

**Updates are automatic.** After `docker compose pull && docker compose up -d`, each agent sees on its next poll that the
client files changed, downloads them over its signed connection, runs the new agent's self-test, switches, and goes back
to the old files if the new agent cannot poll. Add client shows each host's version. This covers the agent, the audit
and the backup scripts; the policy, the systemd unit and packages change only when you run the line from *Update or
repair a client* (the same line for every enrolled host, without a token). It also means **whoever controls the labxdr image
can run code as root on every host that takes updates**: run the line with `--no-auto-update` (before the closing quote)
on a host where you do not want that, such as pve.

From a checkout, `sudo bash svc/xdr/deploy/install-agent.sh` still works: without arguments on the stack host (it enrolls
itself), elsewhere with the file `lab-xdr enroll HOST > HOST.json` wrote (it holds the host's secret: copy it over SSH).

No root on a host? `bash svc/xdr/deploy/install-agent-user.sh HOST.json` runs the agent as you, in your systemd user
manager (stats, detections, a partial audit, backups of your own home). Running `install-agent.sh` later adopts it.

On Windows, run `install-agent.ps1` the same way ([`svc/xdr/README.md`](../svc/xdr/README.md#install)). See
[docs/QUICKSTART.md](../docs/QUICKSTART.md#5-install-an-agent-on-every-host) for the flags each lab host needs.
Within a minute the host appears on the dashboard and in `docker compose exec labxdr lab-xdr agents`.

**Hosts without an agent** can still send audit reports. Hand `lab-audit-run.sh` reports, or a whole run directory,
to the controller with `ingest.sh`. It writes each one into the controller's inbox as the controller's own user, then
requests a cycle:

```bash
./ingest.sh ~/lab-audit-reports/2026-11-28/
```

Do not use `docker compose cp` for this. It leaves a root-owned file that the unprivileged controller cannot read, so
the report is set aside in `inbox/rejected/`. The activity log then says *"the controller cannot read it"*.

**Approvals.** By default the controller only logs approval requests (`chat.backend: console`). To get them in
Discord or Slack:

1. Set `chat.backend` and the channel and approver ids in your local XDR config.
2. Put `LABXDR_DISCORD_TOKEN` (or `LABXDR_SLACK_TOKEN`) in `.env`.
3. Run `docker compose up -d --force-recreate labxdr`.

Creating the bot is described in [docs/QUICKSTART.md](../docs/QUICKSTART.md#4-the-discord-bot-or-slack). On the
controller, approve with `docker compose exec labxdr lab-xdr approve ID --code CODE`. The code is in the request.

## 4. Day to day

| You want to | Run / open |
|---|---|
| see the whole lab, decide what waits | the console, `https://LAB_BIND:8090` or the name you gave it (user admin, `secrets/admin_password`) |
| change a setting, restart a service, read its logs | the console too (profile `admin`) |
| see every service's health over time | Grafana, dashboard *Lab stack* (with the admin profile) |
| require a token on the dashboard | set `LAB_DASHBOARD_TOKEN` in `.env`, run `./gen-secrets.sh` (it writes the token Prometheus scrapes with), then `docker compose up -d --force-recreate dashboard prometheus` |
| see who is enrolled and when they last polled | `docker compose exec labxdr lab-xdr agents` |
| list what is waiting for you | `docker compose exec labxdr lab-xdr actions --state awaiting` |
| follow the activity log | `docker compose exec labxdr lab-xdr log -f` |
| run an analysis cycle now | `docker compose exec labxdr lab-xdr cycle` (the running service does it within about 40 s) |
| ask a host to re-audit | `docker compose exec labxdr lab-xdr audit-now gpu1` |
| check the decision ledger is intact | `docker compose exec labxdr lab-xdr ledger-verify` |
| check the dashboard's own view | `docker compose exec dashboard lab-dashboard check` |
| logs of one service | `docker compose logs -f labxdr` |
| update | `docker compose pull && docker compose up -d`; built from source: `git pull`, then `../install.sh` (add `--profile ...` for the optional services). Volumes are kept. The hosts' agents then update themselves |
| add a host, or see which client version each runs | the console, *Hosts -> Add client* (or `docker compose exec labxdr lab-xdr install-command HOST`) |
| back up | the `lab_labxdr-data` volume (host secrets, state, ledger) and `.env` + `secrets/`; also `lab_cve-data` for cve-intel |
| stop | `docker compose down`. Add `-v` only to delete all data, including the enrolled host secrets |

Back up a volume without stopping anything:

```bash
docker run --rm -v lab_labxdr-data:/v:ro -v "$PWD":/out busybox tar czf /out/labxdr-data.tgz -C /v .
```

## Configuration

| File | Holds | Change it by |
|---|---|---|
| `.env` | the bind address, ports, tokens, passwords, optional service settings | editing it (mode 600; never committed) |
| `secrets/labxdr_metrics` | the bearer Prometheus sends to labxdr's `/metrics` | `gen-secrets.sh` (copied from `LABXDR_METRICS_TOKEN`) |
| `secrets/dashboard_metrics` | the bearer Prometheus sends to the dashboard's `/metrics` | `gen-secrets.sh` (copied from `LAB_DASHBOARD_TOKEN`, or `none` while that is unset) |
| `secrets/labxdr_alerts` | the bearer Alertmanager sends to labxdr's alert relay | `gen-secrets.sh` (copied from `LABXDR_ALERTS_TOKEN`) |
| `alertmanager/alertmanager.yml` | Alertmanager's routing: everything to labxdr's relay | editing it, then `docker compose up -d --force-recreate alertmanager` |
| `config/labxdr.config.json` | the XDR in a container: chat, triage, cve, cycle times | a local copy (below) |
| `config/dashboard.config.json` | the dashboard's service tiles and data sources | a local copy (below) |
| `config/admin.config.json` | which services the admin panel may restart / stop / start, its links | a local copy, `LAB_ADMIN_CONFIG_FILE` (the panel cannot edit it) |
| the `lab-overrides` volume | the settings saved in the admin panel, merged over the two configs above | the admin panel only (labxdr and the dashboard mount it read-only, and accept only an allowlist of keys) |
| `secrets/admin_metrics` | the bearer Prometheus sends to the admin panel's `/metrics` | `gen-secrets.sh` (copied from `LAB_ADMIN_METRICS_TOKEN`) |
| `prometheus/prometheus.yml` | scrape jobs for the stack | editing it, then `docker compose up -d --force-recreate prometheus` |

**Keep your edits out of git.** This way `git pull` never conflicts with your settings:

1. Copy the config: `cp config/labxdr.config.json config/labxdr.local.json`.
2. Edit the copy.
3. Set `LABXDR_CONFIG_FILE=./config/labxdr.local.json` in `.env`.

The same works for the dashboard with `LAB_DASHBOARD_CONFIG_FILE`. `config/*.local.json` is gitignored.

After editing a config file, run `docker compose up -d --force-recreate SERVICE`; `restart` is not enough. Each
config is a single-file mount, and many editors save by writing a new file. A restarted container keeps reading the
old one.

The dashboard config may use `${VAR}` in its strings. They are expanded from the container environment, which is how
the browser links use `LAB_BIND` and the port variables. A tile has two URLs:
- `health` is checked by the dashboard container. Use a compose service name, or `http://host.docker.internal:PORT`
  for a service running on the Docker host.
- `url` is what your browser opens.

The full reference is in [svc/dashboard/README.md](../svc/dashboard/README.md#configure).

### Environment variables

**An older `.env`** (before 2026-12-02: `LABXDR_AI_*_KEY`, `LAB_PORT_CVE`, ...) is brought into the current
layout with `python3 migrate-env.py` (in `deploy/`; `--dry-run` first): every value kept, the old AI keys moved into
`LAB_AI_KEYS`, unused variables dropped, anything unknown kept at the end, the old file copied to
`secrets/env.backup-*`. Only names are printed.

| Variable | Default | Notes |
|---|---|---|
| `LAB_BIND` | `127.0.0.1` | the one address every port publishes on |
| `COMPOSE_PROFILES` | `admin` | the optional parts a plain `docker compose up -d` runs (comma-separated; blank = core only) |
| `GRAFANA_ADMIN_PASSWORD` | *(required)* | compose refuses to start without it |
| `LABXDR_READ_TOKEN`, `LABXDR_METRICS_TOKEN` | *(gen-secrets)* | the XDR read API (dashboard) and `/metrics` (Prometheus). Required |
| `SECRET_KEY`, `CVE_INTEL_TOKEN` | *(gen-secrets)* | cve-intel's session key, and its read token (shared by the console, the dashboard and the XDR) |
| `LAB_DASHBOARD_TOKEN` | empty | set it to require a token on the dashboard's own API and `/metrics`; then re-run `./gen-secrets.sh` |
| `LAB_ADMIN_TOKEN`, `LAB_ADMIN_METRICS_TOKEN`, `LABXDR_OPS_TOKEN` | *(gen-secrets)* | the admin panel's sign-in token, Prometheus' bearer for it, and the bearer it uses for labxdr's ops route. Required (compose refuses to start without them, whichever profiles you use) |
| `LAB_ADMIN_VIEW_TOKEN` | empty | optional read-only access to the admin panel (at least 24 characters, not the admin token) |
| `LABXDR_DISCORD_TOKEN` / `LABXDR_SLACK_TOKEN` | empty | approval requests in chat |
| `LAB_AI_ENDPOINTS` | the lab's OmniRoute (`t2-brain`), and `claude` through it | the XDR's AI assistant: any number of endpoints, tried in order. `NAME=URL` or `NAME=URL\|MODEL` for any OpenAI-compatible server (llama-server, OmniRoute, LiteLLM, Ollama, vLLM); `claude` = OmniRoute's `t3-haiku`/`t3-sonnet` when an OmniRoute is listed, else the Claude API. By default nothing calls a llama-server directly: OmniRoute holds their keys and falls back between them. The console reorders them and switches some off; `svc/gateway/lab-omniroute.py` adds the same endpoints to OmniRoute |
| `LAB_AI_KEYS` | empty | their keys, `NAME=KEY,NAME=KEY` (a llama-server's `--api-key`; OmniRoute's own is written here by `lab-omniroute.py --key-out deploy/.env`) |
| `ANTHROPIC_API_KEY` | empty | the Claude API (the AI assistant's `claude`, OmniRoute's Claude tiers). An API key, never a subscription login. Leaves the LAN, with paths and addresses masked |
| `LABXDR_VT_KEY`, `LABXDR_ABUSECH_KEY` | empty | optional VirusTotal and MalwareBazaar hash lookups for flagged binaries |
| `LAB_LLAMA_SERVERS`, `LAB_TIER_*` | empty | your llama-servers behind OmniRoute, largest model first, and another order for a tier ([`svc/gateway`](../svc/gateway/README.md)) |
| `LAB_GATEWAY_IP` | empty | the host where OmniRoute runs, the one host that should reach the inference ports. A proposed firewall fix restricts a llama port to it; without it that fix is described, not offered. It is deliberately not `LAB_BIND`, which may be 127.0.0.1 or a WireGuard address |
| `ADMIN_PASSWORD_HASH`, `CVE_GITHUB_TOKEN`, `NVD_API_KEY`, `DISCORD_WEBHOOK_*`, `DISCORD_DRY_RUN`, `TZ` | | cve-intel (profile `cve`) |
| `OMNIROUTE_IMAGE`, `OMNIROUTE_TAG`, `OMNIROUTE_MEM_LIMIT`, `REQUIRE_API_KEY` | | OmniRoute (profile `gateway`) |
| `PROM_RETENTION`, `PROM_RETENTION_SIZE` | `30d`, `8GB` | keep Prometheus from filling the disk |
| `LABXDR_CONFIG_FILE`, `LAB_DASHBOARD_CONFIG_FILE`, `LAB_ADMIN_CONFIG_FILE` | the shipped configs | local config copies |
| `LAB_HOST_SPOOL_DIR` | none | a host directory with the events of producers on this host, shown on the dashboard (below) |
| `LAB_SPOOL_DIR` | the `lab-spool` volume | the XDR's own spool as a host directory. labxdr is its only writer |
| `LAB_SECRETS_DIR` | `./secrets` | where `gen-secrets.sh` writes, and compose mounts, the secret files |
| `LABXDR_ALERTS_TOKEN` | *(gen-secrets)* | Alertmanager's bearer for labxdr's alert relay (`secrets/labxdr_alerts`) |
| `LAB_BACKUP_DIR`, `LAB_BACKUP_CIFS_*` | the `backup-data` volume | where the backup server keeps the repositories (see *Backups*) |
| `LAB_IMAGE_TAG`, `LAB_CVE_IMAGE_TAG` | `beta` | tag of the lab's images: `beta` is the newest beta, `v0.1.0-beta.1` stays on that release. The second is only for cve-intel |
| `LAB_IMAGE_REGISTRY` | `ghcr.io/omtoi101/kardinal` | where they come from. `localhost/lab` (set by `install.sh --build`): built here |
| `LAB_PORT_*` | see below | host ports |

Do not put a comment on the same line as a value in `.env`. Compose reads `LAB_PORT_XDR=   # 8787` as the value
`# 8787`.

### Backups

Per-host scheduled backups, switched on in the admin panel's **Backups** tab: *Claude Code* (settings, skills, MCP,
project memory), *Full* (the whole home, minus caches and model weights) and *Desktop sync* (one
host's i3 / theme / terminal look, copied by the others). Pick that host with **Make source** on the Backups page: it
also switches the look on there, and the host that was the source before becomes a copier. Every host whose role changes
asks for your approval once. A host that copies keeps the set until its user picks parts in `lab-desktop`. [`svc/backup/README.md`](../svc/backup/README.md#per-host-scheduled-backups-lab-backup-switched-on-in-the-admin-panel)
says what each keeps and how the sync is verified.

1. Add `backup` to `COMPOSE_PROFILES` in `.env` and run `docker compose up -d`. The backup server listens on
   `LAB_BIND:8110` (`LAB_PORT_BACKUP`). labxdr writes its user list: one login per enrolled host, derived from the
   host's secret, plus `desktop`. It picks up a new host within ~30 s of labxdr's next cycle.
2. Decide where the repositories live. By default that is the `backup-data` volume on this host. To put them on the
   fileserver, set in `.env`:
   ```
   COMPOSE_FILE=docker-compose.yml:docker-compose.cifs.yml
   LAB_BACKUP_CIFS_SHARE=//192.168.1.60/backups/lab
   LAB_BACKUP_CIFS_ADDR=192.168.1.60
   LAB_BACKUP_CIFS_USER=...
   LAB_BACKUP_CIFS_PASSWORD=...
   ```
   Docker mounts the share itself (no fstab, no sudo). The directory must exist on the share. `LAB_BACKUP_DIR` points
   at a host directory instead.
3. On each host: `apt install restic` (or `pacman -S restic`), and make sure `/etc/labagent/policy.json` lists
   `backup.schedule` under `playbooks` (agents installed from now on do; add it to an older policy, then
   `systemctl restart labagent`).
4. In the admin panel, open **Backups**, tick what each host should back up, and save. Approve each request in chat.
   The dashboard then shows every host's last backup, and `LabBackupFailed` / `LabBackupStale` alert in the same channel.

Restore by hand: `eval "$(docker compose exec -T labxdr lab-xdr backup-env HOST)"`, then `restic snapshots` and
`restic restore latest --tag lab-full --target DIR`. The values are derived from the host's secret, so back up the
`lab_labxdr-data` volume (as for everything else) and you can always open every repository.

### Ports, and hosts that already run things

The defaults are 8090 (the console), 8787 (XDR), 3000 (Grafana), 9090 (Prometheus), 3100 (Loki),
9093 (Alertmanager), 8110 (backup server) and 20128 (OmniRoute). Change any of them with `LAB_PORT_DASHBOARD`, `LAB_PORT_ADMIN`,
`LAB_PORT_XDR`, `LAB_PORT_GRAFANA`, `LAB_PORT_PROMETHEUS`, `LAB_PORT_LOKI`, `LAB_PORT_ALERTMANAGER`,
`LAB_PORT_BACKUP` or `LAB_PORT_OMNIROUTE`. The dashboard's links follow your changes.

Prometheus, Loki and Alertmanager have no login: whoever reaches Loki can push log lines, whoever reaches Prometheus
reads every metric and alert. They publish on `LAB_INTERNAL_BIND`, which defaults
to 127.0.0.1: Grafana, the console and labxdr reach them inside the stack, and you reach them on this host or
through Grafana. Set `LAB_INTERNAL_BIND` to the LAN address only if another machine must query them directly.

If the server already runs Prometheus or Grafana, either:
- move the stack's ports, e.g. `LAB_PORT_GRAFANA=3300`, `LAB_PORT_PROMETHEUS=9091`, and leave
  the `gateway` profile off; or
- retire the old Prometheus/Grafana in favour of these. They carry the same lab dashboards.

To show an OmniRoute that runs outside the stack, point its tile's `health` at
`http://host.docker.internal:20128/healthz` in a local dashboard config.

### HTTPS

Profile `https` puts [Caddy](https://caddyserver.com) in front of the stack ([`caddy/Caddyfile`](caddy/Caddyfile)).
It issues its own certificates from an internal CA: no public name, no Let's Encrypt, nothing leaves the LAN.

| What | Address |
|---|---|
| the console | `https://LAB_BIND` (and `https://LAB_BIND:8090`) |
| Grafana, the start page, T3 Code, Hermes (T3), Forgejo | their usual ports, HTTPS only: `https://LAB_BIND:3000`, `:8091`, `:8097`, `:9119`, `:3001` (`http://` on the same port redirects) |
| Wazuh's dashboard (with `docker-compose.wazuh.yml`) | `https://LAB_BIND:5601`, its own certificate checked against Wazuh's root CA. Bind wazuh-docker's dashboard to `127.0.0.1:5601` |
| labxdr, the backup server, MCP, OmniRoute | an HTTPS twin at port + 10000: `:18787`, `:18110`, `:18095`, `:30128`. Agents use only the twin: their old port just sends them there. The other plain-HTTP ports stay for clients already using them (MCP clients, OmniRoute callers, a manual restic); move one once its host trusts the CA |
| names, optional | with `LAB_TLS_DOMAIN=DOMAIN`: `lab.`, `home.`, `grafana.`, `git.`, `t3code.`, `hermes.`, `omniroute.`, `labxdr.`, `mcp.`, `backup.`, `wazuh.` under it, on 443, once your DNS (router, Pi-hole, or `/etc/hosts`) points them at `LAB_BIND`. More sites: `caddy/sites.d/*.caddy` (not in git). Any other names per site: `LAB_TLS_NAMES` (`grafana=grafana.home.lan git=git.home.lan ...`) |
| another proxy in front | `LAB_TRUSTED_PROXIES` (its address) so the console still sees each client's own address; `LAB_CONSOLE_PUBLIC_URL`, `LAB_GRAFANA_PUBLIC_URL`, `LAB_FORGEJO_PUBLIC_URL`, `T3CODE_PUBLIC_URL`, `LAB_T3_HERMES_PUBLIC_URL`, `LAB_OMNIROUTE_PUBLIC_URL` for the URLs they hand out and the console's and dashboard's links (T3 and Hermes keep reaching Forgejo directly: git rewrites its public URL to `LAB_BIND`) |

For example, behind another Caddy that forwards your own names here:

```bash
LAB_TLS_NAMES=lab=lab.home.lan grafana=grafana.home.lan git=git.home.lan t3code=t3code.home.lan hermes=hermes.home.lan ...
LAB_TRUSTED_PROXIES=192.168.1.10/32
LAB_CONSOLE_PUBLIC_URL=https://lab.home.lan        # and the other *_PUBLIC_URL settings
```

Wazuh's link in findings is `wazuh.dashboard_url` in `config/labxdr.local.json` (`https://wazuh.home.lan`).

`install.sh` turns it on for every address but `127.0.0.1`. By hand: add `https` to `COMPOSE_PROFILES`, set `LAB_SCHEME=https` (links, Grafana's and Forgejo's root URL, T3's
pairing links, the chat's console links) and `LAB_UI_BIND=127.0.0.1` (the UIs' own ports leave the LAN; Caddy holds
those numbers now), `LAB_OMNIROUTE_WEB_PORT=30128`, then `docker compose up -d`. Port 443 must be free (wazuh-docker
publishes its dashboard there by default).

Trust the CA once per device. Hosts with the lab agent do it by themselves; for another Linux device the console's *Add client* page
and `docker compose exec labxdr lab-xdr trust-command` give one line. By hand: its root certificate is public and served at `http://LAB_BIND/lab-ca.crt`; its private key
never leaves the `caddy-data` volume (back that volume up, or every device must trust a new CA). On the server,
`./lab-ca.sh fingerprint` prints its SHA-256; on a Linux device:

```bash
curl -fsSO http://192.168.1.10/lab-ca.crt   # or copy deploy/lab-ca.sh over and let it fetch
bash lab-ca.sh install http://192.168.1.10/lab-ca.crt <fingerprint from the server>
```

If another proxy serves your names with its own CA, install that one beside this one, under its own name (without
`LAB_CA_NAME` it would replace this one):

```bash
LAB_CA_NAME=home-lan-root bash lab-ca.sh install http://192.168.1.10/root.crt <its fingerprint, read on that host>
```

It refuses a certificate with another fingerprint, adds it to the system store (Arch/CachyOS/Manjaro, Debian, Fedora, openSUSE)
and, with `certutil` (package `nss`/`libnss3-tools`), to Chrome's and Firefox's stores. Windows: import `lab-ca.crt`
into *Trusted Root Certification Authorities* (`certutil -addstore Root lab-ca.crt` as administrator). Android/iOS:
install it as a CA certificate in the security settings.

Inside the stack, Caddy copies the root certificate (only) to the `lab-ca` volume: T3 Code and the Hermes coding agent
trust it for Forgejo (git, T3's sign-in), nothing else. The console takes a client's address from Caddy's
`X-Forwarded-For`, and only when the request really comes from the `caddy` container.

### Host producers: their own spool, shown beside the XDR's

The dashboard reads two spool directories, both read-only: the XDR's (`lab-spool`, written by labxdr only) and one for
producers on this host (`svc/backup` run with `LAB_SPOOL=...`). They must stay separate:
a day's events file belongs to whoever creates it first, with that writer's owner and mode, so a shared directory
locks the second writer out.

Create the host directory, owned by the user who runs the producers (`capture-system.sh` under sudo hands its file
back to that user):

```bash
sudo install -d -m 755 -o admin -g admin /var/lib/lab/host-spool
```

Then set `LAB_HOST_SPOOL_DIR=/var/lib/lab/host-spool` in `.env`, run `docker compose up -d dashboard`, and point
the producers at it, e.g. `export LAB_SPOOL=/var/lib/lab/host-spool`. The dashboard runs as uid 10003, so the files
must be readable by others (the default umask 022 does that). `docker compose exec dashboard lab-dashboard check`
names any file it cannot read.

Producers on other hosts keep their own spool. Their state still reaches the dashboard through the XDR (audits,
detections and alerts).

### Scraping the LAN hosts

The stack's Prometheus scrapes labxdr, which relays CPU, memory, disk, temperatures, GPU and per-service usage for
every host with an agent. That needs no exporters. For llama-server `--metrics`, node_exporter, windows_exporter or
cAdvisor:

1. Mount [`svc/xdr/telemetry/prometheus/scrape-lab.yml`](../svc/xdr/telemetry/prometheus/scrape-lab.yml) and add it
   under `scrape_config_files` in `prometheus/prometheus.yml`. Delete its `labxdr` job, which this stack already
   defines.
2. Mount one file per `llama_<host>` API key into `secrets/`.

## Security model

- **LAN or WireGuard only.** Every port binds `LAB_BIND`. The deploy tests fail if any port does not.
- **One web UI, with a login page; decisions need your password again.** The console (admin) is the only published
  UI. Approving, rejecting or rolling back a fix asks for the admin password each time (a stolen session alone cannot
  change a host), and labxdr refuses console decisions unless its own config file sets `approval.console`, which the
  console cannot change. Each approval is bound to the exact action, and the agent on the host refuses anything else.
  In chat, a ✅ decides only urgent (HIGH) requests (`chat.reaction_approvals`). The dashboard is the console's
  internal read-only data source: GET and HEAD only, no published port, a read-only spool mount.
- **Agents are authenticated, not the network.** Every agent request is HMAC-signed with that host's secret and
  checked for replays and clock skew. With HTTPS on, they also
  travel encrypted and check the server against the lab's own CA; the old plain port only tells older agents to move.
- **Secrets stay out of git.** `.env` is mode 600 and gitignored. `secrets/` is mode 700, and the deploy tests fail on
  a secret-looking literal. The files in `secrets/` are mode 644, because the Prometheus and Alertmanager containers
  run as `nobody` and must read them, so it is the directory and the host that protect them. Each file is mounted on
  its own. Mounting the whole 0700 directory hid the file from Prometheus, and the deploy tests guard against that.
- **The admin panel can change things, within limits.** It needs `LAB_ADMIN_TOKEN` (sessions are HttpOnly,
  SameSite=Strict, CSRF-checked; failed sign-ins lock the address out for a while), and it writes every action to a
  hash-chained audit log. Its settings are an allowlist that never includes the XDR approval gate, endpoints, binds or
  secret names, and labxdr and the dashboard enforce the same allowlist again when they load them. It reaches Docker
  only through `docker-proxy`, whose HAProxy allowlist ([`svc/admin/deploy/haproxy.cfg`](../svc/admin/deploy/haproxy.cfg))
  passes list, stats, logs, events and start / stop / restart, and refuses everything else. In particular it refuses
  `inspect`, which would show every container's environment, i.e. these secrets. It also refuses exec, create, images,
  volumes and networks. The proxy is the only container with the Docker socket, and it has no published port. Even a
  compromised panel can at worst stop and start containers. It cannot read a secret, run a command, or approve a
  change on a host.
- **Backups are per host and private.** The backup server runs with `--private-repos`: each host's login opens only
  its own repository, and the user list is written by labxdr alone (read-only in rest-server). The logins and restic
  passwords are derived from each host's enrollment secret, so none is ever sent. A switch in the admin panel only
  makes a proposal: the timer is installed after your approval, runs as the home's owner, and is one of three fixed
  schedules.
- **Least privilege between containers.** cve-intel only sees the generated watchlist (its own read-only volume),
  never the XDR's data, which holds the host secrets. The dashboard only reads the spool. The labxdr, dashboard and
  cve-intel processes run unprivileged. cve-intel also runs with a read-only root filesystem and no capabilities.
- **Tamper-evident decisions.** `lab-xdr ledger-verify` checks the hash chain of every enrollment, approval and
  execution. CLI commands you run beside the service extend the same chain safely.

## Testing

```bash
bash tests/run_tests.sh deploy
```

That command checks:
- every port binds `LAB_BIND`;
- secrets are mounted one file at a time;
- required tokens fail loudly when missing;
- `.env.example` documents every variable the compose file uses, without inline comments;
- `gen-secrets.sh` is idempotent, sets the right file modes, adds a missing key line and honours `LAB_SECRETS_DIR`;
- Prometheus sends a bearer to both labxdr and the dashboard;
- the spool group sharing, the separate host spool and the watchlist volume are wired;
- `smoke.sh` stays inside its own project, env file and secrets;
- only `docker-proxy` mounts the Docker socket, read-only, with the repo's allowlist and no port;
- the settings volume is written only by the admin panel and is writable whichever container creates it;
- Prometheus finds the admin panel by DNS, and loads the stack's own rules and dashboard;
- `docker compose config` passes for the core and full profiles, and the resolved config publishes every port on
  `LAB_BIND` only.

The cve-intel entrypoint's merge tests run with cve-intel's suite (`bash tests/run_tests.sh cve-intel`).
`./smoke.sh` runs the stack for real, with the admin panel. It signs in, applies a dashboard and a labxdr setting
end to end, queues an XDR cycle, restarts Grafana through the proxy, and checks that the proxy refuses
inspect, create, exec, images, volumes, info and kill. CI runs it on every pull request, in the `deploy-stack` job.

## Already running the XDR with systemd?

The container and `install-controller.sh` are two ways to run the same controller. Run one of them, not both. They
keep separate data (the container's is the `lab_labxdr-data` volume, systemd's is `/var/lib/labxdr`), so both at once
means two controllers that each know only the hosts enrolled with them, and that each ask you to approve. To move a
systemd install into the stack, keeping its enrolled hosts:

1. Stop the service: `sudo systemctl disable --now labxdr`.
2. Create the volume with `docker compose up -d labxdr`, then `docker compose stop labxdr`.
3. Copy the data in, owned by uid 10002:

   ```bash
   sudo tar -C /var/lib/labxdr -cf - . | docker run --rm -i -v lab_labxdr-data:/v busybox sh -c 'tar -C /v -xf - && chown -R 10002:10002 /v && chmod 700 /v'
   ```

4. Carry your `/etc/labxdr/config.json` settings into `config/labxdr.local.json`, keeping `listen` as `0.0.0.0:8787`,
   and the tokens from `/etc/labxdr/labxdr.env` into `.env`.
5. Run `docker compose up -d`.

Agents keep working if `LAB_BIND` and `LAB_PORT_XDR` match the old listen address.

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| the Backups tab says *backup server not answering* | the `backup` profile is not running: add it to `COMPOSE_PROFILES`, then `docker compose up -d` |
| a host's backup stays *pending* | approve the request in chat. If it is not asked at all, the host's agent cannot do it yet: the dashboard's tooltip says why (no restic, `backup.schedule` not in its policy, no systemd) |
| a backup run fails with `401 Unauthorized` | the host was enrolled after labxdr's last cycle: run `docker compose exec labxdr lab-xdr backup-htpasswd` (rest-server re-reads it within ~30 s) |
| desktop sync fails: *no verified desktop set from HOST yet* | the source host has not published (switch Desktop sync on for it too, and approve it), or its first run has not reported back yet |
| `required variable LABXDR_READ_TOKEN is missing a value: run ./gen-secrets.sh first` | run `./gen-secrets.sh` |
| `set GRAFANA_ADMIN_PASSWORD in .env` | set it, because Grafana must not start without an admin password |
| `invalid hostPort: # 8080` | a comment on a value line in `.env`. Move it to its own line |
| `address already in use` on up | the host already uses that port. Set the matching `LAB_PORT_*` |
| `failed to bind host port 192.168.x.y:...: cannot assign requested address` | `LAB_BIND` is not an address of this host: a typo, or the interface is not up |
| after a reboot the stack is down, but it ran fine before | `LAB_BIND` is a WireGuard (or other late) address and Docker started before the interface. A container that fails to bind is not retried. Bind the LAN IP, or order Docker after the interface (`systemctl edit docker`, then `After=wg-quick@wg0.service` and `Wants=wg-quick@wg0.service`) |
| dashboard tile says *not running (name does not resolve)* | that service is not up: its profile is off, or it crashed (`docker compose ps`) |
| dashboard host panel says *XDR read API HTTP 401/403* | the dashboard's `LABXDR_READ_TOKEN` differs from the controller's. Both come from `.env`, so recreate both containers |
| Grafana panels empty; Prometheus target `labxdr` down with *unable to read authorization credentials file* | `secrets/labxdr_metrics` is missing or unreadable. Re-run `./gen-secrets.sh`, which sets mode 644 |
| an agent logs `cannot reach controller` | `LAB_BIND` or `LAB_PORT_XDR` differ from the `controller` in its config, or a firewall is in the way. Agents connect in to the controller, never the other way |
| an agent logs `HTTP 401 ... clock skew` | the host's clock is off (NTP) |
| `lab-xdr cycle` prints `{"queued": "cycle"}` | expected: the running service does the cycle itself (follow it with `lab-xdr log -f`) |
| `another lab-xdr serve holds ... serve.lock` | a second controller on the same data directory. Stop one of them |
| the activity log says *spool write failed, events are being dropped* | labxdr cannot write its spool: the disk is full, or something else created the day's file (only labxdr may write `LAB_SPOOL_DIR`; host producers use `LAB_HOST_SPOOL_DIR`) |
| the activity log says *the decision ledger was truncated or rewritten since its last record was written*, or `ledger-verify` says BROKEN | the decision ledger was edited or truncated. `lab-xdr ledger-verify` shows where the chain breaks. Restore the `lab_labxdr-data` volume from a backup (`ledger.jsonl` and `ledger.head` together) |
| a report sent to the inbox never shows up | `lab-xdr log` says why it was set aside in `inbox/rejected/`. Usually it is unreadable: use `./ingest.sh`, not `docker compose cp` |
| cve-intel sign-in always fails | `ADMIN_PASSWORD_HASH` is not in single quotes in `.env`, so compose expanded its `$` signs |
| an edited config seems ignored | run `docker compose up -d --force-recreate SERVICE`, because `restart` keeps the old file |
| cve-intel logs `lab watchlist rejected ...` | the generated file did not pass cve-intel's model, so it runs on the shipped list. Look at the file in the `lab-watchlist` volume |
| the CVE panel shows *HTTP 401* | `CVE_INTEL_TOKEN` changed after cve-intel started. Run `docker compose up -d cve-intel dashboard labxdr` |
| Alertmanager logs `Notify attempt failed` | labxdr is down, or `secrets/labxdr_alerts` does not match `LABXDR_ALERTS_TOKEN` (an older `.env`): run `./gen-secrets.sh`, then `docker compose up -d --force-recreate labxdr alertmanager` |
| alerts reach the activity log but not Discord | the XDR's chat backend is `console`, or the bot cannot post in `chat.discord.channel_id`: `docker compose logs labxdr \| grep 'alert relay'` |
| the dashboard event feed is empty | nothing has written to a spool yet. Events come from the XDR (actions, alerts) and from producers on this host writing to `LAB_HOST_SPOOL_DIR` |
| the admin panel says *cannot save: /var/lib/lab/overrides is not writable* | the `lab-overrides` volume was created by an older labxdr or dashboard image. Update them (`docker compose pull`), then `docker compose down` (keeps data), `docker volume rm lab_lab-overrides`, and `docker compose --profile admin up -d` |
| the admin panel shows *Docker: cannot reach the Docker socket proxy* | `docker compose --profile admin ps docker-proxy` and its logs. On a host where the socket is elsewhere (rootless Docker), change the proxy's socket mount |
| a setting saved in the panel has no effect | the service reads it at start: use *Save and restart*, or restart it from *Services*. labxdr's activity log lists what it applied and what it refused |
| `docker compose up` says `required variable LAB_ADMIN_TOKEN is missing` | your `.env` predates the admin panel. Run `./gen-secrets.sh`: it adds the missing lines |
| the dashboard marks a host *silent* | its agent has not polled for `agent_silent_minutes` (15) or the XDR flags it offline: check the agent's service on that host |

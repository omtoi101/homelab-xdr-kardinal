# Quickstart, step by step

**In a hurry? [INSTALL.md](INSTALL.md) sets up the server with one command.** This page is the long way: the chat bot, and
running the controller without containers.

From a fresh clone to a lab that:
- audits itself every 1-3 hours;
- shows every host's temperatures, usage and services over time in Grafana;
- keeps a readable activity log;
- spots crypto miners and fork bombs;
- asks you in Discord before it fixes anything.

The names and addresses below are the [example lab](ARCHITECTURE.md#the-example-lab): put your own in their place, and look
at [What to set for your lab](#what-to-set-for-your-lab) once.

Time: about an hour, most of it creating the Discord bot and installing the agent on each host.

**Two ways to run the server side.** Both use the same agents, Discord bot and approvals.

| | Containers: [`deploy/`](../deploy/README.md) | systemd: this guide |
|---|---|---|
| Steps 3 and 6 | `docker compose up -d` brings up the controller, Prometheus, Grafana, Loki, the **lab dashboard** and the **admin panel** (settings, restarts, every service's health) at once | `install-controller.sh` and the monitoring compose, as below |
| Controller commands | `docker compose exec labxdr lab-xdr ...` | `lab-xdr ...` |
| Needs | Docker with the compose plugin | Python 3.8+, systemd; Docker for monitoring |

If you choose containers, follow [deploy/README.md](../deploy/README.md) for steps 3 and 6. The steps below still
apply: the baseline audit, the Discord bot, the agents, the first check and day-to-day use.

## 0. What runs where

| Role | Example | Needs |
|---|---|---|
| **Controller** (`labxdr`), Prometheus, Grafana, Loki | `homeserver`, `192.168.1.10` | Linux, Python 3.8+, systemd; Docker for the monitoring stack |
| **Agents** (`labagent`) | every Linux host | Python 3.8+, perl, bash, root |
| **Windows agent** | `desktop` | Python 3.8+ (python.org installer, not the Store alias), PowerShell 5.1+ |
| **LLM** for advisory triage (optional) | OmniRoute `t2-brain`, in front of your llama-servers | any OpenAI-compatible endpoint, and its API key |
| **Chat** for approvals (optional) | a private Discord channel | Discord or Slack, a bot token, your user id |

Everything talks over the LAN or WireGuard. Agents only connect *out* to the controller: no host opens a port for
the XDR.

```mermaid
flowchart LR
  A1["labagent<br/>gpu1"] & A2["labagent<br/>pve"] & A3["labagent<br/>desktop"] -- "signed poll (60 s)" --> X["labxdr<br/>homeserver :8787"]
  X -- "approval request" --> D(("Discord<br/>you ✅"))
  X --> P["Prometheus"] --> G["Grafana"]
  X --> L["Loki"] --> G
```

## 1. Clone and self-test (on the controller)

```bash
git clone https://github.com/omtoi101/homelab-xdr-kardinal && cd homelab-xdr-kardinal
```

```bash
bash tests/run_tests.sh                 # core: seconds, stdlib only
```

```bash
bash tests/run_tests.sh xdr             # the XDR end to end against mocks, about a minute
```

## 2. Baseline audit (optional, recommended)

Get one report per host before anything changes. It is read-only.

```bash
bash scripts/lab-audit-run.sh           # Linux hosts over SSH, writes a SUMMARY.md
```

On Windows, in an elevated PowerShell: `powershell -ExecutionPolicy Bypass -File svc\xdr\audit\lab-audit.ps1`. Details
and flags are in [RUN-AUDIT.md](RUN-AUDIT.md). The reports are redacted, but they still describe your network: keep
them off public places.

## 3. Install the controller

*(Containers: skip this step. Follow [deploy/README.md](../deploy/README.md#1-quick-start), then set the chat settings
in `config/labxdr.local.json` as that README describes.)*

```bash
sudo bash svc/xdr/deploy/install-controller.sh
```

This creates the unprivileged `labxdr` user and copies the code to `/opt/labxdr`. It seeds `/etc/labxdr/config.json`
and `/etc/labxdr/labxdr.env` (mode 600, with read and metrics tokens generated), then starts `labxdr.service`. It
also installs a `lab-xdr` command.

Edit the config:

```bash
sudoedit /etc/labxdr/config.json
```

The keys to set:
- `listen`: the controller's LAN IP and port, e.g. `"192.168.1.10:8787"`. Never `0.0.0.0`.
- `chat.discord.channel_id` and `chat.discord.approvers`: see step 4.
- `triage`: `enabled: true`. Its default providers go through OmniRoute (`t2-brain`, then Claude's `t3-haiku`); outside the compose
  stack set `triage.providers.omniroute.base` to `http://192.168.1.10:20128/v1`.
- `cve.enabled`: true if cve-intel runs (`cve.base`).
- `loki.url`: `http://192.168.1.10:3100` once Loki runs (step 6).
- `audit_minutes`: 60 for hourly audits, 180 for every three hours.

Then the secrets:

```bash
sudoedit /etc/labxdr/labxdr.env
```

Put in `LABXDR_DISCORD_TOKEN` (or `LABXDR_SLACK_TOKEN`), `LABXDR_AI_OMNIROUTE_KEY` (an OmniRoute key) and
`CVE_INTEL_TOKEN`. Restart and check:

```bash
sudo systemctl restart labxdr && lab-xdr check
```

## 4. The Discord bot (or Slack)

**Discord:**
1. <https://discord.com/developers/applications>: New Application, then Bot, then Reset Token. Paste the token into
   `LABXDR_DISCORD_TOKEN`. No privileged intents are needed.
2. OAuth2, then URL Generator: scope `bot`, with the permissions View Channel, Send Messages, Embed Links, Add
   Reactions and Read Message History. Open the URL and add the bot to your server.
3. Create a private channel, e.g. `#lab-approvals`, and allow the bot in it.
4. User Settings, then Advanced, then Developer Mode on. Right-click the channel: Copy Channel ID goes into
   `chat.discord.channel_id`. Right-click yourself: Copy User ID goes into `chat.discord.approvers` (a list).

**Slack:** create an app with the bot scopes `chat:write`, `reactions:read` and `reactions:write`, then install it.
Invite it to the channel and set `chat.backend: "slack"`, `chat.slack.channel` and `chat.slack.approvers` (member
ids, `U...`).

**Neither:** `chat.backend: "webhook"` posts to a Discord/Slack incoming webhook (notify only). You then approve on
the controller with `lab-xdr approve ID --code CODE`.

## 5. Install an agent on every host

**With the compose stack: the console's *Hosts -> Add client* gives one line to paste on the host**, and agents update
themselves from then on ([deploy/README.md](../deploy/README.md#3-connect-your-hosts)). `lab-xdr install-command HOST` prints the
same line. Extra homes go before its closing quote (`--home /home/admin --home /home/hermes`). By hand, from checkouts:

On the controller, create one secret per host. `--home` names each user whose home the audit should cover:

```bash
lab-xdr enroll gpu1 --out /tmp/gpu1.json --home /home/admin --controller https://192.168.1.10:18787
```

```bash
scp /tmp/gpu1.json admin@192.168.1.20:/tmp/ && rm /tmp/gpu1.json
```

On the host, from its own checkout (`git clone` there too):

```bash
sudo bash svc/xdr/deploy/install-agent.sh /tmp/gpu1.json   # on the stack host itself: no file needed
```

The installer runs a selftest, starts `labagent.service`, and deletes the config file you copied.

| Host | enroll flags | Notes |
|---|---|---|
| homeserver | `--home /home/admin` | the controller host gets an agent too; repeat `--home` for more users |
| gpu1 | `--home /home/admin` | |
| pve | `--home /root` | runs on the Proxmox host, so it sees every CT and VM as `ct101`, `vm105` services. Consider removing `host.update.security` from `/etc/labagent/policy.json` and patching pve yourself after a vzdump |
| fileserver | `--home /home/admin` | in an LXC container: run it inside (`pct enter 101`) |
| desktop (Windows) | `--home` not used | in an elevated PowerShell: `powershell -ExecutionPolicy Bypass -File svc\xdr\deploy\install-agent.ps1 -Config C:\path\desktop.json` (a SYSTEM scheduled task) |

Check that every agent polls:

```bash
lab-xdr agents
```

## 6. Monitoring: Prometheus, Grafana, Loki

*(Containers: already running. The stack includes Prometheus, Grafana and Loki, with these dashboards and rules.)*

**A. A new setup** (nothing running yet):

```bash
cd svc/xdr/telemetry/compose
cp .env.example .env && chmod 600 .env && $EDITOR .env        # LAB_BIND=192.168.1.10, GRAFANA_ADMIN_PASSWORD
mkdir -p secrets && sudo grep ^LABXDR_METRICS_TOKEN= /etc/labxdr/labxdr.env | cut -d= -f2 > secrets/labxdr_metrics && chmod 600 secrets/*
docker compose up -d
```

Grafana runs on `https://LAB_BIND:3000` and opens on **Lab activity**. To get alerts in Discord, put a webhook URL in
`secrets/discord_webhook`.

**B. An existing Prometheus/Grafana** :
1. Prometheus: add `scrape_config_files: [/etc/prometheus/scrape-lab.yml]` (Prometheus >= 2.43) and
   `rule_files: [/etc/prometheus/rules/*.yml]`. Mount `svc/xdr/telemetry/prometheus/{scrape-lab.yml,rules,targets}`
   and a `secrets/` directory. That directory holds `labxdr_metrics` and one `llama_<host>` file per llama-server
   `--api-key`. On older Prometheus, paste the jobs from `scrape-lab.yml` into `scrape_configs:` instead.
2. Leave it room: a full disk stops Prometheus. Set
   `--storage.tsdb.retention.size`.
3. Loki: copy the `loki` service and `loki.yml` from `svc/xdr/telemetry/compose/` into your compose file.
4. Grafana: mount `svc/xdr/telemetry/grafana/provisioning` at `/etc/grafana/provisioning` and
   `svc/xdr/telemetry/grafana/dashboards` at `/var/lib/grafana/dashboards/lab`. If your Prometheus/Loki datasources
   already exist under other names, keep the uids `lab-prometheus` / `lab-loki` (the dashboards use them).

Then set `loki.url` in `/etc/labxdr/config.json` and run `sudo systemctl restart labxdr`.

## 7. Check that it works

```bash
lab-xdr log -f            # leave this open
```

On any Linux host with an agent, start a harmless process that looks like a miner. `exec -a` only renames it; it
just sleeps:

```bash
bash -c 'exec -a xmrig sleep 300' &
```

Within a poll (60 s) you should see three things:
- the log shows `HIGH detection crypto miner (name): possible crypto miner: sleep (pid N) process name xmrig`, followed by where it runs (`run by user admin`, `in container ...`);
- the Discord digest gets a 🚨 line;
- Grafana's Lab activity gets a red annotation.

When the process ends, the detection clears after three clean polls (`cleared: ...`). Run it inside a container
(`docker run --rm --name xdr-test busybox sh -c 'exec -a xmrig sleep 300'`) and you also get an approval request to
`container.stop xdr-test`. React ✅ and watch it stop.

## 8. Day to day

- **One page for everything:** the lab console (`https://LAB_BIND:8090` in the compose stack), or
  [`svc/dashboard`](../svc/dashboard/README.md), its read-only part, on its own. It shows service health, every host's findings, the
  actions waiting for you with their next step, cve-intel's watchlist, the event feed and the activity log. Approve in
  the console, in chat (urgent ones) or with `lab-xdr approve`.

- **Approvals:** requests arrive in the channel with the finding, the exact change, the rollback and an AI note.
  React ✅ to run it once or ❌ to reject it. Requests expire after 24 h, and a rejected one is not asked again for
  7 days.
- **Digest:** after each cycle, one message lists new/resolved findings, detections, "Needs you" items (no safe
  automatic fix exists) and alerts.
- **Grafana:** Lab activity for "what happened and who is using what", Lab XDR for the overview.
- **Useful commands:**

```bash
lab-xdr actions --state awaiting        # also: manual, executed, failed, rejected
lab-xdr show ID                         # one record with history, AI note and result
lab-xdr rollback ID                     # undo an executed fix (asks for approval again)
lab-xdr log --host homeserver --severity MED -n 100
lab-xdr ledger-verify                   # the decision log has not been edited
```

- **Update:** `git pull`, then re-run `install-controller.sh` (it keeps config and state) and `install-agent.sh`
  on each host.
- **Back up:** `/var/lib/labxdr` (state, secrets, ledger, activity log) and `/etc/labxdr`.

## What to set for your lab

Nothing points at an address until you set it. Everything specific to your lab is in one of these places:

| What | Where |
|---|---|
| Hosts to audit over SSH | `~/.config/lab/hosts.txt` (`lab-audit-run.sh install` seeds it from `svc/xdr/audit/hosts.example`) |
| Your gateway IP (firewall fixes restrict inference ports to it) | `LAB_GATEWAY_IP` in `/etc/labxdr/labxdr.env` (compose stack: in `deploy/.env`) |
| Your llama-servers behind OmniRoute, largest model first | `LAB_LLAMA_SERVERS` in `deploy/.env` ([gateway](../svc/gateway/README.md)) |
| Wazuh | [WAZUH.md](WAZUH.md) |
| llama/OpenAI endpoints the audit probes | `llama_endpoints` in `/etc/labxdr/config.json` (written into each agent config by `enroll`) |
| Prometheus targets | `svc/xdr/telemetry/prometheus/scrape-lab.yml` (labxdr, llama jobs) and `targets/node.json` |
| Who may approve | `chat.*.approvers` |
| What may run on each host | `/etc/labagent/policy.json` (verbs, playbooks, protected units/containers, chmod paths) |
| What counts as normal CPU/GPU use | `runtime.allow_cpu` / `runtime.allow_gpu` ([TELEMETRY.md](TELEMETRY.md#runtime-detections)) |
| Mining-pool ports to watch | `pool_ports` in each `agent.json` |

No Discord, no LLM, no cve-intel, no Loki? Each is optional:
- chat: `console` or `webhook`, plus `lab-xdr approve`;
- triage: `enabled: false`;
- cve: `enabled: false`;
- loki: no `url`, and the log stays in `activity.jsonl` and `lab-xdr log`.

## Troubleshooting

| Symptom | Look at |
|---|---|
| `lab-xdr agents` shows a host as never polled | on the host: `journalctl -u labagent -n 50`. `controller answered HTTP 401: timestamp outside the allowed clock skew` means NTP; `unknown host` means it was enrolled under another name; `cannot reach controller` means the `listen` address or a firewall |
| Approvals never arrive | `lab-xdr check` (chat backend), `journalctl -u labxdr`. The bot must be in the channel with Add Reactions + Read Message History |
| A reaction does nothing | only ids in `approvers` count, and ✅ plus ❌ from the same person counts as rejected |
| A job is "refused" | the host's own policy said no: the reason is in `lab-xdr show ID` (e.g. tier above `max_tier`, path outside `chmod_paths`, a protected unit) |
| Grafana panels are empty | Prometheus: Status, then Targets, the `labxdr` job (`401` = wrong `secrets/labxdr_metrics`); datasource uids must be `lab-prometheus` / `lab-loki` |
| The log panel is empty | `labxdr_loki_errors_total` / `labxdr_loki_queue` in Prometheus; `loki.url` in the config |
| Too many `cpu.sustained` detections | add the service to `runtime.allow_cpu`, or raise `sustain_minutes` / `cpu_hot_cores` |
| A fix was executed but its finding is still there | the digest says "the fix did not hold". `lab-xdr show ID` has the agent's output. Rollback with `lab-xdr rollback ID` |

More: [svc/xdr/README.md](../svc/xdr/README.md) (safety model, verbs and playbooks),
[TELEMETRY.md](TELEMETRY.md) (metrics, detections, playbooks), [ARCHITECTURE.md](ARCHITECTURE.md) (how the services
talk).

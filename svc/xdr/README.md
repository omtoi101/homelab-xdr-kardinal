# lab-xdr

The lab's XDR: one small agent on every host and one controller on your server. They audit the lab every 1-3 hours,
relay stats and compute usage to Prometheus/Grafana, match installed software against cve-intel, and turn findings
into fixes. **Every fix is asked for first**, in the lab console (urgent ones also in Discord or Slack), with the finding, the
exact change, the rollback and an advisory AI note. It runs once, on that host, only after a person approves it.

stdlib-only Python 3.8+ (no pip install, Windows too), JSON contracts (`lab.audit/1`, `lab.event/1`, `lab.action/1`),
and the existing bridge rule table. Nothing here is a remote shell.

```mermaid
flowchart LR
  subgraph host["every host"]
    AG["labagent<br/>audit (svc/xdr/audit) every 1-3 h<br/>stats: cpu, mem, disk, temps, GPU<br/>fixed playbooks + local policy"]
  end
  subgraph deb["your server"]
    XDR["labxdr controller<br/>diff, CVE, proposals, policy<br/>ledger, /metrics"]
    BR(("bridge<br/>events / actions / cve / watchlist"))
    LLM["OmniRoute t2-brain / t3-haiku<br/>advisory triage"]
    PR["Prometheus + Grafana<br/>+ Alertmanager"]
  end
  CV["svc/cve-intel"]
  CH(("Discord / Slack<br/>you"))
  SP[["spool lab.event/1"]]
  AG -- "signed poll / report / result (outbound only)" --> XDR
  XDR -- "approved job (signed)" --> AG
  XDR <--> BR
  BR -- "watchlist.yaml" --> CV
  CV -- "/api/vulnerabilities" --> BR
  XDR -- "rank + explain (never decides)" --> LLM
  XDR -- "request: finding, change, rollback, AI note" --> CH
  CH -- "✅ / ❌ by an allowlisted user id" --> XDR
  PR -- "scrape /metrics" --> XDR
  XDR --> SP
```

## What one cycle does

1. **Collect.** Each agent runs `lab-audit.sh` (or `lab-audit.ps1` on Windows) as root/SYSTEM on its own schedule
   (`audit_minutes`, default 180, set centrally). It uploads the redacted `lab.audit/1` report for every audited home
   (`audit_homes`). Hosts without an agent can drop reports into the inbox
   (`lab-audit-run.sh` output works as is).
2. **Diff.** `labbridge events` turns each changed report into `finding.opened/resolved/changed` events in the spool.
3. **CVE.** `labbridge watchlist` writes the software you actually run for cve-intel, and `labbridge cve` maps
   cve-intel's matches back to hosts as findings (hourly).
4. **Propose.** `labbridge actions` maps HIGH/MED findings to `lab.action/1` proposals. These are the same rules the
   rest of the lab uses, and `~` paths become one action per audited home.
5. **Decide what to ask.** A proposal is sent as an approval request only if the host's agent reported it can do that
   verb or playbook, and its policy allows it. Everything else goes into the digest as **"Needs you"**, with the
   suggested fix.
6. **Triage (optional).** The local model (OmniRoute's `t2-brain`, then Claude's `t3-haiku`; or any OpenAI-compatible endpoint) adds priority, risk, a recommendation
   and a note of at most 60 words. That text is advisory and shown as such. The model cannot change the action.
7. **Ask.** The bot posts the request: finding, change, why, rollback, AI note, approval code and expiry. It reacts ✅
   and ❌ itself, then polls the reactions over REST, so no public endpoint and no websocket are needed.
8. **Execute once.** On approval, a job bound to the exact action (`sha256` over host, verb, tier and args) is queued.
   The agent fetches it on its next poll, re-checks it against its local policy, runs the playbook, records rollback
   state and reports back. The bot replies in the thread.
9. **Verify.** The agent re-audits straight away. If the finding is gone the action is `verified`; if not, the
   digest says the fix did not hold.
10. **Telemetry alerts.** Hot GPUs, full disks, low memory and silent agents appear in the digest (with a cooldown),
    in the spool, and as Prometheus alerts.

## Alerts and backups

- **Prometheus alerts through the bot.** `POST /api/v1/alerts` (bearer `LABXDR_ALERTS_TOKEN`) takes Alertmanager's
  webhook payload and posts one message per notification through the same chat backend as the approvals, from a
  bounded background queue (an alert storm during a chat outage drops the oldest). Each alert is also an activity entry
  (kind `alert`). It is notify-only. In `deploy/`, Alertmanager routes everything here, so no Discord webhook is needed.
- **Per-host backups.** `backup.hosts` (set from the admin panel's Backups tab) says which hosts run which
  [`lab-backup`](../backup/README.md#per-host-scheduled-backups-lab-backup-switched-on-in-the-admin-panel) modes. Each
  cycle compares it with what every agent reports scheduled and proposes the difference as `backup.schedule` (above),
  asked like any change. The agent derives its restic password and backup-server login from its own secret (so does
  the controller: `lab-xdr backup-env HOST` for a restore; `lab-xdr backup-htpasswd` writes the server's user list),
  reports each run's result in its poll (activity, `backup.completed/failed` events, `lab_backup_*` metrics, the
  dashboard), and for desktop sync passes on only the set hash the source host reported. For home sync (`sync`) it
  hands each sync host the hashes every other sync host last published. What a kind includes or keeps
  (`backup.sync_paths`, `sync_exclude`, `sync_max_mb`, `full_exclude`, `retention.*`) travels in the action's
  `options`: a change in the console is a new request per host, the agent re-checks it (no credential stores, no
  `..`) and reports the options' digest, and only a difference is asked about. For the console it serves
  `GET /api/v1/backups` (read bearer: switches, last runs, home sizes the agents measure, each repository's size on the
  server) and, with its own ops bearer, a read-only browser of every repository (`/api/v1/backup/repos|snapshots|ls`:
  restic in the image with each repository's derived key; names, sizes and dates, never a file's content).
- **Listeners**: `GET /api/v1/listeners` (read bearer) gives the TCP ports each host's latest audit says it serves beyond
  itself, with the process, container and image behind each. [`svc/homepage`](../homepage/README.md) makes the start page of it.

## Resources (storage, RAM, bloat) and the hosts' Wazuh agents

- **Resources.** Every `resources.scan_minutes` (default 6 h) each agent measures where disk space went. It checks known
  places only: Docker, logs, the journal, caches, old kernels, the Hugging Face cache by model, big and duplicate files,
  and Windows Temp, Update and `.vhdx` files. It also keeps disk and per-service memory history. labxdr turns this into
  recommendations, each with the space it frees, a risk and the command to run yourself:
  - reclaimable places;
  - a disk-full forecast;
  - idle memory hogs and steadily growing services;
  - stale swap.

  Nothing is deleted for you. MED and HIGH become findings (`_resources.json`). The console's **Resources** page and
  `GET /api/v1/resources` show it all. Details: [docs/TELEMETRY.md](../../docs/TELEMETRY.md#resources-storage-ram-and-bloat).
- **Wazuh agents.** Each poll also reports the host's Wazuh agent: installed, running, connected to its manager, and
  the time since the manager's last ack (read from its state file). It also reports the Wazuh agent's identity: its id
  and name (the first two fields of `client.keys`; the key itself is never read out) and the manager in `ossec.conf`.
  labxdr ties that Wazuh agent to the lab host, so Wazuh's alerts for that name are the host's, whatever name it was
  enrolled under. No `wazuh.aliases` entry is needed. A name two hosts report maps to neither, and the activity log says
  so. The console's host page shows the pair. One stopped, cut off, or missing where `wazuh.expect_on` expects it
  becomes a finding (`_wazuh.json`) after 3 polls, and clears after 3 good ones.
- **Wazuh alerts** (`wazuh.alerts`, `deploy/docker-compose.wazuh.yml`). labxdr reads the Wazuh indexer every
  `wazuh.poll_minutes` (5) with a read-only user, over TLS verified against Wazuh's root CA. The manager API's
  self-signed certificate is pinned by its SHA-256 (`api_cert_sha256`). A checkpoint (`search_after`) means nothing
  is read twice. Each rule that fires on a host (level >= `wazuh.min_level`, 7) becomes one finding with a count
  (`_wazuh_alerts.json`): levels 7-9 LOW, 10-11 MED, 12+ HIGH. Only the rule id, level, groups, ATT&CK ids,
  description and agent are kept, never the log line, paths or addresses. A rule clears after `wazuh.quiet_hours`
  (24 h) without a hit. Agents that are not lab hosts (`wazuh.devices`) get findings under their own name.
  - Proposals use the existing verbs only. Brute force and rootcheck are a notify. A Wazuh SCA failure on an sshd
    setting corroborates the audit's own `sshd.dropin` proposal, and proposes it when Wazuh alone saw it.
  - Every 6 h, each host's Wazuh vulnerability list is compared with the XDR's own CVE matches (`lab_vuln_compare`;
    the console's ATT&CK page): two weeks of this decide which becomes the source of truth.
- **ATT&CK across sources.** Every technique the XDR detects or Wazuh reports is recorded per host for 30 days:
  `GET /api/v1/attack`, the console's **ATT&CK** page and lab-mcp's `lab_attack`. Findings carry it in `technique`
  (and `sources` when both saw it). The same technique from the XDR and Wazuh within 10 min is one finding: the XDR's,
  naming the Wazuh rule ids. A **chain** is one HIGH finding (`_attack.json`): getting in or running code, then
  persistence, then C2, impact or evasion, on one host, each step strictly after the one before (Wazuh's alert time,
  not the poll's), within 60 min.

## Activity log, service usage and runtime detections

Every poll, the agent also reports what is *running*:
- **Services:** every process grouped into a service (systemd unit, docker container, Proxmox CT/VM,
  `user:command`), with its CPU (in cores), memory, processes and GPU memory.
- **Host counters:** forks/s, context switches, OOM kills, network and disk rates.
- **Evidence:** miner names and arguments, mining-pool connections this host opened (per network namespace, so containers count; an incoming
  connection whose random source port looks like a pool port does not),
  binaries in temp dirs, fileless or replaced on disk.

From this the controller builds:
- the `lab_service_*` / `lab_host_*` timelines in Grafana (**Lab activity** dashboard);
- **runtime detections**, each tagged with its MITRE ATT&CK technique, with persistence (a miner on first sight,
  sustained CPU after 15 min, clears after 3 clean polls): miners, fork bombs, temp-dir and fileless binaries,
  reverse shells, download-and-run one-liners, processes disguised as kernel threads, persistence (ld.so.preload,
  startup files, new SSH keys, cron jobs, systemd units), history sent to /dev/null, connections to known C2
  addresses, and discovery bursts (4+ different recon commands under one parent, T1082), a service
  opening SSH to another LAN host (T1021.004), an auth or system log wiped in place without a rotation (T1070.002),
  auditd stopping (T1562.001), a container appearing with `--privileged` or docker.sock (T1611), and 20+ failed SSH
  logins from one address between looks (T1110, `bruteforce_min`; no address in the finding). Threat intel (`labxdr/intel.py`) matches blocklists inside the lab and looks up the *hash* of a flagged
  binary (Team Cymru, CIRCL; VirusTotal and MalwareBazaar with a free key). Known malware is raised, a known-good
  file is lowered. These become findings: a reverse shell or miner in a container gets a tier-2 `container.stop`
  request like any other fix. The full table is in [docs/TELEMETRY.md](../../docs/TELEMETRY.md#runtime-detections);
- the **activity log**: agents online/offline/rebooted, audits, findings, detections, containers started/stopped,
  units failed, OOM kills, approvals and results. It is one readable line each, in `activity.jsonl`, `lab-xdr log`,
  `/api/v1/activity` and Loki.

Kinds, thresholds, tuning and debugging playbooks: [docs/TELEMETRY.md](../../docs/TELEMETRY.md). Step-by-step
install of everything: [docs/QUICKSTART.md](../../docs/QUICKSTART.md).

## Safety model

| Layer | Guarantee |
|---|---|
| Verbs | Only `lab.action/1` verbs, tiers 0-2. There is no tier 3: no arbitrary commands, deletes or credential changes. `config.change` executes only through a named playbook (`sshd.dropin`, `win.firewall.restrict`); free-text changes are always manual. |
| Approval | Every tier >= `approval.require_from_tier` (default 1, so every change) needs a ✅ from a user id in `approvers`. The bot's own reactions don't count. ✅ plus ❌ from the same person counts as rejected. Requests expire after 24 h. Rejected actions are not asked again for 7 days. Rollbacks need approval too. |
| Binding | The approval is bound to a digest of the exact action. If the host, verb, tier or any arg changes, the agent refuses the job. Jobs expire after 6 h, and each job id runs once (duplicate delivery replays the stored result). |
| Agent policy | `/etc/labagent/policy.json` on the host overrides the controller: allowed verbs and playbooks, `max_tier`, protected units and containers. chmod only *removes* bits, only on allowlisted globs, never through symlinks (it uses O_NOFOLLOW and checks the fd's inode). `~` resolves from the agent's own `audit_homes`, never from a controller-supplied path. sshd changes come from a small allowlist and are validated with `sshd -t`. The agent checks the *effective* config with `sshd -T`, because sshd keeps the first value it reads, and it refuses `PasswordAuthentication no` if no user has an authorized key. apt installs only the packages the simulation marks as security, and never reboots. |
| Wire | Agents poll outbound: no port opens on any host. Each request is HMAC-SHA256 signed with a per-host secret that never crosses the wire, with a 300 s clock-skew window and a nonce replay cache. Responses are signed back and bound to the request nonce, so a tampered or replayed job list is refused. A report is stored under the authenticated host name, whatever the document claims. TLS is optional (`tls.cert/key`, and the agent's `tls_ca`). |
| Humans only | The read API token (for Hermes, Grafana, the console's review) can only read. Decisions come from the lab console (the admin password again per decision; only while this server's config sets `approval.console`), chat reactions (`chat.reaction_approvals`: `all`, `urgent` = HIGH only, `none`), or `lab-xdr approve ID --code CODE` on the controller. |
| AI | The model sees finding text as quoted, untrusted `<data>`. Its answer is parsed into four bounded fields. Mentions are neutralised (`allowed_mentions: []`, `@everyone` broken, `<@id>` removed). A prompt-injection test makes sure a hostile finding cannot change the action or ping anyone. |
| Audit trail | `ledger.jsonl` is hash-chained (`lab-xdr ledger-verify`). Spool events carry counts, status and ids, never paths or output. |

What it does **not** do: patch Windows (Windows Update does that; the agent only restricts firewall rules there),
edit llama-server launch flags or compose files (manual: listed under "Needs you"), reboot anything, or run any
command you could type.

## Verbs and playbooks

| Finding (bridge rule) | Verb / playbook | Tier | Linux | Windows | Rollback |
|---|---|---|---|---|---|
| `/etc/shadow` 644, `.env` or `~/.hermes/.env` readable, `~/.ssh` loose, private key readable | `file.chmod` (tighten only) | 1 | yes | - | restores the previous mode (refused if the file changed since) |
| sshd PasswordAuthentication / PermitRootLogin yes / PermitEmptyPasswords | `config.change` `sshd.dropin` (`/etc/ssh/sshd_config.d/01-lab-hardening.conf`) | 2 | yes | - | restores or removes the drop-in, reloads |
| N pending security updates; high-tier CVE on a host | `host.update.security` (apt, security packages only) | 2 | yes | refused | snapshot first (vzdump), no automatic undo |
| llama port allowed from ANY remote address (desktop) | `config.change` `win.firewall.restrict` (RemoteAddress = 192.168.1.10) | 2 | - | yes | restores each rule's previous RemoteAddress |
| container restart / pause / stop (when a rule proposes it) | `container.*` | 1-2 | yes | - | unpause / start |
| services you name in a rule | `service.stop` (protected: ssh, labagent, networking, pve-*) | 2 | yes | - | start |
| a backup mode switched on / off for the host in the admin panel (`backup.hosts`), or what it includes / keeps changed | `config.change` `backup.schedule`: a systemd timer running `svc/backup/lab-backup MODE` (claude, full, desktop, sync) as an audited home's owner, hourly / daily / weekly, with its approved `options` file | 1 | yes (needs restic) | - | restores the previous unit files, options and timers |
| everything else (firewall off, Elasticsearch on all interfaces, llama without key, disk full ...) | `notify` | 0 | digest "Needs you" | | |

## Install

Two ways to run the controller. Pick one, not both: the second refuses to share a data dir.

- **In the lab's compose stack.** [`deploy/`](../../deploy/README.md) runs this controller from
  [`Dockerfile`](Dockerfile), with the dashboard, Prometheus, Grafana and Loki. There every `lab-xdr` command below is
  `docker compose exec labxdr lab-xdr ...`, and `deploy/ingest.sh` replaces `lab-xdr ingest`. Agents install the same
  way (below).
- **As a systemd service** on the host, as follows.

Everything comes from a checkout of this repo. On the server:

```bash
git clone https://github.com/omtoi101/homelab-xdr-kardinal && cd homelab-xdr-kardinal
sudo bash svc/xdr/deploy/install-controller.sh
sudoedit /etc/labxdr/config.json      # listen 192.168.1.10:8787, chat.discord.channel_id + approvers
sudoedit /etc/labxdr/labxdr.env       # LABXDR_DISCORD_TOKEN (or SLACK), LABXDR_AI_OMNIROUTE_KEY, CVE_INTEL_TOKEN
sudo systemctl restart labxdr && lab-xdr check
```

Agents need HTTPS: put a proxy with a certificate in front (or set `tls.cert` and `tls.key`), and in `labxdr.env` set
`LABXDR_PUBLIC_URL=https://...` and, for a CA of your own, `LABXDR_TLS_CA=/path/to/ca.crt`.

**Discord bot.** In the Developer Portal, create an application and a Bot, then copy the token into `labxdr.env`. You
don't need the Message Content intent. Invite the bot with Send Messages, Embed Links, Add Reactions and Read Message
History, ideally to a private `#lab-approvals` channel. Then turn on Developer Mode in Discord and copy the
channel id and *your* user id into `config.json`. Only ids in `approvers` can approve.

**Slack instead.** Create an app with the bot scopes `chat:write`, `reactions:read` and `reactions:write`. Install it,
invite it to the channel, and set `chat.backend: "slack"`, the channel id, and your member id in `approvers`.

**Each host, Linux or Windows:** paste the line from the console's *Hosts -> Add client* or from
`lab-xdr install-command [--windows] HOST` ([`labxdr/client.py`](labxdr/client.py), [`deploy/bootstrap.sh`](deploy/bootstrap.sh),
[`deploy/bootstrap.ps1`](deploy/bootstrap.ps1); the part both share is [`deploy/bootstrap.py`](deploy/bootstrap.py)). It goes over HTTPS only
(through the stack's Caddy), and does not take the network's word for anything:

- the line pins the sha256 of `/install.sh` (`/install.ps1`), so `curl -k` is safe there: the script holds no secret, and it carries the
  lab's certificate authority, which checks every call after it;
- the token (one use, 1 h, one host name) is only ever used as an HMAC key; the host's secret comes back sealed with it;
- a name that another machine is polling under is refused, and a machine that works under another name refuses the line.

**HTTPS only.** With profile `https` (`LAB_SCHEME=https`; `install.sh` switches it on) agents connect to Caddy's `:18787`, checked
against its CA alone (`tls_ca_pem` in `agent.json`). An agent from before that learns the address and the CA from a poll
answer signed with its own key, tries them, moves, and never goes back to http; its backups move to `:18110` with it. The
old port (`agents_listen`, 8787 on the LAN) then only gives that answer and the client files: it reads no report and hands out
no job, backup login, installer or read API (HTTP 426). A host that cannot update itself (`auto_update: false`, Windows) shows
as *refused: not on HTTPS* until you run its update line or installer. Without HTTPS, labxdr gives no install line for any address but
`127.0.0.1`. The CA also goes into the host's system store, by the installer and, with `auto_update`, by the agent
(`trust_lab_ca: false` or `--no-system-ca`: not).

**Agents update themselves** when `auto_update` is true in `/etc/labagent/policy.json` (the installer sets it;
`--no-auto-update` / `--auto-update` change it). The poll response names the version of the client files in this image
([`deploy/client-files.txt`](deploy/client-files.txt), the one list of them); an agent on another version fetches them
(signed), checks the hash, parses every script, runs the new agent's self-test, keeps the old files in
`/opt/labagent/.prev`, switches and restarts. Three failed polls that are not network errors bring the old files back, and
that version is not tried again. A failure shows in the activity log and on Add client. Not covered: policy, systemd unit,
packages, Windows (run its update line). **The trust this adds:** labxdr's image decides what runs as root on those hosts.
The files are root-owned in the image and no route, setting or data file can change them, but a host that must not
depend on that should have `auto_update: false`.

By hand instead, from a checkout on each host:

```bash
# on the server: one secret per host; --home for each user whose home the audit should cover
lab-xdr enroll gpu1 --out /tmp/gpu1.json --home /home/admin --controller https://192.168.1.10:18787
scp /tmp/gpu1.json admin@192.168.1.20:/tmp/ && rm /tmp/gpu1.json
```

```bash
# on the host, from its own lab checkout
sudo bash svc/xdr/deploy/install-agent.sh /tmp/gpu1.json
```

**The Wazuh agent comes with it** (`deploy/wazuh-agent.sh`, step 5 of the installer; `-NoWazuh` / `--no-wazuh` skip it):

- **Already installed** (by hand, by the Wazuh dashboard, under any name): kept as it is, adopted, never reinstalled or
  renamed. The installer prints its id, name and manager. labagent reports the same on every poll, which is how labxdr
  correlates it. A stopped agent is started; one never registered is registered as the lab host name (with
  `--wazuh-password-file` when the manager's authd wants a password: it goes to `authd.pass`, never on a command line).
  One that reports to another manager is noted, not moved.
- **Not installed:** installed from Wazuh's signed repository (apt `signed-by`, dnf/zypper `gpgcheck`; Windows: the MSI,
  checked with `Get-AuthenticodeSignature`). It is pinned to the manager's version and held there, because a manager
  refuses an agent newer than itself, and enrolled under the lab host name.
- The manager address and version come with the enrollment (`wazuh_enroll`: `wazuh.agent_manager`, else the host of
  `wazuh.manager_url`; `wazuh.agent_version`, else the manager's own version, read from its API). An older enrollment
  asks the local stack (`lab-xdr wazuh-enroll`). Otherwise pass `--wazuh-manager` and `--wazuh-version`. With no version
  known, nothing is installed. The rootless installer leaves Wazuh alone (it needs root).

Repeat `--home` for a host with several users. Proxmox runs the agent on the host as root. To forbid something on one host, edit that host's
`/etc/labagent/policy.json` (for example, drop `host.update.security` on pve and patch it yourself after a vzdump).

**Windows.** The line runs in PowerShell 5.1 or 7 as administrator, from memory, so that no other program can swap the script after
the check. It fetches a Python for the agent alone (python.org's embeddable build, version and sha256 pinned in `bootstrap.ps1`; to
raise them, check the new file's sigstore signature first), and refuses a `C:\ProgramData\labagent` that no administrator made.
`tests/windows_install_test.py` does all of it on a real Windows machine in CI. By hand instead, in an elevated PowerShell, from a
checkout, with the config copied over and Python 3.8+ installed for all users:

```powershell
powershell -ExecutionPolicy Bypass -File svc\xdr\deploy\install-agent.ps1 -Config C:\Users\you\desktop.json
```

This installs a SYSTEM scheduled task (starts at boot, restarts on failure) in `C:\ProgramData\labagent`, which is
locked to SYSTEM and Administrators. It uses the agent's own Python if there is one, else the real `python.exe` on the PATH, not the
Store alias.

**Monitoring stack (new setup).** `telemetry/compose/docker-compose.yml` runs Prometheus, Alertmanager, Grafana and
Loki, pinned, LAN-bound and provisioned with both dashboards ([QUICKSTART step 6](../../docs/QUICKSTART.md#6-monitoring-prometheus-grafana-loki)).
Set `loki.url` in the controller config to get the activity log into Grafana.

**Telemetry (existing Prometheus).** Merge [`telemetry/prometheus/scrape-lab.yml`](telemetry/prometheus/scrape-lab.yml) into your Prometheus
config and load [`telemetry/prometheus/rules/lab-xdr.rules.yml`](telemetry/prometheus/rules/lab-xdr.rules.yml). Then
mount the Grafana provisioning and dashboard directories (`telemetry/grafana/`), and point Alertmanager at the same
Discord channel ([`telemetry/alertmanager/alertmanager.yml`](telemetry/alertmanager/alertmanager.yml)). The
`labxdr` job alone gives CPU, memory, disk, temperatures and GPU for every host, including Windows and Proxmox,
because the agents relay them. The `llamacpp-*` jobs add tokens/s and KV cache usage. node_exporter
(`telemetry/exporters/install-node-exporter.sh`, bound to the LAN IP), windows_exporter and cAdvisor are optional
extras.

**Hermes.** Hermes can read the XDR state for chat questions like "what is waiting for me?":
`GET https://192.168.1.10:18787/api/v1/summary` with `Authorization: Bearer $LABXDR_READ_TOKEN`. Hermes
cannot approve anything: that token is read-only, and decisions need the ops token plus the console's password step-up.

## Operate

```bash
lab-xdr agents                         # who polls, when they last audited, what each can do
lab-xdr actions --state awaiting       # also: manual, approved, executed, failed, rejected, obsolete
lab-xdr show ID                        # one record with its history, triage note and result
lab-xdr approve ID --code CODE         # approve on the controller (the code is in the request)
lab-xdr rollback ID                    # asks for approval to undo an executed action
lab-xdr audit-now HOST                 # the agent audits on its next poll
lab-xdr ingest ~/.local/share/lab/runs/20261127-2149   # reports of hosts without an agent
lab-xdr ledger-verify
lab-xdr log -f                         # the activity log (also --host, --kind, --severity, --json)
journalctl -u labxdr -f                # controller; on hosts: journalctl -u labagent -f
```

`labagent selftest | stats | once | rollback ID` run on a host. `labagent --dry-run` makes the playbooks only report.

**The CLI and the running service share one data dir.** While `lab-xdr serve` runs, it holds `serve.lock`:

- `lab-xdr cycle` and `lab-xdr ingest` hand their work to the service as a queued command, rather than writing
  `state.json` from a second process. They print `{"queued": "cycle"}`, and the service runs the cycle within about
  40 s.
- Every command that appends to the decision ledger (`enroll`, `revoke`, `approve`...) extends the same hash chain
  under a file lock, so `ledger-verify` stays intact.

With the service stopped, `cycle` and `ingest` take `serve.lock` themselves for the run, so two of them (or one and a
starting service) never write `state.json` at once. A service that starts after another instance released the lock
reloads the state first, so it never overwrites the predecessor's last flush. `lab-xdr serve` stops cleanly on
SIGTERM (`systemctl stop`, `docker stop`): it flushes its state and releases the lock.

`lab-xdr ingest DIR` takes the `*lab-audit-*.json` files in a directory (the wrappers' pattern) and any file you name
directly; each lands in the inbox under a unique name. An inbox file that cannot be used (unreadable, not JSON, the
wrong schema, an invalid host or report key) is moved to `inbox/rejected/` and the activity log says why. It never
stops the cycle for the other reports.

**Tamper evidence.** Every appender (the service or a CLI command) rewrites `ledger.head` under the ledger's lock: the
offset and hash of the last record written. The service also keeps that mark in memory. If the file then shrinks or
its tail changes (truncated or rewritten), `ledger-verify` reports it even before anything else is appended, the next
record chains to the remembered hash so the break stays visible, and the activity log raises a HIGH entry. When you
restore `ledger.jsonl` from a backup, restore `ledger.head` with it (both are in the data dir), or `ledger-verify`
reports the restored file as truncated.

**The admin panel** (`svc/admin`, in the compose stack) uses two narrow doors, both off unless configured:

- `$LABXDR_CONFIG_OVERRIDE`: a JSON file merged over the config, for the keys in `OVERRIDABLE` only
  (`labxdr/config.py`: schedule, approval request lifetimes, disabled verbs, chat backend and channel, triage, the
  CVE pass, telemetry thresholds, activity log size), each checked against `BOUNDS`. Never the approval gate, who
  approves, binds, paths, endpoints or secret names. A broken file is ignored. At start, the activity log says which
  keys were applied and which were refused.
- `POST /api/v1/ops` with `Authorization: Bearer $LABXDR_OPS_TOKEN`: `{"op": "cycle"}` or
  `{"op": "audit", "host": "gpu1"}`, queued exactly like the CLI's. Nothing else: approve, reject and rollback still
  need the approval code, in chat or on the controller.

**The spool is output only.** A spool write that fails (a full disk, a day file another writer created) is counted
(`spool_errors`) and logged once a day per error; it never fails a cycle, an approval or a job result. labxdr must be
the only writer of its spool directory.

## Configuration

[`deploy/config.example.json`](deploy/config.example.json) lists every key. Defaults are in `labxdr/config.py`. The
ones you will touch:

| Key | Default | Meaning |
|---|---|---|
| `audit_minutes` | 180 | how often agents audit (60 = hourly) |
| `cycle_minutes` | 60 | analysis cycle; a new report also triggers one after `debounce_seconds` |
| `approval.require_from_tier` | 1 | 1 = ask for every change. 2 = auto-approve tier 1 (chmod); the agent still refuses unless its own `require_approval_from_tier` is raised too |
| `approval.max_requests_per_cycle` | 8 | requests are ranked by severity and capped, so the first run does not flood the channel |
| `disabled_verbs` | `[]` | e.g. `["service.stop", "host.update.security"]` |
| `chat.backend` | console | `discord`, `slack`, `webhook` (notify only), `console` |
| `triage.enabled` | false | the AI assistant: an advisory note on each fix it asks you about, and the cycle digest |
| `LAB_AI_ENDPOINTS` (environment) | unset | the endpoints and their order, `NAME=URL[\|MODEL],...,claude` (any OpenAI-compatible server); keys in `LAB_AI_KEYS` (`NAME=KEY,...`). When set it replaces `triage.providers` |
| `triage.use` | the endpoints' order | the console's order: names, `-NAME` switches one off; an endpoint it does not mention yet keeps its place after the others |
| `triage.providers.NAME` | see `labxdr/config.py` | without `LAB_AI_ENDPOINTS`: `api` (openai / anthropic), `base`, `model`, `key_env`, `external`. Never set from the console |
| `triage.claude_model` | claude-haiku-5-5 | or claude-sonnet-5-5 (the lab's ceiling: no Opus) |
| `cve.enabled` | true | `labbridge cve` against cve-intel every `cve.every_minutes`: watched CVEs whose affected version range holds the host's version |

**The AI assistant** (`labxdr/triage.py`) explains; it never decides. Each cycle starts with a 5 s look at every
provider in `triage.use` (its model list: nothing generated, nothing billed), and one that fails it is skipped until
the next cycle, so a sleeping desktop costs nothing. A note is then asked of each provider in turn until one answers.
The console's *Settings > labxdr > AI assistant* shows each provider's state (works, needs a key, unreachable, key
refused) and who wrote the last note, and reorders them. The Claude API (`api: anthropic`, `external: true`) gets the
finding with home paths and IP addresses masked, uses its own API key (`ANTHROPIC_API_KEY`, never a subscription
login), and is asked only when it is in the list. A note says which provider wrote it.

**CVE matching** is by name and version. cve-intel decides which of its CVEs touch watched software; `labbridge cve`
then keeps a CVE for a host only when the host's version lies in one of the CVE's affected ranges (NVD's per-branch
ranges, or kernel.org's per-branch fix versions). A CVE without range data is kept one level lower and says
"version not checked". All CVEs on one piece of software become one decision: "upgrade it".

Secrets only come from the environment (`/etc/labxdr/labxdr.env`, mode 600) and from each host's `agent.json` (mode
600; on Windows the folder is ACL-locked).

## Tests

`bash svc/xdr/tests/run_tests.sh` runs:

- **Unit:** signing agreement between agent and controller, replay, skew, every refusal path, chmod symlink and
  loosen attempts, inode reuse on rollback, sshd first-value-wins, lockout guard, apt security-only, Windows argument
  injection, stats sanitising, triage bounds.
- **Full loop over real HTTP:** an agent with real files, mock Discord, Slack and LLM. It covers approver vs
  non-approver vs reject, a 429 on the way, execution, re-audit verification, job replay, CLI code check, rollback
  with approval, obsolete and expired requests, prompt injection, inbox hosts, auto-tier-1, the Slack backend, and
  the threaded service.
- **Stress:** 40 agents in parallel (`LAB_STRESS=3` gives 120) fixing and verifying while cycles and approvals run,
  a 200x replay storm, 3000 fuzzed requests (no 5xx allowed), a 20 000-finding report, a 9 MB body refused, plus
  ledger, spool and contract invariants.
- **Static checks:** shellcheck, dashboard metrics checked against the exported names, and checks on the PowerShell
  installer.
- **Shared data dir:** the service and the CLI as two writers keep one ledger chain (reproduces the 2026-11-28 break),
  6 processes x 40 concurrent appends, tail-hash vs full scan with multi-chunk and torn records, `serve.lock`
  (a second controller is refused), CLI `cycle`/`ingest` handed to the running service, container `listen` 0.0.0.0
  rules for `check` and `enroll`.
- **Installers (opt-in, root):** `LABXDR_INSTALL_TEST=1` runs the real installers with systemctl mocked.

CI runs the suite on Linux (also under Python 3.8) and runs the agent's `selftest`/`stats` on a real Windows runner.

## Limits

- Untested on your LAN. Discord and Slack are exercised against mocks that follow their documented REST shapes, not
  the live services.
- The controller is the trust anchor. Whoever controls the server and a chat approver can run the fixed playbooks; they
  still cannot run anything else on a host.
- Without an agent (or with `"backend": "webhook"`), everything is notify-only plus `lab-xdr approve`.

# Homelab XDR Kardinal

**Beta.** Manage and secure a homelab that runs [Wazuh](https://wazuh.com): one console that shows what every host is
doing, what is wrong with it and which CVEs affect it, explains it with an AI you choose, and fixes it **after you approve
the exact change**.

- **See.** Every host's temperatures, load, services, disks and findings, Wazuh's alerts and agent health, a readable
  activity log, and graphs in Grafana.
- **Understand.** Findings carry their MITRE ATT&CK technique, new CVEs are matched against the software your hosts really
  run, and the AI writes a short overview with a proposed fix.
- **Fix.** A small agent on each host runs fixed playbooks only, never free-form commands, and only for an action a person
  approved. Most changes can be rolled back.
- **Keep.** Scheduled backups of each host into restic.
- **For everyone.** The console works with a keyboard, a screen reader and a phone, in dark and light; every page is tested
  against WCAG 2.2 AA.

Wazuh, the AI and chat are each optional.

![The console: hosts, what waits for you, alerts and services](docs/img/status.png)

## Quick install

All you need is a Linux server with [Docker](https://docs.docker.com/engine/install/) (and its compose plugin), and a user who
may use it. No `sudo`, nothing to build:

```bash
curl -fsSL https://github.com/omtoi101/homelab-xdr-kardinal/releases/download/v0.1.0-beta.2/get.sh | bash
```

This downloads the [release](https://github.com/omtoi101/homelab-xdr-kardinal/releases), checks its SHA-256, unpacks it into
`./homelab-xdr-kardinal` and runs its `install.sh`, which pulls the ready-made images from `ghcr.io`.

**Or let your AI agent do it:** paste [this prompt](docs/AGENT-INSTALL.md) into Claude Code, Codex or a similar agent on the
server.

To build from source instead, clone the repository and run
`./install.sh --build`.

It asks which address to listen on, which parts you want and, optionally, for your AI model. Then it makes every password,
downloads and starts the stack, and waits until everything is healthy. At the end it prints the addresses.
`./install.sh --passwords` shows the logins:

| | Address | User | Password |
|---|---|---|---|
| **Console** | `http://SERVER:8090` | `admin` | generated |
| **Grafana** | `http://SERVER:3000` | `admin` | generated |
| **OmniRoute** (only with AI) | `http://SERVER:20128` | none | generated |

There are no default passwords. Everything generated stays on your server, in `deploy/.env` and `deploy/secrets/`.

Then:

1. **Add your hosts.** *Hosts > Add client* in the console gives one line to paste on each Linux machine, the server
   included. [Windows](docs/INSTALL.md#windows) has its own installer.
2. **Connect Wazuh**: [docs/WAZUH.md](docs/WAZUH.md).

[docs/INSTALL.md](docs/INSTALL.md) has the rest: requirements, every credential, AI set-up, updating, removing it and what to
do when something fails.

> **Keep it on your LAN or VPN.** It is not built to face the internet. It is also a beta: keep a backup of anything you let
> it change, and read each proposed fix before you approve it. See [SECURITY.md](SECURITY.md).

## How it fits together

```mermaid
flowchart LR
  subgraph H["every host"]
    A["labagent"]
    W["wazuh-agent"]
  end
  W --> WM["Wazuh"]
  A -- "signed poll, outbound only" --> X["labxdr<br/>findings, approvals, ledger"]
  WM -- "alerts, read-only" --> X
  C["cve-intel"] -- "CVEs for what you run" --> X
  X --> CA["cardinal<br/>AI overview + proposed fixes"] --> X
  CA --> L["OmniRoute<br/>your model server, or Claude by API key"]
  X <--> K["console<br/>you approve"]
  X --> G["Prometheus, Loki, Grafana"]
```

| Part | What it is | In `--with` |
|---|---|---|
| [`svc/xdr/`](svc/xdr/README.md) | the controller (`labxdr`), the agent (`labagent`) and the read-only host audit | always |
| [`svc/admin/`](svc/admin/README.md) | the console: status, approvals, settings, services, audit log | always |
| [`svc/dashboard/`](svc/dashboard/README.md) | the console's internal read-only data source | always |
| [`svc/cve-intel/`](svc/cve-intel/README.md) | CVE feeds, scoring and your watchlist | `cve` |
| [`svc/backup/`](svc/backup/README.md) | scheduled backups per host, desktop sync | `backup` |
| [`svc/homepage/`](svc/homepage/README.md) | a start page with every service in your lab, found by itself | `home` |
| [`svc/cardinal/`](svc/cardinal/README.md) | the AI fixer: groups problems, writes the overview, proposes fixes | `ai` |
| [`svc/gateway/`](svc/gateway/README.md) | sets up OmniRoute, the one endpoint for models | `ai` |
| [`deploy/`](deploy/README.md) | the compose stack and all its settings (Alertmanager is `alerts`) | |

These extras ship too but the installer leaves them off. Turn them on by hand
([profiles](deploy/README.md#2-optional-services-profiles)): [`svc/mcp/`](svc/mcp/README.md) (the lab's read-only data for AI
clients), [`svc/tldr/`](svc/tldr/README.md) (log digests), [`svc/t3code/`](svc/t3code/README.md) (coding-agent workspaces),
[`svc/forgejo/`](svc/forgejo/README.md) (a git server) and [`svc/hermes-omni/`](svc/hermes-omni/README.md) (an agent that
manages OmniRoute).

## Documentation

| Read | For |
|---|---|
| [docs/INSTALL.md](docs/INSTALL.md) | installing, credentials, updating, removing, first problems |
| [docs/AGENT-INSTALL.md](docs/AGENT-INSTALL.md) | the prompt that lets an AI agent install it |
| [docs/WAZUH.md](docs/WAZUH.md) | connecting Wazuh, what is read, what never is |
| [deploy/README.md](deploy/README.md) | every setting, HTTPS, chat approvals, backups, the security model, troubleshooting |
| [docs/QUICKSTART.md](docs/QUICKSTART.md) | the long way: the Discord or Slack bot, and running without containers |
| [docs/TELEMETRY.md](docs/TELEMETRY.md) | metrics, dashboards, runtime detections and how to tune them |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | which part talks to which |
| [docs/ROADMAP.md](docs/ROADMAP.md) | what is done, what is not |

Host names and addresses in the docs (`homeserver`, `gpu1`, `192.168.1.10`, `home.lan`) are examples. Inside the code and the
compose stack the product is called `lab`.

## Develop

```bash
bash tests/run_tests.sh            # core: contracts, bridge, cross-service rules (seconds)
bash tests/run_tests.sh xdr        # one service; `all` runs everything
bash deploy/smoke.sh               # the real stack as an isolated copy (needs Docker)
bash scripts/release-check.sh      # nothing personal or secret in the tree
```

[CLAUDE.md](CLAUDE.md) holds the rules the code keeps to, for people and coding agents alike.

## Licence

[GNU Affero General Public License, version 3](LICENSE) (`AGPL-3.0-only`). You may use, change and share it, also commercially.
If you pass on a copy, or let others use your changed version over a network, you must offer them its source under the same
licence. The third-party images the stack downloads keep their own licences.

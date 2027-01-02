# Homelab XDR Kardinal

[![ci](https://github.com/omtoi101/homelab-xdr-kardinal/actions/workflows/ci.yml/badge.svg)](https://github.com/omtoi101/homelab-xdr-kardinal/actions/workflows/ci.yml)
[![release](https://img.shields.io/github/v/release/omtoi101/homelab-xdr-kardinal?include_prereleases&label=release)](https://github.com/omtoi101/homelab-xdr-kardinal/releases)
[![licence: AGPL-3.0](https://img.shields.io/badge/licence-AGPL--3.0-blue)](LICENSE)
![images: x86-64 and ARM64](https://img.shields.io/badge/images-x86--64%20%7C%20ARM64-blue)

**One console for your homelab's security: it finds the problem, an AI explains it, you approve the exact fix, a small agent
carries it out.** Self-hosted, built around [Wazuh](https://wazuh.com), and nothing changes on a host until you say so.

![Approving a fix: the finding, the exact change, the AI's note, your password, and the result](docs/img/approve.gif)

## What you get

| | |
|---|---|
| **See every host** | temperatures, load, disks, services, findings and Wazuh's alerts on one page; history in Grafana |
| **Know which CVEs matter** | new CVEs are matched against the software your hosts really run, and ranked by known exploitation |
| **Understand it** | an AI of your choice, on your own hardware if you like, groups the problems and says what to do. Findings carry their MITRE ATT&CK technique |
| **Fix it safely** | fixed playbooks only, each approved by a person. Most can be rolled back, and every decision is in a tamper-evident log |
| **Keep it** | nightly encrypted backups of each host (restic), switched on with a click |
| **Use it anywhere** | keyboard, screen reader, [phone](docs/img/phone-needs-you.png), dark or [light](docs/img/status-light.png): every page is tested against WCAG 2.2 AA |

Wazuh, the AI and chat (Discord or Slack) are each optional.

| | |
|---|---|
| [![Status: every host at a glance](docs/img/status.png)](docs/img/status.png) **Status.** Every host at a glance, and what waits for you | [![Fixes: the AI's explanation and steps](docs/img/fixes.png)](docs/img/fixes.png) **Fixes (AI).** Why it matters here, the steps, and the fix to approve |
| [![CVEs ranked for your lab](docs/img/cves.png)](docs/img/cves.png) **CVEs.** Only those that affect your software, the exploited ones first | [![Lab changes: your own changes](docs/img/lab-changes.png)](docs/img/lab-changes.png) **Lab changes.** What you switched yourself, apart from the security fixes |

## Try it first

The real console on a made-up lab. It needs Python 3.8 or later and nothing else, stores nothing and touches no host:

```bash
git clone --depth 1 https://github.com/omtoi101/homelab-xdr-kardinal
python3 homelab-xdr-kardinal/svc/admin/demo.py
```

## Quick install

All you need is a Linux server with [Docker](https://docs.docker.com/engine/install/) (and its compose plugin), and a user who
may use it. No `sudo`, nothing to build:

```bash
curl -fsSL https://github.com/omtoi101/homelab-xdr-kardinal/releases/download/v0.1.0-beta.3/get.sh | bash
```

This downloads the [release](https://github.com/omtoi101/homelab-xdr-kardinal/releases), checks its SHA-256, unpacks it into
`./homelab-xdr-kardinal` and runs its `install.sh`. That asks which address to listen on, which parts you want and, optionally,
for your AI model. Then it makes every password, pulls the ready-made images from `ghcr.io` and waits until everything is healthy.

**Or let your AI agent do it:** paste [this prompt](docs/AGENT-INSTALL.md) into Claude Code, Codex or a similar agent on the
server.

At the end it prints the addresses, and `./install.sh --passwords` shows the logins:

| | Address | User | Password |
|---|---|---|---|
| **Console** | `https://SERVER:8090` | `admin` | generated |
| **Grafana** | `https://SERVER:3000` | `admin` | generated |

There are no default passwords. Everything generated stays on your server, in `deploy/.env` and `deploy/secrets/`. Your browser
warns until it [trusts the lab's own certificate](docs/INSTALL.md#trust-the-certificate); one line does that.

Then:

1. **Add your hosts.** *Hosts > Add client* in the console gives one line to paste on each Linux machine, the server
   included. [Windows](docs/INSTALL.md#windows) has its own installer.
2. **Connect Wazuh**: [docs/WAZUH.md](docs/WAZUH.md).

[docs/INSTALL.md](docs/INSTALL.md) has the rest: requirements, building from source, every credential, AI set-up, updating,
removing it and what to do when something fails.

## Why let it near your hosts

- **It proposes, you decide.** Every change asks. Only small, reversible ones can be made automatic, and only by editing the
  configuration on both the server and that host. The AI has no way to approve or run anything.
- **Fixed playbooks, never free commands.** You approve one exact change; the agent checks that it got that one and no other.
- **Agents only call out.** They open no port, speak HTTPS only, check the lab's own certificate and sign every request.
- **Secrets stay home.** Reports are redacted on the host. With your own model, nothing leaves your network.

What that leaves you trusting is in [SECURITY.md](SECURITY.md).

> **Beta.** Keep it on your LAN or VPN: it is not built to face the internet. Keep a backup of anything you let it change, and read
> each proposed fix before you approve it.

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
| [CHANGELOG.md](CHANGELOG.md) | what changed in each release |

Host names and addresses in the docs (`homeserver`, `gpu1`, `192.168.1.10`, `home.lan`) are examples. Inside the code and the
compose stack the product is called `lab`.

## Help, ideas, code

Something broken or missing? [Open an issue](https://github.com/omtoi101/homelab-xdr-kardinal/issues/new/choose). Code is welcome
too: [CONTRIBUTING.md](CONTRIBUTING.md) has the few rules and the tests. If it is useful to you, a star helps others find it.

## Licence

[GNU Affero General Public License, version 3](LICENSE) (`AGPL-3.0-only`). You may use, change and share it, also commercially.
If you pass on a copy, or let others use your changed version over a network, you must offer them its source under the same
licence. The third-party images the stack downloads keep their own licences.

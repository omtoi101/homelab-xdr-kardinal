# Roadmap

The product is in **beta**: settings and data formats can still change between versions.

A part counts as done when its tests pass and it has run on real hosts.

| Area | State |
|---|---|
| Host audit, telemetry, runtime and ATT&CK-tagged detection | done: Linux, Proxmox, Windows |
| Approved fixes: fixed playbooks, roll-back, hash-chained ledger | done |
| Lab console: status, approvals, settings, services, assistant | done |
| Wazuh: agent health, alerts, proposals, CVE comparison | done; see [WAZUH.md](WAZUH.md) |
| CVE detection for the software your hosts run | done (`svc/cve-intel`, version-checked matches) |
| AI overview and proposed fixes | done (`svc/cardinal`); local models first |
| Scheduled backups, home sync, desktop sync with a source you choose | done |
| Start page: every service in the lab, found from the audits or a scan | new (`svc/homepage`), opt-in |
| Shared memory for AI clients | not started |

## Open

- **One CVE source.** Wazuh's vulnerability states and cve-intel's matches are compared, not merged. Pick one per
  installation once the comparison has run for a while.
- **Credential-access detection** needs auditd or fanotify and is not built.
- **Cleanup playbooks** (journal, apt cache, dangling images): the Resources page recommends them; running them is manual.
- **Restore on bare metal** has been tested in sandboxes only.

## Principles

- Premade tools first: Wazuh detects, Prometheus and Grafana graph, restic stores. This repo is the glue and the policy.
- Reading is automatic; every change is a proposal a person approves.
- Parts exchange small JSON documents and never import each other, so each can be replaced.

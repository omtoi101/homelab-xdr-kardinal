# Changelog

Betas: settings and data formats can still change. To update, see [INSTALL](docs/INSTALL.md#update).

## v0.1.0-beta.4

- **Add a Windows PC with one line**, like a Linux host: *Hosts > Add client*, choose *Windows*, paste it into PowerShell as
  administrator. Python no longer has to be installed first. The same page has the line that updates a Windows client, and shows
  whether it is up to date.
- Fixed: running the Windows installer again left the old agent running until the next restart.

Tested on Windows Server 2025, in Windows PowerShell 5.1 and PowerShell 7. Nobody has reported from Windows 10 or 11, or Windows on
ARM, yet. To update from beta.3, `docker compose pull && docker compose up -d` in `deploy/` is enough.

## v0.1.0-beta.3

**Before you update from beta.2:** the images moved, so `docker compose pull` alone is not enough. Run this release's `get.sh` line
in the same place; it keeps your settings, passwords and data.

- **Agents connect over HTTPS only**, through Caddy, checked against the lab's own certificate. Hosts that update themselves move
  by themselves, and trust the certificate for their other programs too (`--no-system-ca` leaves the system alone).
- One line makes any other Linux device trust the certificate (*Hosts > Add client*).
- The images are public on `ghcr.io/omtoi101/kardinal`, for x86-64 and ARM64. Nobody has run the ARM64 ones on real hardware yet.
- **Try it without installing:** `python3 svc/admin/demo.py` opens the console on a made-up lab.
- **Security, `lab-ca.sh install`:** it checked only the first certificate of the file it fetched, but trusted all of them, so
  someone on your network could have slipped in one of their own. Now only the checked one is installed. Hosts with the agent were
  never affected. If you used that command by hand, run `lab-ca.sh uninstall` and then the new *Add client* line.
- Fixed: a minimal Debian or Fedora never delivered its audit (it lacks two Perl modules), and Fedora without `openssl` did not
  trust the lab's certificate.
- Fixed: a laptop with several temperature sensors of one name showed only one of them in Grafana.
- Fixed: on a decision card the reason touched the list above it; commands in the AI's steps now look like commands.

## v0.1.0-beta.2

- **Lab changes:** what you switch yourself waits on a page of its own, apart from the security fixes. Changing the desktop source
  no longer loses the approval.
- Every page of the console meets WCAG 2.2 AA, in both themes and on a phone.
- A start page with every service in the lab, found by itself (`--with home`).
- Ready-made images and a one-line install that needs only Docker.

## v0.1.0-beta.1

The first beta.

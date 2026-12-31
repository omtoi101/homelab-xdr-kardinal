# lab-audit

Read-only, redacted, token-budgeted host audit (the lab's "server info" service). One markdown report (for humans/Claude) and one JSON sidecar
(`lab.audit/1`, for the rest of the lab) per machine. Nothing is installed or changed; the only network traffic is HTTP probes to the llama
endpoints you list.

| Target | Tool | Tested by |
|---|---|---|
| Linux servers over SSH | `lab-audit-fleet.sh hosts.txt` | `tests/run_tests.sh` (mocks), root and non-root |
| One Linux box, locally | `./lab-audit.sh` | same |
| Windows 11 | `lab-audit.ps1` (elevated PowerShell) | CI `windows-audit`: parsed and **run** on a real Windows host under Windows PowerShell 5.1 and PowerShell 7, sidecar checked by `tests/e2e/check_windows_audit.py` |

## Run it on every host

**1. Linux hosts, from any Linux machine that can SSH to them** (one SSH password per host, then one sudo password on that host):
```bash
git clone https://github.com/omtoi101/homelab-xdr-kardinal && cd homelab-xdr-kardinal/svc/xdr/audit
cp hosts.example hosts.txt && $EDITOR hosts.txt        # user@host[:port]  role   (role "windows" is skipped)
./lab-audit-fleet.sh hosts.txt --brief                  # reports land in ./lab-audit-reports/<ssh-user>-lab-audit-<host>-<stamp>.{md,json}
```
Hosts without SSH can run
`./lab-audit.sh` locally instead (`--no-sudo` for no password prompt; root-only checks are then skipped and listed in the report).
To include the llama endpoints from one vantage point: `--llama gpu1=http://192.168.1.20:8080 --llama desktop=http://192.168.1.40:8080`.

**2. Windows 11 desktop**, in an **elevated** PowerShell (Start, type `powershell`, right-click, *Run as administrator*):
```powershell
cd $HOME\Downloads\lab\svc\xdr\audit          # or wherever you cloned / unzipped the repo
powershell -ExecutionPolicy Bypass -File .\lab-audit.ps1 -Llama "desktop-brain=http://127.0.0.1:8080"
#   optional: -LlamaLog C:\llama\server.log   (logs under $HOME, Documents, Desktop, C:\llama*, C:\tools, 2 levels deep, are found
#   automatically within a 15 s budget; junctions are skipped)
#   if llama-server already has --api-key:  $env:LLAMA_API_KEY = '...'   before running (the key is never written to the report)
```
Works in Windows PowerShell 5.1 (built in) and PowerShell 7 (`pwsh`). Not elevated, it still runs; Security log, Defender, BitLocker and
firewall details are then partial. Output: `.\lab-audit-out\lab-audit-<host>-<stamp>.md` and `.json`.

**3. Send the reports.** Collect every `lab-audit-*.md` (and `.json`) into one folder. They are already redacted (keys, tokens, passwords,
webhooks, URL credentials, private keys, hashes) but still describe your network: keep them out of public places.
Optional before sending: `python3 bridge/labbridge.py validate FILE.json audit` and `python3 bridge/labbridge.py packet lab-audit-reports/` (a ~1 KB/host brief).

**All of it in one go** (clone/update, install, fleet audit, a tl;dr per host, `SUMMARY.md`): `bash scripts/lab-audit-run.sh`
from the repo root. Full walk-through incl. the `.env` for the llama endpoints: [docs/RUN-AUDIT.md](../../../docs/RUN-AUDIT.md).

## What it collects
Hardware/OS/IPs · GPU (nvidia-smi incl. throttle reasons, with fallbacks) · **running environments and their load** (sampled CPU, PSI, per-container CPU/mem/net/IO grouped by compose project, VMs, venv/conda/node/java apps, screen/tmux, services) ·
docker posture and logs · llama processes, flags, endpoints, logs (tok/s, ctx, rope/yarn, OOM) · top-level home files < 600 MB · broken JSON/YAML ·
system logs (journal, dmesg, auth, SMART) · hardening (sshd, sudo, sysctl, firewall, permissions, secrets at rest) · Hermes/Kali/HexStrike/open-terminal ·
a **software inventory** and **listening-port list** in the JSON (Linux and, since v1.2, Windows), which the bridge turns into cve-intel watchlist entries and scan cross-checks.

Windows (`lab-audit.ps1` v1.2) additionally: Windows build vs Microsoft's end-of-servicing dates (Home/Pro; Enterprise/Education get ~12 months
more), Defender, firewall profiles and the inbound rules that open each llama port, RDP/SMBv1/UAC/BitLocker, local administrators (by SID, so
localised Windows works), WSL, Hyper-V, Docker Desktop, event-log digests (TDR resets, Kernel-Power 41, WHEA), and a Wazuh agent check.

## Safety
Never modifies or installs anything; never sends data anywhere except HTTP probes to the llama endpoints you list. Every block and the final report pass a redactor
(tokens, keys, passwords, webhooks, URL creds, private keys, hashes, long blobs); `.env` files show `NAME=<set:Nch>` unless the name is a known non-secret.
Users not in a sudo group are never prompted for a password.

## JSON sidecar notes
`lab.audit/1` (see `contracts/`). Finding ids are `md5(host|area|text)[:12]` on the redacted text, so a re-run gives the same id. The host is the
lower-case hostname on both platforms. The Windows sidecar is written as UTF-8 **without** a BOM (Windows PowerShell 5.1's `Set-Content -Encoding UTF8`
adds one, which JSON parsers reject; the bridge also tolerates a BOM from older reports).

## Tests
`bash tests/run_tests.sh` runs the script against mocks (nvidia-smi, ss, docker, sudo, a llama endpoint) with planted secrets; 36 checks, including
the inventory/listener shape, static guards on `lab-audit.ps1`, and the fleet runner driven through a fake ssh/scp (two users on one
host, e.g. two accounts on one server, used to overwrite each other's reports when they finished in the same minute). The `sudo` mock keeps the suite hermetic on non-root runners with passwordless
sudo: real sudo resets PATH (`secure_path`) and would run the host's real `ss` instead of the mock (that is what turned CI red on `main`).

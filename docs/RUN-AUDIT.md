# Audit every host by hand

One command audits every Linux host over SSH, can have one of your own llama-servers write a ~90-word tl;dr per host, optionally
masscans the hosts from outside, and leaves one compact `SUMMARY.md` per run. The full reports stay on disk, and the summary is what you read
or paste into a chat.

Tool: [`scripts/lab-audit-run.sh`](../scripts/lab-audit-run.sh). It wraps `svc/xdr/audit` (collect), `svc/tldr` (digest) and `bridge/labbridge.py` (validate, diff, proposals, watchlist, scan).

## 0. Where and what

Run it on any Linux box that can SSH to the others. With agents installed you do not need this: they audit every 1-3 hours.
Needs `git python3 ssh scp`, plus `masscan` only for the optional scan (`sudo apt install masscan`). The audited hosts need `bash` and `perl`.

| Host | Audited by |
|---|---|
| Linux, Proxmox | SSH |
| Windows | `lab-audit.ps1` by hand |

## 1. Put an API key on each llama-server (once)

Only if you run llama-servers; the audit reports one that answers without a key. Generate one key per host:
```bash
openssl rand -hex 24
```
Add it to each server's launch command and restart it:
```bash
llama-server ... --host 0.0.0.0 --port 8080 --api-key <KEY_FOR_THIS_HOST> --metrics
```
On Windows the same flag goes into the `.bat`. The same keys are what OmniRoute uses (`LAB_AI_KEYS`, set by `svc/gateway/lab-omniroute.py`).

## 2. Clone and install

```bash
git clone https://github.com/omtoi101/homelab-xdr-kardinal ~/lab
```
```bash
bash ~/lab/scripts/lab-audit-run.sh install
```
This creates the following, and never overwrites a file you have already edited:

| Path | What |
|---|---|
| `~/.local/bin/` | `lab-audit-run`, `lab-audit`, `lab-audit-fleet`, `lab-tldr`, `labbridge` (add it to `PATH`) |
| `~/.config/lab/hosts.txt` | the host list, seeded from `svc/xdr/audit/hosts.example`: put yours in |
| `~/.config/lab-tldr/.env` | **mode 600**, from `svc/tldr/.env.example`: the llama keys |
| `~/.config/lab/tldr-audit.json` | tl;dr profile for audits: 90 words, `llm_threshold=150`, no endpoint until you add one |
| `~/.local/share/lab/` | **mode 700**: `runs/<stamp>/` and `spool/` |

## 3. Add your llama-servers (optional)

Without one, the tl;dr is the deterministic digest. The smallest server that fits a report writes it:
```bash
lab-tldr --config ~/.config/lab/tldr-audit.json add gpu1 --url http://192.168.1.20:8080 --ctx 14000 --on
```
Put its key in `~/.config/lab-tldr/.env` as `LAB_TLDR_KEY_GPU1=...` (the name in capitals). `lab-tldr` only ever stores the
variable *name*. Then check:
```bash
lab-audit-run probe
```
`up n_ctx=16000` is good; `auth` means the key is wrong; `down` means the port is unreachable. To have every audited host check
whether the servers enforce a key, set `LAB_LLAMA="gpu1=http://192.168.1.20:8080 ..."` for the run.

## 4. Check the host list (and, optionally, SSH keys)

```bash
nano ~/.config/lab/hosts.txt
```
One line per account, `user@ip[:port] role`. Lines with role `windows` are skipped; delete the hosts you don't want.
Without SSH keys you type one SSH password and one sudo password per host. To type only the sudo ones:
```bash
for h in admin@192.168.1.10 admin@192.168.1.20 root@192.168.1.30; do ssh-copy-id "$h"; done
```

## 5. Run the audit

Inside `screen`/`tmux`, because it waits for passwords:
```bash
screen -S audit lab-audit-run run
```
For each host: copy `lab-audit.sh` over, run it read-only, fetch `<user>-lab-audit-<host>-<stamp>.{md,json}` and remove the temp copy.
Then the summary step runs on its own (step 8). Add `LAB_AUDIT_ARGS="--brief"` for half-size reports.
On a box with no SSH access to the rest, `lab-audit-run local` audits only itself.

## 6. Windows desktop

In an **elevated** PowerShell on the desktop:
```powershell
git clone https://github.com/omtoi101/homelab-xdr-kardinal.git; cd homelab-xdr-kardinal\svc\xdr\audit
powershell -ExecutionPolicy Bypass -File .\lab-audit.ps1 -Llama "desktop-brain=http://127.0.0.1:8080"
```
Copy `.\lab-audit-out\lab-audit-*.md` and `.json` into the run folder. Then rebuild the summary:
```bash
lab-audit-run summary ~/.local/share/lab/runs/<stamp>
```

## 7. Optional: mass scan from outside

This scans **your own hosts only**: the IPs in `hosts.txt`, or `LAB_SCAN_TARGETS`. masscan needs sudo:
```bash
lab-audit-run scan
```
It defaults to all 65535 TCP ports at 1000 packets/s, which takes about 7 minutes for six hosts and is gentle on consumer switches.
Override with `LAB_SCAN_PORTS=1-10000` and `LAB_SCAN_RATE=500`.
`bridge scan` then compares what is reachable with what each audit saw listening: open but not listed, bound to loopback but reachable, sensitive ports (Redis, Docker API...), firewalled as intended.
The results land in `scan.jsonl` and in the summary's "Scan vs audit" section.

## 8. Read the result

`~/.local/share/lab/runs/<stamp>/`:

| File | What | Size |
|---|---|---|
| **`SUMMARY.md`** | per-host table (HIGH/MED/LOW, new/resolved since last run, proposals, which model wrote the tl;dr), per-host tl;dr, scan section, every HIGH finding | ~1 KB per host |
| `<key>.tldr.txt` / `.tldr-in.txt` | the tl;dr, and the exact input it was written from (`L<n>` refs point into this file) | |
| `*lab-audit-*.md` / `.json` | the full redacted reports and `lab.audit/1` sidecars | 10-60 KB each |
| `briefs.txt` | ~1 KB per host for brain triage (`labtools ask`) | |
| `actions.jsonl` | `lab.action/1` proposals; **nothing is executed** | |
| `events.jsonl` | diff vs that host's previous run (also written to `spool/`) | |
| `watchlist.yaml` | software list to merge into cve-intel `config/watchlist.yaml` | |
| `masscan.json`, `scan.jsonl` | only after step 7 | |

The last line printed shows the reduction, e.g. `SUMMARY.md: 6100 bytes (~1500 tokens) for 310000 bytes of reports`.
Send `SUMMARY.md` when you want a review. Send a full per-host `.md` only when the tl;dr points at something you need to look at in detail.

**How the tl;dr keeps tokens down:** for each host, the runner writes a log-shaped input with every HIGH finding as an `error:` line and every
MED finding as a `warning:` line, followed by the report. `lab-tldr` redacts it again, keeps only the essential lines (findings first), and caps what
it sends at 6000 tokens. It makes **one** call to the smallest endpoint that fits, or to the next one if that is down or full. Finished digests are cached,
so re-running `summary` costs nothing. If every endpoint is down you get the deterministic digest and the run never fails.
`LAB_TLDR=det` never calls a model, and `LAB_TLDR=off` skips the tl;dr.

## 9. Again later

Run `lab-audit-run` again: it pulls `main`, audits, and the summary shows what opened or resolved since last time.
For unattended audits, install the agents ([QUICKSTART.md](QUICKSTART.md)).

## Troubleshooting

| Symptom | Fix |
|---|---|
| tl;dr column says `det` | no endpoint was reachable: run `lab-audit-run probe`; check the `.env` keys and that 8080 is reachable from this box |
| `!! ... fails lab.audit/1, skipped` | a report from an old tool version: `git -C ~/lab pull`, re-run that host |
| `no report came back from <host>` | log in by hand (`ssh user@host`) to see the error; the host needs `bash` and `perl` |
| masscan sees nothing | wrong interface: add `--adapter`/`--router-mac` via a manual `sudo masscan ...` run, or scan from a host on the same switch |

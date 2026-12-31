#!/usr/bin/env bash
# lab-audit-run.sh - clone/update the lab repo, install the audit + tl;dr tools, audit every Linux host over SSH,
# have gpu1/pve write a short tl;dr per host (svc/tldr), and build one compact SUMMARY.md for the run.
#
#   bash lab-audit-run.sh                 # install + run + summarise (the normal case)
#   bash lab-audit-run.sh install         # clone/update, link tools into ~/.local/bin, seed hosts file + tl;dr .env/config
#   bash lab-audit-run.sh probe           # check the llama endpoints the tl;dr uses (reachable, key ok, live n_ctx)
#   bash lab-audit-run.sh run             # audit the fleet into a new timestamped run dir, then summarise
#   bash lab-audit-run.sh local           # audit only this machine (no SSH), then summarise
#   bash lab-audit-run.sh scan [DIR]      # masscan the hosts from outside (needs masscan + sudo), cross-check, re-summarise
#   bash lab-audit-run.sh summary [DIR]   # (re)build tl;drs + SUMMARY.md for the latest (or given) run
#
# Env: LAB_DIR (checkout, default ~/lab)  LAB_DATA (runs, spool; default ~/.local/share/lab)
#      LAB_HOSTS (default ~/.config/lab/hosts.txt)  LAB_REPO (git URL)  LAB_BRANCH (default main)
#      LAB_AUDIT_ARGS (extra lab-audit args, e.g. "--brief")
#      LAB_TLDR=llm|det|off (default llm: gpu1/pve write it; det: no model calls; off: skip)  LAB_TLDR_WORDS (default 90)
#      LAB_SCAN_TARGETS (default: the IPs in LAB_HOSTS)  LAB_SCAN_PORTS (default 1-65535)  LAB_SCAN_RATE (default 1000 pps)
#      LAB_TLDR_CONFIG (default ~/.config/lab/tldr-audit.json)  keys: ~/.config/lab-tldr/.env (see svc/tldr/.env.example)
#      LAB_XDR=1: hand the run's reports to the lab XDR controller on this machine (`lab-xdr ingest`, svc/xdr) for hosts without an agent
# Read-only on the audited hosts. Reports are redacted at the source but still describe your network: they stay in
# LAB_DATA (mode 700) and are never committed. The tl;dr goes only to your own llama-servers on the LAN.
set -euo pipefail

LAB_DIR=${LAB_DIR:-$HOME/lab}
LAB_DATA=${LAB_DATA:-$HOME/.local/share/lab}
LAB_HOSTS=${LAB_HOSTS:-$HOME/.config/lab/hosts.txt}
LAB_REPO=${LAB_REPO:-https://github.com/omtoi101/homelab-xdr-kardinal.git}
LAB_BRANCH=${LAB_BRANCH:-main}
LAB_TLDR=${LAB_TLDR:-llm}
LAB_TLDR_WORDS=${LAB_TLDR_WORDS:-90}
LAB_TLDR_CONFIG=${LAB_TLDR_CONFIG:-$HOME/.config/lab/tldr-audit.json}
TLDR_ENV=${LAB_TLDR_ENV:-$HOME/.config/lab-tldr/.env}
BIN=$HOME/.local/bin
# Your inference endpoints, probed from every host (live n_ctx, and whether they answer without a key):
#   LAB_LLAMA="gpu1=http://192.168.1.20:8080 desktop=http://192.168.1.40:8080"
LLAMA_ARGS=()
for l in ${LAB_LLAMA:-}; do LLAMA_ARGS+=(--llama "$l"); done

say() { printf '\033[1m== %s\033[0m\n' "$*"; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }
need() { for c in "$@"; do command -v "$c" >/dev/null || die "missing '$c' (install it first)"; done; }
tldr() { LAB_TLDR_ENV="$TLDR_ENV" python3 "$LAB_DIR/svc/tldr/lab-tldr" --config "$LAB_TLDR_CONFIG" "$@"; }

install() {
  need git python3
  if [ -d "$LAB_DIR/.git" ]; then
    say "updating $LAB_DIR ($LAB_BRANCH, fast-forward only)"
    git -C "$LAB_DIR" fetch -q origin "$LAB_BRANCH"
    git -C "$LAB_DIR" checkout -q "$LAB_BRANCH"
    git -C "$LAB_DIR" merge -q --ff-only "origin/$LAB_BRANCH" || die "local changes on $LAB_BRANCH in $LAB_DIR; resolve them first"
  else
    say "cloning into $LAB_DIR"
    git clone -q -b "$LAB_BRANCH" "$LAB_REPO" "$LAB_DIR" || die "could not clone $LAB_REPO (a fork or a private copy: set LAB_REPO)"
  fi
  mkdir -p "$BIN" "$(dirname "$LAB_HOSTS")" "$(dirname "$LAB_TLDR_CONFIG")"
  mkdir -p "$LAB_DATA/runs" "$LAB_DATA/spool" "$(dirname "$TLDR_ENV")"
  chmod 700 "$LAB_DATA" "$LAB_DATA/runs" "$LAB_DATA/spool" "$(dirname "$TLDR_ENV")"
  chmod +x "$LAB_DIR"/svc/xdr/audit/*.sh "$LAB_DIR/bridge/labbridge.py" "$LAB_DIR/scripts/"*.sh "$LAB_DIR/svc/tldr/lab-tldr"
  ln -sf "$LAB_DIR/svc/xdr/audit/lab-audit.sh"       "$BIN/lab-audit"
  ln -sf "$LAB_DIR/svc/xdr/audit/lab-audit-fleet.sh" "$BIN/lab-audit-fleet"
  ln -sf "$LAB_DIR/bridge/labbridge.py"          "$BIN/labbridge"
  ln -sf "$LAB_DIR/svc/tldr/lab-tldr"            "$BIN/lab-tldr"
  ln -sf "$LAB_DIR/scripts/lab-audit-run.sh"     "$BIN/lab-audit-run"
  if [ ! -f "$LAB_HOSTS" ]; then
    cp "$LAB_DIR/svc/xdr/audit/hosts.example" "$LAB_HOSTS"
    say "seeded $LAB_HOSTS from the example: put your own user@host lines in it before the first run"
  fi
  if [ ! -f "$TLDR_ENV" ]; then
    (umask 077; cp "$LAB_DIR/svc/tldr/.env.example" "$TLDR_ENV")
    say "seeded $TLDR_ENV (mode 600): put each llama-server --api-key in it"
  fi
  if [ ! -f "$LAB_TLDR_CONFIG" ]; then
    # llm_threshold 150: a report with any findings gets a model-written tl;dr (once you add an endpoint) instead of the raw lines
    python3 - "$LAB_DIR/svc/tldr" "$LAB_TLDR_CONFIG" "$LAB_TLDR_WORDS" <<'PY'
import sys
sys.path.insert(0, sys.argv[1])
from lab_tldr import config
c = config.Config(sys.argv[2])
for k, v in (("llm_threshold", 150), ("words", sys.argv[3]), ("max_in", 6000)):
    c.set_setting(k, v)
c.save()
PY
    say "created tl;dr audit profile $LAB_TLDR_CONFIG (add your llama-server: lab-tldr --config $LAB_TLDR_CONFIG add NAME --url http://HOST:8080 --ctx TOKENS)"
  fi
  say "core self-test"
  bash "$LAB_DIR/tests/run_tests.sh" >/dev/null 2>&1 && echo "   ok" || echo "   core tests FAILED (run: bash $LAB_DIR/tests/run_tests.sh)"
  case ":$PATH:" in *":$BIN:"*) ;; *) echo "   note: add $BIN to PATH";; esac
}

probe() { say "tl;dr endpoints ($LAB_TLDR_CONFIG, keys from $TLDR_ENV)"; tldr endpoints --probe || true; }

newrun() { local d; d="$LAB_DATA/runs/$(date +%Y%m%d-%H%M)"; mkdir -p "$d"; chmod 700 "$d"; echo "$d"; }

run_fleet() {
  [ -d "$LAB_DIR/.git" ] || install
  need ssh scp
  [ -r "$LAB_HOSTS" ] || die "no hosts file at $LAB_HOSTS"
  local d; d=$(newrun)
  say "auditing hosts in $LAB_HOSTS -> $d"
  echo "   one SSH password per host (unless you use keys), then one sudo password on that host."
  # shellcheck disable=SC2086
  FLEET_OUT="$d" bash "$LAB_DIR/svc/xdr/audit/lab-audit-fleet.sh" "$LAB_HOSTS" "${LLAMA_ARGS[@]}" ${LAB_AUDIT_ARGS:-} || true
  windows_note "$d"
  summary "$d"
}

run_local() {
  [ -d "$LAB_DIR/.git" ] || install
  local d f; d=$(newrun)
  say "auditing this machine -> $d"
  # shellcheck disable=SC2086
  bash "$LAB_DIR/svc/xdr/audit/lab-audit.sh" -o "$d" "${LLAMA_ARGS[@]}" ${LAB_AUDIT_ARGS:-} || true
  for f in "$d"/lab-audit-*; do [ -e "$f" ] && mv -- "$f" "$d/$(id -un)-$(basename -- "$f")"; done   # same naming as the fleet
  summary "$d"
}

latest_run() { ls -1d "$LAB_DATA"/runs/*/ 2>/dev/null | sort | tail -1; }

run_scan() {
  need masscan
  local d=${1:-$(latest_run)}; d=${d%/}; [ -d "$d" ] || die "run an audit first (the scan is compared with it)"
  local targets=${LAB_SCAN_TARGETS:-$(awk '!/^#/ && NF {t=$1; sub(/.*@/,"",t); sub(/:.*/,"",t); print t}' "$LAB_HOSTS" | sort -u | paste -sd, -)}
  [ -n "$targets" ] || die "no scan targets"
  say "masscan $targets ports ${LAB_SCAN_PORTS:-1-65535} at ${LAB_SCAN_RATE:-1000} pps (your own hosts only) -> $d/masscan.json"
  sudo masscan "$targets" -p"${LAB_SCAN_PORTS:-1-65535}" --rate "${LAB_SCAN_RATE:-1000}" --wait 5 -oJ "$d/masscan.json"
  sudo chown "$(id -u):$(id -g)" "$d/masscan.json"; chmod 600 "$d/masscan.json"
  summary "$d"
}

windows_note() {
  grep -qE '^[^#].*[[:space:]]windows' "$LAB_HOSTS" 2>/dev/null || return 0
  cat <<EOF
   Windows hosts are skipped over SSH. On the desktop, in an elevated PowerShell:
     git clone $LAB_REPO_HTTPS; cd lab\\svc\\audit
     powershell -ExecutionPolicy Bypass -File .\\lab-audit.ps1 -Llama "desktop-brain=http://127.0.0.1:8080"
   then copy .\\lab-audit-out\\lab-audit-*.md/.json into $1 and run: lab-audit-run summary $1
EOF
}

# Report key = file name without the minute stamp: "<ssh-user>-lab-audit-<host>" (two users on one host stay apart).
key_of() { local b; b=$(basename -- "$1" .json); echo "${b%-[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]-[0-9][0-9][0-9][0-9]}"; }

# The same key's JSON from the newest earlier run, for finding diffs.
prev_json() {
  local k=$1 cur=$2 p f
  for p in $(ls -1d "$LAB_DATA"/runs/*/ 2>/dev/null | sort -r); do
    p=${p%/}; [[ "$p" < "$cur" ]] || continue
    for f in "$p"/*lab-audit-*.json; do [ -f "$f" ] && [ "$(key_of "$f")" = "$k" ] && { echo "$f"; return 0; }; done
  done
  return 0
}

# Build a log-shaped input so lab-tldr's ranker keeps every finding (HIGH -> error:, MED -> warning:), then the report.
tldr_input() {
  python3 - "$1" "$2" <<'PY'
import json, sys
a = json.load(open(sys.argv[1])); md = sys.argv[2]
tag = {"HIGH": "error:", "MED": "warning:", "LOW": "note:", "INFO": "info:"}
print("lab-audit report for host %s (findings first, then the full report). Say what to fix first." % a["host"])
for f in sorted(a["findings"], key=lambda f: ["HIGH", "MED", "LOW", "INFO"].index(f["severity"]) if f["severity"] in tag else 9):
    if f["severity"] in ("HIGH", "MED"):
        print("%s %s %s: %s -> %s" % (tag[f["severity"]], f["severity"], f["area"], f["text"], f.get("fix", "")))
print("---")
try: print(open(md, encoding="utf-8", errors="replace").read())
except OSError: pass
PY
}

tldr_one() {   # json md out_prefix -> writes out_prefix.tldr.txt / .tldr.json, prints the mode
  local j=$1 md=$2 o=$3 mode=() res
  [ "$LAB_TLDR" = det ] && mode=(--no-llm)
  tldr_input "$j" "$md" > "$o.tldr-in.txt"
  if res=$(tldr run "$o.tldr-in.txt" --json --words "$LAB_TLDR_WORDS" ${mode[@]+"${mode[@]}"} 2>/dev/null); then
    printf '%s\n' "$res" > "$o.tldr.json"
    python3 -c 'import json,sys;d=json.load(open(sys.argv[1]));t=[l for l in d.get("text","").splitlines() if not l.startswith(("log: ","[tldr "))];open(sys.argv[2],"w").write("\n".join(t).strip()+"\n");print(d.get("mode","?"))' "$o.tldr.json" "$o.tldr.txt"
  else
    echo "(tl;dr failed; see the report)" > "$o.tldr.txt"; echo failed
  fi
}

summary() {
  local d=${1:-$(latest_run)}; d=${d%/}
  [ -d "$d" ] || die "no run directory found under $LAB_DATA/runs"
  local B="python3 $LAB_DIR/bridge/labbridge.py"
  shopt -s nullglob; local js=("$d"/*lab-audit-*.json); shopt -u nullglob
  [ ${#js[@]} -gt 0 ] || die "no lab-audit-*.json in $d"
  say "summarising ${#js[@]} report(s) in $d"
  : > "$d/events.jsonl"; : > "$d/tldr.modes"; local ok=() j k p
  for j in "${js[@]}"; do
    case "$j" in *.tldr.json) continue;; esac
    if ! $B validate "$j" audit >/dev/null 2>&1; then echo "   !! $(basename "$j") fails lab.audit/1, skipped"; continue; fi
    ok+=("$j"); k=$(key_of "$j"); p=$(prev_json "$k" "$d")
    if [ -n "$p" ]; then
      $B events "$p" "$j" >> "$d/events.jsonl" 2>/dev/null || true
      LAB_SPOOL="$LAB_DATA/spool" $B events "$p" "$j" --spool >/dev/null 2>&1 || true
    fi
    if [ "$LAB_TLDR" != off ]; then
      printf '   tl;dr %-40s ' "$k"
      local m; m=$(tldr_one "$j" "${j%.json}.md" "$d/$k"); echo "$m"; printf '%s\t%s\n' "$k" "$m" >> "$d/tldr.modes"
    fi
  done
  [ ${#ok[@]} -gt 0 ] || die "no valid reports"
  $B packet    "${ok[@]}" > "$d/briefs.txt"     2>/dev/null || true
  $B actions   "${ok[@]}" > "$d/actions.jsonl"  2>/dev/null || true
  $B watchlist "${ok[@]}" > "$d/watchlist.yaml" 2>/dev/null || true
  if [ -s "$d/masscan.json" ]; then $B scan "$d/masscan.json" "${ok[@]}" > "$d/scan.jsonl" 2>/dev/null || true; else : > "$d/scan.jsonl"; fi
  python3 - "$d" "${ok[@]}" <<'PY' > "$d/SUMMARY.md"
import json, sys, collections, os, re
d, files = sys.argv[1], sys.argv[2:]
rd = lambda n: [json.loads(l) for l in open(os.path.join(d, n)) if l.strip()]
ev, acts = rd("events.jsonl"), rd("actions.jsonl")
modes = dict(l.rstrip("\n").split("\t", 1) for l in open(os.path.join(d, "tldr.modes")) if "\t" in l)
evc = collections.Counter((e.get("host"), e["type"]) for e in ev)
key = lambda f: re.sub(r"-\d{8}-\d{4}$", "", os.path.basename(f)[:-5])
print(f"# Lab state: {os.path.basename(d)}\n")
print("| report | HIGH | MED | LOW | new | resolved | proposals (tier 2) | tl;dr |\n|---|---|---|---|---|---|---|---|")
highs, tl = [], []
for f in files:
    a = json.load(open(f)); h = a["host"]; k = key(f); c = collections.Counter(x["severity"] for x in a["findings"])
    pa = [x for x in acts if x.get("host") == h]
    print(f"| {k.replace('lab-audit-', '')} | {c['HIGH']} | {c['MED']} | {c['LOW']} | {evc[(h,'finding.opened')]} | "
          f"{evc[(h,'finding.resolved')]} | {len(pa)} ({sum(1 for x in pa if x.get('tier')==2)}) | {modes.get(k, 'off')} |")
    highs += [(k.replace('lab-audit-', ''), x) for x in a["findings"] if x["severity"] == "HIGH"]
    t = os.path.join(d, k + ".tldr.txt")
    if os.path.exists(t): tl.append((k.replace('lab-audit-', ''), open(t).read().strip()))
if tl:
    print("\n## Per host tl;dr (gpu1/pve; `L<n>` refs point into `<report>.tldr-in.txt`)\n")
    for k, t in tl: print(f"**{k}**: {t}\n")
scan = rd("scan.jsonl")
if scan:
    print("## Scan vs audit (masscan from outside, `scan.jsonl`)\n")
    for a in scan:
        c = collections.Counter(x["severity"] for x in a["findings"])
        print(f"- **{a['host']}** open: {a.get('facts', {}).get('open_ports', '?')} | HIGH {c['HIGH']} MED {c['MED']}")
        highs += [("scan:" + a["host"], x) for x in a["findings"] if x["severity"] == "HIGH"]
    print()
print(f"## HIGH findings ({len(highs)})\n")
for k, x in highs: print(f"- **{k}** `{x['id']}` {x['area']}: {x['text']} -> {x.get('fix','')}")
print("\nMED/LOW detail, load, llama, logs: the per-host `*lab-audit-*.md`. Triage briefs: `briefs.txt`. "
      "Proposals (nothing executed): `actions.jsonl`. Diff vs last run: `events.jsonl`. cve-intel: `watchlist.yaml`.")
PY
  local raw out; raw=$(cat "$d"/*lab-audit-*.md 2>/dev/null | wc -c); out=$(wc -c < "$d/SUMMARY.md")
  cat "$d/SUMMARY.md"
  echo; say "SUMMARY.md: $out bytes (~$((out/4)) tokens) for $raw bytes of reports -> $d/SUMMARY.md"
  if [ "${LAB_XDR:-0}" = 1 ]; then
    if command -v lab-xdr >/dev/null; then lab-xdr ingest "$d" || echo "   lab-xdr ingest failed (is the controller installed here? svc/xdr/README.md)"
    else echo "   LAB_XDR=1 but lab-xdr is not installed on this machine (svc/xdr/deploy/install-controller.sh)"; fi
  fi
}

case "${1:-all}" in
  install) install ;;
  probe)   probe ;;
  run)     run_fleet ;;
  local)   run_local ;;
  scan)    run_scan "${2:-}" ;;
  summary) summary "${2:-}" ;;
  all)     install; probe; run_fleet ;;
  -h|--help) sed -n '2,20p' "$0" | sed 's/^# \{0,1\}//' ;;
  *) die "unknown command '$1' (install|probe|run|local|scan|summary|all)" ;;
esac

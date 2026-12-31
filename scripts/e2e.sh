#!/usr/bin/env bash
# End-to-end "test prod": every service meets the others only through contracts/, the spool and the bridge,
# exactly as in production, with mocks standing in for the hardware. Nothing outside a temp dir is touched;
# no network beyond 127.0.0.1.
#
#   bash scripts/e2e.sh            # full run (cve-intel live leg needs its pip requirements; skipped otherwise)
#   bash scripts/e2e.sh --stress   # also run tests/e2e/stress.py (LAB_STRESS=N scales it)
#
# Flow (numbers are docs/ARCHITECTURE.md interactions):
#   audit (Linux, mocks) x2 runs + Windows sidecar fixture  -> lab.audit/1
#   #1  bridge watchlist  -> cve-intel's own WatchlistFile model
#   #2  cve-intel REAL pipeline + REAL API (bearer)  -> bridge cve -> per-host findings
#   #3  masscan -oJ (real format)  -> bridge scan
#   #9  nuclei JSONL               -> bridge nuclei
#   #7  backup emitters -> spool -> bridge backup / status
#   #4  bridge events (run 1 vs run 2, all sources)  -> spool
#   #6  bridge actions -> spool (tier policy checked)
#   #5  bridge packet (LLM brief)   #10 lab-tldr on the audit report (llama mocks with hard ctx limits)
#   every JSON document produced is validated against contracts/
set -uo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 2
ROOT=$PWD; PY=${PYTHON:-python3}; B=("$PY" -I "$ROOT/bridge/labbridge.py")
W=$(mktemp -d "${TMPDIR:-/tmp}/lab-e2e.XXXXXX"); trap 'rm -rf "$W"' EXIT
export LAB_SPOOL="$W/spool"; mkdir -p "$LAB_SPOOL" "$W/audit1" "$W/audit2" "$W/in"
pass=0; fail=0; skip=0
ok()   { echo "ok   $*"; pass=$((pass+1)); }
bad()  { echo "FAIL $*"; fail=$((fail+1)); }
sk()   { echo "skip $*"; skip=$((skip+1)); }
t()    { local n=$1; shift; local out; if out=$("$@" 2>&1); then ok "$n${out:+  ($(tail -1 <<<"$out" | cut -c1-110))}"; else bad "$n"; sed 's/^/     | /' <<<"$out" | tail -12; fi; }
valid(){ "${B[@]}" validate "$1" "$2" >/dev/null; }

echo "== producers"
H="$W/home"; mkdir -p "$H/.ssh"; chmod 700 "$H/.ssh"
printf 'OPENAI_API_KEY=sk-e2eplantedsecretvalue0123456789\nREQUIRE_API_KEY=false\n' > "$H/.env"; chmod 644 "$H/.env"
audit() { PATH="$ROOT/svc/xdr/audit/tests/mocks:$PATH" LAB_AUTH_LOG=/dev/null bash "$ROOT/svc/xdr/audit/lab-audit.sh" --home "$H" -o "$1" --no-probe >/dev/null 2>&1; }
t "audit run 1 (Linux, mocks) writes lab.audit/1" bash -c "$(declare -f audit); ROOT='$ROOT' H='$H' audit '$W/audit1' && ls '$W'/audit1/*.json"
A1=$(ls "$W"/audit1/*.json 2>/dev/null | head -1); A2="$W/audit2/run2.json"
t "audit report is redacted (planted key absent)" bash -c "! grep -q sk-e2eplantedsecretvalue '$W'/audit1/*"
chmod 600 "$H/.env"                                                     # operator fixes one finding between runs
t "audit run 2 after a fix" bash -c "$(declare -f audit); ROOT='$ROOT' H='$H' audit '$W/audit2x' && cp \$(ls '$W'/audit2x/*.json | head -1) '$A2'"
WIN="$ROOT/tests/fixtures/audit-windows.json"                           # lab-audit.ps1 output shape (run for real in CI on windows-latest)
for f in "$A1" "$A2" "$WIN"; do t "contract: $(basename "$f")" valid "$f" audit; done
t "backup emits backup.completed"  env LAB_SPOOL="$LAB_SPOOL" "$PY" -I svc/backup/lib/emit_event.py backup.completed --subject capture files=193 skipped=4
t "backup emits backup.failed"     env LAB_SPOOL="$LAB_SPOOL" "$PY" -I svc/backup/lib/emit_event.py backup.failed --subject capture

echo; echo "== bridge (#1 watchlist, #2 cve)"
t "#1 watchlist from Linux + Windows inventories" bash -c "'${B[0]}' -I bridge/labbridge.py watchlist '$A1' '$WIN' > '$W/watchlist.yaml' && grep -c -- '- name:' '$W/watchlist.yaml'"
if "$PY" -c 'import fastapi, sqlalchemy, uvicorn, yaml, bcrypt' 2>/dev/null; then
  t "#2 cve-intel live: real pipeline + API + bearer -> bridge cve" "$PY" tests/e2e/cve_intel_live.py "$W" "$A1" "$WIN"
else
  sk "#2 cve-intel live (pip install -r svc/cve-intel/requirements.txt); using the offline fixture"
  "${B[@]}" cve --input tests/fixtures/cve-page.example.json --audit "$A1" "$WIN" > "$W/cve.json"
fi
t "contract: cve findings" valid "$W/cve.json" audit

echo; echo "== bridge (#3 scan, #9 nuclei, #7 backup)"
"$PY" - "$A1" "$W/in/masscan.json" <<'PY'
import json, re, sys
d = json.load(open(sys.argv[1], encoding="utf-8-sig"))
ip = re.findall(r"(\d+\.\d+\.\d+\.\d+)", d["facts"].get("ips", "")) or ["192.168.1.10"]
ports = sorted({l["port"] for l in d["listeners"] if l["proto"] == "tcp" and l["scope"] != "loopback"} | {6379, 4533})
recs = ['{   "ip": "%s",   "timestamp": "1785604781", "ports": [ {"port": %d, "proto": "tcp", "status": "open", "reason": "syn-ack", "ttl": 64} ] }' % (ip[0], p) for p in ports]
open(sys.argv[2], "w").write("[\n" + "\n,\n".join(recs) + "\n,\n]\n")      # one record per port + trailing comma, as masscan writes it
PY
t "#3 scan: masscan -oJ vs listeners (one doc per host)" bash -c "'${B[0]}' -I bridge/labbridge.py scan '$W/in/masscan.json' '$A1' > '$W/scan.json' && [ \$(wc -l < '$W/scan.json') = 1 ] && grep -c HIGH '$W/scan.json'"
t "contract: scan findings" valid "$W/scan.json" audit
t "#9 nuclei JSONL -> findings mapped to audited hosts" bash -c "'${B[0]}' -I bridge/labbridge.py nuclei tests/fixtures/nuclei.example.jsonl --audit '$A1' > '$W/nuclei.json' && grep -q '\"host\": \"vm\"\\|\"host\": \"'\$(hostname)'\"\\|192.168.1.20' '$W/nuclei.json'"
t "contract: nuclei findings" valid "$W/nuclei.json" audit
t "#7 backup: spool -> per-host findings (latest run failed)" bash -c "'${B[0]}' -I bridge/labbridge.py backup '$LAB_SPOOL' --expect never-backed-up > '$W/backup.json' && grep -q 'most recent backup run failed' '$W/backup.json' && grep -q 'never-backed-up' '$W/backup.json'"
t "contract: backup findings" valid "$W/backup.json" audit

echo; echo "== bridge (#4 events, #6 actions, #5 packet) over ALL sources"
mkdir -p "$W/run1" "$W/run2"; cp "$A1" "$W/run1/audit.json"; cp "$A2" "$W/run2/audit.json"
for f in cve scan nuclei backup; do cp "$W/$f.json" "$W/run1/$f.jsonl"; cp "$W/$f.json" "$W/run2/$f.jsonl"; done
t "#4 events: the fix shows up as finding.resolved" bash -c "'${B[0]}' -I bridge/labbridge.py events '$W/run1' '$W/run2' --spool && grep -h finding.resolved '$LAB_SPOOL'/events-*.jsonl | grep -q 'readable by group/other'"
t "#4 events: an identical re-run emits nothing" bash -c "[ -z \"\$('${B[0]}' -I bridge/labbridge.py events '$W/run2' '$W/run2')\" ]"
t "#6 actions: proposals only, tier policy holds" bash -c "'${B[0]}' -I bridge/labbridge.py actions '$W/run2' --spool 2>&1 && '$PY' -I -c \"
import glob, json
a = [json.loads(l) for f in glob.glob('$LAB_SPOOL/actions-*.jsonl') for l in open(f)]
assert a and all(x['status'] == 'proposed' and x['tier'] <= 2 and x['requires_approval'] == (x['tier'] >= 2) for x in a)
v = {x['verb'] for x in a}; assert 'file.chmod' in v or 'config.change' in v, v
print(len(a), 'proposals:', sorted(v))\""
t "#5 packet: compact brief for t2 triage" bash -c "'${B[0]}' -I bridge/labbridge.py packet '$W/run2' > '$W/packet.txt' && [ \$(wc -c < '$W/packet.txt') -lt 6000 ] && ! grep -q sk-e2eplanted '$W/packet.txt' && wc -c < '$W/packet.txt'"

echo; echo "== spool (bus) integrity"
t "contract: every spool event" bash -c "for f in '$LAB_SPOOL'/events-*.jsonl; do '${B[0]}' -I bridge/labbridge.py validate \"\$f\" event || exit 1; done"
t "contract: every spool action" bash -c "for f in '$LAB_SPOOL'/actions-*.jsonl; do '${B[0]}' -I bridge/labbridge.py validate \"\$f\" action || exit 1; done"
t "spool: no paths/secrets leaked by producers" bash -c "! grep -hE 'sk-e2eplanted|/home/|\\\\\\\\Users' '$LAB_SPOOL'/events-*.jsonl"
t "status: every producer visible" bash -c "out=\$('${B[0]}' -I bridge/labbridge.py status --spool '$LAB_SPOOL'); for s in backup audit; do grep -q \"  \$s \" <<<\"\$out\" || { echo \"missing \$s\"; exit 1; }; done; head -1 <<<\"\$out\""

echo; echo "== tldr (#10)"
t "#10 lab-tldr: audit report -> digest within hard ctx limits" "$PY" tests/e2e/tldr_live.py "$(ls "$W"/audit1/*.md | head -1)"

if [ "${1:-}" = "--stress" ]; then echo; echo "== stress"; t "stress suite (LAB_STRESS=${LAB_STRESS:-1})" "$PY" tests/e2e/stress.py; fi

echo; echo "e2e: $pass passed, $fail failed, $skip skipped"
[ "$fail" -eq 0 ]

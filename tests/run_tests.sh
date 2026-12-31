#!/usr/bin/env bash
# Usage: bash tests/run_tests.sh [core|audit|tldr|gateway|backup|claude-backup|dashboard|admin|hermes-omni|mcp|cardinal|t3code|forgejo|homepage|xdr|deploy|cve-intel|e2e|stress|all]      (default: core)
#        bash tests/run_tests.sh -j N SUITE...    several suites, N at a time (CI: -j 3); each one's output is printed whole when it ends
#   core       contracts + bridge + cross-service checks (seconds, stdlib only)
#   audit      svc/xdr/audit only: the host audit scripts the XDR agent runs (26 checks against mocks; part of `xdr` too)
#   tldr       svc/tldr   (mock llama servers with hard context limits, CLI, TUI, pty; ~20 s)
#   gateway    svc/gateway (mock gateway)
#   dashboard  svc/dashboard (read-only web front door: spool reader, HTTP server, invariant guards; ~10 s)
#   admin      svc/admin (admin panel: auth, CSRF, settings, control via a fake Docker proxy, monitoring, stress + fuzz; ~30 s)
#   hermes-omni svc/hermes-omni (the OmniRoute admin agent: isolation, proxy allowlist, seed, console toggle; static)
#   mcp        svc/mcp (the lab's MCP server vs fake labxdr/Prometheus/OmniRoute: auth, tools, graded Claude escalation; ~6 s)
#   cardinal   svc/cardinal (the AI fixer vs fake labxdr/cve-intel/OmniRoute: cases, tiers, cache, outbox, reports, API; ~5 s)
#   t3code     svc/t3code (T3 Code: OmniRoute instances, settings merge, pairing redaction, sandbox wrapper vs fake docker,
#              the Hermes ACP bridge vs a fake hermes, the Forgejo login vs a mock Forgejo; ~10 s)
#   forgejo    svc/forgejo (the lab's git server: hardening, secrets, account set-up; the real image when Docker has it)
#   homepage   svc/homepage (the start page: server, page logic with node, and in a browser with playwright-core + Chromium)
#   deploy     deploy/ unified compose stack: LAN-bind + secret guards, gen-secrets, `docker compose config` (no containers)
#   xdr        svc/xdr    (agent + controller over HTTP vs mock Discord/Slack/LLM, stress + fuzz, and its audit scripts; ~1 min)
#   backup     svc/backup, including claude/ (needs shellcheck, python3)
#   claude-backup   svc/backup/claude only (the Claude Code snapshot; part of `backup` too)
#   cve-intel  svc/cve-intel (needs: pip install -r svc/cve-intel/requirements.txt -r requirements-dev.txt; ~1 min)
#   e2e        scripts/e2e.sh: every service wired together through the spool + bridge (cve-intel live leg needs its requirements)
#   stress     tests/e2e/stress.py: concurrent producers, fleet-scale inputs, fuzzed documents (LAB_STRESS=N scales it)
#   all        everything above
set -uo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 2
if [ "${1:-}" = -j ]; then      # each suite is this script again: own process, own temp files
  jobs=${2:-}; shift 2 || exit 2; [[ "$jobs" =~ ^[1-9][0-9]*$ && $# -gt 0 ]] || { echo "usage: $0 -j N SUITE..."; exit 2; }
  one() { local log rc s=$SECONDS; log=$(mktemp); bash tests/run_tests.sh "$1" >"$log" 2>&1; rc=$?
          { flock 9; cat "$log"; echo "--- $1: exit $rc after $((SECONDS - s)) s"; } 9<"$0"; rm -f "$log"; [ "$rc" -eq 0 ]; }
  export -f one
  if printf '%s\n' "$@" | xargs -P "$jobs" -I{} bash -c 'one "$2"' tests/run_tests.sh _ {}; then echo; echo "ALL $# SUITES PASSED"; exit 0
  else echo; echo "SOME SUITES FAILED (look for: exit 1)"; exit 1; fi
fi
which=${1:-core}; fail=0
step() { echo; echo "=== $1"; shift; "$@" || { echo "!!! FAILED: $*"; fail=1; }; }
# run CMD..., keep its whole output; print the tail on success, and on failure every failing check WITH its detail lines
# (a plain `| tail -30` hid the reason a check failed, which is all CI shows)
run()       { local n=$1; shift; local log; log=$(mktemp); "$@" >"$log" 2>&1; local rc=$?
              if [ "$rc" -eq 0 ]; then tail -"$n" "$log"
              else grep -E -A30 '^[[:space:]]*(FAIL|ERROR|FAILED)\b|^Traceback' "$log" | head -600; echo "--- last $n lines"; tail -"$n" "$log"; fi
              rm -f "$log"; return "$rc"; }
core()      { run 4 python3 -I -m unittest discover -s tests -p 'test_*.py'; }
audit()     { run 30 bash svc/xdr/audit/tests/run_tests.sh; }
gateway()   { (cd svc/gateway && run 2 bash tests/run_tests.sh); }
backup()    { command -v shellcheck >/dev/null || echo "note: shellcheck missing, its lint step will fail"; (cd svc/backup && run 30 bash tests/run_tests.sh); }
small()     { (cd "svc/$1" && run 30 bash tests/run_tests.sh); }
cve_intel() { python3 -c 'import fastapi, sqlalchemy, pytest' 2>/dev/null || { echo "skipped: install svc/cve-intel requirements first"; return 0; }
              (cd svc/cve-intel && run 30 env -u GITHUB_TOKEN -u GH_TOKEN python3 -m pytest -q -p no:cacheprovider); }
deploy()    { run 30 bash deploy/tests/run_tests.sh; }
e2e()       { bash scripts/e2e.sh; }
stress()    { python3 tests/e2e/stress.py; }
case "$which" in
  core) step core core;;
  audit) step audit audit;;
  gateway) step gateway gateway;;
  backup) step backup backup;;
  claude-backup) step claude-backup small backup/claude;;
  tldr|xdr|dashboard|admin|hermes-omni|mcp|cardinal|t3code|forgejo|homepage) step "$which" small "$which";;
  deploy) step deploy deploy;;
  cve-intel) step cve-intel cve_intel;;
  e2e) step e2e e2e;;
  stress) step stress stress;;
  all) step core core; step tldr small tldr; step gateway gateway; step backup backup; for n in dashboard admin hermes-omni mcp cardinal t3code forgejo homepage xdr; do step "$n" small "$n"; done; step deploy deploy; step cve-intel cve_intel; step e2e e2e; step stress stress;;
  *) echo "unknown suite: $which"; exit 2;;
esac
echo; [ "$fail" -eq 0 ] && echo "ALL SELECTED SUITES PASSED" || echo "SOME SUITES FAILED"
exit $fail

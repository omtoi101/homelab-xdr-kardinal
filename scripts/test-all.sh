#!/usr/bin/env bash
# Run the integration tests plus every service suite under svc/. Usage: scripts/test-all.sh [name...]
# A suite whose toolchain is missing (e.g. pytest for cve-intel) is reported as SKIP, not as a pass. Exit status is non-zero if any suite fails.
set -uo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 2
declare -A CMD=(
  [main]="bash tests/run_tests.sh"
  [audit]="bash svc/xdr/audit/tests/run_tests.sh"
  [tldr]="bash svc/tldr/tests/run_tests.sh"
  [gateway]="bash svc/gateway/tests/run_tests.sh"
  [backup]="bash svc/backup/tests/run_tests.sh"
  [cve-intel]="env -u GITHUB_TOKEN -u GH_TOKEN python3 -m pytest -q -x -p no:cacheprovider svc/cve-intel/tests"
  [claude-backup]="bash svc/backup/claude/tests/run_tests.sh"
  [hermes-omni]="bash svc/hermes-omni/tests/run_tests.sh"
  [mcp]="bash svc/mcp/tests/run_tests.sh"
  [cardinal]="bash svc/cardinal/tests/run_tests.sh"
  [t3code]="bash svc/t3code/tests/run_tests.sh"
  [forgejo]="bash svc/forgejo/tests/run_tests.sh"
  [homepage]="bash svc/homepage/tests/run_tests.sh"
  [dashboard]="bash svc/dashboard/tests/run_tests.sh"
  [admin]="bash svc/admin/tests/run_tests.sh"
  [xdr]="bash svc/xdr/tests/run_tests.sh"
  [deploy]="bash deploy/tests/run_tests.sh"
  [e2e]="bash scripts/e2e.sh --stress"
)
order=(main tldr gateway backup cve-intel dashboard admin hermes-omni mcp cardinal t3code forgejo homepage xdr deploy e2e)
[ $# -gt 0 ] && order=("$@")
rc=0; summary=()
for n in "${order[@]}"; do
  cmd=${CMD[$n]:-}; [ -n "$cmd" ] || { echo "unknown suite: $n"; rc=1; continue; }
  if [ "$n" = cve-intel ] && ! python3 -c 'import pytest, httpx' 2>/dev/null; then summary+=("SKIP $n (pip install -r svc/cve-intel/requirements-dev.txt)"); continue; fi
  echo "=== $n: $cmd"
  log="${TMPDIR:-/tmp}/lab-test-$n.log"
  if $cmd >"$log" 2>&1; then summary+=("ok   $n"); else summary+=("FAIL $n (see $log)"); tail -15 "$log"; rc=1; fi
done
printf '%s\n' "${summary[@]}"
exit $rc

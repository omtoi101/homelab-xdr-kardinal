#!/usr/bin/env bash
# svc/xdr suite: compile, unit + full loop over HTTP (mock Discord/Slack/LLM), stress + fuzz, shell lint, PowerShell static checks,
# and (as root, opt-in LABXDR_INSTALL_TEST=1) the real install scripts with systemctl mocked.
#   bash svc/xdr/tests/run_tests.sh            LAB_STRESS=N scales the stress fleet (default 40 agents)
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
fail=0
t() { local name=$1; shift; if "$@" >/tmp/xdr-test.$$ 2>&1; then echo "ok   $name"; else echo "FAIL $name"; tail -40 /tmp/xdr-test.$$; fail=1; fi; }
t "compile (py_compile, every module)" python3 -m py_compile agent/labagent.py deploy/bootstrap.py labxdr/*.py lab-xdr tests/*.py telemetry/grafana/make_dashboard.py
t "unit + full loop (tests/test_xdr.py)" python3 -W error::ResourceWarning -I tests/test_xdr.py
t "runtime: processes, detections, activity log, Loki (tests/test_runtime.py)" python3 -I tests/test_runtime.py
t "resources: storage/RAM bloat scan, forecast, recommendations, API, metrics (tests/test_resources.py)" python3 -W error::ResourceWarning -I tests/test_resources.py
t "wazuh: each host's Wazuh agent health -> findings (tests/test_wazuh.py)" python3 -W error::ResourceWarning -I tests/test_wazuh.py
t "detections (ATT&CK) + threat intel: real processes, persistence, feeds, hash lookups (tests/test_detections.py)" python3 -W error::ResourceWarning -I tests/test_detections.py
t "stress + fuzz (tests/stress_xdr.py)" python3 -I tests/stress_xdr.py
t "host audit scripts the agent runs (audit/tests/run_tests.sh)" bash audit/tests/run_tests.sh
if command -v shellcheck >/dev/null; then t "shellcheck" shellcheck -S warning deploy/*.sh telemetry/exporters/*.sh tests/bin/* tests/fake-audit.sh tests/run_tests.sh
else echo "skip shellcheck (not installed)"; fi
t "dashboards are generated, not hand-edited" bash -c 'd=$(mktemp -d); cp telemetry/grafana/dashboards/*.json "$d"/ && python3 telemetry/grafana/make_dashboard.py >/dev/null && for f in "$d"/*.json; do cmp -s "$f" "telemetry/grafana/dashboards/$(basename "$f")" || { rm -rf "$d"; exit 1; }; done; rm -rf "$d"'
if command -v docker >/dev/null && docker compose version >/dev/null 2>&1; then
  t "monitoring stack compose file is valid" bash -c 'cd telemetry/compose && GRAFANA_ADMIN_PASSWORD=x docker compose config -q'
fi
t "agent stays one stdlib file (no third-party imports)" bash -c '! grep -nE "^(import|from) +(requests|yaml|httpx|psutil|aiohttp)" agent/labagent.py labxdr/*.py'
t "decisions over HTTP only through /api/v1/ops, only when approval.console is on (never a dedicated approve route)" bash -c '! grep -nE "\"/api/v1/[a-z/]*approve" labxdr/server.py && grep -q "if not self.ctl.cfg\[\"approval\"\].get(\"console\")" labxdr/server.py && ! grep -q "\"approval.console\"" labxdr/config.py'
t "wazuh-agent.sh: adopt an installed agent (identity, never its key), register, pinned signed install (--plan)" bash tests/wazuh_install_test.sh
t "install-agent.ps1: elevated check, ACL lock-down, SYSTEM task, Store-alias guard" bash -c 'f=deploy/install-agent.ps1; grep -q "IsInRole" $f && grep -q "inheritance:r" $f && grep -q "S-1-5-18" $f && grep -q "WindowsApps" $f && grep -q "Get-AuthenticodeSignature" $f && grep -q "WazuhSvc" $f'
t "add client: the pasted line, the real installers, a live self-update (own namespace; tests/bootstrap_test.sh)" bash tests/bootstrap_test.sh
if [ "$(id -u)" -eq 0 ] && [ "${LABXDR_INSTALL_TEST:-0}" = 1 ]; then
  t "install-controller.sh + install-agent.sh (root, systemctl mocked)" bash tests/install_test.sh
fi
rm -f /tmp/xdr-test.$$
[ $fail -eq 0 ] && echo "xdr: all passed" || echo "xdr: FAILED"
exit $fail

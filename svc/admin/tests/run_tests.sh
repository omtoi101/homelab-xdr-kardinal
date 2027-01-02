#!/usr/bin/env bash
# svc/admin suite: compile, unit + HTTP tests against fake Docker/Prometheus/labxdr, stress + fuzz, and static guards on
# what the panel may never do. Run: bash svc/admin/tests/run_tests.sh
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
fail=0
t() { local name=$1; shift; if "$@" >/tmp/admin-test.$$ 2>&1; then echo "ok   $name"; else echo "FAIL $name"; tail -40 /tmp/admin-test.$$; fail=1; fi; }
t "compile (py_compile, every module)" python3 -m py_compile admin/*.py demo.py lab-admin tests/*.py telemetry/make_dashboard.py
t "unit + HTTP (tests/test_admin.py)" python3 -W error::ResourceWarning -I tests/test_admin.py
t "the assistant: tool loop, guardrails, cards, privacy, its panel (tests/test_chat.py)" python3 -W error::ResourceWarning -I tests/test_chat.py
t "the demo: every page has data, an approval goes through (tests/test_demo.py)" python3 -W error::ResourceWarning -I tests/test_demo.py
if command -v node >/dev/null; then t "the page's script parses (node --check)" bash -c '
  f=$(mktemp --suffix=.js); python3 -c "import re; from admin import page; print(re.search(r\"<script[^>]*>(.*)</script>\", page.HTML, re.S).group(1))" > "$f" && node --check "$f"; rc=$?; rm -f "$f"; exit $rc'
else echo "skip the page's script (no node)"; fi
t "stress + fuzz: 16 browsers racing saves, 400 malformed requests (tests/stress_admin.py)" python3 -I tests/stress_admin.py
t "stdlib only (no third-party imports)" bash -c '! grep -nE "^(import|from) +(requests|yaml|httpx|flask|docker|jinja2|aiohttp)" admin/*.py'
# The console never runs a program and never calls a Docker endpoint the proxy refuses. It decides XDR actions only
# through /api/xdr/decide, after the admin password again (step-up), and labxdr still refuses unless its own config allows.
t "never runs a command (no subprocess, os.system, exec)" bash -c '! grep -nE "\b(subprocess|os\.system|os\.popen|os\.exec[a-z]*|eval\(|exec\()" admin/*.py'
t "no execute route; ops are a closed set (cycle, audit, backup_run=an already-scheduled backup only); decisions only through /api/xdr/decide with the password again" bash -c '
  ! grep -nE "\"/api/[a-z/]*(approve|reject|execute|exec|shell|run)" admin/*.py &&
  grep -q "op not in (\"cycle\", \"audit\", \"backup_run\")" admin/server.py &&
  grep -q "ok, why = ctl.auth.step_up(self._ip()" admin/server.py && grep -q "def step_up" admin/auth.py'
t "the assistant only reads and proposes: its modules import nothing that acts, and its one POST besides the model is a dry run" bash -c '
  ! grep -nE "from \.(server|auth)|import server|step_up|_xdr_ops|ops_token\(|docker\.act|store\.save" admin/chat.py admin/chattools.py admin/chatguard.py &&
  [ "$(grep -c "method=\"POST\"" admin/chattools.py)" = 1 ] && grep -q "dict(body, dry_run=True)" admin/chattools.py'
t "Docker calls stay inside the proxy allowlist (never inspect, exec, create, images, volumes)" bash -c '
  ! grep -nE "/containers/\{[a-z]+\}/json|/exec|/create|/images|/volumes|/networks|/build" admin/docker.py'
t "haproxy.cfg allows only list/stats/logs/events and start/stop/restart" bash -c '
  f=deploy/haproxy.cfg
  [ "$(grep -c "^    http-request allow" $f)" = 3 ] && grep -q "^    http-request deny" $f &&
  grep -q "(start|stop|restart)" $f && ! grep -nE "exec|create|images|volumes|kill|pause|inspect" <(grep -E "^\s+acl" $f)'
t "dashboard JSON is generated, not hand-edited" bash -c 'd=$(mktemp -d); cp telemetry/dashboards/lab-stack.json "$d"/ && python3 telemetry/make_dashboard.py >/dev/null && cmp -s "$d/lab-stack.json" telemetry/dashboards/lab-stack.json; rc=$?; rm -rf "$d"; exit $rc'
t "listen default is a specific address" python3 -c 'import sys; sys.path.insert(0, "."); from admin import config; h=config.DEFAULTS["listen"].rpartition(":")[0]; assert h not in ("", "0.0.0.0", "::"), h'
if command -v shellcheck >/dev/null; then t "shellcheck" shellcheck -S warning tests/run_tests.sh; else echo "skip shellcheck (not installed)"; fi
rm -f /tmp/admin-test.$$
[ $fail -eq 0 ] && echo "admin: all passed" || echo "admin: FAILED"
exit $fail

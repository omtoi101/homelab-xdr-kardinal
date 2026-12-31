#!/usr/bin/env bash
# lab-dashboard suite: compile, unit + HTTP server tests against a mock XDR/cve-intel, stress + fuzz (LAB_STRESS=N
# scales it), plus read-only / stdlib-only invariant guards. stdlib only; no network beyond loopback. Run: bash svc/dashboard/tests/run_tests.sh
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
fail=0
t() { local name=$1; shift; if "$@" >/tmp/dash-test.$$ 2>&1; then echo "ok   $name"; else echo "FAIL $name"; tail -40 /tmp/dash-test.$$; fail=1; fi; }

t "compile (py_compile, every module)" python3 -m py_compile lab-dashboard dashboard/*.py tests/*.py
t "unit + HTTP server (tests/test_dashboard.py)" python3 -W error::ResourceWarning -I tests/test_dashboard.py
t "stress + fuzz: 60k-line spool, 24 concurrent clients, hung and malformed upstreams, 400 fuzzed requests (tests/stress_dashboard.py)" python3 -I tests/stress_dashboard.py
t "glue stays stdlib-only (no third-party imports)" bash -c '! grep -nE "^(import|from) +(requests|yaml|httpx|flask|fastapi|aiohttp|jinja2|psutil)" dashboard/*.py lab-dashboard'
t "no route changes anything (read-only: only GET/HEAD are handled)" bash -c '! grep -nE "def do_(POST|PUT|DELETE|PATCH)\b" dashboard/server.py | grep -v "_not_allowed"'
t "no approve/execute verbs anywhere in the server" bash -c '! grep -nEi "approve|execute|reject|rollback|dispatch" dashboard/server.py'
t "reads events-*.jsonl only, never actions-*.jsonl" bash -c 'grep -q "events-{" dashboard/sources.py && ! grep -nE "[\"'\''(]actions-|actions-\{" dashboard/sources.py'
t "listen default is a specific address, never 0.0.0.0" bash -c 'grep -q "\"listen\": \"127.0.0.1" dashboard/config.py'
t "the page embeds no secret-looking literals" bash -c '! grep -nEi "(sk-[A-Za-z0-9]{12}|ghp_[A-Za-z0-9]{12}|xox[baprs]-|discord.com/api/webhooks/[0-9])" dashboard/page.py'
if command -v shellcheck >/dev/null; then t "shellcheck" shellcheck -S warning tests/run_tests.sh; else echo "skip shellcheck (not installed)"; fi

rm -f /tmp/dash-test.$$
[ $fail -eq 0 ] && echo "dashboard: all passed" || echo "dashboard: FAILED"
exit $fail

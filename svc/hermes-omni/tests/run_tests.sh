#!/usr/bin/env bash
# hermes-omni suite: static isolation/seed/toggle checks (no containers), plus a parse of the proxy config with the
# real squid when Docker is available. Run: bash svc/hermes-omni/tests/run_tests.sh
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
fail=0
t() { local name=$1; shift; if "$@" >/tmp/hermes-omni-test.$$ 2>&1; then echo "ok   $name"; else echo "FAIL $name"; tail -40 /tmp/hermes-omni-test.$$; fail=1; fi; }

t "isolation, proxy allowlist, seed files, console toggle (tests/check_static.py)" python3 -I tests/check_static.py
t "seed.sh is valid sh" sh -n seed.sh
if command -v docker >/dev/null && docker info >/dev/null 2>&1; then
  t "squid.conf parses with the image's squid" bash -c 'docker build -q -t hermes-omni-egress:test egress >/dev/null && docker run --rm --read-only --tmpfs /run --tmpfs /var/cache/squid --tmpfs /var/log/squid hermes-omni-egress:test squid -k parse -f /etc/squid/squid.conf'
else
  echo "skip squid parse (no Docker)"
fi
if command -v shellcheck >/dev/null; then t "shellcheck" shellcheck -S warning seed.sh tests/run_tests.sh; else echo "skip shellcheck (not installed)"; fi

rm -f /tmp/hermes-omni-test.$$
[ $fail -eq 0 ] && echo "hermes-omni: all passed" || echo "hermes-omni: FAILED"
exit $fail

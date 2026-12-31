#!/usr/bin/env bash
# The start page: its server (stdlib, against fake web pages on loopback), the page's logic (node), and the page in a
# browser when playwright-core and Chromium are there. Nothing leaves this machine.
set -uo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 2
rc=0
python3 -W error::ResourceWarning -I tests/test_homepage.py || rc=1
if grep -nE '^(import|from) +(requests|yaml|httpx|flask|fastapi|aiohttp|jinja2|psutil)' homepage/*.py lab-homepage; then echo "FAIL standard library only"; rc=1; fi
if command -v shellcheck >/dev/null; then shellcheck -S warning tests/run_tests.sh || rc=1; fi
if ! command -v node >/dev/null; then echo "page tests skipped: node is missing"; exit $rc; fi
node --test tests/lib.test.mjs || rc=1
from=${PLAYWRIGHT_FROM:-$PWD/tests/e2e.mjs}
if [ -x "${CHROMIUM:-/usr/bin/chromium}" ] && node -e 'require("module").createRequire(process.argv[1])("playwright-core")' "$from" 2>/dev/null; then
  PLAYWRIGHT_FROM="$from" node tests/e2e.mjs || rc=1
else
  echo "browser tests skipped: npm i --no-save playwright-core, and set CHROMIUM if it is not /usr/bin/chromium"
fi
exit $rc

#!/usr/bin/env bash
# svc/cardinal: the AI fixer against fakes of labxdr, cve-intel and OmniRoute (stdlib only, ~5 s).
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
python3 -I -m unittest discover -s tests -p 'test_*.py' -v 2>&1 | tail -30
python3 -I -c 'import sys; [compile(open(f).read(), f, "exec") for f in sys.argv[1:]]' lab-cardinal cardinal/*.py
# never a decision route, never a command: the cardinal proposes, labxdr asks a human, the agent runs fixed playbooks
# (`! grep` would never fail under set -e: test explicitly)
if grep -nE '"/api/v1/[a-z/]*(approve|reject|rollback|exec|run)' cardinal/server.py; then echo "FAIL: a decision route"; exit 1; fi
if grep -nE '^(import|from) +(subprocess|requests|yaml|httpx)' cardinal/*.py lab-cardinal; then echo "FAIL: subprocess or a third-party import"; exit 1; fi
echo "ALL OK"

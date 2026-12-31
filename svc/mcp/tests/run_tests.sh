#!/usr/bin/env bash
# svc/mcp: the lab's MCP server against fakes of labxdr, Prometheus and OmniRoute (stdlib only, ~5 s).
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
python3 -I -m unittest discover -s tests -p 'test_*.py' -v 2>&1 | tail -30
python3 -I -c 'import sys; [compile(open(f).read(), f, "exec") for f in sys.argv[1:]]' lab-mcp labmcp/*.py
echo "ALL OK"

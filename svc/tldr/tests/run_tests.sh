#!/usr/bin/env bash
# lab-tldr suite: unit + CLI + TUI model + a real curses session on a pty, all against mock llama servers.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
python3 -m py_compile lab-tldr lab_tldr/*.py tests/*.py
python3 -W error::ResourceWarning -I tests/test_tldr.py "$@"

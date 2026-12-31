#!/usr/bin/env bash
# svc/forgejo: lab-forgejo (the lab's start of Forgejo) and its compose service, statically; with Docker, the real
# image once: accounts made from the secret files, the organisation and team, sign-up off, nothing without a login.
set -euo pipefail
cd "$(dirname "$0")/.."
out=$(python3 -m unittest -q tests/test_forgejo.py 2>&1) || { printf '%s\n' "$out"; exit 1; }
printf '%s\n' "$out" | tail -n 3
sh -n lab-forgejo
if command -v shellcheck >/dev/null 2>&1; then shellcheck -S warning lab-forgejo tests/run_tests.sh; else echo "SKIP shellcheck -- not installed"; fi
echo "forgejo: all passed"

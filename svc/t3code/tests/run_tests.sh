#!/usr/bin/env bash
# svc/t3code: lab-t3code (instances, settings, redaction), t3-sandbox (mounts, env, refusals) and the Hermes bridge
# (hermes-acp-bridge, lab-hermes-acp) with fake binaries, a mock OmniRoute and a mock Forgejo.
set -euo pipefail
cd "$(dirname "$0")/.."
out=$(python3 -m unittest -q tests/test_t3code.py tests/test_hermes.py 2>&1) || { printf '%s\n' "$out"; exit 1; }
printf '%s\n' "$out" | tail -n 3
bash -n t3-sandbox
bash -n hexstrike/kali-setup.sh
sh -n lab-gh
sh -n hermes/seed.sh
sh -n hermes/services.d/t3-acp-bridge/run
if command -v shellcheck >/dev/null 2>&1; then shellcheck -S warning t3-sandbox hexstrike/kali-setup.sh lab-gh hermes/seed.sh hermes/services.d/t3-acp-bridge/run tests/run_tests.sh; else echo "SKIP shellcheck -- not installed"; fi
echo "t3code: all passed"

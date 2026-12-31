#!/usr/bin/env bash
# Lab-standard entry point (every service branch exposes <service>/tests/run_tests.sh). The real suite
# is tests/run.sh; this wrapper only exists so `bash backup/tests/run_tests.sh` works like its siblings.
exec bash "$(dirname "${BASH_SOURCE[0]}")/run.sh" "$@"

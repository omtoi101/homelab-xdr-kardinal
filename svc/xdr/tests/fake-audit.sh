#!/usr/bin/env bash
# stands in for svc/xdr/audit/lab-audit.sh in the xdr tests: same CLI, findings derived from real files (see fake_audit.py)
exec python3 "$(dirname "$0")/fake_audit.py" "$@"

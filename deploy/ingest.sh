#!/usr/bin/env bash
# ingest.sh REPORT.json|RUN_DIR... -- hand lab.audit/1 reports of hosts WITHOUT an agent to the running XDR.
# The compose twin of the systemd `lab-xdr ingest` wrapper: each file is streamed into labxdr's inbox AS the labxdr
# user (mode 600), then a cycle is requested. `docker compose cp` would leave a root-owned file that the unprivileged
# controller cannot read, and the report would be set aside as rejected.
#   cd deploy && ./ingest.sh ~/lab-audit-reports/2026-11-28/        # every *lab-audit-*.json in a run directory
set -euo pipefail
[ $# -gt 0 ] || { echo "usage: $0 REPORT.json|RUN_DIR..." >&2; exit 2; }
# resolve the arguments against the caller's directory BEFORE moving into deploy/ (where docker compose must run)
args=()
for p in "$@"; do
  case "$p" in /*) args+=("$p") ;; *) args+=("$PWD/$p") ;; esac
done
set -- "${args[@]}"
cd "$(dirname "${BASH_SOURCE[0]}")"

files=()
for p in "$@"; do
  if [ -d "$p" ]; then
    for f in "$p"/*lab-audit-*.json; do
      case "$f" in *.tldr.json) continue ;; esac
      [ -f "$f" ] && files+=("$f")
    done
  elif [ -f "$p" ]; then
    files+=("$p")
  else
    echo "not a file or directory: $p" >&2; exit 1
  fi
done
[ ${#files[@]} -gt 0 ] || { echo "no *lab-audit-*.json found in: $*" >&2; exit 1; }

n=0
for f in "${files[@]}"; do
  name=$(basename "$f")
  case "$name" in
    *[!A-Za-z0-9._-]* | .*) echo "skip $name: only letters, digits, . _ - in report names" >&2; continue ;;
  esac
  # write to a dot-file first: the inbox reads *.json, and must never see a half-copied report
  docker compose exec -T labxdr sh -c 'umask 077; d=/var/lib/labxdr/inbox; cat > "$d/.$1.part" && mv "$d/.$1.part" "$d/$1"' sh "$name" < "$f"
  n=$((n + 1))
done
docker compose exec -T labxdr lab-xdr cycle >/dev/null 2>&1 || true
echo "$n report(s) handed to the XDR inbox; it ingests them within ~40 s (follow: docker compose exec labxdr lab-xdr log -f)"

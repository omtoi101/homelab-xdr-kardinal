#!/usr/bin/env bash
# lab-audit-fleet.sh - run lab-audit.sh on every Linux host in a list over SSH; reports are collected locally.
#   ./lab-audit-fleet.sh hosts.txt [lab-audit args, e.g. --brief --llama desktop-brain=http://192.168.1.40:8080]
# hosts.txt: one line per machine:  user@host[:port]  [role label]      ('#' = comment; role "windows" = skipped, run lab-audit.ps1 there)
# One SSH connection per host (ControlMaster), so you type each SSH password once; sudo then prompts once on that host.
# Run it in a terminal (screen is fine). Needs: ssh, scp. Remote needs: bash, perl.
set -uo pipefail
HOSTS=${1:?usage: $0 hosts.txt [lab-audit args]}; shift
[ -r "$HOSTS" ] || { echo "cannot read $HOSTS" >&2; exit 2; }
HERE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd); OUT=${FLEET_OUT:-./lab-audit-reports}
mkdir -p "$OUT"
CTL=$(mktemp -d); trap 'rm -rf "$CTL"' EXIT
ARGS=""; for a in "$@"; do ARGS+=" $(printf '%q' "$a")"; done      # empty when there are no extra args (no blank-arg bug)

ok=0; bad=0
exec 3< "$HOSTS"                                                   # hosts on fd 3 so ssh/scp keep the terminal as stdin
while read -r -u 3 target role; do
  [[ -z "${target:-}" || "$target" == \#* ]] && continue
  if [[ "${role:-}" == windows* ]]; then echo "=== $target (windows): run lab-audit.ps1 there, skipping"; continue; fi
  port=22; [[ "$target" == *:* ]] && { port=${target##*:}; target=${target%:*}; }
  user=${target%@*}; [[ "$target" == *@* ]] || user=$(id -un)
  RD="/tmp/.lab-audit-$user"
  OPTS=(-o ConnectTimeout=8 -o ControlMaster=auto -o "ControlPath=$CTL/%C" -o ControlPersist=300)
  echo; echo "=== $target:$port (${role:-no role})"
  if ! ssh -p "$port" "${OPTS[@]}" "$target" "mkdir -p -m 700 '$RD'"; then echo "!! cannot log in to $target, skipping"; bad=$((bad+1)); continue; fi
  scp -P "$port" "${OPTS[@]}" -q "$HERE/lab-audit.sh" "$target:$RD/lab-audit.sh" || { echo "!! copy failed"; bad=$((bad+1)); continue; }
  # -t: sudo needs a terminal for its password prompt
  ssh -t -p "$port" "${OPTS[@]}" "$target" "env LAB_ROLE=$(printf '%q' "${role:-}") bash '$RD/lab-audit.sh' -o '$RD/out' $ARGS"
  # reports are named lab-audit-<hostname>-<minute>: two users on one host (say admin and backup) would overwrite
  # each other in $OUT, so each target's files get the ssh user as a prefix
  got="$CTL/got"; rm -rf "$got"; mkdir -p "$got"
  if scp -P "$port" "${OPTS[@]}" -q "$target:$RD/out/lab-audit-*" "$got/"; then
    for f in "$got"/*; do mv -- "$f" "$OUT/$user-$(basename -- "$f")"; done; echo "   saved to $OUT/ as $user-lab-audit-*"; ok=$((ok+1))
  else echo "!! no report came back from $target"; bad=$((bad+1)); fi
  ssh -p "$port" "${OPTS[@]}" "$target" "rm -rf '$RD'" 2>/dev/null
  ssh -p "$port" "${OPTS[@]}" -O exit "$target" 2>/dev/null
done
exec 3<&-
echo; echo "Done: $ok ok, $bad failed. Reports in $OUT:"; ls -1 "$OUT" | sed 's/^/  /'

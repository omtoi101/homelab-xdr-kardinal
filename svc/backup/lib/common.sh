#!/usr/bin/env bash
# lib/common.sh — shared helpers for backup.sh / restore.sh
# Sourced, never executed directly.

# ---------- output ----------
if [[ -t 1 && -z "${NO_COLOR:-}" ]]; then
  C_RED=$'\033[31m'; C_GRN=$'\033[32m'; C_YEL=$'\033[33m'
  C_BLU=$'\033[34m'; C_DIM=$'\033[2m';  C_RST=$'\033[0m'
else
  C_RED=''; C_GRN=''; C_YEL=''; C_BLU=''; C_DIM=''; C_RST=''
fi

QUIET="${QUIET:-0}"

log()  { [[ "$QUIET" == 1 ]] || printf '%s\n' "$*"; }
# printed even under --quiet: results you must see (paths, warnings)
always() { printf '%s\n' "$*"; }
info() { log "${C_BLU}::${C_RST} $*"; }
ok()   { log "${C_GRN}ok${C_RST} $*"; }
warn() { printf '%s\n' "${C_YEL}warning:${C_RST} $*" >&2; }
die()  { printf '%s\n' "${C_RED}error:${C_RST} $*" >&2; exit 1; }
dim()  { log "${C_DIM}$*${C_RST}"; }

# ---------- shared settings ----------
# load_backup_conf <checkout-dir>: source config/backup.conf (which sets and
# exports BACKUP_CONFIG_DIR). Falls back to <checkout-dir> if the file is absent,
# so an older snapshot without it still works.
load_backup_conf() {
  local root="$1" f="$1/config/backup.conf"
  # shellcheck source=/dev/null
  [[ -f "$f" ]] && source "$f"
  export BACKUP_CONFIG_DIR="${BACKUP_CONFIG_DIR:-$root}"
}

# ---------- lab events (opt-in) ----------
# lab_event_arm <action> [COUNTER_VAR ...]
#   When $LAB_SPOOL is set, append ONE lab.event/1 record when this script exits: backup.completed for
#   exit 0, backup.failed otherwise (including ctrl+c / SIGTERM). Counters are read from the named
#   variables AT EXIT, so call it once the run is real (not --dry-run / --list).
#   Counts and status only; never a path or output. It can never fail or slow the run: emit errors are
#   swallowed, and with LAB_SPOOL unset this function does nothing at all.
_COMMON_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
lab_event_arm() {
  [[ -n "${LAB_SPOOL:-}" ]] || return 0
  LAB_EVENT_ACTION="$1"; shift
  LAB_EVENT_VARS=("$@")
  trap '_lab_event_exit "$?"' EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM
}
_lab_event_exit() {
  local rc="$1" typ="backup.completed" v key data=()
  [[ "$rc" -eq 0 ]] || typ="backup.failed"
  data+=("action=${LAB_EVENT_ACTION:-backup}" "exit_code=$rc")
  for v in "${LAB_EVENT_VARS[@]:-}"; do
    [[ -n "$v" ]] || continue
    key="$(printf '%s' "${v#N_}" | tr '[:upper:]' '[:lower:]')"
    data+=("${key}=${!v:-0}")
  done
  # stderr is NOT discarded: if the spool is unwritable the user must hear about it once, not discover
  # months later that nothing was recorded. It still can never fail the run (|| true, return 0).
  python3 "$_COMMON_DIR/emit_event.py" "$typ" --subject "${LAB_EVENT_ACTION:-backup}" "${data[@]}" || true
  return 0
}

# ---------- misc ----------
have() { command -v "$1" >/dev/null 2>&1; }

# sha256 of a file, portably
sha256_of() {
  if have sha256sum; then sha256sum "$1" | cut -d' ' -f1
  elif have shasum;   then shasum -a 256 "$1" | cut -d' ' -f1
  else echo "unavailable"; fi
}

# bytes -> human
human_size() {
  local b="$1"
  if   (( b >= 1048576 )); then printf '%.1fM' "$(echo "scale=1; $b/1048576" | bc 2>/dev/null || echo 0)"
  elif (( b >= 1024 ));    then printf '%.1fK' "$(echo "scale=1; $b/1024"    | bc 2>/dev/null || echo 0)"
  else printf '%sB' "$b"; fi
}

# dir size in bytes (fast, no follow)
du_bytes() { du -sb "$1" 2>/dev/null | cut -f1; }

# ---------- manifest ----------
# Resolve the manifest path relative to the script dir passed in as $1
manifest_path() { printf '%s/config/items.conf' "$1"; }

# Read the manifest as NUL-safe pipe-delimited records, skipping comments/blanks.
# Each emitted line: class|src|dest|treatment   (whitespace around fields trimmed; a trailing ' # comment' is dropped)
read_manifest() {
  local f="$1"
  [[ -f "$f" ]] || die "manifest not found: $f"
  local files=("$f")
  [[ -f "${f%.conf}.local.conf" ]] && files+=("${f%.conf}.local.conf")   # your own additions (gitignored)
  grep -hvE '^[[:space:]]*(#|$)' "${files[@]}" \
    | sed -E 's/[[:space:]]+#.*$//; s/[[:space:]]*\|[[:space:]]*/|/g; s/^[[:space:]]+//; s/[[:space:]]+$//'
}
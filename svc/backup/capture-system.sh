#!/usr/bin/env bash
#
# capture-system.sh — capture the root-only files (privileged half of capture.sh).
#
# capture.sh runs unprivileged, so it cannot read /etc/crypttab, the LUKS
# keyfile, WireGuard keys or saved Wi-Fi PSKs. This script handles exactly the
# manifest class `systemsecret`, and nothing else. Run it yourself:
#
#   sudo ./capture-system.sh
#
# Everything lands in secrets/system/ — the gitignored tree that restic ships.
# NOTHING here is ever safe to commit: it is the key material that unlocks the
# disk. Files are chowned back to the invoking user (SUDO_USER) so restic and
# restore.sh can read them without root, but stay mode 600 / dirs 700.
#
# Usage:
#   sudo ./capture-system.sh             capture every systemsecret item
#   sudo ./capture-system.sh --dry-run   say what would be captured; write nothing
#   ./capture-system.sh --list           print the systemsecret items (no root needed)
#
# Exit status: 0 ok, 1 error.
#
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/common.sh
source "$SCRIPT_DIR/lib/common.sh"
load_backup_conf "$SCRIPT_DIR"

# Nothing written may ever be group/world-readable, even for an instant.
umask 077

DRY_RUN=0
OUT_ROOT="$SCRIPT_DIR"
MANIFEST="$(manifest_path "$SCRIPT_DIR")"

usage() { sed -n '3,19p' "$0" | sed 's/^# \{0,1\}//'; }

list_items() {
  read_manifest "$MANIFEST" | awk -F'|' '$1=="systemsecret" {printf "%-45s -> secrets/%s\n", $2, $3}'
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run)  DRY_RUN=1 ;;
    --list)     list_items; exit 0 ;;
    --config-dir) printf '%s\n' "$BACKUP_CONFIG_DIR"; exit 0 ;;
    --out)      OUT_ROOT="${2:?--out needs a directory}"; shift ;;
    --quiet|-q) QUIET=1 ;;
    --help|-h)  usage; exit 0 ;;
    *)          die "unknown option: $1 (try --help)" ;;
  esac
  shift
done

if [[ "$DRY_RUN" != 1 && "$EUID" -ne 0 ]]; then
  die "must run as root to read these files — use: sudo $0   (or --dry-run / --list)"
fi

# Hand files back to whoever ran sudo, so the unprivileged restic run can read
# them. Falls back to leaving root ownership when not invoked through sudo.
OWNER="${SUDO_USER:-}"
[[ "$OWNER" == "root" ]] && OWNER=""
if [[ -n "$OWNER" ]] && ! id -u "$OWNER" >/dev/null 2>&1; then
  warn "SUDO_USER '$OWNER' does not exist — leaving root ownership"
  OWNER=""
fi

declare -i N_OK=0 N_SKIP=0 N_BYTES=0
[[ "$DRY_RUN" == 1 ]] || lab_event_arm capture-system N_OK N_SKIP N_BYTES   # opt-in: $LAB_SPOOL (sudo drops it: use sudo LAB_SPOOL=... )

capture_secret() {
  local src="$1" dest="$2"
  local target="$OUT_ROOT/secrets/$dest"

  if [[ ! -e "$src" && ! -L "$src" ]]; then
    N_SKIP+=1
    dim "  skip  $src — not present"
    return 0
  fi

  if [[ "$DRY_RUN" == 1 ]]; then
    local kind="file"; [[ -d "$src" ]] && kind="dir "
    log "  would capture  $kind $src -> secrets/$dest"
    return 0
  fi

  mkdir -p -- "$(dirname -- "${target%/}")"

  if [[ -d "$src" ]]; then
    # Same re-capture-in-place trap as capture.sh: `cp -a src dst/` nests inside
    # dst when dst exists. Clear generated output first.
    rm -rf -- "${target%/}"
    cp -a -- "$src" "${target%/}"
    chmod -R u+rwX,go-rwx -- "${target%/}"
  else
    cp -a -- "$src" "$target"
    chmod 600 -- "$target"
  fi

  local size; size="$(du -sb -- "${target%/}" 2>/dev/null | cut -f1)"
  N_BYTES+="${size:-0}"; N_OK+=1
  ok "  $src -> secrets/$dest   ($(human_size "${size:-0}"))"
}

info "backup_computer capture-system ${C_DIM}$(hostname -s 2>/dev/null || echo unknown)${C_RST}"
log  "  mode        $([[ $DRY_RUN == 1 ]] && echo 'dry run' || echo capture)"
log  "  output      $OUT_ROOT/secrets/system/   (gitignored)"
log  ""

while IFS='|' read -r class src dest _; do
  [[ "${class:-}" == "systemsecret" ]] || continue
  capture_secret "$src" "$dest"
done < <(read_manifest "$MANIFEST")

if [[ "$DRY_RUN" == 1 ]]; then
  log ""
  info "dry run — nothing written. $N_SKIP item(s) not present on this machine."
  exit 0
fi

if [[ -d "$OUT_ROOT/secrets" ]]; then
  chmod 700 "$OUT_ROOT/secrets" "$OUT_ROOT/secrets/system" 2>/dev/null || true
  if [[ -n "$OWNER" ]]; then
    chown -R "$OWNER": "$OUT_ROOT/secrets/system" 2>/dev/null \
      || warn "could not chown secrets/system to $OWNER"
    # The files exist but are owned by root otherwise, which restic cannot read.
  fi
fi

always ""
always "${C_GRN}system capture complete${C_RST} — $N_OK item(s), $(human_size "$N_BYTES")"
(( N_SKIP > 0 )) && always "${C_DIM}  $N_SKIP item(s) skipped (absent on this machine)${C_RST}"
always ""
always "${C_YEL}secrets/system/ holds the LUKS keyfile and Wi-Fi/VPN keys.${C_RST}"
always "  - it is gitignored: confirm with  git status --short secrets/   (must print nothing)"
always "  - ship it with restic, never git; delete the bundle after restoring"

#!/usr/bin/env bash
#
# restore.sh — apply a claude_backup snapshot onto this machine.
#
# Usage:
#   ./restore.sh                       restore from the snapshot this script lives in
#   ./restore.sh --snapshot DIR        restore from a snapshot directory
#   ./restore.sh --archive FILE.tar.gz extract to a temp dir first, then restore
#   ./restore.sh --dry-run             show the plan, change nothing
#   ./restore.sh --only core           restore only one class (core|memory|extras|desktop|secrets)
#   ./restore.sh --no-backup           skip the pre-restore safety copy (not advised)
#   ./restore.sh --plugins             also run restore-plugins.sh at the end
#
# Safety model
#   * Every file we are about to overwrite is first copied to
#     ~/.claude-restore-backup-<timestamp>/ preserving its relative path.
#   * `~/.claude.json` is MERGED, never overwritten — a fresh machine's
#     machineID / onboarding state must survive.
#   * Nothing is deleted. Absent files are created; present files are replaced
#     (after the safety copy) or merged.
#
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
LIB_DIR="$SCRIPT_DIR/lib"; [[ -f "$LIB_DIR/common.sh" ]] || LIB_DIR="$SCRIPT_DIR/../lib"   # snapshot / repo
if [[ -f "$LIB_DIR/common.sh" ]]; then
  # shellcheck source=../lib/common.sh
  source "$LIB_DIR/common.sh"
else
  die "lib/common.sh not found next to restore.sh"
fi

# We may be writing live credentials (secrets/) and copying existing ones into
# the safety backup.  Keep directories 0700 and files 0600 throughout; the
# archive-extraction tempdir from mktemp is already 0700.
umask 077

SNAPSHOT="$SCRIPT_DIR"
ARCHIVE=""
DRY_RUN=0
DO_BACKUP=1
RUN_PLUGINS=0
ONLY=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --snapshot)  SNAPSHOT="${2:?--snapshot needs a directory}"; shift ;;
    --archive)   ARCHIVE="${2:?--archive needs a file}"; shift ;;
    --dry-run)   DRY_RUN=1 ;;
    --no-backup) DO_BACKUP=0 ;;
    --plugins)   RUN_PLUGINS=1 ;;
    --only)      ONLY="${2:?--only needs a class}"; shift ;;
    --quiet|-q)  QUIET=1 ;;
    --help|-h)   sed -n '3,21p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *)           die "unknown option: $1 (try --help)" ;;
  esac
  shift
done

# accept the friendlier plural for the secrets class
[[ "$ONLY" == "secrets" ]] && ONLY="secret"

PY="$(command -v python3 || true)"
[[ -n "$PY" ]] || die "python3 is required"

# ------------------------------------------------------- unpack if archived
CLEANUP=""
if [[ -n "$ARCHIVE" ]]; then
  [[ -f "$ARCHIVE" ]] || die "archive not found: $ARCHIVE"
  TMP="$(mktemp -d)"
  CLEANUP="$TMP"
  info "extracting $(basename "$ARCHIVE")"
  tar -xzf "$ARCHIVE" -C "$TMP"
  SNAPSHOT="$TMP/$(ls "$TMP" | head -1)"
  trap '[[ -n "$CLEANUP" ]] && rm -rf "$CLEANUP"' EXIT
fi

[[ -d "$SNAPSHOT" ]] || die "snapshot directory not found: $SNAPSHOT"
ITEMS="$SNAPSHOT/items.conf"
[[ -f "$ITEMS" ]] || ITEMS="$(manifest_path "$SCRIPT_DIR")"

STAMP="$(date +%Y%m%d-%H%M%S)"
SAFETY="$HOME/.claude-restore-backup-$STAMP"

info "claude_backup restore"
log  "  snapshot    $SNAPSHOT"
log  "  target home $HOME"
log  "  dry run     $([[ $DRY_RUN == 1 ]] && echo yes || echo no)"
log  "  safety copy $([[ $DO_BACKUP == 1 ]] && echo "$SAFETY" || echo disabled)"
log  ""

declare -i N_WRITTEN=0 N_MERGED=0 N_MISSING=0

# Back up whatever currently occupies $1 (an absolute path under $HOME).
safety_copy() {
  local dest_abs="$1"
  [[ "$DO_BACKUP" == 1 ]] || return 0
  [[ -e "$dest_abs" || -L "$dest_abs" ]] || return 0
  local rel="${dest_abs#"$HOME"/}"
  [[ "$rel" == "$dest_abs" ]] && rel="$(basename "$dest_abs")"
  mkdir -p "$SAFETY/$(dirname -- "$rel")"
  cp -a -- "$dest_abs" "$(dirname -- "$SAFETY/$rel")/" 2>/dev/null || true
}

restore_one() {
  local class="$1" src="$2" dest="$3"
  local from="$SNAPSHOT/$dest"
  local to_path="${src/#\~/$HOME}"
  [[ "$to_path" != /* ]] && to_path="$HOME/$to_path"

  if [[ ! -e "$from" && ! -L "$from" ]]; then
    N_MISSING+=1
    dim "  absent  $dest (not in snapshot)"
    return 0
  fi

  # --- special case: merge, don't clobber --------------------------------
  if [[ "$dest" == "claude/claude.json" ]]; then
    if [[ "$DRY_RUN" == 1 ]]; then
      log "  would merge  claude/claude.json -> $HOME/.claude.json"
      "$PY" "$LIB_DIR/merge_claude_json.py" "$from" "$HOME/.claude.json" --dry-run 2>/dev/null || true
      return 0
    fi
    safety_copy "$HOME/.claude.json"
    "$PY" "$LIB_DIR/merge_claude_json.py" "$from" "$HOME/.claude.json" \
      || warn "merge of .claude.json reported an error"
    N_MERGED+=1
    return 0
  fi

  # --- symlink fidelity: preserve links that point at files we also restore
  if [[ "$class" == memory && -d "$from" && "$dest" == claude/projects/ ]]; then
    # project memory only: back up and write each <project>/memory dir, never the whole projects/ tree
    local m proj
    for m in "$from"/*/memory; do
      [[ -d "$m" ]] || continue
      proj="$(basename -- "$(dirname -- "$m")")"
      if [[ "$DRY_RUN" == 1 ]]; then
        log "  would write  [memory] $proj/memory -> $to_path/$proj/memory"
        continue
      fi
      safety_copy "$to_path/$proj/memory"
      mkdir -p "$to_path/$proj/memory"
      cp -a -- "$m/." "$to_path/$proj/memory/"
      N_WRITTEN+=1
      ok "  dir    .claude/projects/$proj/memory"
    done
    return 0
  fi

  if [[ -L "$from" ]]; then
    local ltarget; ltarget="$(readlink "$from")"
    if [[ "$DRY_RUN" == 1 ]]; then
      log "  would link   $src -> $ltarget"
      return 0
    fi
    safety_copy "$to_path"
    mkdir -p "$(dirname -- "$to_path")"
    rm -rf -- "$to_path"
    ln -s -- "$ltarget" "$to_path"
    N_WRITTEN+=1
    ok "  link   $src -> $ltarget"
    return 0
  fi

  if [[ "$DRY_RUN" == 1 ]]; then
    local kind="file"; [[ -d "$from" ]] && kind="dir "
    log "  would write  [$class] $kind $dest -> $to_path"
    return 0
  fi

  safety_copy "$to_path"
  mkdir -p "$(dirname -- "$to_path")"

  if [[ -d "$from" ]]; then
    # Merge directory trees so we don't destroy anything the machine already has
    # (e.g. extra skills, extra plans).
    mkdir -p "$to_path"
    cp -a -- "$from/." "$to_path/"
    N_WRITTEN+=1
    ok "  dir    $src"
  else
    rm -f -- "$to_path"
    cp -a -- "$from" "$to_path"
    N_WRITTEN+=1
    ok "  file   $src"
  fi

  # restore tight permissions on anything that came out of secrets/
  if [[ "$class" == "secret" ]]; then
    chmod 600 "$to_path" 2>/dev/null || true
    warn "  restored a SECRET to $to_path (mode 600)"
  fi
}

# ------------------------------------------------------------------- run
while IFS='|' read -r class src dest _; do   # 4th manifest field (treatment) is only used by backup.sh
  [[ -z "${class:-}" ]] && continue
  [[ -n "$ONLY" && "$class" != "$ONLY" ]] && continue
  case "$class" in
    core|memory|extras|desktop) restore_one "$class" "$src" "$dest" ;;
    secret)
      if [[ -d "$SNAPSHOT/secrets" && -n "$(ls -A "$SNAPSHOT/secrets" 2>/dev/null)" ]]; then
        restore_one secret "$src" "secrets/$dest"
      fi
      ;;
  esac
done < <(read_manifest "$ITEMS")

# ------------------------------------------------------------------ report
# Always printed, even under --quiet.
always ""
if [[ "$DRY_RUN" == 1 ]]; then
  always "${C_GRN}dry run complete${C_RST} — nothing changed."
else
  always "${C_GRN}restore complete${C_RST} — $N_WRITTEN written, $N_MERGED merged, $N_MISSING absent"
  [[ "$DO_BACKUP" == 1 && -d "$SAFETY" ]] && \
    always "  previous config saved to $SAFETY"
fi

if [[ "$RUN_PLUGINS" == 1 && -x "$SNAPSHOT/restore-plugins.sh" ]]; then
  log ""
  info "reinstalling plugins"
  if [[ "$DRY_RUN" == 1 ]]; then
    dim "  (skipped in dry run) $SNAPSHOT/restore-plugins.sh"
  else
    "$SNAPSHOT/restore-plugins.sh" || warn "some plugin steps failed — re-run to retry"
  fi
fi

always ""
always "next steps:"
always "${C_DIM}  1. review redacted values:  grep -rn __REDACTED ~/.bashrc ~/.claude/settings.json${C_RST}"
always "${C_DIM}  2. if you restored secrets/, delete the bundle now.${C_RST}"
always "${C_DIM}  3. install plugins:         $SNAPSHOT/restore-plugins.sh${C_RST}"
always "${C_DIM}  4. reload your shell:       source ~/.bashrc${C_RST}"
always "${C_DIM}  5. verify:                   claude --version && claude plugin list${C_RST}"
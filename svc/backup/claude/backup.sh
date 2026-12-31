#!/usr/bin/env bash
#
# backup.sh — snapshot this machine's Claude Code / agent environment.
#
# Produces, under snapshots/:
#   <host>-<timestamp>/          the snapshot itself (human-browsable)
#   <host>-<timestamp>.tar.gz    the same thing, compressed, for moving around
#
# Usage:
#   ./backup.sh                     core + extras, secrets redacted
#   ./backup.sh --with-secrets      also write a gitignored secrets/ bundle
#   ./backup.sh --desktop           include WM/GUI configs (.i3, polybar, ...)
#   ./backup.sh --all               --with-secrets --desktop
#   ./backup.sh --no-tar            skip the tarball
#   ./backup.sh --label mylabel     suffix the snapshot name
#   ./backup.sh --out DIR           write snapshots somewhere else
#   ./backup.sh --dry-run           report what would be captured, write nothing
#   ./backup.sh --list              print the manifest and exit
#   ./backup.sh --claude-only       Claude Code only: core + memory (no codex/gemini/opencode extras)
#
# Classes: core (shell + Claude Code), memory (Claude Code project memory ~/.claude/projects/*/memory and
# ~/.basic-memory; never the transcripts), extras (other agent tooling), desktop, secret. With LAB_SPOOL set, one
# lab.event/1 backup.completed / backup.failed is written when the run ends (counts only).
#
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
# The shared backup library: beside this script inside a snapshot (self-restoring), svc/backup/lib in the repo.
LIB_DIR="$SCRIPT_DIR/lib"; [[ -f "$LIB_DIR/common.sh" ]] || LIB_DIR="$SCRIPT_DIR/../lib"
# shellcheck source=../lib/common.sh
source "$LIB_DIR/common.sh"

# Nothing this script writes should ever be group/world-readable, even briefly.
# With --with-secrets the snapshot holds live credentials, and `cp -a` would
# otherwise preserve a 0644 source mode (e.g. .bashrc) straight into secrets/.
# umask alone does not beat `cp -a`, but it does force every directory we create
# to 0700 — which blocks other users from traversing into secrets/ at all,
# regardless of the file modes inside.  Per-file chmod in capture() then closes
# the remaining window.
umask 077

WITH_SECRETS=0
INCLUDE_DESKTOP=0
CLAUDE_ONLY=0
MAKE_TAR=1
DRY_RUN=0
OUT_ROOT="$SCRIPT_DIR/snapshots"
LABEL=""

usage() { sed -n '3,19p' "$0" | sed 's/^# \{0,1\}//'; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --with-secrets) WITH_SECRETS=1 ;;
    --desktop)      INCLUDE_DESKTOP=1 ;;
    --claude-only)  CLAUDE_ONLY=1 ;;
    --all)          WITH_SECRETS=1; INCLUDE_DESKTOP=1 ;;
    --no-tar)       MAKE_TAR=0 ;;
    --dry-run)      DRY_RUN=1 ;;
    --list)         read_manifest "$(manifest_path "$SCRIPT_DIR")"; exit 0 ;;
    --label)        LABEL="${2:?--label needs a value}"; shift ;;
    --out)          OUT_ROOT="${2:?--out needs a directory}"; shift ;;
    --quiet|-q)     QUIET=1 ;;
    --help|-h)      usage; exit 0 ;;
    *)              die "unknown option: $1 (try --help)" ;;
  esac
  shift
done

MANIFEST="$(manifest_path "$SCRIPT_DIR")"
REDACT="$LIB_DIR/redact.py"
PY="$(command -v python3 || true)"
[[ -n "$PY" ]] || die "python3 is required (used for redaction and JSON handling)"

# ---------------------------------------------------------------- snapshot id
HOST="$(hostname -s 2>/dev/null || echo unknown-host)"
TS="$(date +%Y%m%d-%H%M%S)"
NAME="$HOST-$TS${LABEL:+-$LABEL}"
STAGE="$OUT_ROOT/$NAME"
[[ "$DRY_RUN" == 1 ]] && STAGE="$OUT_ROOT/$NAME(dry-run)"

# ---------------------------------------------------------------- counters
declare -i N_FILES=0 N_REDACTED=0 N_SECRET=0 N_SKIPPED=0 N_BYTES=0
SKIPPED_LIST=()

# Copy one manifest entry. Args: class src dest treatment
capture() {
  local class="$1" src="$2" dest="$3" treatment="$4"
  local abs="${src/#\~/$HOME}"
  [[ "$abs" != /* ]] && abs="$HOME/$abs"
  local target="$STAGE/$dest"

  if [[ ! -e "$abs" && ! -L "$abs" ]]; then
    N_SKIPPED+=1
    SKIPPED_LIST+=("$src  (missing)")
    dim "  skip  $src — not present"
    return 0
  fi

  if [[ "$DRY_RUN" == 1 ]]; then
    local kind="file"; [[ -d "$abs" ]] && kind="dir "
    log "  would capture  [$class] $kind $src -> $dest   ($treatment)"
    return 0
  fi

  mkdir -p "$(dirname -- "$target")"

  if [[ -d "$abs" && "$treatment" == memory ]]; then
    # ~/.claude/projects holds every session transcript; keep only each project's memory/ dir.
    local m proj n=0
    for m in "$abs"/*/memory; do
      [[ -d "$m" ]] || continue
      proj="$(basename -- "$(dirname -- "$m")")"
      mkdir -p "$target/$proj"
      cp -a -- "$m" "$target/$proj/"
      n=$((n + 1))
    done
    local size=0; [[ -d "$target" ]] && size="$(du_bytes "$target")"
    N_BYTES+="$size"; N_FILES+=1
    ok "  dir   $src -> $dest   ($n project memory dir(s), $(human_size "$size"))"
    return 0
  fi

  if [[ -d "$abs" ]]; then
    # `cp -a` preserves symlinks, which is what keeps ~/.claude/skills working:
    # its entries point at ../../.agents/skills/*, and that relative shape
    # survives the round trip.
    cp -a -- "$abs" "$target"
    local size; size="$(du_bytes "$target")"
    N_BYTES+="$size"; N_FILES+=1
    ok "  dir   $src -> $dest   ($(human_size "$size"), $treatment)"
    return 0
  fi

  case "$treatment" in
    redact)
      local before after
      before="$(sha256_of "$abs")"
      "$PY" "$REDACT" "$abs" > "$target"
      after="$(sha256_of "$target")"
      N_FILES+=1; N_BYTES+="$(stat -c%s "$target" 2>/dev/null || echo 0)"
      if [[ "$before" != "$after" ]]; then
        N_REDACTED+=1
        ok "  file  ${src} -> $dest   ${C_YEL}(secrets redacted)${C_RST}"
      else
        ok "  file  $src -> $dest"
      fi
      ;;
    filter)
      "$PY" "$REDACT" --json-claude < "$abs" > "$target"
      N_FILES+=1; N_BYTES+="$(stat -c%s "$target" 2>/dev/null || echo 0)"
      ok "  file  $src -> $dest   (portable subset)"
      ;;
    plain)
      cp -a -- "$abs" "$target"
      N_FILES+=1; N_BYTES+="$(du_bytes "$target")"
      ok "  file  $src -> $dest"
      ;;
    *) die "unknown treatment '$treatment' for $src" ;;
  esac

  # Lock down credential files the instant they land, rather than relying on a
  # single chmod -R at the end of the run: `cp -a` preserves the source mode, so
  # a 0644 .bashrc would otherwise sit readable in secrets/ for the whole backup.
  if [[ "$class" == "secret" ]]; then
    if [[ -d "$target" ]]; then
      chmod -R u+rwX,go-rwx -- "$target" 2>/dev/null || true
    else
      chmod 600 -- "$target" 2>/dev/null || true
    fi
  fi
}

# --------------------------------------------------------------------- run
[[ "$CLAUDE_ONLY" == 1 ]] && INCLUDE_DESKTOP=0
[[ "$DRY_RUN" == 1 ]] || lab_event_arm "$([[ "$CLAUDE_ONLY" == 1 ]] && echo claude-backup || echo agent-backup)" N_FILES N_REDACTED N_SKIPPED
info "claude_backup ${C_DIM}$NAME${C_RST}"
log  "  host        $HOST"
log  "  stage       $STAGE"
log  "  secrets     $([[ $WITH_SECRETS == 1 ]] && echo 'YES (gitignored bundle)' || echo 'no (redacted only)')"
log  "  desktop     $([[ $INCLUDE_DESKTOP == 1 ]] && echo yes || echo no)"
log  ""

while IFS='|' read -r class src dest treatment; do
  [[ -z "${class:-}" ]] && continue
  case "$class" in
    core)    capture "$class" "$src" "$dest" "$treatment" ;;
    memory)  capture "$class" "$src" "$dest" "$treatment" ;;
    extras)  [[ "$CLAUDE_ONLY" == 1 ]] || capture "$class" "$src" "$dest" "$treatment" ;;
    desktop) [[ "$INCLUDE_DESKTOP" == 1 ]] && capture "$class" "$src" "$dest" "$treatment" ;;
    secret)  if [[ "$WITH_SECRETS" == 1 ]]; then
               capture "$class" "$src" "secrets/$dest" "$treatment"
               [[ -e "$HOME/${src#\~}" || -e "$HOME/$src" ]] && N_SECRET+=1
             fi ;;
    *)       warn "unknown class '$class' for $src" ;;
  esac
done < <(read_manifest "$MANIFEST")

if [[ "$DRY_RUN" == 1 ]]; then
  log ""
  info "dry run — nothing written. $N_SKIPPED item(s) not present on this machine."
  exit 0
fi

# ------------------------------------------------------------- secret guard
if [[ "$WITH_SECRETS" == 1 ]]; then
  cat > "$STAGE/secrets/SECRETS.md" <<'EOF'
# secrets/

This directory holds **unredacted copies** of credential-bearing files
(shell environment, OAuth tokens, git credentials).

- It is listed in ../.gitignore — never commit or push it.
- Transfer it out-of-band (scp, encrypted archive, password manager).
- After restoring on a new machine, delete it.

If it is ever exposed: rotate the OpenRouter key, the Claude credentials,
`gh auth logout`, and the Gemini/Codex OAuth grants.
EOF
  chmod -R go-rwx "$STAGE/secrets" 2>/dev/null || true
  warn "secrets/ written with unredacted credentials — keep it off any remote."
fi

# --------------------------------------------------- generated restore assets
{
  info "generating restore assets"
  "$PY" "$LIB_DIR/gen_plugin_restore.py" "$STAGE" > "$STAGE/restore-plugins.sh"
  chmod +x "$STAGE/restore-plugins.sh"
  ok "  restore-plugins.sh"

  cp -- "$SCRIPT_DIR/restore.sh" "$STAGE/restore.sh"
  cp -a -- "$LIB_DIR" "$STAGE/lib"
  cp -- "$SCRIPT_DIR/config/items.conf" "$STAGE/items.conf"
  ok "  restore.sh + lib/ (snapshot is self-restoring)"
}

# ------------------------------------------------------------------ manifest
{
  echo "# claude_backup manifest"
  echo "snapshot:  $NAME"
  echo "host:      $HOST"
  echo "created:   $(date -Iseconds)"
  echo "secrets:   $([[ $WITH_SECRETS == 1 ]] && echo included || echo redacted-and-excluded)"
  echo "desktop:   $([[ $INCLUDE_DESKTOP == 1 ]] && echo included || echo excluded)"
  echo
  echo "## contents"
  printf '%-10s %-10s %s\n' SIZE SHA256 PATH
  ( cd "$STAGE" && find . -type f ! -name MANIFEST.txt -printf '%s\t%p\n' 2>/dev/null \
      | sort -k2 | while IFS=$'\t' read -r size path; do
          printf '%-10s %-10s %s\n' "$(human_size "$size")" "$(sha256_of "$STAGE/${path#./}" | cut -c1-10)" "${path#./}"
        done )
  echo
  if (( ${#SKIPPED_LIST[@]} > 0 )); then
    echo "## not present on this machine"
    printf '  %s\n' "${SKIPPED_LIST[@]}"
  fi
} > "$STAGE/MANIFEST.txt"

# -------------------------------------------------------------------- tarball
TARBALL=""
if [[ "$MAKE_TAR" == 1 ]]; then
  TARBALL="$OUT_ROOT/$NAME.tar.gz"
  info "compressing"
  tar -czf "$TARBALL" -C "$OUT_ROOT" "$NAME"
  ok "  $(basename "$TARBALL")  ($(human_size "$(du_bytes "$TARBALL")"))"
fi

# --------------------------------------------------------------------- report
# Always printed, even under --quiet — these are the results you need.
always ""
always "${C_GRN}snapshot ready${C_RST} — $N_FILES item(s), $(human_size "$N_BYTES")"
(( N_REDACTED > 0 )) && always "${C_DIM}  $N_REDACTED file(s) had secrets redacted${C_RST}"
(( N_SECRET > 0 ))   && always "${C_DIM}  secrets bundle written (gitignored, mode 600)${C_RST}"
(( N_SKIPPED > 0 ))  && always "${C_DIM}  $N_SKIPPED item(s) skipped (absent on this machine)${C_RST}"
always ""
always "  snapshot  $STAGE"
[[ -n "$TARBALL" ]] && always "  tarball   $TARBALL"
always ""
always "  restore on another machine:"
always "${C_DIM}    tar -xzf $(basename "${TARBALL:-$NAME.tar.gz}") && cd $NAME && ./restore.sh --dry-run${C_RST}"
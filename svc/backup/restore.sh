#!/usr/bin/env bash
#
# restore.sh — apply this snapshot onto a freshly installed target.
#
# The snapshot is a REORGANISED tree (.bashrc lives at home/shell/bashrc), so it
# cannot be bulk-copied: config/items.conf holds the mapping, and this script is
# what applies it. It is the counterpart to capture.sh and reads the same
# manifest, plus config/restore.conf for the fine-grained selection policy.
#
# Usage:
#   ./restore.sh --list                     show every item, its tier and its size
#   ./restore.sh --config-dir               print BACKUP_CONFIG_DIR and exit
#   ./restore.sh --dry-run                  show the plan; change nothing
#   ./restore.sh --apply                    write files (default is --dry-run)
#
#   ./restore.sh --snapshot DIR             restore from a copy of this repo
#                                           (e.g. a network mount on the target)
#   ./restore.sh --class core,desktop       only these classes (comma-separated)
#   ./restore.sh --exclude GLOB             deselect an item that is on by default
#                                           (repeatable; also accepts class:NAME)
#   ./restore.sh --include-optional         also restore optional-tier items
#   ./restore.sh --include GLOB             opt in one optional item by pattern
#   ./restore.sh --force                    also restore `never`-tier items
#   ./restore.sh --threshold 5M             size cut-off above which an item is
#                                           treated as large (default 5M)
#   ./restore.sh --suffix restore-new       extension for sidecar files
#   ./restore.sh --replace                  overwrite an existing file in place
#                                           (DESTRUCTIVE — off by default; the old file is
#                                           kept as <path>.restore-bak-<stamp>)
#   ./restore.sh --only-missing             only create absent files; every existing file is
#                                           left untouched, with no sidecar written
#
# Restoring from a backup image, or as a different user
#   ./restore.sh --image FILE               use a ./backups/backup-*.tar.{zst,xz,gz} image: the sha256
#                                           sidecar is checked first, the image is extracted to a private
#                                           scratch dir, and the normal restore below runs on that
#   ./restore.sh --image FILE --info        print the image's metadata + contents; change nothing
#   ./restore.sh --image FILE --verify      check the sha256 only
#   ./restore.sh --no-verify                (with --image) accept an image that has no .sha256 sidecar;
#                                           a MISMATCH is always fatal
#   ./restore.sh --list-backups [DIR...]    images in ./backups (or DIR) and snapshots under ./snapshots
#   ./restore.sh --user NAME                the account to restore for (default: $USER)
#   ./restore.sh --home PATH                its home (default: $HOME; files are written under $HOME)
#   ./restore.sh --map OLD=NEW              extra remap; /old/path=/new/path or oldname=newname (repeatable)
#   ./restore.sh --no-remap                 restore text exactly as captured (also: BACKUP_REMAP=0)
#   ./restore.sh --keep-scratch             do not delete the scratch dir afterwards (it may hold secrets)
#   The source user/host/home are read from SOURCE.json / BACKUP-META.json, or inferred from the
#   snapshot's text for older snapshots. /home/<olduser> becomes your home and the username is
#   rewritten in unambiguous spots only; binary files are never touched. --dry-run prints what
#   would be remapped. Details: docs/backup-image.md.
#
# Non-destructive by default
#   A file that already exists on the target is NEVER replaced in place. When it
#   differs from the snapshot it is written beside it as
#   `<path>.<suffix>` (default `.restore-new`), so the installer's version stays
#   exactly where it was. This is pacman's own `.pacnew` convention.
#
#   Files the target's package manager owns are detected with `pacman -Qo` and
#   reported as such in the plan, so you know a sidecar is "a change to a
#   package file", not to a stray dotfile.
#
# Tiers (config/restore.conf)
#   default   restored, deselectable with --exclude
#   optional  skipped unless --include-optional / --include: large items, boot-
#             adjacent config, credentials, userdata
#   never     skipped unless --force: the four files that can stop a boot
#
# Exit status: 0 ok, 1 error.
#
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
if [[ -f "$SCRIPT_DIR/lib/common.sh" ]]; then
  # shellcheck source=lib/common.sh
  source "$SCRIPT_DIR/lib/common.sh"
  load_backup_conf "$SCRIPT_DIR"
else
  die "lib/common.sh not found next to restore.sh"
fi

# ------------------------------------------------------------------- options
SNAPSHOT="$SCRIPT_DIR"
APPLY=0
LIST_ONLY=0
CLASSES=""
INCLUDE_OPTIONAL=0
FORCE=0
REPLACE=0
ONLY_MISSING=0
THRESHOLD=5242880              # 5 MiB
SUFFIX="restore-new"
IMAGE=""
INFO_ONLY=0
VERIFY_ONLY=0
NO_VERIFY=0
LIST_BACKUPS=0
BACKUP_DIRS=()
NO_REMAP=0
[[ "${BACKUP_REMAP:-1}" == 0 ]] && NO_REMAP=1
KEEP_SCRATCH=0
REMAP_USER=""
REMAP_HOME=""
REMAP_MAPS=()
SCRATCH=""
INCLUDE_PATS=()
EXCLUDE_PATS=()

usage() { sed -n '3,68p' "$0" | sed 's/^# \{0,1\}//'; }

parse_size() {
  local s="$1"
  case "$s" in
    *[Kk]) printf '%s' $(( ${s%[Kk]} * 1024 )) ;;
    *[Mm]) printf '%s' $(( ${s%[Mm]} * 1024 * 1024 )) ;;
    *[Gg]) printf '%s' $(( ${s%[Gg]} * 1024 * 1024 * 1024 )) ;;
    ''|*[!0-9]*) die "bad size: $s (use e.g. 512K, 5M, 2G)" ;;
    *)     printf '%s' "$s" ;;
  esac
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --snapshot)        SNAPSHOT="${2:?--snapshot needs a directory}"; shift ;;
    --apply)           APPLY=1 ;;
    --dry-run)         APPLY=0 ;;
    --list)            LIST_ONLY=1 ;;
    --config-dir)      printf '%s\n' "$BACKUP_CONFIG_DIR"; exit 0 ;;
    --class)           CLASSES="${2:?--class needs a list}"; shift ;;
    --include-optional|-i) INCLUDE_OPTIONAL=1 ;;
    --include)         INCLUDE_PATS+=("${2:?--include needs a pattern}"); shift ;;
    --exclude)         EXCLUDE_PATS+=("${2:?--exclude needs a pattern}"); shift ;;
    --force)           FORCE=1 ;;
    --replace)         REPLACE=1 ;;
    --only-missing)    ONLY_MISSING=1 ;;
    --threshold)       THRESHOLD="$(parse_size "${2:?--threshold needs a size}")"; shift ;;
    --suffix)          SUFFIX="${2:?--suffix needs a value}"; shift ;;
    --image)           IMAGE="${2:?--image needs a file}"; shift ;;
    --info)            INFO_ONLY=1 ;;
    --verify)          VERIFY_ONLY=1 ;;
    --no-verify)       NO_VERIFY=1 ;;
    --list-backups)    LIST_BACKUPS=1
                       while [[ $# -gt 1 && "$2" != -* ]]; do BACKUP_DIRS+=("$2"); shift; done ;;
    --user)            REMAP_USER="${2:?--user needs an account name}"; shift ;;
    --home)            REMAP_HOME="${2:?--home needs a path}"; shift ;;
    --map)             REMAP_MAPS+=("${2:?--map needs OLD=NEW}"); shift ;;
    --no-remap)        NO_REMAP=1 ;;
    --keep-scratch)    KEEP_SCRATCH=1 ;;
    --quiet|-q)        QUIET=1 ;;
    --help|-h)         usage; exit 0 ;;
    *)                 die "unknown option: $1 (try --help)" ;;
  esac
  shift
done

[[ "$APPLY" == 1 && "$LIST_ONLY" == 1 ]] && die "--list and --apply are mutually exclusive"
[[ "$APPLY" == 1 && ( "$INFO_ONLY" == 1 || "$VERIFY_ONLY" == 1 ) ]] && die "--info/--verify only look; they cannot be combined with --apply"
[[ -n "$IMAGE" && "$SNAPSHOT" != "$SCRIPT_DIR" ]] && die "--image and --snapshot are mutually exclusive"
[[ "$VERIFY_ONLY" == 1 && -z "$IMAGE" ]] && die "--verify needs --image FILE"

# python3: image handling, the user remap and the ~/.claude.json merge. Defined up here because
# this script runs under `set -u`.
PY="$(command -v python3 || true)"
IMGTOOL="$SCRIPT_DIR/lib/backup_images.py"
IDTOOL="$SCRIPT_DIR/lib/identity.py"

# A private scratch dir for an extracted image / the remapped copy. Removed on exit unless
# --keep-scratch: it can hold unredacted secrets when the image was made with --with-secrets.
make_scratch() {
  [[ -n "$SCRATCH" ]] && return 0
  SCRATCH="$(mktemp -d "${TMPDIR:-/tmp}/restore-scratch.XXXXXX")"
  chmod 700 -- "$SCRATCH"
}
cleanup_scratch() {
  [[ -n "$SCRATCH" && -d "$SCRATCH" && "$(basename -- "$SCRATCH")" == restore-scratch.* ]] || return 0
  if [[ "$KEEP_SCRATCH" == 1 ]]; then
    printf '%s\n' "scratch kept: $SCRATCH (delete it when done; it may hold secrets)" >&2
  else
    rm -rf -- "$SCRATCH"
  fi
}
trap cleanup_scratch EXIT

if [[ "$LIST_BACKUPS" == 1 ]]; then
  [[ -n "$PY" ]] || die "python3 is required for --list-backups"
  exec "$PY" "$IMGTOOL" list "${BACKUP_DIRS[@]:-backups}"
fi

if [[ -n "$IMAGE" ]]; then
  [[ -n "$PY" ]] || die "python3 is required to read a backup image"
  [[ -f "$IMAGE" ]] || die "no such image: $IMAGE"
  IMAGE="$(realpath -- "$IMAGE")"
  if [[ "$INFO_ONLY" == 1 ]]; then
    "$PY" "$IMGTOOL" info "$IMAGE" || exit 1
    "$PY" "$IMGTOOL" verify "$IMAGE" --allow-missing || exit 1
    exit 0
  fi
  if [[ "$NO_VERIFY" == 1 ]]; then
    "$PY" "$IMGTOOL" verify "$IMAGE" --allow-missing || die "image failed verification — refusing to use it"
  else
    "$PY" "$IMGTOOL" verify "$IMAGE" || die "image not verified — refusing to use it (no .sha256 sidecar? use --no-verify to accept an unchecked image)"
  fi
  [[ "$VERIFY_ONLY" == 1 ]] && exit 0
  make_scratch
  SNAPSHOT="$("$PY" "$IMGTOOL" extract "$IMAGE" --dest "$SCRATCH/image")" \
    || die "could not extract $IMAGE"
  SNAPSHOT_LABEL="$IMAGE"
  [[ "$QUIET" == 1 ]] || printf '%s\n' "image      $IMAGE (sha256 ok, extracted to a scratch dir)"
fi

# --------------------------------------------------------------- the snapshot
# Resolve into a separate variable: `SNAPSHOT="$(...)" || die "... $SNAPSHOT"` has
# already blanked SNAPSHOT by the time die runs, so the message named nothing.
SNAPSHOT_ARG="$SNAPSHOT"
SNAPSHOT="$(cd -- "$SNAPSHOT_ARG" 2>/dev/null && pwd)" \
  || die "snapshot directory not found: $SNAPSHOT_ARG"
SNAPSHOT_LABEL="${SNAPSHOT_LABEL:-$SNAPSHOT}"
ITEMS="$(manifest_path "$SNAPSHOT")"
CONF="$SNAPSHOT/config/restore.conf"
[[ -f "$ITEMS" ]] || die "no config/items.conf in snapshot: $SNAPSHOT"
[[ -d "$SNAPSHOT/home" || -d "$SNAPSHOT/system" ]] \
  || die "snapshot looks wrong (no home/ or system/): $SNAPSHOT"
[[ -f "$CONF" ]] || warn "no config/restore.conf in snapshot — every item defaults on"

# Restoring $HOME onto itself from the working copy is pointless and confusing.
[[ "$SNAPSHOT" == "$HOME" ]] && die "snapshot is \$HOME itself; point --snapshot at the copy"

if [[ "$INFO_ONLY" == 1 ]]; then      # a plain snapshot directory: say whose it is
  [[ -n "$PY" ]] || die "python3 is required for --info"
  info "snapshot — $SNAPSHOT_LABEL"
  "$PY" "$IDTOOL" source "$SNAPSHOT"
  exit 0
fi

# ---------------------------------------------------------- user/home remap
# The snapshot names its original user and home (/home/sam). Rewrite those for whoever is
# restoring, in a COPY under the scratch dir; the snapshot itself is never modified, and the rest
# of this script then runs on the copy unchanged. Without python3 the restore still works, as-is.
if [[ "$NO_REMAP" == 1 ]]; then
  log "remap      off (--no-remap)"
elif [[ -z "$PY" ]]; then
  warn "python3 not found — restoring without user/home remap"
else
  make_scratch
  rargs=(remap "$SNAPSHOT" --dest "$SCRATCH/remapped")
  [[ -n "$REMAP_USER" ]] && rargs+=(--user "$REMAP_USER")
  [[ -n "$REMAP_HOME" ]] && rargs+=(--home "$REMAP_HOME")
  for _m in "${REMAP_MAPS[@]:-}"; do [[ -n "$_m" ]] && rargs+=(--map "$_m"); done
  [[ "$QUIET" == 1 ]] && rargs+=(--quiet)
  rc=0
  "$PY" "$IDTOOL" "${rargs[@]}" || rc=$?
  case "$rc" in
    0)  SNAPSHOT="$SCRATCH/remapped" ;;
    10) : ;;                                    # source == target: nothing to rewrite
    *)  die "user/home remap failed (see above); re-run with --no-remap to restore text as captured" ;;
  esac
  ITEMS="$(manifest_path "$SNAPSHOT")"
  CONF="$SNAPSHOT/config/restore.conf"
fi

# ------------------------------------------------------------------- policy
# Rule lines from restore.conf, whitespace-trimmed, comments dropped.
read_restore_conf() {
  local f="$1"
  [[ -f "$f" ]] || return 0
  grep -vE '^[[:space:]]*(#|$)' "$f" \
    | sed -E 's/[[:space:]]*\|[[:space:]]*/|/g; s/^[[:space:]]+//; s/[[:space:]]+$//'
}

# rel_match <rel> <pattern>  -> 0 on match
# A pattern ending in `/*` also matches the directory item itself, because a
# manifest entry for a directory has rel == that directory (e.g. the item
# `system/mkinitcpio.d` must be matched by the rule `system/mkinitcpio.d/*`).
rel_match() {
  local rel="$1" pat="$2"
  [[ -z "$pat" ]] && return 1
  case "$pat" in
    *'/*') [[ "$rel" == $pat || "$rel" == "${pat%/\*}" ]] && return 0 ;;
    *)     [[ "$rel" == $pat ]] && return 0 ;;
  esac
  return 1
}

# tier_of <class> <rel> <size>  -> default|optional|never
# Rules are read in file order and the LAST match wins, so a broad rule may be
# overridden by a narrower one below it.
tier_of() {
  local class="$1" rel="$2" size="$3" tier="" t pat note
  while IFS='|' read -r t pat note; do
    [[ -z "${t:-}" ]] && continue
    case "$pat" in
      class:*) [[ "$class" == "${pat#class:}" ]] && tier="$t" ;;
      *)       rel_match "$rel" "$pat" && tier="$t" ;;
    esac
  done < <(read_restore_conf "$CONF")

  if [[ -z "$tier" ]]; then
    case "$class" in
      secret|systemsecret|userdata) tier="optional" ;;
      *)               tier="default" ;;
    esac
  fi

  # A large item is never "default": it is a deliberate choice, not something
  # you get by accident. This never escalates `never` to optional.
  if [[ "$tier" == "default" && "${size:-0}" -ge "$THRESHOLD" ]]; then
    tier="optional"
  fi
  printf '%s' "$tier"
}

# pat_hit <rel> <class> <pattern...>  -> 0 if any pattern matches
pat_hit() {
  local rel="$1" class="$2" p; shift 2
  for p in "$@"; do
    case "$p" in
      class:*) [[ "$class" == "${p#class:}" ]] && return 0 ;;
      *)       rel_match "$rel" "$p" && return 0 ;;
    esac
  done
  return 1
}

# class_selected <class>
class_selected() {
  [[ -z "$CLASSES" ]] && return 0
  local c; IFS=',' read -ra _cs <<< "$CLASSES"
  for c in "${_cs[@]}"; do [[ "$c" == "$1" ]] && return 0; done
  return 1
}

# ------------------------------------------------------- manifest -> snapshot
# Where this item lives inside the snapshot. The prefix is class-dependent and
# mirrors capture.sh, with one trap: the `system` dests are ALREADY repo-relative
# ("system/fstab"), because capture.sh passes them through unprefixed — so they
# must NOT get another "system/" on top, or every rule in restore.conf misses.
snap_rel() {
  local class="$1" src="$2" dest="$3"
  dest="${dest%/}"
  case "$class" in
    core|extras|desktop) printf 'home/%s'    "$dest" ;;
    system)              printf '%s'         "$dest" ;;
    secret|systemsecret) printf 'secrets/%s' "$dest" ;;
    userdata)            printf 'userdata/%s' "$(basename -- "${src%/}")" ;;
    *)                   printf '%s' "$dest" ;;
  esac
}

# Where the item belongs on THIS machine.
target_of() {
  local t="${1/#\~/$HOME}"
  [[ "$t" != /* ]] && t="$HOME/$t"
  printf '%s' "$t"
}

# Size of an item in the snapshot (bytes). 0 when absent.
# Always ends on a successful command: this is called in a command substitution
# under `set -e`, where a non-zero return would abort the whole run.
item_size() {
  local from="$1" class="$2" src="$3" s=0 t
  if [[ -e "$from" ]]; then
    if [[ -d "$from" ]]; then
      s="$(du -sb -- "$from" 2>/dev/null | cut -f1)"
    else
      s="$(stat -c%s -- "$from" 2>/dev/null)"
    fi
  elif [[ "$class" == "userdata" ]]; then
    # userdata is not in the snapshot; measure the live path if it is there.
    t="$(target_of "$src")"
    if [[ -e "$t" ]]; then
      s="$(du -sb -- "$t" 2>/dev/null | cut -f1)"
    fi
  fi
  printf '%s' "${s:-0}"
}

# package owner of an existing target file, or empty. LC_ALL=C keeps the
# "is owned by" text parseable regardless of the target's locale.
# `pacman -Qo` exits 1 for an unowned file, which is the COMMON case here, so
# the failure must be swallowed — called under `set -e`.
pkg_owner() {
  have pacman || return 0
  LC_ALL=C pacman -Qo -- "$1" 2>/dev/null \
    | sed -n 's/^.* is owned by \(.*\)$/\1/p' | awk '{print $1}' | head -1 || true
  return 0
}

# Same bytes? Used to tell "already correct" from "needs a sidecar".
same_bytes() { [[ -f "$1" && -f "$2" ]] && cmp -s -- "$1" "$2"; }

# ------------------------------------------------------------- plan decisions
# decide <class> <rel> <size>
#   sets ACTION: restore|skip   and REASON: excluded|selected|never|optional|forced|default
decide() {
  local class="$1" rel="$2" size="$3" tier
  if pat_hit "$rel" "$class" "${EXCLUDE_PATS[@]:-}"; then
    ACTION="skip"; REASON="excluded"; return
  fi
  tier="$(tier_of "$class" "$rel" "$size")"
  if pat_hit "$rel" "$class" "${INCLUDE_PATS[@]:-}"; then
    # An explicit --include says "yes, this one" — but `never` still wins
    # unless --force, because those four files can stop the machine booting.
    if [[ "$tier" == "never" && "$FORCE" != 1 ]]; then
      ACTION="skip"; REASON="never"; return
    fi
    ACTION="restore"; REASON="selected"; return
  fi
  case "$tier" in
    never)    if [[ "$FORCE" == 1 ]]; then ACTION="restore"; REASON="forced"
              else ACTION="skip"; REASON="never"; fi ;;
    optional) if [[ "$INCLUDE_OPTIONAL" == 1 ]]; then ACTION="restore"; REASON="optional-in"
              else ACTION="skip"; REASON="optional"; fi ;;
    *)        ACTION="restore"; REASON="default" ;;
  esac
}

# mode_for <from> <to>  -> create|identical|sidecar|replace
mode_for() {
  local from="$1" to="$2"
  if [[ ! -e "$to" && ! -L "$to" ]]; then printf 'create'; return; fi
  if [[ "$REPLACE" == 1 ]]; then printf 'replace'; return; fi
  # Identical beats everything below: a sidecar of a file that already matches is
  # pure noise (--only-missing used to write one for every existing file).
  if same_bytes "$from" "$to"; then printf 'identical'; return; fi
  if [[ "$ONLY_MISSING" == 1 ]]; then printf 'keep'; return; fi
  printf 'sidecar'
}

# ---------------------------------------------------------------- the listing
if [[ "$LIST_ONLY" == 1 ]]; then
  info "restore plan — $SNAPSHOT_LABEL"
  log  "  size cut-off  $(human_size "$THRESHOLD")   suffix .$SUFFIX"
  log  ""
  printf '%-9s %-8s %-9s %-9s %s\n' TIER CLASS SIZE MODE PATH
  while IFS='|' read -r class src dest treatment; do
    [[ -z "${class:-}" ]] && continue
    class_selected "$class" || continue
    rel="$(snap_rel "$class" "$src" "$dest")"
    from="$SNAPSHOT/$rel"
    size="$(item_size "$from" "$class" "$src")"
    decide "$class" "$rel" "$size"
    tier="$(tier_of "$class" "$rel" "$size")"
    if [[ "$class" == "userdata" ]]; then
      mode="rsync"
    elif [[ ! -e "$from" && ! -L "$from" ]]; then
      mode="absent"
    elif [[ "$rel" == "home/claude/claude.json" ]]; then
      mode="merge"
    else
      mode="$(mode_for "$from" "$(target_of "$src")")"
    fi
    [[ "$ACTION" == "skip" ]] && mode="skip:$REASON"
    printf '%-9s %-8s %-9s %-9s %s\n' \
      "$tier" "$class" "$(human_size "$size")" "$mode" "$rel"
  done < <(read_manifest "$ITEMS")

  log ""
  always "tiers: default = restored; optional = add --include-optional; never = needs --force"
  always "run --dry-run to see the per-file plan, --apply to write it."
  exit 0
fi

# --------------------------------------------------------------------- apply
declare -i N_KEPT=0 N_CREATE=0 N_SIDECAR=0 N_SAME=0 N_SKIP=0 N_MISSING=0 N_LINK=0 N_CONFLICT=0
[[ "$APPLY" == 1 ]] && lab_event_arm restore N_KEPT N_CREATE N_SIDECAR N_SAME N_SKIP N_MISSING N_LINK N_CONFLICT   # opt-in: $LAB_SPOOL
declare -a SIDECARS=() CONFLICTS=()
STAMP="$(date +%Y%m%d-%H%M%S)"

info "restore — $SNAPSHOT_LABEL"
if [[ "$APPLY" == 1 ]]; then
  log "  mode          APPLY"
else
  log "  mode          dry run (nothing written)"
fi
log "  target home   $HOME"
if [[ "$REPLACE" == 1 ]]; then
  warn "  non-destructive  NO — --replace will overwrite existing files in place"
else
  log "  non-destructive  yes — existing files get .$SUFFIX"
fi
log "  optional tier   $([[ $INCLUDE_OPTIONAL == 1 ]] && echo included || echo skipped)"
if [[ "$FORCE" == 1 ]]; then
  warn "  never tier      INCLUDED (--force) — boot-breaking files will be restored"
else
  log "  never tier      skipped"
fi
log ""

# A directory that holds restored secrets must not be group/world-readable. Only a directory this
# call creates is tightened; one that already exists keeps the mode the user gave it.
mkparent() {  # mkparent <class> <file>
  local d; d="$(dirname -- "$2")"
  if [[ "$1" == secret && ! -d "$d" ]]; then
    mkdir -p -- "$(dirname -- "$d")" && mkdir -m 700 -- "$d"
  else
    mkdir -p -- "$d"
  fi
}

# put_file <class> <from> <to> <mode> <rel-label>
put_file() {
  local class="$1" from="$2" to="$3" mode="$4" rel="$5" side owner
  case "$mode" in
    create)
      if [[ "$APPLY" != 1 ]]; then log "  new      $rel"; N_CREATE+=1; return; fi
      mkparent "$class" "$to"
      cp -a -- "$from" "$to"
      [[ "$class" == "secret" ]] && chmod 600 -- "$to" 2>/dev/null || true
      ok "  new      $to"; N_CREATE+=1 ;;
    replace)
      if [[ "$APPLY" != 1 ]]; then warn "  REPLACE  $rel (--replace)"; N_CREATE+=1; return; fi
      mkparent "$class" "$to"
      # --replace is destructive by name, not by accident: what it overwrites is kept beside it.
      if [[ -e "$to" || -L "$to" ]]; then cp -a --no-dereference -- "$to" "$to.restore-bak-$STAMP"; fi
      cp -a -- "$from" "$to"
      warn "  replaced $to (previous kept as .restore-bak-$STAMP)"
      N_CREATE+=1 ;;
    identical)
      dim "  same     $rel"; N_SAME+=1 ;;
    keep)
      dim "  exists   $rel (kept: --only-missing)"; N_KEPT+=1 ;;
    sidecar)
      side="$to.$SUFFIX"
      owner="$(pkg_owner "$to")"
      if same_bytes "$from" "$side"; then
        dim "  pending  $rel (sidecar already present)"; N_SIDECAR+=1; return
      fi
      if [[ "$APPLY" != 1 ]]; then
        log "  sidecar  $rel -> $to.$SUFFIX${owner:+  [package file: $owner]}"
        N_SIDECAR+=1; return
      fi
      mkparent "$class" "$to"
      cp -a -- "$from" "$side"
      [[ "$class" == "secret" ]] && chmod 600 -- "$side" 2>/dev/null || true
      SIDECARS+=("$side"); N_SIDECAR+=1
      warn "  sidecar  $side${owner:+  [package file: $owner]}" ;;
    *) die "internal: bad mode '$mode' for $rel" ;;
  esac
}

# A symlink is created as-is, or left alone when the target already differs —
# writing a sidecar link would point somewhere wrong, which is worse than
# reporting it.
#
# Absolute targets (e.g. /usr/lib/systemd/user/pipewire.service, or an npm
# global path) are checked for existence, because a dangling absolute link is
# silent: systemd or npm just does nothing and you debug it later. Only
# ABSOLUTE targets are checked — relative ones like
# `../../.agents/skills/foo` legitimately point at files that a later manifest
# entry has not written yet, so warning on those would be a false alarm.
put_link() {
  local class="$1" from="$2" to="$3" rel="$4" ltarget
  ltarget="$(readlink -- "$from")"

  case "$ltarget" in
    /*) if [[ ! -e "$ltarget" ]]; then
          warn "  dangling link $rel -> $ltarget (target absent on this machine)"
        fi ;;
  esac

  if [[ "$(readlink -- "$to" 2>/dev/null)" == "$ltarget" ]]; then
    dim "  same     link $rel"; N_SAME+=1; return
  fi
  if [[ -e "$to" || -L "$to" ]]; then
    warn "  conflict $to (exists and differs — left untouched)"
    CONFLICTS+=("$to"); N_CONFLICT+=1; return
  fi
  if [[ "$APPLY" != 1 ]]; then
    log "  new      link $rel -> $ltarget"; N_LINK+=1; return
  fi
  mkdir -p -- "$(dirname -- "$to")"
  ln -s -- "$ltarget" "$to"
  ok "  new      link $to -> $ltarget"; N_LINK+=1
}

# Walk one manifest item file by file, so a single differing file inside a
# directory does not force the whole directory into sidecars.
restore_item() {
  local class="$1" src="$2" dest="$3" rel from to relf m
  rel="$(snap_rel "$class" "$src" "$dest")"
  from="$SNAPSHOT/$rel"
  to="$(target_of "$src")"

  if [[ "$class" == "userdata" ]]; then
    dim "  userdata $rel — not copied by this script (see next steps)"
    return 0
  fi

  if [[ ! -e "$from" && ! -L "$from" ]]; then
    N_MISSING+=1
    dim "  absent   $rel (not in snapshot)"
    return 0
  fi

  # --- directory: recurse over the files and links inside it -------------
  if [[ -d "$from" && ! -L "$from" ]]; then
    while IFS= read -r relf; do
      [[ -z "$relf" ]] && continue
      if [[ -L "$from/$relf" ]]; then
        put_link "$class" "$from/$relf" "$to/$relf" "$rel/$relf"
      else
        m="$(mode_for "$from/$relf" "$to/$relf")"
        put_file "$class" "$from/$relf" "$to/$relf" "$m" "$rel/$relf"
      fi
    done < <(cd -- "$from" && find . -mindepth 1 \( -type f -o -type l \) -printf '%P\n' | sort)
    return 0
  fi

  # --- symlink ----------------------------------------------------------
  if [[ -L "$from" ]]; then
    put_link "$class" "$from" "$to" "$rel"
    return 0
  fi

  # --- ~/.claude.json is MERGED, never replaced -------------------------
  # It carries per-machine state (machineID, onboarding) that a fresh install
  # legitimately has and the snapshot's copy does not. A sidecar would be
  # useless here because the file must be a single valid JSON object, so this
  # is the one place a restore deliberately writes in place — and it backs the
  # current file up first.
  if [[ "$rel" == "home/claude/claude.json" ]]; then
    if [[ ! -e "$to" ]]; then
      put_file "$class" "$from" "$to" "create" "$rel"
      return 0
    fi
    if [[ "$APPLY" != 1 ]]; then
      log "  merge    $rel -> $to (machineID/onboarding preserved)"
      return 0
    fi
    if [[ -z "$PY" ]]; then
      warn "  merge    $rel skipped — python3 not found"
      return 0
    fi
    cp -a -- "$to" "$to.restore-bak-$STAMP"
    if "$PY" "$SCRIPT_DIR/lib/merge_claude_json.py" "$from" "$to"; then
      if cmp -s -- "$to" "$to.restore-bak-$STAMP"; then
        rm -f -- "$to.restore-bak-$STAMP"     # nothing changed: no backup to keep
        dim "  same     $rel (merge made no changes)"
      else
        ok "  merged   $to (previous kept as .restore-bak-$STAMP)"
      fi
    else
      warn "  merge    $rel failed — original left untouched"
    fi
    return 0
  fi

  # --- single file ------------------------------------------------------
  put_file "$class" "$from" "$to" "$(mode_for "$from" "$to")" "$rel"
}

while IFS='|' read -r class src dest treatment; do
  [[ -z "${class:-}" ]] && continue
  class_selected "$class" || continue

  rel="$(snap_rel "$class" "$src" "$dest")"
  from="$SNAPSHOT/$rel"
  size="$(item_size "$from" "$class" "$src")"
  decide "$class" "$rel" "$size"
  if [[ "$ACTION" == "skip" ]]; then
    N_SKIP+=1
    dim "  skip     $rel ($REASON)"
    continue
  fi
  restore_item "$class" "$src" "$dest"
done < <(read_manifest "$ITEMS")

# -------------------------------------------------------------------- report
always ""
if [[ "$APPLY" != 1 ]]; then
  always "${C_GRN}dry run complete${C_RST} — nothing changed."
else
  always "${C_GRN}restore complete${C_RST} — $STAMP (apply mode)"
fi
always "  new files     $N_CREATE"
(( N_LINK > 0 )) && always "  new links     $N_LINK"
always "  sidecars      $N_SIDECAR   (existing files left untouched)"
always "  unchanged     $N_SAME"
(( N_KEPT > 0 )) && always "  kept          $N_KEPT      (exist and differ; --only-missing)"
always "  skipped       $N_SKIP      (tier / --exclude)"
always "  absent        $N_MISSING   (not in snapshot)"
(( N_CONFLICT > 0 )) && always "  conflicts     $N_CONFLICT   (symlinks left alone)"

if (( ${#SIDECARS[@]} > 0 )); then
  always ""
  always "merge these by hand — the original is still in place:"
  printf '  %s\n' "${SIDECARS[@]}" | head -40
  (( ${#SIDECARS[@]} > 40 )) && always "  … $(( ${#SIDECARS[@]} - 40 )) more"
  always ""
  always "${C_DIM}  sidecars follow pacman's .pacnew convention. For /etc:${C_RST}"
  always "${C_DIM}    sudo pacdiff -s        # or merge by hand with diff/vimdiff${C_RST}"
fi

if (( ${#CONFLICTS[@]} > 0 )); then
  always ""
  always "symlinks left untouched (target already exists and differs):"
  printf '  %s\n' "${CONFLICTS[@]}"
fi

always ""
always "next steps:"
always "${C_DIM}  1. packages:  comm -23 <(sort packages/pacman-explicit.txt) \\"
always "                     <(pacman -Qq | sort) | sudo pacman -S -${C_RST}"
always "${C_DIM}  2. re-enable units from packages/systemd-system-enabled.txt${C_RST}"
always "${C_DIM}  3. userdata:  rsync -aP <snapshot>/<path> ~/  per packages/userdata-paths.txt${C_RST}"
always "${C_DIM}  4. redacted:  grep -rn __REDACTED ~/.bashrc ~/.claude/settings.json${C_RST}"
always "${C_DIM}  5. if secrets/ was restored, delete the bundle now.${C_RST}"

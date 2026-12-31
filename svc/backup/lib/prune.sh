#!/usr/bin/env bash
# lib/prune.sh — apply config/exclude.conf to a captured snapshot.
# Sourced by capture.sh; needs lib/common.sh already loaded.

# prune_snapshot <root> [dry]   -> prints a summary; sets PRUNED_FILES/PRUNED_BYTES
PRUNED_FILES=0
PRUNED_BYTES=0

prune_snapshot() {
  local root="$1" dry="${2:-0}" conf="$1/config/exclude.conf" pat hit size
  [[ -f "$conf" ]] || return 0
  PRUNED_FILES=0; PRUNED_BYTES=0
  local -a roots=()
  local d
  for d in home system; do [[ -d "$root/$d" ]] && roots+=("$root/$d"); done
  (( ${#roots[@]} > 0 )) || return 0

  while IFS= read -r pat; do
    pat="${pat%%#*}"; pat="${pat#"${pat%%[![:space:]]*}"}"; pat="${pat%"${pat##*[![:space:]]}"}"
    [[ -z "$pat" ]] && continue
    # A pattern that starts with home/ or system/ is anchored; others float.
    case "$pat" in
      home/*|system/*) pat="$root/$pat" ;;
      *)               pat="*/$pat" ;;
    esac
    while IFS= read -r -d '' hit; do
      size="$(du -sb -- "$hit" 2>/dev/null | cut -f1)"
      PRUNED_BYTES=$(( PRUNED_BYTES + ${size:-0} ))
      PRUNED_FILES=$(( PRUNED_FILES + 1 ))
      if [[ "$dry" == 1 ]]; then
        log "  would prune  ${hit#"$root"/}"
      else
        rm -rf -- "$hit"
        dim "  pruned  ${hit#"$root"/}"
      fi
    done < <(find "${roots[@]}" -path "$pat" -prune -print0 2>/dev/null)
  done < "$conf"

  # Directories emptied by pruning are noise in git (it ignores them) and clutter
  # the tree, so sweep them.
  [[ "$dry" == 1 ]] || find "${roots[@]}" -mindepth 1 -type d -empty -delete 2>/dev/null || true
  return 0
}

#!/usr/bin/env bash
# desktop-deps.sh - sweep the desktop look's own configs for the programs and fonts they reference, report what is
# missing on THIS host, and (with --install) install the missing packages with pacman. Read-only by default.
#
#   bash desktop-deps.sh            # report only: what the look needs, what is missing, the pacman line to fix it
#   bash desktop-deps.sh --install  # also run: sudo pacman -Fy (once) and sudo pacman -S --needed <missing>
#
# Arch-family only (CachyOS, Manjaro, Arch): it maps a missing command to its package with `pacman -F`. It never
# removes anything and installs only packages pacman itself owns the missing file for; fonts are reported, not guessed.
# `lab-desktop --deps [--install]` does the same per picked part of the synced look, AUR packages included.
set -uo pipefail
INSTALL=0; [[ "${1:-}" == "--install" ]] && INSTALL=1
H="$HOME"
command -v pacman >/dev/null || { echo "this host is not Arch-family (no pacman): install the equivalents by hand" >&2; exit 2; }

note(){ printf '%s\n' "$*"; }
have(){ command -v "$1" >/dev/null 2>&1; }

# --- the config files the i3 look ships (whichever of the two i3 layouts this host uses) -----------------------------
shopt -s nullglob
CFG=( "$H/.config/i3/config" "$H/.i3/config"
      "$H/.config/polybar"/* "$H/.config/picom.conf" "$H/.picom.conf" "$H/.config/picom/picom.conf"
      "$H/.config/dunst/dunstrc" "$H/.config/rofi"/*.rasi "$H/.dmenurc"
      "$H/.config/alacritty"/*.* "$H/.config/kitty/kitty.conf" "$H/.Xresources" )
EXIST=(); for f in "${CFG[@]}"; do [[ -f "$f" ]] && EXIST+=("$f"); done
[[ ${#EXIST[@]} -gt 0 ]] || { echo "no desktop-look configs found under \$HOME yet: apply the sync first" >&2; exit 1; }

# --- 1) commands the configs launch ----------------------------------------------------------------------------------
# i3:      exec / exec_always / bindsym ... exec [--no-startup-id] ["]CMD      polybar: exec / exec-if / click-* / scroll-* = CMD
# plus a small base every i3 rice needs. Only a program NAME counts: a path, a variable or an option is not one.
mapfile -t FROM_CFG < <(
  sed -nE -e 's/^([^#]*[[:space:]])?exec(_always)?[[:space:]]+(--no-startup-id[[:space:]]+)?["'"'"']?([A-Za-z0-9][A-Za-z0-9_.+-]*)(["'"'"'[:space:];&|].*)?$/\4/p' \
    -e 's/^[[:space:]]*(exec|exec-if|click-left|click-middle|click-right|double-click-left|scroll-up|scroll-down)[[:space:]]*=[[:space:]]*"?([A-Za-z0-9][A-Za-z0-9_.+-]*)(["[:space:];&|].*)?$/\2/p' \
    "${EXIST[@]}" 2>/dev/null )
BASE=( i3 polybar picom dunst rofi dmenu feh nitrogen xrdb xinput )
CANDIDATES=$(printf '%s\n' "${FROM_CFG[@]}" "${BASE[@]}" \
  | grep -vE '^(exec|bash|sh|true|false|notify-send|pkill|killall|sleep|pgrep|echo)$' \
  | grep -vE '\.sh$' \
  | sort -u | grep -E '^[A-Za-z0-9_.+-]+$')

MISSING_CMDS=(); for c in $CANDIDATES; do have "$c" || MISSING_CMDS+=("$c"); done

# --- 2) map each missing command to a package (needs the files db; sync it if asked) --------------------------------
PKGS=(); UNKNOWN=()
if [[ ${#MISSING_CMDS[@]} -gt 0 ]]; then
  if [[ "$INSTALL" == 1 ]]; then sudo pacman -Fy >/dev/null 2>&1 || true; fi
  for c in "${MISSING_CMDS[@]}"; do
    p=$(pacman -Fq "/usr/bin/$c" 2>/dev/null | head -1)
    if [[ -n "$p" ]]; then PKGS+=("${p##*/}"); else UNKNOWN+=("$c"); fi
  done
fi
mapfile -t PKGS < <(printf '%s\n' "${PKGS[@]}" | sort -u | grep .)

# --- 3) fonts the configs name, checked against fontconfig -----------------------------------------------------------
MISSING_FONTS=()
if have fc-list; then
  mapfile -t FONTS < <(grep -rhoiE 'font[^=:]*[:=][[:space:]]*"?[A-Za-z][A-Za-z0-9 ]+' "${EXIST[@]}" 2>/dev/null \
      | sed -E 's/.*[:=][[:space:]]*"?//; s/[,"].*$//; s/[[:space:]]+$//' \
      | grep -iE 'nerd|mono|sans|awesome|hack|fira|jetbrains|noto|roboto|cantarell|dejavu|terminus|font' \
      | sort -u | head -20)
  for fam in "${FONTS[@]}"; do
    [[ -n "$fam" ]] || continue
    fc-list | grep -qi "$fam" || MISSING_FONTS+=("$fam")
  done
fi

# --- report ----------------------------------------------------------------------------------------------------------
echo "== desktop look dependency sweep (${#EXIST[@]} config files scanned) =="
echo
if [[ ${#MISSING_CMDS[@]} -eq 0 ]]; then echo "programs: all referenced programs are present."; else
  echo "programs missing: ${MISSING_CMDS[*]}"; fi
[[ ${#PKGS[@]} -gt 0 ]]    && echo "  -> packages: ${PKGS[*]}"
[[ ${#UNKNOWN[@]} -gt 0 ]] && echo "  -> no package owns these (AUR, a script, or a typo): ${UNKNOWN[*]}"
echo
if [[ ${#MISSING_FONTS[@]} -eq 0 ]]; then echo "fonts: the families the configs name are installed (or none were named)."; else
  echo "fonts possibly missing (install the matching ttf-* package): ${MISSING_FONTS[*]}"; fi
echo

if [[ ${#PKGS[@]} -eq 0 ]]; then echo "nothing to install."; exit 0; fi
if [[ "$INSTALL" == 1 ]]; then
  echo "installing: sudo pacman -S --needed ${PKGS[*]}"
  sudo pacman -S --needed "${PKGS[@]}"
else
  echo "to install the missing programs, run:"
  echo "    sudo pacman -S --needed ${PKGS[*]}"
  echo "or re-run this with --install. (Review the list first; add any font package from above.)"
fi

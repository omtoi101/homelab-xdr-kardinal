#!/usr/bin/env bash
# Install the window-size-aware fish greeting into $HOME. Safe to repeat; a changed file is saved as <file>.bak first.
set -euo pipefail
D="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
fish="$HOME/.config/fish"; ff="$HOME/.config/fastfetch"
mkdir -p "$fish" "$ff"
put() { if [[ -e "$2" ]] && ! cmp -s "$1" "$2"; then cp "$2" "$2.bak"; fi; cp "$1" "$2"; }
put "$D/lab-greeting.fish" "$fish/lab-greeting.fish"
for f in config.jsonc blackhole.txt blackhole-small.txt blackhole-tiny.txt; do put "$D/$f" "$ff/$f"; done
# sourced at the end of config.fish so that it replaces a distro's fish_greeting
grep -qF 'lab-greeting.fish' "$fish/config.fish" 2>/dev/null ||
  printf '\nsource ~/.config/fish/lab-greeting.fish\n' >> "$fish/config.fish"

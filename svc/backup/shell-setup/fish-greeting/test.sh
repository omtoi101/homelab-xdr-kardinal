#!/usr/bin/env bash
# fish-greeting: what is shown at each window size, and that install.sh is safe to repeat. Skips without fish.
set -uo pipefail
D="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
command -v fish >/dev/null || { echo "skip: fish not installed"; exit 0; }
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
fail=0
t() { local n=$1; shift; if "$@" >"$T/out" 2>&1; then echo "ok   $n"; else echo "FAIL $n"; cat "$T/out"; fail=1; fi; }

mkdir -p "$T/bin" "$T/home/.config/fish" "$T/home/.config/fastfetch"
printf '#!/bin/sh\necho "fastfetch $*"\n' > "$T/bin/fastfetch"; chmod 0755 "$T/bin/fastfetch"
echo '# mine' > "$T/home/.config/fish/config.fish"; echo '{"old": 1}' > "$T/home/.config/fastfetch/config.jsonc"
inst() { HOME="$T/home" bash "$D/install.sh"; }
# at <columns> <lines>: what the installed greeting asks fastfetch for
at() { HOME="$T/home" PATH="$T/bin:$PATH" fish --no-config -c "set -g COLUMNS $1; set -g LINES $2; source ~/.config/fish/lab-greeting.fish; fish_greeting"; }

t "install" inst
t "install twice" inst
t "config.fish sources the greeting once, keeping what was there" bash -c "
  grep -qx '# mine' '$T/home/.config/fish/config.fish' && [ \$(grep -c lab-greeting '$T/home/.config/fish/config.fish') = 1 ]"
t "an existing fastfetch config is kept as a backup" grep -q old "$T/home/.config/fastfetch/config.jsonc.bak"
# shellcheck disable=SC2053  # $3 is a pattern
is() { local got; got="$(at "$1" "$2")"; echo "$got"; [[ "$got" == $3 ]]; }
t "wide: art and system info"      is 130 40 'fastfetch '
t "narrower: full art only"        is 129 40 '*/blackhole.txt --structure break'
t "short: smaller art"             is 80 19  '*/blackhole-small.txt --structure break'
t "narrow: smaller art"            is 51 40  '*/blackhole-small.txt --structure break'
t "very narrow: half-size art"     is 41 40  '*/blackhole-tiny.txt --structure break'
t "too narrow: nothing"            is 21 40  ''
exit $fail

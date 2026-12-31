#!/usr/bin/env bash
# lib/bench-compress.sh — measure zstd / xz / gzip on a directory, to justify (or revisit) the
# defaults in lib/image.sh. Reads only; writes to a temp dir it removes.
#
#   lib/bench-compress.sh [DIR ...]     default: home system packages config of this checkout
set -euo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
(( $# )) || set -- home system packages config
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
tar -cf "$T/in.tar" --sort=name "$@"
raw=$(stat -c%s "$T/in.tar")
printf 'input: %s  (%d bytes as an uncompressed tar, %d file(s))\n' "$*" "$raw" "$(tar -tf "$T/in.tar" | grep -vc '/$')"
printf '%-24s %10s %7s %8s %9s\n' tool bytes ratio comp_s decomp_s
run() {  # run <label> <compress cmd...> -- <decompress cmd...>
  local label="$1"; shift
  local c=() d=()
  while [[ "$1" != -- ]]; do c+=("$1"); shift; done; shift; d=("$@")
  command -v "${c[0]}" >/dev/null 2>&1 || { printf '%-24s %s\n' "$label" "(not installed)"; return; }
  local t0 t1 t2
  t0=$(date +%s.%N); "${c[@]}" < "$T/in.tar" > "$T/out"; t1=$(date +%s.%N)
  "${d[@]}" < "$T/out" > /dev/null; t2=$(date +%s.%N)
  local sz; sz=$(stat -c%s "$T/out")
  printf '%-24s %10d %6.2fx %8.2f %9.2f\n' "$label" "$sz" "$(echo "$raw/$sz" | bc -l)" \
    "$(echo "$t1-$t0" | bc -l)" "$(echo "$t2-$t1" | bc -l)"
}
run "gzip -9"            gzip -9 -c            -- gzip -dc
run "xz -9e"             xz -9e -T1 -c         -- xz -dc
run "xz -9e -T0"         xz -9e -T0 -c         -- xz -dc
run "zstd -3 (default)"  zstd -3 -T0 -q -c     -- zstd -dc
run "zstd -19"           zstd -19 -T0 -q -c    -- zstd -dc
run "zstd -19 --long=27" zstd -19 --long=27 -T0 -q -c -- zstd -dc
run "zstd --ultra -22"   zstd --ultra -22 --long=27 -T0 -q -c -- zstd -dc --long=27

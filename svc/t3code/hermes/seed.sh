#!/bin/sh
# t3-hermes seed: mounted read-only at /etc/cont-init.d/00-t3-hermes-seed, so s6-overlay runs it as root on every
# container start, before the image's own setup. config.yaml is copied on FIRST start only (then it is Hermes' own).
set -eu
src=/opt/lab/seed
dst="${HERMES_HOME:-/opt/data}"
[ -d "$src" ] || { echo "[t3-hermes] $src missing: nothing seeded" >&2; exit 0; }
if [ ! -f "$dst/config.yaml" ]; then
    cp "$src/config.yaml" "$dst/config.yaml"
    chown "${HERMES_UID:-10000}:${HERMES_GID:-10000}" "$dst/config.yaml"
    echo "[t3-hermes] seeded config.yaml"
fi

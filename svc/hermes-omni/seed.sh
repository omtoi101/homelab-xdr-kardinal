#!/bin/sh
# hermes-omni seed: mounted read-only at /etc/cont-init.d/00-hermes-omni-seed, so s6-overlay runs it as root on every
# container start, before the image's own 01-hermes-setup. Puts the lab's files into the data volume:
#   config.yaml   on first start only (after that it is Hermes' own: `hermes config set`)
#   SOUL.md       every start (identity and safety rules; edit svc/hermes-omni/seed/SOUL.md, then restart)
#   skills/omniroute-admin   every start
set -eu
src=/opt/hermes-omni/seed
dst=/opt/data
[ -d "$src" ] || { echo "[hermes-omni] $src missing: nothing seeded" >&2; exit 0; }
if [ ! -f "$dst/config.yaml" ]; then
    cp "$src/config.yaml" "$dst/config.yaml"
    echo "[hermes-omni] seeded config.yaml"
fi
cp "$src/SOUL.md" "$dst/SOUL.md"
mkdir -p "$dst/skills"
rm -rf "$dst/skills/omniroute-admin"
cp -R "$src/skills/omniroute-admin" "$dst/skills/omniroute-admin"
chown -R 10000:10000 "$dst/config.yaml" "$dst/SOUL.md" "$dst/skills"

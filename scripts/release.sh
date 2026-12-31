#!/usr/bin/env bash
# release.sh -- make what a release consists of, from a commit (never from the working tree, so nothing untracked gets in).
#
#   scripts/release.sh bundle v0.1.0-beta.1 [OUT]     the download, SHA256SUMS and get.sh into OUT (default: dist/)
#   scripts/release.sh images v0.1.0-beta.1           build the images for this machine, tagged with the version
#   scripts/release.sh images v0.1.0-beta.1 --push    build and push them, also as `beta` (`latest` for a final version)
#
# REF=COMMIT (default HEAD), PLATFORMS=linux/amd64,linux/arm64 (default: this machine's; others need QEMU and a buildx
# builder), REGISTRY=... . Pushing needs `docker login ghcr.io`. The release workflow runs the same commands.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
usage() { sed -n '4,6p' scripts/release.sh | sed 's/^# *//' >&2; exit 2; }
[ $# -ge 2 ] || usage
what=$1; version=$2; shift 2
[[ $version =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[a-z]+\.[0-9]+)?$ ]] || { echo "not a version like v0.1.0 or v0.1.0-beta.1: $version" >&2; exit 2; }
ref=$(git rev-parse --verify "${REF:-HEAD}^{commit}")
repo=https://github.com/omtoi101/homelab-xdr-kardinal
registry=${REGISTRY:-ghcr.io/omtoi101/homelab-xdr-kardinal}

# What an installation needs besides the images: the installer, the compose stack and every file it mounts, the source of
# the one image built on the server (t3code), the Windows client, the guides. deploy/tests checks it against the compose file.
bundle_files=(install.sh LICENSE README.md SECURITY.md docs deploy
  svc/gateway svc/t3code svc/hermes-omni svc/forgejo
  svc/xdr/telemetry svc/xdr/agent svc/xdr/deploy svc/xdr/audit/lab-audit.ps1
  svc/admin/telemetry svc/admin/deploy svc/cve-intel/config svc/cve-intel/deploy
  ':(glob)svc/*/README.md' ':(exclude,glob)**/tests/**' ':(exclude)deploy/smoke.sh')

# NAME CONTEXT DOCKERFILE. Not lab-t3code: it contains Claude Code, which is not ours to redistribute.
images="lab-dashboard svc/dashboard svc/dashboard/Dockerfile
labxdr . svc/xdr/Dockerfile
lab-admin svc/admin svc/admin/Dockerfile
cve-intel svc/cve-intel svc/cve-intel/Dockerfile
lab-mcp svc/mcp svc/mcp/Dockerfile
lab-cardinal svc/cardinal svc/cardinal/Dockerfile
lab-homepage svc/homepage svc/homepage/Dockerfile
hermes-omni-egress svc/hermes-omni/egress svc/hermes-omni/egress/Dockerfile"

case "$what" in
  bundle)
    out=${1:-dist}; mkdir -p "$out"; file=homelab-xdr-kardinal-$version.tar.gz
    git archive --format=tar --prefix="homelab-xdr-kardinal-$version/" "$ref" -- "${bundle_files[@]}" | gzip -9n > "$out/$file"
    sha=$(sha256sum "$out/$file" | cut -d' ' -f1)
    git show "$ref:scripts/get.sh.in" | sed -e "s/@VERSION@/$version/g" -e "s/@SHA256@/$sha/g" > "$out/get.sh"
    chmod 755 "$out/get.sh"
    (cd "$out" && sha256sum "$file" get.sh > SHA256SUMS && cat SHA256SUMS)
    ;;
  images)
    push=0; case "${1:-}" in "") ;; --push) push=1 ;; *) usage ;; esac
    channel=latest; case "$version" in *-*) channel=${version#*-}; channel=${channel%%.*} ;; esac
    src=$(mktemp -d); trap 'rm -rf "$src"' EXIT
    git archive "$ref" | tar -x -C "$src"
    while read -r name context dockerfile; do
      echo "== $name"
      args=(--label "org.opencontainers.image.source=$repo" --label "org.opencontainers.image.revision=$ref"
            --label "org.opencontainers.image.version=$version" --label org.opencontainers.image.licenses=AGPL-3.0-only
            --label "org.opencontainers.image.title=$name" -t "$registry/$name:$version")
      [ -z "${PLATFORMS:-}" ] || args+=(--platform "$PLATFORMS")
      if [ "$push" = 1 ]; then args+=(-t "$registry/$name:$channel" --push); else args+=(--load); fi
      docker buildx build --quiet "${args[@]}" -f "$src/$dockerfile" "$src/$context" </dev/null
    done <<<"$images"
    ;;
  *) usage ;;
esac

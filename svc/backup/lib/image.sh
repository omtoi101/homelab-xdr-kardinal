#!/usr/bin/env bash
# lib/image.sh — build ONE compressed backup image from a captured snapshot.
# Sourced by capture.sh (after lib/common.sh). Reading images back is lib/backup_images.py.
#
#   ./backups/backup-<host>-<user>-<UTC yyyymmddThhmmssZ>.tar.zst      the image
#   ./backups/backup-<host>-<user>-<UTC yyyymmddThhmmssZ>.tar.zst.sha256   sha256sum -c compatible
#   <image>/BACKUP-META.json      first member of the archive: host, user, home, uid, date, ...
#
# Compression: tar piped through the best tool present, zstd -19 --long=27 -T0, else xz -9e,
# else gzip -9. Why those: docs/backup-image.md (with measurements).
#
# Test hook: BACKUP_IMAGE_DENY="zstd xz" makes those tools count as missing.

image_have() {
  [[ " ${BACKUP_IMAGE_DENY:-} " == *" $1 "* ]] && return 1
  have "$1"
}

# zstd -19 with a 128 MiB window needs roughly 1 GiB while compressing; the decoder needs ~128 MiB.
# Step down on a small machine rather than let the OOM killer pick.
_zstd_args() {
  if [[ -n "${BACKUP_ZSTD_ARGS:-}" ]]; then printf '%s' "$BACKUP_ZSTD_ARGS"; return; fi
  local avail_kb=0
  avail_kb="$(awk '/^MemAvailable:/ {print $2}' /proc/meminfo 2>/dev/null || echo 0)"
  if [[ "${avail_kb:-0}" -gt 0 && "${avail_kb:-0}" -lt 1500000 ]]; then
    printf '%s' "-12 --long=24 -T0"
  else
    printf '%s' "-19 --long=27 -T0"
  fi
}

# image_pick_compressor <auto|zstd|xz|gzip>  -> sets IMG_COMP, IMG_EXT, IMG_CMD (array)
image_pick_compressor() {
  local want="${1:-auto}" c
  local order=(zstd xz gzip)
  [[ "$want" != auto ]] && order=("$want")
  for c in "${order[@]}"; do
    case "$c" in
      zstd) image_have zstd || continue
            # shellcheck disable=SC2206
            IMG_CMD=(zstd $(_zstd_args) -q -c); IMG_EXT=tar.zst ;;
      xz)   image_have xz   || continue
            IMG_CMD=(xz -q -9e -T0 -c); IMG_EXT=tar.xz ;;
      gzip) image_have gzip || continue
            IMG_CMD=(gzip -9 -c); IMG_EXT=tar.gz ;;
      *)    die "unknown compressor '$c' (use auto, zstd, xz or gzip)" ;;
    esac
    IMG_COMP="$c"; return 0
  done
  die "no compressor available (${order[*]}); install zstd, xz or gzip"
}

# file-name-safe: letters, digits, . _ -   (the user part also loses `-`, so the name parses unambiguously)
_safe_part() { printf '%s' "$1" | tr -c 'A-Za-z0-9._-' '_' | sed 's/^[-.]*//; s/^$/unknown/'; }

# image_create <snapshot-root> <dest-dir> <compressor> <with-secrets 0|1> <desktop 0|1>
# -> sets IMAGE_PATH. Never includes secrets/ unless with-secrets is 1.
image_create() {
  local root="$1" dest="$2" comp="$3" with_secrets="$4" desktop="$5"
  local py; py="$(command -v python3 || true)"
  [[ -n "$py" ]] || die "python3 is required to write the image metadata"
  have tar || die "tar is required to build the image"
  image_pick_compressor "$comp"

  local id_user id_host name stamp
  eval "$("$py" "$root/lib/identity.py" detect --shell)"
  id_user="$ID_USER"; id_host="$ID_HOST"
  stamp="$(date -u +%Y%m%dT%H%M%SZ)"
  name="backup-$(_safe_part "$id_host")-$(_safe_part "$id_user" | tr - _)-$stamp"

  local members=() m
  for m in home system packages config lib restore.sh MANIFEST.txt SOURCE.json; do
    [[ -e "$root/$m" ]] && members+=("$m")
  done
  [[ "$with_secrets" == 1 && -d "$root/secrets" ]] && members+=(secrets)
  (( ${#members[@]} > 0 )) || die "nothing to put in an image under $root"

  mkdir -p -- "$dest"
  chmod 700 -- "$dest" 2>/dev/null || true
  local meta_dir tmp out
  meta_dir="$(mktemp -d "${TMPDIR:-/tmp}/backup-meta.XXXXXX")"
  out="$dest/$name.$IMG_EXT"
  tmp="$out.partial"

  "$py" "$root/lib/identity.py" image-meta --root "$root" --name "$name" --compression "$IMG_COMP" \
        --secrets "$([[ $with_secrets == 1 ]] && echo included || echo excluded)" \
        --desktop "$([[ $desktop == 1 ]] && echo included || echo excluded)" > "$meta_dir/BACKUP-META.json"

  # BACKUP-META.json goes first so reading it never decompresses the rest. The `S` flag keeps
  # symlink targets (../../.agents/skills/x) as they are instead of prefixing them with $name/.
  # umask 077 (set by capture.sh) makes the image 0600.
  if ! tar --create --file=- --sort=name --numeric-owner \
      --transform "s,^,$name/,S" \
      --exclude='*.restore-new' --exclude='*.restore-bak-*' --exclude='__pycache__' --exclude='*.partial' \
      -C "$meta_dir" BACKUP-META.json \
      -C "$root" "${members[@]}" \
    | "${IMG_CMD[@]}" > "$tmp"; then
    rm -rf -- "$meta_dir" "$tmp"
    die "building the image failed (nothing was left behind)"
  fi
  rm -rf -- "$meta_dir"
  mv -f -- "$tmp" "$out"
  ( cd -- "$dest" && sha256sum -- "$(basename -- "$out")" > "$(basename -- "$out").sha256" ) \
    || { have shasum && ( cd -- "$dest" && shasum -a 256 -- "$(basename -- "$out")" > "$(basename -- "$out").sha256" ); } \
    || die "no sha256sum/shasum to write the checksum sidecar"
  IMAGE_PATH="$out"
}

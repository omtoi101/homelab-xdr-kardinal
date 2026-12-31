#!/usr/bin/env bash
#
# capture.sh — refresh this repo from the live machine (unprivileged half).
#
# Writes the machine's portable configuration into the repo itself, so that
# `git diff` is the review surface: run capture.sh, read the diff, commit.
#
#   home/       dotfiles + desktop config   (manifest classes core/extras/desktop)
#   system/     world-readable /etc files   (class system)
#   packages/   reinstallable package manifests
#
# Root-only files (/etc/crypttab, the LUKS keyfile, WireGuard and Wi-Fi keys) are
# NOT captured here — run `sudo ./capture-system.sh` for those. They land in the
# gitignored secrets/ tree, which is shipped by restic, never by git.
#
# Usage:
#   ./capture.sh                  capture home/ + system/ + packages/, redact secrets
#   ./capture.sh --desktop        include WM/GUI configs (.i3, polybar, ...)
#   ./capture.sh --with-secrets   also write the gitignored secrets/ bundle
#   ./capture.sh --all            --desktop --with-secrets
#   ./capture.sh --dry-run        report what would be captured, write nothing
#   ./capture.sh --list           print the manifest and exit
#   ./capture.sh --config-dir     print BACKUP_CONFIG_DIR (see config/backup.conf) and exit
#   ./capture.sh --prune          apply config/exclude.conf to the existing snapshot
#                                 and exit (no live-machine access; --dry-run to preview)
#
# Backup image (a normal capture ends by building ONE compressed file):
#   ./backups/backup-<host>-<user>-<UTC>.tar.zst + .sha256, relative to the CURRENT directory.
#   ./capture.sh --no-image       capture into the repo only; build no image
#   ./capture.sh --image-only     build an image from the snapshot already in the repo
#   ./capture.sh --image-dir DIR  put images in DIR instead of ./backups
#   ./capture.sh --compress M     auto (default: zstd -19, else xz -9e, else gzip -9) | zstd | xz | gzip
#   secrets/ goes into the image only with --with-secrets (--all); the image is then mode 0600.
#   Restore one with: ./restore.sh --image FILE [--user NAME] [--dry-run|--apply]
#
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/common.sh
source "$SCRIPT_DIR/lib/common.sh"
load_backup_conf "$SCRIPT_DIR"
# shellcheck source=lib/prune.sh
source "$SCRIPT_DIR/lib/prune.sh"
# shellcheck source=lib/image.sh
source "$SCRIPT_DIR/lib/image.sh"

# Same discipline as claude_backup: nothing written is ever group/world-readable,
# even briefly. `cp -a` preserves the source mode, so a 0644 .bashrc would
# otherwise land readable in secrets/; umask forces every directory we create to
# 0700, and capture() chmods each secret the instant it lands.
umask 077

WITH_SECRETS=0
INCLUDE_DESKTOP=0
DRY_RUN=0
PRUNE_ONLY=0
MAKE_IMAGE=1
IMAGE_ONLY=0
IMAGE_DIR="$PWD/backups"       # relative to where you run it, not to the repo
COMPRESS=auto
OUT_ROOT="$SCRIPT_DIR"

usage() { sed -n '3,35p' "$0" | sed 's/^# \{0,1\}//'; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --with-secrets) WITH_SECRETS=1 ;;
    --desktop)      INCLUDE_DESKTOP=1 ;;
    --all)          WITH_SECRETS=1; INCLUDE_DESKTOP=1 ;;
    --dry-run)      DRY_RUN=1 ;;
    --config-dir)   printf '%s\n' "$BACKUP_CONFIG_DIR"; exit 0 ;;
    --prune)        PRUNE_ONLY=1 ;;
    --list)         read_manifest "$(manifest_path "$SCRIPT_DIR")"; exit 0 ;;
    --out)          OUT_ROOT="${2:?--out needs a directory}"; shift ;;
    --no-image)     MAKE_IMAGE=0 ;;
    --image-only)   IMAGE_ONLY=1 ;;
    --image-dir)    IMAGE_DIR="$(realpath -m -- "${2:?--image-dir needs a directory}")"; shift ;;
    --compress)     COMPRESS="${2:?--compress needs auto|zstd|xz|gzip}"; shift ;;
    --quiet|-q)     QUIET=1 ;;
    --help|-h)      usage; exit 0 ;;
    *)              die "unknown option: $1 (try --help)" ;;
  esac
  shift
done

MANIFEST="$(manifest_path "$SCRIPT_DIR")"
[[ "$IMAGE_ONLY" == 1 && "$MAKE_IMAGE" == 0 ]] && die "--image-only and --no-image contradict each other"

# Report an image that was just built (shared by the normal and --image-only paths).
report_image() {
  always "${C_GRN}image${C_RST}  $IMAGE_PATH   ($(human_size "$(stat -c%s -- "$IMAGE_PATH")"), $IMG_COMP)"
  always "${C_DIM}  sha256  $(cut -d' ' -f1 "$IMAGE_PATH.sha256")${C_RST}"
  if [[ "$WITH_SECRETS" == 1 ]]; then
    warn "this image contains UNREDACTED secrets (--with-secrets). Keep it off any remote; mode is 0600."
  else
    always "${C_DIM}  secrets not included (redacted capture only)${C_RST}"
  fi
}

if [[ "$IMAGE_ONLY" == 1 ]]; then
  if [[ "$DRY_RUN" == 1 ]]; then
    image_pick_compressor "$COMPRESS"
    always "would build an image in $IMAGE_DIR with $IMG_COMP from $OUT_ROOT — dry run, nothing written"
    exit 0
  fi
  image_create "$OUT_ROOT" "$IMAGE_DIR" "$COMPRESS" "$WITH_SECRETS" "$INCLUDE_DESKTOP"
  report_image
  exit 0
fi

if [[ "$PRUNE_ONLY" == 1 ]]; then
  info "prune snapshot ${C_DIM}$OUT_ROOT${C_RST}"
  prune_snapshot "$OUT_ROOT" "$DRY_RUN"
  always "${C_GRN}prune $([[ $DRY_RUN == 1 ]] && echo 'dry run' || echo complete)${C_RST} — $PRUNED_FILES path(s), $(human_size "$PRUNED_BYTES")"
  exit 0
fi
REDACT="$SCRIPT_DIR/lib/redact.py"
PY="$(command -v python3 || true)"
[[ -n "$PY" ]] || die "python3 is required (used for redaction and JSON handling)"

HOST="$(hostname -s 2>/dev/null || echo unknown-host)"
TS="$(date +%Y%m%d-%H%M%S)"

# Never descend into the CIFS mount: ~/fileserver is a soft-mounted SMB share and
# hangs recursive scans (it hung two inventory commands while this was written).
CIFS_MOUNT="$HOME/fileserver"

declare -i N_FILES=0 N_REDACTED=0 N_SECRET=0 N_SKIPPED=0 N_BYTES=0
[[ "$DRY_RUN" == 1 ]] || lab_event_arm capture N_FILES N_REDACTED N_SECRET N_SKIPPED N_BYTES   # opt-in: $LAB_SPOOL
SKIPPED_LIST=()

# Guard: refuse to touch the network mount, whatever the manifest says.
guard_path() {
  local abs="$1"
  case "$abs" in
    "$CIFS_MOUNT"|"$CIFS_MOUNT"/*) die "refusing to capture from the CIFS mount: $abs" ;;
  esac
}

# Copy one manifest entry into the repo. Args: class src dest treatment
capture() {
  local class="$1" src="$2" dest="$3" treatment="$4"
  local abs="${src/#\~/$HOME}"
  [[ "$abs" != /* ]] && abs="$HOME/$abs"
  local target="$OUT_ROOT/$dest"

  if [[ ! -e "$abs" && ! -L "$abs" ]]; then
    N_SKIPPED+=1
    SKIPPED_LIST+=("$src  (missing)")
    dim "  skip  $src — not present"
    return 0
  fi

  guard_path "$abs"

  if [[ "$DRY_RUN" == 1 ]]; then
    local kind="file"; [[ -d "$abs" ]] && kind="dir "
    log "  would capture  [$class] $kind $src -> $dest   ($treatment)"
    return 0
  fi

  # Root-only files (e.g. Ubuntu's /etc/ssh/sshd_config.d/50-cloud-init.conf, mode 600) are
  # capture-system.sh's job. Under `set -e` one unreadable file used to abort the whole
  # unprivileged capture, so no image was written at all.
  if [[ ! -d "$abs" && ! -r "$abs" ]]; then
    N_SKIPPED+=1
    SKIPPED_LIST+=("$src  (not readable by $(id -un 2>/dev/null || echo this user): root-only, see sudo ./capture-system.sh)")
    warn "skip  $src — not readable by this user (root-only; sudo ./capture-system.sh covers it)"
    return 0
  fi

  mkdir -p "$(dirname -- "$target")"

  if [[ -d "$abs" ]]; then
    # `cp -a src dst/` copies src INSIDE dst when dst already exists. Because
    # this repo is re-captured in place (unlike claude_backup, which writes a
    # fresh snapshot dir each run), a second run would nest one level deeper
    # every time — system/x/x/x/. Clear the target first; it is generated
    # output, never hand-edited, and git holds the previous version.
    rm -rf -- "$target"
    # Entries this user cannot read are left out (see above), not fatal: cp copies the
    # rest and exits 1, which is only an error if nothing unreadable explains it.
    local unreadable=()
    mapfile -t unreadable < <(find "$abs" ! -readable 2>/dev/null)
    # `cp -a` preserves symlinks — that matters for ~/.claude/skills, whose
    # entries point at ../../.agents/skills/*, and for ~/.local/bin/claude.
    if ! cp -a -- "$abs" "$target" 2>/dev/null; then
      (( ${#unreadable[@]} > 0 )) || die "could not copy $src"
    fi
    if (( ${#unreadable[@]} > 0 )); then
      N_SKIPPED+=${#unreadable[@]}
      local u; for u in "${unreadable[@]}"; do SKIPPED_LIST+=("$u  (not readable: root-only, see sudo ./capture-system.sh)"); done
      warn "  $src: ${#unreadable[@]} root-only entr$([[ ${#unreadable[@]} == 1 ]] && echo y || echo ies) left out (sudo ./capture-system.sh covers them)"
    fi
    local size; size="$(du_bytes "$target")"
    N_BYTES+="$size"; N_FILES+=1
    ok "  dir   $src -> $dest   ($(human_size "$size"), $treatment)"
    return 0
  fi

  case "$treatment" in
    redact)
      local before after
      before="$(sha256_of "$abs")"
      "$PY" "$REDACT" "$abs" > "$target"
      after="$(sha256_of "$target")"
      N_FILES+=1; N_BYTES+="$(stat -c%s "$target" 2>/dev/null || echo 0)"
      if [[ "$before" != "$after" ]]; then
        N_REDACTED+=1
        ok "  file  ${src} -> $dest   ${C_YEL}(secrets redacted)${C_RST}"
      else
        ok "  file  $src -> $dest"
      fi
      ;;
    filter)
      "$PY" "$REDACT" --json-claude < "$abs" > "$target"
      N_FILES+=1; N_BYTES+="$(stat -c%s "$target" 2>/dev/null || echo 0)"
      ok "  file  $src -> $dest   (portable subset)"
      ;;
    plain)
      cp -a -- "$abs" "$target"
      N_FILES+=1; N_BYTES+="$(du_bytes "$target")"
      ok "  file  $src -> $dest"
      ;;
    strip)
      # Stock config that ships as pages of commented-out defaults: keep only
      # the lines that actually do something. Nothing active -> nothing written.
      if grep -qvE '^[[:space:]]*(#|;|$)' "$abs"; then
        grep -vE '^[[:space:]]*(#|;|$)' "$abs" > "$target"
        N_FILES+=1; N_BYTES+="$(stat -c%s "$target" 2>/dev/null || echo 0)"
        ok "  file  $src -> $dest   (comments stripped, active lines only)"
      else
        rm -f -- "$target"
        dim "  skip  $src — no active settings"
      fi
      ;;
    *) die "unknown treatment '$treatment' for $src" ;;
  esac

  # Lock credential files down the instant they land (see the umask note above).
  if [[ "$class" == "secret" || "$class" == "systemsecret" ]]; then
    if [[ -d "$target" ]]; then
      chmod -R u+rwX,go-rwx -- "$target" 2>/dev/null || true
    else
      chmod 600 -- "$target" 2>/dev/null || true
    fi
  fi
}

# ---------------------------------------------------------- package manifests
# Everything a fresh machine needs to reinstall the software. Written to
# packages/ and committed; reinstall commands live in packages/README.md.
emit_packages() {
  local out="$OUT_ROOT/packages"
  info "package manifests"
  if [[ "$DRY_RUN" == 1 ]]; then
    log "  would write $out/{pacman-explicit,pacman-aur,flatpak,npm-global,uv-tools,pip-system,systemd-*,mhwd,kernels,hand-managed}.txt"
    return 0
  fi
  mkdir -p "$out"

  # -Qqen = explicit, native.  -Qqem = explicit, foreign (AUR).
  pacman -Qqen 2>/dev/null | sort > "$out/pacman-explicit.txt" || warn "pacman unavailable"
  pacman -Qqem 2>/dev/null | sort > "$out/pacman-aur.txt"      || true
  # Full versions for AUR: an AUR package's version drifts, so pin what we had.
  pacman -Qm 2>/dev/null | sort > "$out/pacman-aur-versions.txt" || true

  have flatpak && flatpak list --app --columns=application,origin,branch 2>/dev/null \
                 > "$out/flatpak.txt" || true
  have npm     && npm ls -g --depth=0 2>/dev/null > "$out/npm-global.txt" || true
  have uv      && uv tool list 2>/dev/null        > "$out/uv-tools.txt"  || true
  have pip     && pip freeze 2>/dev/null          > "$out/pip-system.txt" || true

  systemctl list-unit-files --state=enabled --no-pager 2>/dev/null \
    | awk 'NR>1 && $1!="" {print $1}' > "$out/systemd-system-enabled.txt" || true
  systemctl --user list-unit-files --state=enabled --no-pager 2>/dev/null \
    | awk 'NR>1 && $1!="" {print $1}' > "$out/systemd-user-enabled.txt" || true

  have mhwd && mhwd -li 2>/dev/null > "$out/mhwd.txt" || true
  ls /boot/vmlinuz-* 2>/dev/null | sed 's|.*/vmlinuz-||' > "$out/kernels.txt" || true

  # Binaries no package manager owns — a reinstall cannot conjure these back.
  {
    echo "# Hand-managed binaries: not owned by pacman/AUR/flatpak/npm."
    echo "# Restore these manually; paths are on the source machine."
    echo "~/Documents/nvim-linux-x86_64/bin/nvim   # manually extracted tarball"
    echo "~/.local/bin/feroxbuster                 # static Go binary"
    echo "~/.local/bin/rtk                         # static binary"
    echo "~/.local/bin/pulsemixer                  # script"
    echo "~/.local/opt/                            # Ghidra + JDK (2.1G) — see userdata"
  } > "$out/hand-managed.txt"

  local n; n="$(find "$out" -name '*.txt' | wc -l)"
  ok "  $n manifest(s) written to packages/"
}

# --------------------------------------------------------------- userdata list
# userdata entries are NOT copied — they are handed to restic as a path list, so
# gigabytes are never duplicated into the repo.
emit_userdata_paths() {
  local out="$OUT_ROOT/packages/userdata-paths.txt"
  if [[ "$DRY_RUN" == 1 ]]; then log "  would write $out"; return 0; fi
  mkdir -p "$(dirname "$out")"
  {
    echo "# Paths for the restic archive (archive/restic-backup.sh reads this)."
    echo "# Absolute paths on the source machine; content is NOT committed."
  } > "$out"
  while IFS='|' read -r class src dest treatment; do
    [[ "$class" == "userdata" ]] || continue
    printf '%s\n' "${src/#\~/$HOME}" >> "$out"
  done < <(read_manifest "$MANIFEST")
}

# ------------------------------------------------------- network mounts record
# The live mount table, for reference. A mounted share is never walked: its contents are not this machine's
# configuration, and a hung SMB/NFS server would hang the capture.
emit_network_mounts() {
  local out="$OUT_ROOT/system/network-mounts.txt"
  if [[ "$DRY_RUN" == 1 ]]; then log "  would write $out"; return 0; fi
  mkdir -p "$(dirname "$out")"
  {
    echo "# Network mounts on the source machine ($HOST)."
    echo "# Reference only — NOTHING here is copied, indexed or archived."
    echo "#"
    echo
    echo "## live mount table (findmnt)"
    findmnt -t cifs,nfs,nfs4,smb3 -o TARGET,SOURCE,FSTYPE,OPTIONS -n 2>/dev/null \
      || echo "(none currently mounted)"
  } > "$out"
  ok "  network-mounts.txt (reference only, nothing indexed)"
}

# --------------------------------------------------------------------- run
info "backup_computer capture ${C_DIM}$HOST-$TS${C_RST}"
log  "  host        $HOST"
log  "  repo        $OUT_ROOT"
log  "  secrets     $([[ $WITH_SECRETS == 1 ]] && echo 'YES (gitignored bundle)' || echo 'no (redacted only)')"
log  "  desktop     $([[ $INCLUDE_DESKTOP == 1 ]] && echo yes || echo no)"
log  ""

while IFS='|' read -r class src dest treatment; do
  [[ -z "${class:-}" ]] && continue
  case "$class" in
    core|extras) capture "$class" "$src" "home/$dest" "$treatment" ;;
    desktop)     [[ "$INCLUDE_DESKTOP" == 1 ]] && capture "$class" "$src" "home/$dest" "$treatment" ;;
    system)      capture "$class" "$src" "$dest" "$treatment" ;;
    secret)      if [[ "$WITH_SECRETS" == 1 ]]; then
                   capture "$class" "$src" "secrets/$dest" "$treatment"
                   N_SECRET+=1
                 fi ;;
    userdata)     : ;;   # listed for restic, never copied
    systemsecret) : ;;   # root-only; capture-system.sh owns this class
    *)            warn "unknown class '$class' for $src" ;;
  esac
done < <(read_manifest "$MANIFEST")

prune_snapshot "$OUT_ROOT" "$DRY_RUN"
(( PRUNED_FILES > 0 )) && ok "  pruned $PRUNED_FILES path(s) per config/exclude.conf ($(human_size "$PRUNED_BYTES"))"

emit_packages
emit_userdata_paths
emit_network_mounts

if [[ "$DRY_RUN" == 1 ]]; then
  log ""
  if [[ "$MAKE_IMAGE" == 1 ]]; then
    image_pick_compressor "$COMPRESS"
    log "  would build an image in $IMAGE_DIR with $IMG_COMP (secrets $([[ $WITH_SECRETS == 1 ]] && echo included || echo excluded))"
  fi
  info "dry run — nothing written. $N_SKIPPED item(s) not present on this machine."
  exit 0
fi

# ------------------------------------------------------------- secret guard
if [[ "$WITH_SECRETS" == 1 ]]; then
  cat > "$OUT_ROOT/secrets/SECRETS.md" <<'EOF'
# secrets/

Unredacted credential material: shell environment, OAuth tokens, SSH/GPG keys,
and (after `sudo ./capture-system.sh`) the LUKS keyfile, crypttab, WireGuard and
Wi-Fi credentials.

- Listed in ../.gitignore — never commit or push it.
- Ship it with `archive/restic-backup.sh`, not with git.
- After restoring on a new machine, delete it.

If it is ever exposed: rotate the OpenRouter key, the Claude credentials,
`gh auth logout`, re-key LUKS, and revoke the Wi-Fi PSK.
EOF
  chmod -R go-rwx "$OUT_ROOT/secrets" 2>/dev/null || true
  warn "secrets/ written with unredacted credentials — keep it off any remote."
fi

# ------------------------------------------------- source identity (for restore)
# Who this snapshot came from, so a restore on another user/host can remap /home/<user> and the
# username. No timestamp, so a clean `git status` still means "nothing changed".
"$PY" "$SCRIPT_DIR/lib/identity.py" write-source "$OUT_ROOT/SOURCE.json"

# ------------------------------------------------------------------ manifest
{
  echo "# backup_computer capture"
  echo "host:      $HOST"
  echo "user:      $(id -un 2>/dev/null || echo "${USER:-unknown}")"
  echo "home:      $HOME"
  # No `created:` stamp on purpose. It would change on every run, so a clean
  # `git status` could never mean "nothing changed on the machine". The commit
  # that carries this file is the record of when the capture was taken.
  echo "secrets:   $([[ $WITH_SECRETS == 1 ]] && echo included || echo redacted-and-excluded)"
  echo "desktop:   $([[ $INCLUDE_DESKTOP == 1 ]] && echo included || echo excluded)"
  echo
  echo "## captured"
  printf '%-10s %s\n' SIZE PATH
  ( cd "$OUT_ROOT" && find home system packages -type f -printf '%s\t%p\n' 2>/dev/null \
      | sort -k2 | while IFS=$'\t' read -r size path; do
          printf '%-10s %s\n' "$(human_size "$size")" "$path"
        done )
  echo
  if (( ${#SKIPPED_LIST[@]} > 0 )); then
    echo "## not present on this machine"
    printf '  %s\n' "${SKIPPED_LIST[@]}"
  fi
} > "$OUT_ROOT/MANIFEST.txt"

# --------------------------------------------------------------------- report
always ""
always "${C_GRN}capture complete${C_RST} — $N_FILES item(s), $(human_size "$N_BYTES")"
(( N_REDACTED > 0 )) && always "${C_DIM}  $N_REDACTED file(s) had secrets redacted${C_RST}"
(( N_SECRET > 0 ))   && always "${C_DIM}  secrets bundle written (gitignored, mode 600)${C_RST}"
(( N_SKIPPED > 0 ))  && always "${C_DIM}  $N_SKIPPED item(s) skipped (absent on this machine, or root-only: sudo ./capture-system.sh)${C_RST}"
if [[ "$MAKE_IMAGE" == 1 ]]; then
  image_create "$OUT_ROOT" "$IMAGE_DIR" "$COMPRESS" "$WITH_SECRETS" "$INCLUDE_DESKTOP"
  report_image
fi

always ""
always "  next:"
always "${C_DIM}    git diff                  # review what changed${C_RST}"
always "${C_DIM}    sudo ./capture-system.sh  # root-only /etc files (needs your password)${C_RST}"
always "${C_DIM}    ./archive/restic-backup.sh${C_RST}"

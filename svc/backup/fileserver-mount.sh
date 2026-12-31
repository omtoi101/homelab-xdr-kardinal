#!/usr/bin/env bash
# fileserver-mount.sh — install the fileserver mount that desktop-sync delivered to
# ~/.config/lab/fileserver.fstab on this client. Run it yourself, as root:
#
#     sudo bash svc/backup/fileserver-mount.sh
#
# It (1) writes /etc/lab/fileserver.smbcreds (0600) from a prompt, for CIFS mounts;
# (2) creates each mountpoint and appends the line(s) to /etc/fstab if absent;
# (3) mounts them, and starts the automount of any x-systemd.automount line (`mount -a` skips those: they are noauto),
# replacing a mount made by hand in the same place. Nothing here runs unattended — the lab agent never calls it (it has
# no root), so a password is only ever typed here, on the box, never synced.
set -euo pipefail

[[ ${EUID:-$(id -u)} -eq 0 ]] || { echo "run as root: sudo bash $0" >&2; exit 1; }
real_user="${SUDO_USER:-$USER}"
home="$(getent passwd "$real_user" | cut -d: -f6)"; home="${home:-$HOME}"
src="$home/.config/lab/fileserver.fstab"
creds="/etc/lab/fileserver.smbcreds"

[[ -r "$src" ]] || { echo "no $src yet — has desktop-sync run on this host?" >&2; exit 1; }

if grep -q "credentials=$creds" "$src" && [[ ! -e "$creds" ]]; then
  install -d -m 0755 /etc/lab
  read -rp "fileserver username: " u
  read -rsp "fileserver password: " p; echo
  ( umask 077; printf 'username=%s\npassword=%s\n' "$u" "$p" > "$creds" )
  chmod 0600 "$creds"
  echo "wrote $creds (0600)"
fi

added=0; automounts=()
while IFS= read -r line; do
  [[ -z "${line// }" || "$line" == \#* ]] && continue
  mp="$(awk '{print $2}' <<<"$line")"
  [[ -n "$mp" && "$mp" == /* ]] || { echo "skipping a line without an absolute mountpoint" >&2; continue; }
  mp="${mp%/}"
  mountpoint -q "$mp" || install -d -m 0755 "$mp"
  [[ "$line" == *x-systemd.automount* ]] && automounts+=("$mp")
  if grep -qsF -- "$line" /etc/fstab; then
    echo "already in /etc/fstab: $mp"
  else
    printf '%s\n' "$line" >> /etc/fstab
    echo "added to /etc/fstab: $mp"; added=1
  fi
done < "$src"

[[ $added -eq 1 ]] && { systemctl daemon-reload 2>/dev/null || true; }
mount -a
rc=0
for mp in "${automounts[@]+"${automounts[@]}"}"; do
  unit="$(systemd-escape --path --suffix=automount "$mp")"
  if ! systemctl -q is-active "$unit"; then
    # systemd refuses to start an automount on top of an existing mount
    if mountpoint -q "$mp" && ! umount "$mp"; then
      echo "$mp is mounted by hand and in use: close what uses it and run this again, or reboot" >&2; rc=1; continue
    fi
    systemctl start "$unit" || { rc=1; continue; }
  fi
  # the first access is what mounts it: proves the address and the credentials now, not at the next login
  if timeout 45 ls "$mp/" >/dev/null 2>&1; then echo "automount running: $mp"; else
    echo "automount started, but $mp did not mount: check $creds and the server" >&2; rc=1; fi
done
echo "done. network mounts now:"; findmnt --types cifs,smbfs,nfs,nfs4 || true
exit "$rc"

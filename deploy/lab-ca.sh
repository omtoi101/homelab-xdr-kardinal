#!/usr/bin/env bash
# lab-ca.sh -- the lab's HTTPS certificate authority (Caddy's internal CA, compose profile `https`).
#
#   On the server (deploy/):
#     ./lab-ca.sh fingerprint          the root certificate's SHA-256 fingerprint (compare it on each device)
#     ./lab-ca.sh export [FILE]        write the root certificate (public) to FILE (default ./lab-ca.crt)
#   On a device (needs sudo; Arch/CachyOS/Manjaro, Debian/Ubuntu/Kali, Fedora):
#     bash lab-ca.sh install http://LAB_BIND/lab-ca.crt SHA256-FINGERPRINT
#         fetches it, refuses unless the fingerprint matches, adds it to the system's trust store (and to the NSS
#         databases Chrome and Firefox use, when certutil is installed), so https://LAB_BIND works without a warning.
#     bash lab-ca.sh uninstall         takes it out again
#     LAB_CA_NAME=home-lan-root bash lab-ca.sh install http://192.168.1.10/root.crt SHA256-FINGERPRINT
#         a second CA beside this one (another proxy's, e.g. one that serves your own names); same for uninstall.
# The certificate is public; its private key never leaves Caddy's caddy-data volume.
set -euo pipefail
cmd=${1:-}
NAME=${LAB_CA_NAME:-lab-caddy-root}
die() { echo "lab-ca: $*" >&2; exit 1; }
[[ $NAME =~ ^[a-z0-9][a-z0-9-]{0,62}$ ]] || die "LAB_CA_NAME: lowercase letters, digits and dashes only"
fp() { openssl x509 -noout -fingerprint -sha256 -in "$1" | cut -d= -f2; }
norm() { tr -d ': ' <<<"${1^^}"; }

case "$cmd" in
  fingerprint|export)
    cd "$(dirname "${BASH_SOURCE[0]}")"
    tmp=$(mktemp); trap 'rm -f "$tmp"' EXIT
    docker compose exec -T caddy cat /data/caddy/pki/authorities/local/root.crt > "$tmp" 2>/dev/null \
      || die "caddy is not running, or has not made its CA yet (profile https)"
    if [ "$cmd" = fingerprint ]; then fp "$tmp"; else out=${2:-./lab-ca.crt}; cp "$tmp" "$out"; chmod 644 "$out"; echo "wrote $out ($(fp "$out"))"; fi
    ;;
  install)
    url=${2:-}; want=${3:-}
    [ -n "$url" ] && [ -n "$want" ] || die "usage: $0 install URL SHA256-FINGERPRINT (the server's ./lab-ca.sh fingerprint)"
    tmp=$(mktemp); trap 'rm -f "$tmp"' EXIT
    curl -fsS --max-time 10 -o "$tmp" "$url" || die "could not fetch $url"
    got=$(fp "$tmp") || die "$url is not a certificate"
    [ "$(norm "$got")" = "$(norm "$want")" ] || die "fingerprint mismatch: got $got. Not installed."
    if command -v trust >/dev/null && [ -d /etc/ca-certificates/trust-source/anchors ]; then       # Arch family, Fedora
      sudo install -m 644 "$tmp" "/etc/ca-certificates/trust-source/anchors/$NAME.crt" && sudo trust extract-compat
    elif [ -d /etc/pki/ca-trust/source/anchors ]; then
      sudo install -m 644 "$tmp" "/etc/pki/ca-trust/source/anchors/$NAME.crt" && sudo update-ca-trust
    elif [ -d /usr/local/share/ca-certificates ]; then                                         # Debian family
      sudo install -m 644 "$tmp" "/usr/local/share/ca-certificates/$NAME.crt" && sudo update-ca-certificates
    else
      die "unknown trust store: import $url by hand"
    fi
    echo "system trust: added ($got)"
    if command -v certutil >/dev/null; then          # Chrome's and Firefox's own stores (each profile)
      for db in "$HOME/.pki/nssdb" "$HOME"/.mozilla/firefox/*.default* "$HOME"/.config/mozilla/firefox/*.default*; do
        [ -f "$db/cert9.db" ] || continue
        certutil -d "sql:$db" -D -n "$NAME" >/dev/null 2>&1 || true
        certutil -d "sql:$db" -A -t "C,," -n "$NAME" -i "$tmp" && echo "browser store: added to $db"
      done
    else
      echo "note: install nss (certutil) and re-run for Chrome/Firefox, or in Firefox set security.enterprise_roots.enabled"
    fi
    ;;
  uninstall)
    for f in "/etc/ca-certificates/trust-source/anchors/$NAME.crt" "/etc/pki/ca-trust/source/anchors/$NAME.crt" "/usr/local/share/ca-certificates/$NAME.crt"; do
      [ -e "$f" ] && sudo rm -f "$f"
    done
    if command -v trust >/dev/null; then sudo trust extract-compat; elif command -v update-ca-trust >/dev/null; then sudo update-ca-trust;
    elif command -v update-ca-certificates >/dev/null; then sudo update-ca-certificates --fresh; fi
    if command -v certutil >/dev/null; then
      for db in "$HOME/.pki/nssdb" "$HOME"/.mozilla/firefox/*.default* "$HOME"/.config/mozilla/firefox/*.default*; do
        [ -f "$db/cert9.db" ] && certutil -d "sql:$db" -D -n "$NAME" >/dev/null 2>&1 || true
      done
    fi
    echo "removed"
    ;;
  *) sed -n '2,14p' "$0" | sed 's/^# \{0,1\}//'; [ -n "$cmd" ] && exit 2 || exit 0 ;;
esac

#!/usr/bin/env bash
# lab-ca.sh -- the lab's HTTPS certificate authority (Caddy's internal CA, compose profile `https`).
#
#   On the server (deploy/):
#     ./lab-ca.sh fingerprint          the root certificate's SHA-256 fingerprint (compare it on each device)
#     ./lab-ca.sh export [FILE]        write the root certificate (public) to FILE (default ./lab-ca.crt)
#   Hosts with the lab agent trust it by themselves. Any other Linux device: the console (Hosts > Add client) or
#   `lab-xdr trust-command` gives one line that does all of this.
#   On a device (needs sudo; Arch/CachyOS/Manjaro, Debian/Ubuntu/Kali, Fedora):
#     bash lab-ca.sh install http://LAB_BIND/lab-ca.crt SHA256-FINGERPRINT
#         fetches it, refuses unless the fingerprint matches, adds it to the system's trust store (and to the NSS
#         databases Chrome and Firefox use, when certutil is installed), so https://LAB_BIND works without a warning.
#     bash lab-ca.sh trust FILE        the system store only, from a file you have checked; browsers FILE: this user's browsers
#     bash lab-ca.sh uninstall         takes it out again
#     LAB_CA_NAME=home-lan-root bash lab-ca.sh install http://192.168.1.10/root.crt SHA256-FINGERPRINT
#         a second CA beside this one (another proxy's, e.g. one that serves your own names); same for uninstall.
# The certificate is public; its private key never leaves Caddy's caddy-data volume.
set -euo pipefail
cmd=${1:-}
NAME=${LAB_CA_NAME:-lab-caddy-root}
die() { echo "lab-ca: $*" >&2; exit 1; }
[[ $NAME =~ ^[a-z0-9][a-z0-9-]{0,62}$ ]] || die "LAB_CA_NAME: lowercase letters, digits and dashes only"
# one FILE OUT: FILE's first certificate alone, written again from its bytes. What is checked is exactly what gets trusted:
# a trust store reads every certificate in a file, so a second one behind the right one must never come along.
one() {
  { echo "-----BEGIN CERTIFICATE-----"; der "$1" | base64 -w 64; echo "-----END CERTIFICATE-----"; } > "$2"
  [ "$(der "$2" | head -c 1 | od -An -tx1 | tr -d ' ')" = 30 ]
}
der() { tr -d '\r' < "$1" | sed -n '/^-----BEGIN CERTIFICATE-----$/,/^-----END CERTIFICATE-----$/p' | sed '1d;/^-----END/,$d' | base64 -d 2>/dev/null; }
fp() { der "$1" | sha256sum | cut -c1-64 | tr 'a-f' 'A-F' | sed 's/../&:/g;s/:$//'; }      # as openssl prints it; not every system has openssl
norm() { tr -d ': ' <<<"${1^^}"; }

root() { if [ "$(id -u)" -eq 0 ]; then "$@"; else sudo "$@"; fi; }
trust_system() {   # FILE: into this system's store
  local f=$1
  if command -v trust >/dev/null && [ -d /etc/ca-certificates/trust-source/anchors ]; then       # Arch family
    root install -m 644 "$f" "/etc/ca-certificates/trust-source/anchors/$NAME.crt" && root trust extract-compat
  elif [ -d /etc/pki/ca-trust/source/anchors ]; then                                         # Fedora
    root install -m 644 "$f" "/etc/pki/ca-trust/source/anchors/$NAME.crt" && root update-ca-trust
  elif [ -d /etc/pki/trust/anchors ]; then                                                   # openSUSE
    root install -m 644 "$f" "/etc/pki/trust/anchors/$NAME.crt" && root update-ca-certificates
  elif command -v update-ca-certificates >/dev/null; then                                    # Debian family
    root install -d -m 755 /usr/local/share/ca-certificates
    root install -m 644 "$f" "/usr/local/share/ca-certificates/$NAME.crt" && root update-ca-certificates
  else
    die "unknown trust store: import the certificate by hand"
  fi
  echo "system trust: added ($(fp "$f"))"
}
trust_browsers() {   # FILE: into this user's Chrome and Firefox stores (each profile)
  local f=$1 db
  if ! command -v certutil >/dev/null; then
    echo "note: browsers keep their own list: install certutil (libnss3-tools, nss or nss-tools) and run this again, or import the certificate in the browser"
    return 0
  fi
  for db in "$HOME/.pki/nssdb" "$HOME"/.mozilla/firefox/*.default* "$HOME"/.config/mozilla/firefox/*.default*; do
    [ -f "$db/cert9.db" ] || continue
    certutil -d "sql:$db" -D -n "$NAME" >/dev/null 2>&1 || true
    certutil -d "sql:$db" -A -t "C,," -n "$NAME" -i "$f" && echo "browser store: added to $db"
  done
}

case "$cmd" in
  fingerprint|export)
    cd "$(dirname "${BASH_SOURCE[0]}")"
    tmp=$(mktemp); trap 'rm -f "$tmp"' EXIT
    docker compose exec -T caddy cat /data/caddy/pki/authorities/local/root.crt > "$tmp" 2>/dev/null \
      || die "caddy is not running, or has not made its CA yet (profile https)"
    [ -s "$tmp" ] || die "caddy has not made its CA yet"
    if [ "$cmd" = fingerprint ]; then fp "$tmp"; else out=${2:-./lab-ca.crt}; cp "$tmp" "$out"; chmod 644 "$out"; echo "wrote $out ($(fp "$out"))"; fi
    ;;
  install)
    url=${2:-}; want=${3:-}
    [ -n "$url" ] && [ -n "$want" ] || die "usage: $0 install URL SHA256-FINGERPRINT (the server's ./lab-ca.sh fingerprint)"
    tmp=$(mktemp); trap 'rm -f "$tmp"' EXIT
    curl -fsS --max-time 10 -o "$tmp" "$url" || die "could not fetch $url"
    raw=$tmp; tmp=$(mktemp); trap 'rm -f "$raw" "$tmp"' EXIT
    one "$raw" "$tmp" || die "$url is not a certificate"
    got=$(fp "$tmp")
    [ "$(norm "$got")" = "$(norm "$want")" ] || die "fingerprint mismatch: got $got. Not installed."
    trust_system "$tmp"; trust_browsers "$tmp"
    ;;
  trust|browsers)
    tmp=$(mktemp); trap 'rm -f "$tmp"' EXIT
    one "${2:?$cmd FILE}" "$tmp" || die "$2 is not a certificate"
    if [ "$cmd" = trust ]; then trust_system "$tmp"; else trust_browsers "$tmp"; fi ;;
  uninstall)
    for f in "/etc/ca-certificates/trust-source/anchors/$NAME.crt" "/etc/pki/ca-trust/source/anchors/$NAME.crt" "/etc/pki/trust/anchors/$NAME.crt" "/usr/local/share/ca-certificates/$NAME.crt"; do
      if [ -e "$f" ]; then root rm -f "$f"; fi
    done
    if command -v trust >/dev/null; then root trust extract-compat; elif command -v update-ca-trust >/dev/null; then root update-ca-trust;
    elif command -v update-ca-certificates >/dev/null; then root update-ca-certificates --fresh; fi
    if command -v certutil >/dev/null; then
      for db in "$HOME/.pki/nssdb" "$HOME"/.mozilla/firefox/*.default* "$HOME"/.config/mozilla/firefox/*.default*; do
        [ -f "$db/cert9.db" ] && certutil -d "sql:$db" -D -n "$NAME" >/dev/null 2>&1 || true
      done
    fi
    echo "removed"
    ;;
  *) sed -n '2,17p' "$0" | sed 's/^# \{0,1\}//'; [ -n "$cmd" ] && exit 2 || exit 0 ;;
esac

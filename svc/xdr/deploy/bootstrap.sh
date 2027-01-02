#!/usr/bin/env bash
# The lab client's installer, as labxdr serves it at /install.sh (svc/xdr/labxdr/client.py fills in its address).
# Run the line from the lab console (Hosts -> Add client) or `lab-xdr install-command [HOST]`: it pins this file's sha256.
#
#   --token T      one-time install token: enrolls this machine under the token's host name
#   (no token)     updates or repairs the client already enrolled here
#   --replace      this machine is enrolled under another name that still works: give it the token's name instead
#   anything else  goes to install-agent.sh (--home DIR, --no-wazuh, --no-auto-update, --sync-now, ...)
#
# It downloads the client files over a signed call (no repo checkout, no key on the command line or on the wire), keeps
# the enrollment in /etc/labagent/agent.json and runs install-agent.sh from them.
set -euo pipefail
controller='@CONTROLLER@'
# the certificate authority the controller's HTTPS is checked with (public; empty: the system's, or plain http on this machine)
lab_ca='@LAB_CA@'
case "$controller" in http://*|https://*) ;; *) echo "this is the template: fetch it from labxdr (/install.sh)" >&2; exit 2 ;; esac
token=""; replace=0; rest=()
while [ $# -gt 0 ]; do
  case "$1" in
    --token) token=${2:?--token needs the token}; shift 2 ;;
    --replace) replace=1; shift ;;
    *) rest+=("$1"); shift ;;
  esac
done
[ "$(id -u)" -eq 0 ] || { echo "run as root (the line starts with sudo)" >&2; exit 1; }
command -v systemctl >/dev/null || { echo "this host has no systemd: not supported by this installer" >&2; exit 1; }
if ! command -v python3 >/dev/null; then
  echo "installing python3"
  if command -v apt-get >/dev/null; then apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq python3
  elif command -v pacman >/dev/null; then pacman -S --needed --noconfirm python
  elif command -v dnf >/dev/null; then dnf install -y -q python3
  elif command -v zypper >/dev/null; then zypper --non-interactive install python3
  else echo "install python3 first" >&2; exit 1; fi
fi
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
LAB_TOKEN="$token" LAB_CA="$lab_ca" python3 -I - "$controller" "$tmp" "$replace" <<'PY'
@ENROLL_PY@
PY
LAB_CLIENT_VERSION="$(cat "$tmp/version")" bash "$tmp/svc/xdr/deploy/install-agent.sh" ${rest[@]+"${rest[@]}"}

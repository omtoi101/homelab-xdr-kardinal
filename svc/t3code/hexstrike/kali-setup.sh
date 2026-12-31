#!/usr/bin/env bash
# Let T3 Code on the lab server drive HexStrike (https://github.com/0x4m4/hexstrike-ai) on this Kali machine.
# `lab-t3code hexstrike` prints this script with its key filled in, ready to paste. Run as root; safe to run again.
#   kali-setup.sh --key 'ssh-ed25519 AAAA...' [--from SERVER_IP]      kali-setup.sh --remove
# HexStrike's API runs any command and has no login, so it never leaves this machine: Kali's own package runs as the
# user `hexstrike` (not root) on 127.0.0.1:8888, and one SSH key may start its MCP client and nothing else.
set -euo pipefail
user=hexstrike home=/var/lib/hexstrike lib=/usr/local/lib/lab-hexstrike unit=/etc/systemd/system/lab-hexstrike.service port=8888
key='' from='' remove=0
die() { echo "FAIL $*" >&2; exit 1; }
while [ $# -gt 0 ]; do
  case "$1" in
    --key) key=${2:-}; shift 2 || die "--key needs a value" ;;
    --from) from=${2:-}; shift 2 || die "--from needs a value" ;;
    --remove) remove=1; shift ;;
    *) die "unknown option: $1" ;;
  esac
done
[ "$(id -u)" = 0 ] || die "run this as root (sudo)"
if [ "$remove" = 1 ]; then
  systemctl disable --now lab-hexstrike.service 2>/dev/null || true
  rm -rf "$unit" "$lib" "$home/.ssh"
  systemctl daemon-reload
  echo "ok   T3 Code's access and the service are gone (left: the hexstrike-ai package and $home)"
  exit 0
fi
[[ $key =~ ^ssh-ed25519\ [A-Za-z0-9+/=]{60,80}(\ [A-Za-z0-9._@-]+)?$ ]] || die "--key must be one ssh-ed25519 public key"
[[ -z $from || $from =~ ^[0-9a-fA-F.:]+$ ]] || die "--from must be an IP address"

systemctl stop lab-hexstrike.service 2>/dev/null || true
busy=$(ss -ltnpH "sport = :$port" 2>/dev/null || true)
[ -z "$busy" ] || die "port $port is taken (a HexStrike started by hand? it may be open to the LAN): stop it, then run this again
$busy"

need=()
for p in hexstrike-ai openssh-server curl; do dpkg -s "$p" >/dev/null 2>&1 || need+=("$p"); done
if [ ${#need[@]} -gt 0 ]; then      # not its Recommends: some gigabytes of tools; the missing ones are listed at the end
  apt-get update -q </dev/null
  DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends "${need[@]}" </dev/null
fi

id "$user" >/dev/null 2>&1 || useradd --system --user-group --home-dir "$home" --shell /bin/sh "$user"
usermod -p '*' "$user"              # no password, but not "locked": sshd refuses a locked account when PAM is off
install -d -m 750 -o "$user" -g "$user" "$home"
install -d -m 755 "$lib"
cat > "$lib/gate" <<'GATE'
#!/bin/sh
# What T3 Code's SSH key may do here (kali-setup.sh): start HexStrike's MCP client, or ask for its status.
cd "$HOME" || exit 1
case "${SSH_ORIGINAL_COMMAND:-mcp}" in
  mcp) exec python3 /usr/share/hexstrike-ai/hexstrike_mcp.py --server http://127.0.0.1:8888 --timeout 1800 ;;
  status) exec curl -fsS -m 60 http://127.0.0.1:8888/health ;;
  *) echo "only: mcp, status" >&2; exit 2 ;;
esac
GATE
chmod 755 "$lib/gate"
install -d -m 755 -o root -g root "$home/.ssh"      # root's: what HexStrike runs cannot add a key
printf 'restrict,%scommand="%s/gate" %s\n' "${from:+from=\"$from\",}" "$lib" "$key" > "$home/.ssh/authorized_keys"
chmod 644 "$home/.ssh/authorized_keys"

cat > "$unit" <<UNIT
[Unit]
Description=HexStrike AI API for T3 Code (loopback only)
After=network-online.target
Wants=network-online.target

[Service]
User=$user
WorkingDirectory=$home
Environment=HOME=$home HEXSTRIKE_HOST=127.0.0.1 NMAP_PRIVILEGED=1 PYTHONUNBUFFERED=1
ExecStart=/usr/bin/python3 /usr/share/hexstrike-ai/hexstrike_server.py --port $port
Restart=on-failure
RestartSec=5
# raw sockets for nmap, masscan, tcpdump; nothing else of root's (Kali's nmap needs all three allowed, or it cannot start)
AmbientCapabilities=CAP_NET_RAW CAP_NET_ADMIN CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_RAW CAP_NET_ADMIN CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
ProtectSystem=full
ProtectHome=yes
PrivateTmp=yes

[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable --now lab-hexstrike.service
systemctl enable --now ssh.service

health=''
for _ in $(seq 1 30); do health=$(curl -fsS -m 30 "http://127.0.0.1:$port/health" 2>/dev/null) && break; sleep 1; done
[ -n "$health" ] || die "HexStrike does not answer: journalctl -u lab-hexstrike -n 30"
open=$(ss -ltnH "sport = :$port" | awk '$4 !~ /^127\.0\.0\.1:/ {print $4}')
if [ -n "$open" ]; then
  systemctl disable --now lab-hexstrike.service
  die "HexStrike listens beyond loopback ($open): stopped it (is this Kali's own hexstrike-ai package?)"
fi
echo "ok   HexStrike runs as $user on 127.0.0.1:$port only"
if sshd -T 2>/dev/null | grep -E '^(allow|deny)(users|groups) '; then echo "note sshd limits who may log in (above): $user must be allowed"; fi
printf '%s' "$health" | python3 -c '
import json, sys
s = json.load(sys.stdin).get("tools_status", {})
miss = sorted(k for k, v in s.items() if not v)
print("ok   %d of %d tools installed" % (len(s) - len(miss), len(s)) + ("; add with apt what you want of: " + " ".join(miss) if miss else ""))'
echo "ok   T3 Code's key may start HexStrike's MCP client${from:+ from $from}, nothing else"
echo "     this machine's SSH key: $(ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub | cut -d' ' -f2)"

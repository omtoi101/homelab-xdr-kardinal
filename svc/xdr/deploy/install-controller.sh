#!/usr/bin/env bash
# install-controller.sh - set up the lab XDR controller on the server (run as root from a checkout of the lab repo).
#   sudo bash svc/xdr/deploy/install-controller.sh            install / update code, keep config and state
# Creates the unprivileged `labxdr` user, copies svc/xdr + bridge + contracts to /opt/labxdr (re-run to update),
# seeds /etc/labxdr/{config.json,labxdr.env} once, installs + starts labxdr.service, and a /usr/local/bin/lab-xdr wrapper.
set -euo pipefail
[ "$(id -u)" -eq 0 ] || { echo "run as root (sudo)" >&2; exit 1; }
repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)
[ -f "$repo/bridge/labbridge.py" ] || { echo "run from a lab checkout (bridge/labbridge.py not found under $repo)" >&2; exit 1; }
command -v python3 >/dev/null || { echo "python3 missing" >&2; exit 1; }

id labxdr >/dev/null 2>&1 || useradd --system --home-dir /var/lib/labxdr --shell /usr/sbin/nologin labxdr
install -d -m 755 /opt/labxdr /opt/labxdr/svc
rm -rf /opt/labxdr/svc/xdr.new
cp -a "$repo/svc/xdr" /opt/labxdr/svc/xdr.new && rm -rf /opt/labxdr/svc/xdr && mv /opt/labxdr/svc/xdr.new /opt/labxdr/svc/xdr
rm -rf /opt/labxdr/bridge /opt/labxdr/contracts
cp -a "$repo/bridge" "$repo/contracts" /opt/labxdr/
chown -R root:root /opt/labxdr && chmod -R go-w /opt/labxdr
install -d -m 700 -o labxdr -g labxdr /var/lib/labxdr /var/lib/labxdr/inbox
install -d -m 750 -o labxdr -g labxdr /var/lib/lab /var/lib/lab/spool
install -d -m 755 /etc/labxdr
if [ ! -f /etc/labxdr/config.json ]; then
  install -m 640 -g labxdr "$repo/svc/xdr/deploy/config.example.json" /etc/labxdr/config.json
  echo "seeded /etc/labxdr/config.json: set chat.discord.channel_id / approvers (or chat.slack)"
fi
if [ ! -f /etc/labxdr/labxdr.env ]; then
  install -m 600 "$repo/svc/xdr/deploy/labxdr.env.example" /etc/labxdr/labxdr.env
  for k in LABXDR_READ_TOKEN LABXDR_METRICS_TOKEN; do sed -i "s/^$k=$/$k=$(python3 -c 'import secrets;print(secrets.token_hex(32))')/" /etc/labxdr/labxdr.env; done
  echo "seeded /etc/labxdr/labxdr.env (mode 600): put the Discord/Slack bot token and the LiteLLM key in it"
fi
install -m 644 "$repo/svc/xdr/deploy/labxdr.service" /etc/systemd/system/labxdr.service
cat > /usr/local/bin/lab-xdr <<'W'
#!/usr/bin/env bash
# run lab-xdr as the service user with the service config (enroll, actions, approve, ...)
if [ "${1:-}" = ingest ]; then
  # your run dirs are mode 700: hand the reports to the service's inbox as root instead of reading them as labxdr
  shift; files=()
  for p in "$@"; do
    if [ -d "$p" ]; then for f in "$p"/*lab-audit-*.json; do case "$f" in *.tldr.json) continue;; esac; [ -f "$f" ] && files+=("$f"); done
    else files+=("$p"); fi
  done
  [ ${#files[@]} -gt 0 ] || { echo "no lab-audit-*.json found in: $*" >&2; exit 1; }
  sudo install -o labxdr -g labxdr -m 600 "${files[@]}" /var/lib/labxdr/inbox/
  echo "${#files[@]} report(s) queued in the XDR inbox; the service ingests them on its next cycle (or: lab-xdr cycle)"
  exit 0
fi
set -a; [ -r /etc/labxdr/labxdr.env ] && . /etc/labxdr/labxdr.env; set +a
exec sudo -E -u labxdr env LABXDR_CONFIG=/etc/labxdr/config.json LAB_SPOOL=/var/lib/lab/spool python3 /opt/labxdr/svc/xdr/lab-xdr "$@"
W
chmod 755 /usr/local/bin/lab-xdr
systemctl daemon-reload
systemctl enable --now labxdr.service
systemctl restart labxdr.service
sleep 1
/usr/local/bin/lab-xdr check || true
echo
echo "next: lab-xdr enroll HOST --out /tmp/HOST.json --home /home/USER   (one per host), copy it over SSH, run install-agent.sh there"

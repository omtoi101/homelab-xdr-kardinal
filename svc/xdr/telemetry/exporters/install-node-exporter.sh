#!/usr/bin/env bash
# Optional: Debian's prometheus-node-exporter on a Linux host, bound to its LAN IP (not 0.0.0.0), textfile collector on.
# labagent already relays CPU/memory/disk/temperature/GPU; node_exporter adds the long tail (network, filesystems, systemd).
# Usage (root): bash install-node-exporter.sh [LAN_IP]      Undo: apt-get remove prometheus-node-exporter
set -euo pipefail
[ "$(id -u)" -eq 0 ] || { echo "run as root" >&2; exit 1; }
ip=${1:-$(ip -4 route get 192.168.1.1 2>/dev/null | awk '{for (i=1;i<NF;i++) if ($i=="src") print $(i+1)}' | head -1)}
[[ "$ip" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "cannot work out the LAN IP; pass it as the first argument" >&2; exit 1; }
apt-get install -y -q prometheus-node-exporter
f=/etc/default/prometheus-node-exporter
cp -n "$f" "$f.lab-orig" 2>/dev/null || true
printf 'ARGS="--web.listen-address=%s:9100 --collector.textfile.directory=/var/lib/prometheus/node-exporter --collector.systemd"\n' "$ip" > "$f"
systemctl restart prometheus-node-exporter
echo "node_exporter on http://$ip:9100/metrics (add it to telemetry/prometheus/targets/node.json if missing)"

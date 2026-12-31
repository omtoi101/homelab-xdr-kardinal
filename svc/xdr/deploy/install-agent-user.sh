#!/usr/bin/env bash
# install-agent-user.sh - install labagent WITHOUT root, as the current user: a test client, or a host where you have
# no sudo. Run from a lab checkout, with the file `lab-xdr enroll HOST --home "$HOME"` wrote:
#   bash svc/xdr/deploy/install-agent-user.sh /path/HOST.json
#
# What such an agent does: polls (outbound only), relays stats and its process view, runtime detections, audits your
# home (root-only checks skipped), and runs the backup.schedule playbook in YOUR systemd user manager (timers for you
# only). It cannot fix anything outside your own files. Use install-agent.sh (root) for a full agent.
# Files: ~/.local/share/labagent (code), ~/.config/labagent (config 0600, policy), ~/.local/state/labagent (state),
#        ~/.config/systemd/user/labagent.service.
# Undo: systemctl --user disable --now labagent
#       rm -r ~/.local/share/labagent ~/.config/labagent ~/.local/state/labagent ~/.config/systemd/user/labagent.service
set -euo pipefail
[ "$(id -u)" -ne 0 ] || { echo "running as root: use install-agent.sh (a full agent) instead" >&2; exit 1; }
cfg=${1:?usage: install-agent-user.sh AGENT_JSON}
repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)
command -v python3 >/dev/null || { echo "python3 missing" >&2; exit 1; }
command -v systemctl >/dev/null && systemctl --user show-environment >/dev/null 2>&1 \
  || { echo "no systemd user manager here (systemctl --user): run labagent.py ... run under another supervisor" >&2; exit 1; }
python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); assert d["controller"] and d["host"] and d["secret"]' "$cfg" \
  || { echo "$cfg is not an agent config from lab-xdr enroll" >&2; exit 1; }

opt=$HOME/.local/share/labagent; conf=$HOME/.config/labagent; state=$HOME/.local/state/labagent; units=$HOME/.config/systemd/user
umask 077
install -d -m 700 "$conf" "$state"
install -d -m 755 "$opt" "$units"
while read -r mode from to; do          # the one list of what a client is made of
  case "$mode" in ''|'#'*) continue ;; esac
  [ "$to" = - ] && continue
  install -d -m 755 "$(dirname "$opt/$to")"
  install -m "$mode" "$repo/$from" "$opt/$to"
done < "$repo/svc/xdr/deploy/client-files.txt"
echo "${LAB_CLIENT_VERSION:-local}" > "$opt/.client-version"

# the agent config: the enroll output, with this user's state dir and home
python3 - "$cfg" "$conf/agent.json" "$state" "$HOME" <<'EOF'
import json, os, sys
src, dst, state, home = sys.argv[1:]
d = json.load(open(src))
d["state_dir"] = state
d["audit_homes"] = [home]
fd = os.open(dst + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "w") as fh:
    json.dump(d, fh, indent=1)
os.replace(dst + ".tmp", dst)
EOF
# its policy: only what a normal user can do to their own files; kept if it exists (your edits win)
if [ ! -f "$conf/policy.json" ]; then
  python3 - "$conf/policy.json" "$HOME" "$opt" "$conf" "$state" "$units" <<'EOF'
import json, os, sys
path, home, opt, conf, state, units = sys.argv[1:]
pol = {"_comment": "labagent without root (install-agent-user.sh): your own files and your own systemd user manager only.",
       "allow_verbs": ["file.chmod", "config.change"], "playbooks": ["backup.schedule"], "max_tier": 2, "require_approval_from_tier": 1,
       "auto_update": True,      # new client code comes from the controller; false = only when you run this installer
       "chmod_paths": [f"{home}/.ssh", f"{home}/.ssh/id_*", f"{home}/.env", f"{home}/*/.env", f"{home}/*/*/.env", f"{home}/*/*/*/.env"],
       "protected_units": [], "protected_containers": [],
       "systemd_scope": "user", "systemd_dir": units, "backup_dir": os.path.join(opt, "backup"),
       "backup_env": os.path.join(conf, "backup.env"), "backup_shared_dir": os.path.join(state, "backup-shared")}
fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
with os.fdopen(fd, "w") as fh:
    json.dump(pol, fh, indent=1)
EOF
fi
cat > "$units/labagent.service" <<'EOF'
# lab XDR agent, without root (svc/xdr/deploy/install-agent-user.sh). Outbound polling only; no port.
[Unit]
Description=lab XDR agent (svc/xdr, user mode)
After=network-online.target

[Service]
ExecStart=/usr/bin/python3 %h/.local/share/labagent/labagent.py --config %h/.config/labagent/agent.json run
Environment=PATH=%h/.local/bin:/usr/local/bin:/usr/bin:/bin
Restart=always
RestartSec=30
UMask=0077
Nice=10

[Install]
WantedBy=default.target
EOF
chmod 644 "$units/labagent.service"
PATH="$HOME/.local/bin:$PATH" python3 "$opt/labagent.py" --config "$conf/agent.json" selftest
systemctl --user daemon-reload
systemctl --user enable --now labagent.service
systemctl --user restart labagent.service
shred -u "$cfg" 2>/dev/null || rm -f "$cfg"
# without "linger" a user's services stop when they log out (and do not start at boot)
if [ "$(loginctl show-user "$(id -un)" -p Linger --value 2>/dev/null)" != yes ]; then
  if loginctl enable-linger "$(id -un)" 2>/dev/null; then echo "linger enabled: the agent keeps running after you log out and starts at boot"
  else echo "note: the agent stops when you log out. To keep it running: sudo loginctl enable-linger $(id -un)"; fi
fi
command -v restic >/dev/null || [ -x "$HOME/.local/bin/restic" ] || echo "note: restic is not installed: scheduled backups stay unavailable until it is (in PATH or ~/.local/bin)"
echo "labagent running: journalctl --user -u labagent -f   (first audit on its first poll)"
echo "note: a Wazuh agent needs root: install-agent.sh (sudo) adopts this agent and installs or adopts Wazuh beside it"

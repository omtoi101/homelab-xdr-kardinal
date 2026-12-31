#!/usr/bin/env bash
# Runs the real installers as root with systemctl / sudo mocked (containers have no systemd). Leaves /opt/labxdr,
# /opt/labagent, /etc/labxdr, /etc/labagent behind: only run it in a throwaway container (CI does).
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../../.."
m=$(mktemp -d); trap 'rm -rf "$m"' EXIT
printf '#!/bin/sh\necho "systemctl $*" >> %s/log\n' "$m" > "$m/systemctl"
printf '#!/bin/sh\nwhile [ $# -gt 0 ]; do case "$1" in -E) shift;; -u) shift 2;; *) break;; esac; done\nexec "$@"\n' > "$m/sudo"
chmod +x "$m/systemctl" "$m/sudo"
export PATH="$m:$PATH"
bash svc/xdr/deploy/install-controller.sh >"$m/out" 2>&1 || { cat "$m/out"; exit 1; }
id labxdr >/dev/null
[ "$(stat -c %a /etc/labxdr/labxdr.env)" = 600 ] && [ "$(stat -c %a /var/lib/labxdr)" = 700 ]
grep -q "^LABXDR_READ_TOKEN=[0-9a-f]\{64\}$" /etc/labxdr/labxdr.env
grep -q "enable --now labxdr.service" "$m/log"
/usr/local/bin/lab-xdr enroll ci-host --out "$m/ci.json" --controller http://127.0.0.1:9 --home /root >/dev/null 2>&1
chmod 644 "$m/ci.json"   # installer must still accept it and install it 600
bash svc/xdr/deploy/install-agent.sh "$m/ci.json" >"$m/out2" 2>&1 || { cat "$m/out2"; exit 1; }
[ "$(stat -c %a /etc/labagent/agent.json)" = 600 ] && [ ! -e "$m/ci.json" ]
grep -q "enable --now labagent.service" "$m/log"
grep -q "wazuh: no Wazuh agent here and no manager address known" "$m/out2"   # enrollment without Wazuh: skipped, said so
python3 /opt/labagent/labagent.py --config /etc/labagent/agent.json selftest | grep "refused: True" >/dev/null
# the backup toolkit is complete: every helper lab-backup calls at publish time must be installed (else the
# feature silently no-ops on the host). fileserver-mount.sh is the root-run mount installer that pairs with it.
for f in lib/redact.py lib/fstab_export.py lib/desktop_set.py lib/home_sync.py config/desktop-sync.conf; do
  [ -f "/opt/labagent/backup/$f" ] || { echo "missing /opt/labagent/backup/$f"; exit 1; }
done
[ -x /opt/labagent/backup/fileserver-mount.sh ] || { echo "fileserver-mount.sh missing or not executable"; exit 1; }
# auto installer: a re-run without arguments keeps the enrollment (same secret) and updates the code
sec=$(python3 -c 'import json; print(json.load(open("/etc/labagent/agent.json"))["secret"])')
printf '#!/bin/sh\nexit 0\n' > "$m/restic"; chmod +x "$m/restic"
bash svc/xdr/deploy/install-agent.sh --no-packages >"$m/out3" 2>&1 || { cat "$m/out3"; exit 1; }
grep -q "existing agent (kept)" "$m/out3"
[ "$(python3 -c 'import json; print(json.load(open("/etc/labagent/agent.json"))["secret"])')" = "$sec" ]
grep -q '"backup.schedule"' /etc/labagent/policy.json
# an older policy without the backup playbook gets it added (and nothing else)
python3 -c 'import json; p="/etc/labagent/policy.json"; d=json.load(open(p)); d["playbooks"]=["sshd.dropin"]; json.dump(d,open(p,"w"))'
bash svc/xdr/deploy/install-agent.sh --no-packages >"$m/out4" 2>&1 || { cat "$m/out4"; exit 1; }
[ "$(python3 -c 'import json; print(json.load(open("/etc/labagent/policy.json"))["playbooks"])')" = "['sshd.dropin', 'backup.schedule']" ]
# a rootless agent of the sudo user (install-agent-user.sh) is adopted: same secret, then switched off
id ciuser >/dev/null 2>&1 || useradd -m ciuser
install -d -o ciuser -m 700 /home/ciuser/.config/labagent /home/ciuser/.config/systemd/user
python3 -c 'import json,sys; d=json.load(open("/etc/labagent/agent.json")); d["host"]="ci-user-host"; d["state_dir"]="/home/ciuser/.local/state/labagent"; json.dump(d,open(sys.argv[1],"w"))' /home/ciuser/.config/labagent/agent.json
touch /home/ciuser/.config/systemd/user/labagent.service
rm -rf /etc/labagent
SUDO_USER=ciuser bash svc/xdr/deploy/install-agent.sh --no-packages >"$m/out5" 2>&1 || { cat "$m/out5"; exit 1; }
grep -q "rootless agent (adopted" "$m/out5"
python3 -c 'import json; d=json.load(open("/etc/labagent/agent.json")); assert d["host"]=="ci-user-host" and d["audit_homes"]==["/home/ciuser"] and "state_dir" not in d, d'
[ -e /home/ciuser/.config/labagent/agent.json.replaced-by-root ] && [ ! -e /home/ciuser/.config/labagent/agent.json ]
[ -e /home/ciuser/.config/systemd/user/labagent.service.replaced-by-root ]
# from a plain root shell (no SUDO_USER) the owner of --home is the user whose rootless agent is adopted
mv /home/ciuser/.config/labagent/agent.json.replaced-by-root /home/ciuser/.config/labagent/agent.json; rm -rf /etc/labagent
env -u SUDO_USER bash svc/xdr/deploy/install-agent.sh --no-packages --home /home/ciuser >"$m/out5b" 2>&1 || { cat "$m/out5b"; exit 1; }
grep -q "ciuser's rootless agent (adopted" "$m/out5b"
# no enrollment anywhere: it stops and says how to get one
rm -rf /etc/labagent
if bash svc/xdr/deploy/install-agent.sh --no-packages --stack /nonexistent >"$m/out6" 2>&1; then echo "installed without an enrollment"; exit 1; fi
grep -q "lab-xdr enroll" "$m/out6"
bash svc/xdr/deploy/install-agent.sh --no-packages "$m/ci.json" >/dev/null 2>&1 && { echo "a used enrollment file must be gone"; exit 1; } || true
bash svc/xdr/deploy/install-controller.sh >/dev/null 2>&1      # idempotent re-run keeps config/state
grep -q ci-host /var/lib/labxdr/agents.json
echo "installers ok"

#!/usr/bin/env bash
# The whole "Add client" path for real: a live labxdr, the exact line it hands out, the real installers as root, then a
# running agent that updates itself when the controller gets new client code. It runs in its own user + mount namespace
# with its own /etc, /opt, /var/lib and /root, so it needs no root and changes nothing on this machine; systemctl, sudo and
# the Wazuh step are out of the picture.
set -euo pipefail
self=$(realpath "${BASH_SOURCE[0]}")
cd "$(dirname "$self")/../../.."
if [ "${1:-}" != inside ]; then
  unshare -rm true 2>/dev/null || { echo "skip: no unprivileged user namespaces here"; exit 0; }
  exec unshare -rm bash "$self" inside
fi
m=$(mktemp -d); pids=(); trap 'kill "${pids[@]}" 2>/dev/null || true; umount -l "$m" 2>/dev/null || true; rmdir "$m" 2>/dev/null || true' EXIT
mount -t tmpfs tmpfs "$m"
mkdir "$m/etc"
for f in passwd group nsswitch.conf hosts ld.so.cache alternatives machine-id localtime ssl python3 os-release; do
  [ -e "/etc/$f" ] && cp -RL "/etc/$f" "$m/etc/" 2>/dev/null || true
done
mount --bind "$m/etc" /etc
for d in /opt /var/lib /root; do mount -t tmpfs tmpfs "$d"; done
[ ! -e /opt/labagent ] && [ ! -e /etc/labagent ] || { echo "this host's own agent is still visible: not running"; exit 1; }
mkdir -p /etc/systemd/system "$m/bin"
printf '#!/bin/sh\necho "systemctl $*" >> %s/log\n' "$m" > "$m/bin/systemctl"
printf '#!/bin/sh\nexec "$@"\n' > "$m/bin/sudo"
printf '#!/bin/sh\nexit 0\n' > "$m/bin/restic"
chmod +x "$m/bin/"*; export PATH="$m/bin:$PATH"; unset SUDO_USER
fail() { echo "FAIL: $*"; tail -25 "$m/out" 2>/dev/null; tail -5 "$m/server.log"; exit 1; }
field() { python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))[sys.argv[2]])' "$1" "$2"; }

# a controller that serves its own copy of the repo, so the "new release" below can be made
mkdir -p "$m/repo/svc"
cp -R bridge contracts "$m/repo/"; cp -R svc/xdr "$m/repo/svc/"; mkdir "$m/repo/svc/backup"
(cd svc/backup && cp -R lab-backup lab-desktop fileserver-mount.sh desktop-deps.sh lib config claude "$m/repo/svc/backup/")
port=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')
export LABXDR_PUBLIC_URL="http://127.0.0.1:$port" LABXDR_CONFIG="$m/labxdr.json" LABXDR_READ_TOKEN=read-tok
printf '{"listen":"127.0.0.1:%s","data_dir":"%s/data","spool":"%s/spool","intel":{"enabled":false},"cve":{"enabled":false},"poll_seconds":10,"llama_endpoints":[]}\n' \
  "$port" "$m" "$m" > "$LABXDR_CONFIG"
xdr() { python3 "$m/repo/svc/xdr/lab-xdr" "$@"; }
serve() {
  python3 "$m/repo/svc/xdr/lab-xdr" serve >>"$m/server.log" 2>&1 & server=$!; pids+=("$server")
  for _ in $(seq 100); do curl -fsS "$LABXDR_PUBLIC_URL/healthz" >/dev/null 2>&1 && return 0; sleep 0.1; done; fail "labxdr did not start"
}
state() { curl -fsS -H "Authorization: Bearer read-tok" "$LABXDR_PUBLIC_URL/api/v1/clients" | python3 -c 'import json,sys; print(next(h["state"] for h in json.load(sys.stdin)["hosts"] if h["host"]==sys.argv[1]))' "$1"; }
serve

line=$(xdr install-command lap 2>/dev/null)
sh -c "$line" >"$m/out" 2>&1 || fail "the pasted line"
grep -q "enrolled this machine .* as 'lap'" "$m/out" || fail "enrolled"
[ "$(field /etc/labagent/agent.json host)" = lap ] && [ "$(stat -c %a /etc/labagent/agent.json)" = 600 ] || fail "config"
secret=$(field /etc/labagent/agent.json secret)
grep -q "$secret" "$m/out" "$m/server.log" && fail "the host's key was printed"
[ "$(field /etc/labagent/policy.json auto_update)" = True ] || fail "auto_update on"
[[ "$(cat /opt/labagent/.client-version)" =~ ^[0-9a-f]{64}$ ]] || fail "version recorded"
while read -r mode from to; do
  case "$mode" in ''|'#'*) continue ;; esac; [ "$to" = - ] && continue
  cmp -s "$from" "/opt/labagent/$to" && [ "$(stat -c %a "/opt/labagent/$to")" = "$mode" ] || fail "installed file $to"
done < svc/xdr/deploy/client-files.txt
grep -q "restart labagent.service" "$m/log" || fail "service"
echo "ok: one pasted line enrolls and installs"

sh -c "$line" >"$m/out" 2>&1 || fail "the same line again must continue, not fail"
sh -c "$(xdr install-command)" >"$m/out" 2>&1 || fail "the update line"
grep -q "enrolled as 'lap': updating" "$m/out" && [ "$(field /etc/labagent/agent.json secret)" = "$secret" ] || fail "update keeps the key"
off=$(xdr install-command); sh -c "${off%\'} --no-auto-update'" >"$m/out" 2>&1 || fail "options reach the installer"
[ "$(field /etc/labagent/policy.json auto_update)" = False ] || fail "--no-auto-update"
sh -c "$(xdr install-command)" >/dev/null 2>&1; [ "$(field /etc/labagent/policy.json auto_update)" = False ] || fail "kept on a re-run"
sh -c "${off%\'} --auto-update'" >/dev/null 2>&1; [ "$(field /etc/labagent/policy.json auto_update)" = True ] || fail "--auto-update"
bad=$(xdr install-command | sed -E 's/echo "[0-9a-f]{8}/echo "00000000/')
if sh -c "$bad" >"$m/out" 2>&1; then fail "a script with another hash ran"; fi
echo "ok: re-run, update line, tampered download refused"

# --sync-now on a desktop whose sync is scheduled: after the agent's first poll brought the hash, then the look's packages
h=/var/lib/lapuser; echo "lapuser:x:0:0::$h:/bin/sh" >> /etc/passwd
mkdir -p "$h/.local/state/lab-backup" "$h/.config/i3" /var/lib/lab-backup
echo 'exec --no-startup-id picom' > "$h/.config/i3/config"
echo '{"files": 7, "note": "replaced files saved"}' > "$h/.local/state/lab-backup/desktop.json"
cp "$m/bin/systemctl" "$m/systemctl.was"
printf 'case "$*" in "restart labagent.service") sleep 0.1; touch /var/lib/lab-backup/desktop-expected.json ;; esac\n' >> "$m/bin/systemctl"
printf '#!/bin/sh\necho "pacman $*" >> %s/log\ncase "$1" in -Fq) echo "extra/pkg-${2##*/}" ;; esac\n' "$m" > "$m/bin/pacman"; chmod +x "$m/bin/pacman"
now=$(xdr install-command); now="${now%\'} --sync-now'"
SUDO_USER=lapuser sh -c "$now" >"$m/out" 2>&1 || fail "--sync-now without a schedule"
grep -q "not scheduled for lapuser" "$m/out" || fail "says what to switch on"
printf '[Service]\nEnvironment=LAB_BACKUP_DESKTOP_ROLE=sync\n' > /etc/systemd/system/lab-backup-desktop-lapuser.service
SUDO_USER=lapuser sh -c "$now" >"$m/out" 2>&1 || fail "--sync-now"
grep -q "ok: 7 file(s); replaced files saved" "$m/out" || fail "reports the sync's result"
grep -n "start lab-backup-desktop-lapuser.service" "$m/log" >/dev/null || fail "ran the unit"
grep -q -- "pacman -S --needed .*pkg-picom" "$m/log" || fail "installs what the look needs"
rm "$m/bin/pacman"; mv "$m/systemctl.was" "$m/bin/systemctl"; rm /etc/systemd/system/lab-backup-desktop-lapuser.service
echo "ok: --sync-now waits for the hash, runs the sync, installs the look's packages"

other=$(xdr install-command other 2>/dev/null)
if sh -c "$other" >"$m/out" 2>&1; then fail "another host's line must not take this machine over"; fi
grep -q "already enrolled as 'lap'" "$m/out" && [ "$(field /etc/labagent/agent.json host)" = lap ] || fail "left as it was"
# what happened to gpu1: the config of another host, whose key was then replaced
xdr enroll lap --rotate >/dev/null 2>&1
if sh -c "$(xdr install-command)" >"$m/out" 2>&1; then fail "a refused key needs a new line"; fi
grep -q "refuses this machine's key" "$m/out" || fail "says why"
sh -c "$other" >"$m/out" 2>&1 || fail "a machine with a dead key takes its own line"
[ "$(field /etc/labagent/agent.json host)" = other ] && ls /etc/labagent/agent.json.replaced-* >/dev/null || fail "re-enrolled"
third=$(xdr install-command third 2>/dev/null)
sh -c "${third%\'} --replace'" >"$m/out" 2>&1 || fail "--replace renames a working host"
[ "$(field /etc/labagent/agent.json host)" = third ] || fail "renamed"
echo "ok: the wrong machine is refused, a wrong identity is repaired, a rename is explicit"

# a running agent picks a new release up by itself
python3 - <<'PY'
import json
p="/etc/labagent/agent.json"; d=json.load(open(p)); d.update(poll_seconds=10, wazuh=False, resources_root="/nonexistent", audit_script="/bin/false"); json.dump(d, open(p,"w"))
PY
python3 /opt/labagent/labagent.py run >"$m/agent.log" 2>&1 & agent=$!; pids+=("$agent")
for _ in $(seq 60); do [ "$(state third)" = current ] && break; sleep 0.5; done
[ "$(state third)" = current ] || fail "the agent polls as current"
kill "$server"; wait "$server" 2>/dev/null || true
printf '\n# a new release\n' >> "$m/repo/svc/backup/lib/common.sh"
serve
for _ in $(seq 90); do grep -q "update kept" "$m/agent.log" && break; sleep 1; done
grep -q "update kept" "$m/agent.log" || { cat "$m/agent.log"; fail "the agent did not update itself"; }
cmp -s "$m/repo/svc/backup/lib/common.sh" /opt/labagent/backup/lib/common.sh && kill -0 "$agent" || fail "new code in place, same process id"
[ "$(state third)" = current ] || fail "the console sees the new version"
echo "ok: a running agent updated itself to the new release and kept polling"

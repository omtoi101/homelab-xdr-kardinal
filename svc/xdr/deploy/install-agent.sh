#!/usr/bin/env bash
# install-agent.sh - install (or update) labagent on a Linux host, automatically. Run as root from a lab checkout:
#
#   sudo bash svc/xdr/deploy/install-agent.sh                     # on the host that runs the deploy/ stack: enrolls itself
#   sudo bash svc/xdr/deploy/install-agent.sh /tmp/HOST.json      # any other host: the file `lab-xdr enroll HOST` wrote
#
# Most hosts need no checkout: the lab console's Hosts -> Add client (or `lab-xdr install-command HOST`) gives one line that
# downloads this script and the client files from labxdr and runs it (bootstrap.sh).
#
# What it does, every step skipped when already done (safe to re-run; a re-run updates the code, keeps the enrollment):
#   1. installs what is missing: python3, perl (the audit's redactor), restic (scheduled backups) via apt/pacman/dnf/zypper
#   2. finds the enrollment: the file you pass, else this host's existing agent, else a rootless agent of the sudo user
#      (install-agent-user.sh: adopted, same secret, then switched off), else it enrolls with the lab stack running here
#   3. installs the agent, the host audit and the backup runner to /opt/labagent, config to /etc/labagent (0700/0600)
#   4. writes a policy (or adds the backup.schedule playbook to yours), runs the self-test, starts labagent.service
#   5. the Wazuh agent (wazuh-agent.sh): one already here is kept and adopted as it is (labagent reports its id, name and
#      manager, labxdr correlates it with this host); none here: installed from Wazuh's signed repo, pinned to the
#      manager's version, enrolled under the lab host name (the manager and version come with the enrollment)
#
# Options: --host NAME (enroll as; default: the short hostname)   --home DIR (audit/back up this home; repeatable;
#          default: the sudo user's home)   --stack DIR (the deploy/ dir to enroll from; default: this checkout's)
#          --no-packages (install nothing; fail if something is missing)   --no-wazuh (leave Wazuh alone)
#          --no-auto-update (this host takes new client code only when you run the installer; kept on re-runs)
#          --auto-update (turn it back on)   --sync-now (then install the desktop look's missing packages and run this
#          host's scheduled desktop sync once)
#          --no-system-ca (the agent still checks the lab's HTTPS, but this system and its browsers are not told to trust it)
#          --wazuh-manager ADDR, --wazuh-version X.Y.Z (override the enrollment's)   --wazuh-password-file FILE (authd)
# It opens no port. Undo: systemctl disable --now labagent; rm -r /opt/labagent /etc/labagent /var/lib/labagent
set -euo pipefail
[ "$(id -u)" -eq 0 ] || { echo "run as root: sudo bash $0 $*" >&2; exit 1; }
repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)
say() { printf '\033[1m==>\033[0m %s\n' "$*"; }
die() { echo "install-agent: $*" >&2; exit 1; }

cfg=""; host=""; homes=(); stack="$repo/deploy"; packages=1; wazuh=1; wz_manager=""; wz_version=""; wz_pw=""; host_set=0; auto=""; sync_now=0; sysca=""
while [ $# -gt 0 ]; do
  case "$1" in
    --host) host=${2:?--host needs a name}; host_set=1; shift 2 ;;
    --auto-update) auto=1; shift ;;
    --no-auto-update) auto=0; shift ;;
    --sync-now) sync_now=1; shift ;;
    --no-system-ca) sysca=0; shift ;;
    --system-ca) sysca=1; shift ;;
    --home) homes+=("${2:?--home needs a directory}"); shift 2 ;;
    --stack) stack=${2:?--stack needs the deploy/ directory}; shift 2 ;;
    --no-packages) packages=0; shift ;;
    --no-wazuh) wazuh=0; shift ;;
    --wazuh-manager) wz_manager=${2:?}; shift 2 ;;
    --wazuh-version) wz_version=${2:?}; shift 2 ;;
    --wazuh-password-file) wz_pw=${2:?}; shift 2 ;;
    -h|--help) sed -n '2,32p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    -*) die "unknown option $1 (try --help)" ;;
    *) cfg=$1; shift ;;
  esac
done
host=${host:-$(hostname -s 2>/dev/null || uname -n)}; host=${host%%.*}; host=${host,,}
[[ "$host" =~ ^[a-z0-9][a-z0-9_.-]{0,62}$ ]] || die "'$host' is not a valid host name (use --host)"
sudo_user=${SUDO_USER:-}; [ "$sudo_user" = root ] && sudo_user=""
sudo_home=""; [ -n "$sudo_user" ] && sudo_home=$(getent passwd "$sudo_user" | cut -d: -f6)
[ ${#homes[@]} -gt 0 ] || { [ -n "$sudo_home" ] && homes=("$sudo_home") || homes=(/root); }
for h in "${homes[@]}"; do [ -d "$h" ] || die "home $h does not exist"; done
if [ -z "$sudo_user" ] && [ "${homes[0]}" != /root ]; then     # a plain root shell: the first home's owner is "the user"
  sudo_user=$(stat -c %U "${homes[0]}"); sudo_home=${homes[0]}; [ "$sudo_user" = root ] && sudo_user="" && sudo_home=""
fi

# ---- 1. packages -----------------------------------------------------------------------------------------------------
missing=()
for c in python3 perl restic; do command -v "$c" >/dev/null || missing+=("$c"); done
if [ ${#missing[@]} -gt 0 ]; then
  if [ "$packages" = 1 ]; then
    say "installing ${missing[*]}"
    if command -v apt-get >/dev/null; then DEBIAN_FRONTEND=noninteractive apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "${missing[@]}"
    elif command -v pacman >/dev/null; then pacman -S --needed --noconfirm "${missing[@]}"
    elif command -v dnf >/dev/null; then dnf install -y -q "${missing[@]}"
    elif command -v zypper >/dev/null; then zypper --non-interactive install "${missing[@]}"
    else echo "no known package manager: install ${missing[*]} yourself" >&2; fi
  fi
  for c in python3 perl; do command -v "$c" >/dev/null || die "$c is missing (install it, or drop --no-packages)"; done
  command -v restic >/dev/null || echo "note: restic is missing: scheduled backups stay unavailable on this host until it is installed"
fi

# ---- 2. enrollment ---------------------------------------------------------------------------------------------------
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT; chmod 700 "$tmp"
valid() { python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); assert d["controller"] and d["host"] and d["secret"]' "$1" 2>/dev/null; }
host_of() { python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["host"])' "$1"; }
user_agent=""; [ -n "$sudo_home" ] && [ -f "$sudo_home/.config/labagent/agent.json" ] && user_agent="$sudo_home/.config/labagent/agent.json"
src=""
if [ -n "$cfg" ]; then
  valid "$cfg" || die "$cfg is not an agent config from lab-xdr enroll"; src="the file you passed"
elif [ -f /etc/labagent/agent.json ] && valid /etc/labagent/agent.json \
     && { [ "$host_set" = 0 ] || [ "$(host_of /etc/labagent/agent.json)" = "$host" ]; }; then   # --host OTHER: enroll anew
  cp /etc/labagent/agent.json "$tmp/agent.json"; cfg="$tmp/agent.json"; src="this host's existing agent (kept)"
elif [ -n "$user_agent" ] && valid "$user_agent"; then
  cp "$user_agent" "$tmp/agent.json"; cfg="$tmp/agent.json"; src="$sudo_user's rootless agent (adopted: same enrollment)"
elif [ -f "$stack/docker-compose.yml" ] && command -v docker >/dev/null \
     && [ -n "$(docker compose --project-directory "$stack" ps -q labxdr 2>/dev/null)" ]; then
  say "enrolling $host with the lab stack in $stack"
  args=(); for h in "${homes[@]}"; do args+=(--home "$h"); done
  ( umask 077; docker compose --project-directory "$stack" exec -T labxdr lab-xdr enroll "$host" "${args[@]}" > "$tmp/agent.json" 2>"$tmp/enroll.err" ) \
    || die "enroll failed: $(tail -2 "$tmp/enroll.err")"
  cfg="$tmp/agent.json"; src="enrolled now with the local stack"
else
  die "no enrollment: open the lab console, Hosts -> Add client, and paste the line it gives you here. Or on the controller:
    docker compose exec -T labxdr lab-xdr install-command $host      (the same line)
    docker compose exec -T labxdr lab-xdr enroll $host --home ${homes[0]} > $host.json   (copy it here over SSH, then: sudo bash $0 $host.json)"
fi
valid "$cfg" || die "the enrollment is not valid"
say "enrollment: $src"

# ---- 3. files --------------------------------------------------------------------------------------------------------
say "installing the agent to /opt/labagent"
install -d -m 755 /opt/labagent
install -d -m 700 /etc/labagent /var/lib/labagent
while read -r mode from to; do          # the one list of what a client is made of (scheduled backups' scripts included)
  case "$mode" in ''|'#'*) continue ;; esac
  [ "$to" = - ] && continue
  install -d -m 755 "$(dirname "/opt/labagent/$to")"
  install -m "$mode" "$repo/$from" "/opt/labagent/$to"
done < "$repo/svc/xdr/deploy/client-files.txt"
# which version this is: the agent compares it with the controller's. "local" = from a checkout (any served one replaces it)
echo "${LAB_CLIENT_VERSION:-local}" > /opt/labagent/.client-version; chmod 644 /opt/labagent/.client-version
# the config: the enrollment, with the homes to audit and the system state dir (a rootless agent's are per-user)
python3 - "$cfg" /etc/labagent/agent.json "${homes[@]}" <<'EOF'
import json, os, sys
src, dst, homes = sys.argv[1], sys.argv[2], sys.argv[3:]
d = json.load(open(src))
d.pop("state_dir", None)                 # the default, /var/lib/labagent
d["audit_homes"] = homes
fd = os.open(dst + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "w") as fh:
    json.dump(d, fh, indent=1)
os.replace(dst + ".tmp", dst)
EOF
chmod 600 /etc/labagent/agent.json

# ---- 4. policy, service ----------------------------------------------------------------------------------------------
if [ ! -f /etc/labagent/policy.json ]; then
  install -m 600 "$repo/svc/xdr/deploy/policy.example.json" /etc/labagent/policy.json
  say "policy: /etc/labagent/policy.json (from policy.example.json: edit it to narrow what this host allows)"
else
  # an older policy predates scheduled backups: add the playbook (it still needs your switch and your approval)
  python3 - /etc/labagent/policy.json <<'EOF'
import json, sys
p = sys.argv[1]
d = json.load(open(p))
books = d.get("playbooks")
if isinstance(books, list) and "backup.schedule" not in books and "config.change" in d.get("allow_verbs", []):
    books.append("backup.schedule")
    json.dump(d, open(p, "w"), indent=1)
    print("==> policy: added the backup.schedule playbook to /etc/labagent/policy.json")
EOF
fi
# automatic client updates are this host's choice, so they live in its policy: on for a policy that does not say
python3 - /etc/labagent/policy.json "$auto" <<'EOF'
import json, os, sys
p, want = sys.argv[1:]
d = json.load(open(p))
if want or "auto_update" not in d:
    d["auto_update"] = want != "0"
    fd = os.open(p + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        json.dump(d, fh, indent=1)
    os.replace(p + ".tmp", p)
print("==> automatic client updates: " + ("on: this host installs new client code from the controller by itself (--no-auto-update to stop)"
                                          if d["auto_update"] is True else "off: run the installer to update (--auto-update to switch on)"))
EOF
# the lab's HTTPS certificate authority, for this system and its user's browsers (the agent itself has it in its config)
python3 - /etc/labagent/policy.json /etc/labagent/agent.json "$tmp/lab-ca.crt" "$sysca" <<'EOF'
import json, os, sys
p, conf, out, want = sys.argv[1:]
d = json.load(open(p))
if want:
    d["trust_lab_ca"] = want == "1"
    fd = os.open(p + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        json.dump(d, fh, indent=1)
    os.replace(p + ".tmp", p)
pem = json.load(open(conf)).get("tls_ca_pem")
if pem and d.get("trust_lab_ca", True) is True:
    open(out, "w").write(pem)
EOF
if [ -s "$tmp/lab-ca.crt" ]; then
  say "trusting the lab's HTTPS certificates on this system (--no-system-ca to leave it alone)"
  bash /opt/labagent/lab-ca.sh trust "$tmp/lab-ca.crt" 2>&1 | tail -1 || echo "note: not added to the system store; the agent works regardless"
  if [ -n "$sudo_user" ]; then
    sudo -u "$sudo_user" env HOME="$sudo_home" bash -c 'f=$(mktemp) && cat > "$f" && bash /opt/labagent/lab-ca.sh browsers "$f"; rm -f "$f"' < "$tmp/lab-ca.crt" || true
  fi
fi
install -m 644 "$repo/svc/xdr/deploy/labagent.service" /etc/systemd/system/labagent.service

# ---- 5. Wazuh: adopt the agent that is here, or install one (a Wazuh problem never stops the lab agent's install) -----
if [ "$wazuh" = 1 ]; then
  read -r e_manager e_version < <(python3 -c 'import json; w=json.load(open("/etc/labagent/agent.json")).get("wazuh_enroll") or {}; print(w.get("manager") or "-", w.get("version") or "-")')
  [ "$e_manager" = - ] && e_manager=""; [ "$e_version" = - ] && e_version=""
  # an enrollment from before the Wazuh step carries none: ask the lab stack, when it runs here
  if [ -z "$e_manager$wz_manager" ] && [ -f "$stack/docker-compose.yml" ] && command -v docker >/dev/null \
     && [ -n "$(docker compose --project-directory "$stack" ps -q labxdr 2>/dev/null)" ]; then
    read -r e_manager e_version < <(docker compose --project-directory "$stack" exec -T labxdr lab-xdr wazuh-enroll 2>/dev/null \
      | python3 -c 'import json,sys; w=json.load(sys.stdin); print(w.get("manager") or "-", w.get("version") or "-")' 2>/dev/null || echo "- -")
    [ "$e_manager" = - ] && e_manager=""; [ "$e_version" = - ] && e_version=""
  fi
  wargs=(--name "$(python3 -c 'import json; print(json.load(open("/etc/labagent/agent.json"))["host"])')"
         --manager "${wz_manager:-$e_manager}" --version "${wz_version:-$e_version}")
  [ -n "$wz_pw" ] && wargs+=(--password-file "$wz_pw")
  [ "$packages" = 0 ] && wargs+=(--no-install)
  bash "$repo/svc/xdr/deploy/wazuh-agent.sh" "${wargs[@]}" || echo "note: the Wazuh step failed (above); labagent is installed regardless, re-run to retry"
fi
say "self-test"
python3 /opt/labagent/labagent.py --config /etc/labagent/agent.json selftest || die "the self-test failed (see above)"
# a rootless agent of the same host would poll with the same secret: switch it off before the root one starts
if [ -n "$user_agent" ] && [ -n "$sudo_user" ]; then
  uid=$(id -u "$sudo_user")
  if [ -e "/run/user/$uid/bus" ]; then
    sudo -u "$sudo_user" XDG_RUNTIME_DIR="/run/user/$uid" systemctl --user disable --now labagent.service >/dev/null 2>&1 || true
  fi
  mv -f "$sudo_home/.config/systemd/user/labagent.service" "$sudo_home/.config/systemd/user/labagent.service.replaced-by-root" 2>/dev/null || true
  mv -f "$user_agent" "$user_agent.replaced-by-root"
  say "switched off $sudo_user's rootless agent (its files stay in $sudo_home/.local/share/labagent)"
fi
systemctl daemon-reload
systemctl enable --now labagent.service
systemctl restart labagent.service
[ "$src" = "the file you passed" ] && { shred -u "$cfg" 2>/dev/null || rm -f "$cfg"; }
controller=$(python3 -c 'import json; print(json.load(open("/etc/labagent/agent.json"))["controller"])')
say "labagent runs as host '$(python3 -c 'import json; print(json.load(open("/etc/labagent/agent.json"))["host"])')', polling $controller"
echo "    Wazuh: the console's host view shows its agent id beside this host after the first poll"
echo "    follow it: journalctl -u labagent -f      (the first audit runs on its first poll; it shows on the dashboard within a minute)"

# ---- 6. --sync-now: bring this desktop in line now instead of tonight --------------------------------------------------
if [ "$sync_now" = 1 ]; then
  unit=lab-backup-desktop-${sudo_user:-none}.service
  if [ ! -f "/etc/systemd/system/$unit" ]; then
    say "desktop sync is not scheduled for ${sudo_user:-root} here: switch it on in the console (Backups) and approve it"
  else
    role=$(sed -n 's/^Environment=LAB_BACKUP_DESKTOP_ROLE=//p' "/etc/systemd/system/$unit")
    if [ "$role" = sync ]; then          # the agent's first poll brings the hash of the set to apply: wait for it
      for _ in $(seq 30); do
        [ -n "$(find /var/lib/lab-backup/desktop-expected.json -newer /opt/labagent/.client-version 2>/dev/null)" ] && break
        sleep 2
      done
    fi
    say "desktop $role: running $unit"
    if systemctl start "$unit"; then
      python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print("    ok: %s file(s)%s" % (d.get("files"), "; "+d["note"] if d.get("note") else ""))' \
        "$sudo_home/.local/state/lab-backup/desktop.json" || true
    else
      echo "note: it failed: journalctl -u $unit -n 30" >&2
    fi
    # a client applies nothing before its user picked the parts: the picker, right here, when there is a terminal
    if [ "$role" = sync ] && [ -n "$sudo_user" ]; then
      if [ -f "$sudo_home/.local/state/lab-backup/desktop-pending/pending.json" ] && ( exec 3<>/dev/tty ) 2>/dev/null; then
        say "pick the parts of the look to apply here (lab-desktop; run it again any time)"
        # shellcheck disable=SC2024  # opening the terminal as root is meant: the picker only inherits it
        sudo -u "$sudo_user" env HOME="$sudo_home" USER="$sudo_user" TERM="${TERM:-xterm}" DISPLAY="${DISPLAY:-}" \
          python3 /opt/labagent/backup/lab-desktop </dev/tty >/dev/tty 2>&1 || echo "note: lab-desktop stopped early: run it again as $sudo_user" >&2
      else
        echo "    to pick what applies here, run as $sudo_user in a terminal: lab-desktop"
      fi
    fi
    if [ "$role" = sync ] && command -v pacman >/dev/null && [ "$packages" = 1 ]; then
      say "packages the synced look needs"
      HOME="$sudo_home" bash /opt/labagent/backup/desktop-deps.sh --install || echo "note: some packages were not installed (above)" >&2
      say "log out and in (or reload i3: Mod+Shift+R) to see the new look"
    fi
  fi
fi

#!/usr/bin/env bash
# wazuh-agent.sh - the Wazuh half of install-agent.sh: put a Wazuh agent next to labagent, or adopt the one already here.
#
#   bash svc/xdr/deploy/wazuh-agent.sh --name HOST [--manager ADDR] [--version 4.14.10] [--password-file FILE]
#                                      [--no-install] [--plan] [--root DIR]
#
# - Already installed (any way, any name): it is kept as it is. Its identity (agent id, name, the manager it reports to)
#   is printed, never its key; labagent reports the same identity on every poll and labxdr correlates the Wazuh agent
#   with this lab host by it, whatever name it was enrolled under. Stopped: started. Never registered: registered.
# - Not installed, a manager known: installed from Wazuh's signed repository (apt / dnf / zypper), pinned to the
#   manager's version (an agent newer than its manager is refused by it) and held there, enrolled under the lab host name.
# - Not installed, no manager known: a note. --no-install: never installs a package.
# --plan prints what it would do and changes nothing (any user). --root is for tests (a fake / with var/ossec).
# Undo an install: systemctl disable --now wazuh-agent; apt-get purge wazuh-agent (dnf/zypper remove wazuh-agent).
set -euo pipefail
name=""; manager=""; version=""; pwfile=""; install=1; plan=0; root=""
while [ $# -gt 0 ]; do
  case "$1" in
    --name) name=${2:?}; shift 2 ;;
    --manager) manager=${2:-}; shift 2 ;;
    --version) version=${2:-}; shift 2 ;;
    --password-file) pwfile=${2:?}; shift 2 ;;
    --no-install) install=0; shift ;;
    --plan) plan=1; shift ;;
    --root) root=${2:?}; shift 2 ;;
    -h|--help) sed -n '2,15p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "wazuh-agent: unknown argument $1" >&2; exit 2 ;;
  esac
done
say() { printf '\033[1m==>\033[0m wazuh: %s\n' "$*"; }
die() { echo "wazuh-agent: $*" >&2; exit 1; }
run() { if [ "$plan" = 1 ]; then echo "plan: $*"; else "$@"; fi; }
[[ "$name" =~ ^[a-z0-9][a-z0-9_.-]{0,62}$ ]] || die "--name must be the lab host name"
[ -z "$manager" ] || [[ "$manager" =~ ^[A-Za-z0-9][A-Za-z0-9.:-]{0,252}$ ]] || die "'$manager' is not a host name or address"
[ -z "$version" ] || [[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "'$version' is not a Wazuh version (x.y.z)"
[ "$plan" = 1 ] || [ "$(id -u)" -eq 0 ] || die "run as root (or with --plan)"
ossec="$root/var/ossec"

# ---- what is here ----------------------------------------------------------------------------------------------------
installed=0
if [ -x "$ossec/bin/wazuh-control" ] || [ -f "$ossec/etc/ossec.conf" ]; then installed=1
elif [ -z "$root" ] && { dpkg-query -W -f='${Status}' wazuh-agent 2>/dev/null | grep "ok installed" >/dev/null || rpm -q wazuh-agent >/dev/null 2>&1; }; then installed=1
fi

identity() {     # "id name" from client.keys (fields 1-2 only: field 4 is the agent's key and is never read out)
  [ -r "$ossec/etc/client.keys" ] && awk 'NF >= 4 && $1 ~ /^[0-9]+$/ && $1 !~ /^#/ { print $1, $2; exit }' "$ossec/etc/client.keys"
}
configured_manager() {
  [ -r "$ossec/etc/ossec.conf" ] && sed -n 's:.*<address>[[:space:]]*\([^<[:space:]]*\)[[:space:]]*</address>.*:\1:p' "$ossec/etc/ossec.conf" | head -1
}

if [ "$installed" = 1 ]; then
  id_=$(identity || true); mgr=$(configured_manager || true)
  if [ -n "$id_" ]; then
    say "agent already installed: id ${id_%% *}, name '${id_#* }', manager ${mgr:-?} (kept; labxdr correlates it with '$name')"
    [ "${id_#* }" = "$name" ] || say "its Wazuh name differs from the lab host name: that is fine, labagent reports the pair"
  else
    say "agent installed but never registered with a manager (no client.keys entry)"
    m=${mgr:-$manager}
    if [ -n "$m" ] && [ "$m" != MANAGER_IP ]; then
      args=(-m "$m" -A "$name")
      if [ -n "$pwfile" ]; then     # agent-auth reads authd.pass itself: the password never appears on a command line
        if [ "$plan" = 1 ]; then echo "plan: install -m 640 <password-file> $ossec/etc/authd.pass"
        else install -m 640 -g wazuh "$pwfile" "$ossec/etc/authd.pass" 2>/dev/null || install -m 600 "$pwfile" "$ossec/etc/authd.pass"; fi
      fi
      say "registering as '$name' with $m"
      run "$ossec/bin/agent-auth" "${args[@]}" || say "registration failed: is 1515/tcp on $m reachable, and is a password needed (--password-file)?"
    else
      say "no manager address to register with: pass --manager (or set wazuh.agent_manager on the controller and re-enroll)"
    fi
  fi
  if [ -n "$manager" ] && [ -n "$mgr" ] && [ "$mgr" != "$manager" ]; then
    say "note: it reports to $mgr, the lab's manager is $manager; left as is (edit <address> in $ossec/etc/ossec.conf to move it)"
  fi
  if [ -z "$root" ] && command -v systemctl >/dev/null && ! systemctl is-active --quiet wazuh-agent 2>/dev/null; then
    say "starting the stopped agent"; run systemctl enable --now wazuh-agent || say "could not start it: journalctl -u wazuh-agent -n 50"
  elif [ -n "$root" ]; then
    echo "plan: systemctl enable --now wazuh-agent (if stopped)"
  fi
  exit 0
fi

if [ -z "$manager" ]; then
  say "no Wazuh agent here and no manager address known: skipped (set wazuh.agent_manager on the controller, re-enroll, re-run)"
  exit 0
fi
if [ -z "$version" ]; then
  say "no Wazuh agent here, and the manager's version is unknown (it was down at enroll time): pass --wazuh-version X.Y.Z"
  exit 0
fi
if [ "$install" = 0 ]; then
  say "no Wazuh agent here; --no-packages: not installing it (manager would be $manager)"
  exit 0
fi

# ---- install ---------------------------------------------------------------------------------------------------------
key=https://packages.wazuh.com/key/GPG-KEY-WAZUH
envs=(WAZUH_MANAGER="$manager" WAZUH_AGENT_NAME="$name")
[ -n "$pwfile" ] && envs+=(WAZUH_REGISTRATION_PASSWORD="$(cat "$pwfile")")
pin="$version-1"
say "installing wazuh-agent $version for manager $manager as '$name'"
if command -v apt-get >/dev/null || [ "$plan" = 1 ]; then
  command -v curl >/dev/null && command -v gpg >/dev/null || run env DEBIAN_FRONTEND=noninteractive apt-get install -y -qq curl gnupg
  if [ "$plan" = 1 ]; then echo "plan: curl -fsSL $key | gpg --dearmor -o /usr/share/keyrings/wazuh.gpg"
  else curl -fsSL "$key" | gpg --batch --yes --dearmor -o /usr/share/keyrings/wazuh.gpg; chmod 644 /usr/share/keyrings/wazuh.gpg; fi
  line="deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main"
  if [ "$plan" = 1 ]; then echo "plan: $line > /etc/apt/sources.list.d/wazuh.list"; else echo "$line" > /etc/apt/sources.list.d/wazuh.list; fi
  run apt-get update -qq
  if [ "$plan" = 1 ]; then echo "plan: WAZUH_MANAGER=$manager WAZUH_AGENT_NAME=$name apt-get install -y wazuh-agent=$pin"
  else env DEBIAN_FRONTEND=noninteractive "${envs[@]}" apt-get install -y -qq "wazuh-agent=$pin"; fi
  run apt-mark hold wazuh-agent                  # an upgrade past the manager's version would cut it off
elif command -v dnf >/dev/null || command -v zypper >/dev/null; then
  rpm --import "$key"
  dir=/etc/yum.repos.d; command -v zypper >/dev/null && ! command -v dnf >/dev/null && dir=/etc/zypp/repos.d
  printf '[wazuh]\nname=Wazuh\nbaseurl=https://packages.wazuh.com/4.x/yum/\ngpgcheck=1\ngpgkey=%s\nenabled=1\nprotect=1\n' "$key" > "$dir/wazuh.repo"
  if command -v dnf >/dev/null; then env "${envs[@]}" dnf install -y -q "wazuh-agent-$pin"
  else env "${envs[@]}" zypper --non-interactive install "wazuh-agent-$pin"; fi
elif command -v pacman >/dev/null; then
  # Arch / Manjaro: Wazuh publishes no package or signed repository for them. The AUR's wazuh-agent is a community
  # build, so it is never installed from here; once it is in place, a re-run adopts it like any existing agent.
  say "Arch/Manjaro: Wazuh has no official package here. Install the AUR's wazuh-agent $version yourself (e.g. yay -S wazuh-agent),"
  say "  set <address>$manager</address> in /var/ossec/etc/ossec.conf, then re-run install-agent.sh: it registers it as '$name' and correlates it"
  exit 0
else
  say "no apt, dnf, zypper or pacman here: install the agent by hand (Wazuh dashboard: Agents > Deploy new agent), name '$name'"
  exit 0
fi
run systemctl daemon-reload
run systemctl enable --now wazuh-agent
say "wazuh-agent installed and started as '$name'; labagent reports its id on its next poll"

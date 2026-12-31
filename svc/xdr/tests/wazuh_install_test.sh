#!/usr/bin/env bash
# wazuh-agent.sh in --plan mode over a fake / (any user, changes nothing): an installed agent is adopted and its
# identity printed without its key; an unregistered one is registered; none is installed pinned to the manager's version.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
s=deploy/wazuh-agent.sh; r=$(mktemp -d); trap 'rm -rf "$r"' EXIT
w() { bash "$s" --plan --root "$r" "$@" 2>&1; }
fail() { echo "FAIL: $*"; echo "$out"; exit 1; }
# none here, manager and version known: the pinned, signed-repo install as the lab host name
out=$(w --name gpu1 --manager 192.168.1.20 --version 4.14.10)
grep -q "signed-by=/usr/share/keyrings/wazuh.gpg" <<<"$out" || fail "repo not signed-by"
grep -q "WAZUH_MANAGER=192.168.1.20 WAZUH_AGENT_NAME=gpu1 apt-get install -y wazuh-agent=4.14.10-1" <<<"$out" || fail "not pinned/named"
grep -q "apt-mark hold wazuh-agent" <<<"$out" || fail "not held"
# no manager / no version / --no-install: nothing is installed
for args in "--name gpu1" "--name gpu1 --manager 192.168.1.20" "--name gpu1 --manager 192.168.1.20 --version 4.14.10 --no-install"; do
  out=$(w $args); grep -q "apt-get install" <<<"$out" && fail "installed with: $args"; true
done
# bad input is refused
for args in "--name Bad!" "--name gpu1 --manager 'a b'" "--name gpu1 --manager x --version latest"; do
  eval "bash $s --plan --root $r $args" >/dev/null 2>&1 && { echo "FAIL: accepted $args"; exit 1; }; true
done
# installed and registered under another name: kept, identity shown, the key never printed
mkdir -p "$r/var/ossec/etc" "$r/var/ossec/bin"
printf '003 desktop-old-name any 9f8e7d6c5b4aSECRETKEY\n' > "$r/var/ossec/etc/client.keys"
printf '<ossec_config><client><server><address>192.168.1.50</address></server></client></ossec_config>\n' > "$r/var/ossec/etc/ossec.conf"
out=$(w --name desktop --manager 192.168.1.20 --version 4.14.10)
grep -q "id 003, name 'desktop-old-name', manager 192.168.1.50 (kept" <<<"$out" || fail "identity not adopted"
grep -q "reports to 192.168.1.50, the lab's manager is 192.168.1.20" <<<"$out" || fail "manager mismatch not noted"
grep -q SECRETKEY <<<"$out" && fail "the agent key was printed"
grep -q "apt-get install" <<<"$out" && fail "reinstalled an installed agent"
# installed, never registered: registered with its configured manager as the lab host name
: > "$r/var/ossec/etc/client.keys"
out=$(w --name desktop --manager 192.168.1.20)
grep -q "plan: $r/var/ossec/bin/agent-auth -m 192.168.1.50 -A desktop" <<<"$out" || fail "not registered"
echo "wazuh installer ok"

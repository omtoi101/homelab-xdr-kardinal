#!/usr/bin/env bash
# install.sh -- set up Homelab XDR Kardinal on this server: settings, passwords, images, start, health check.
#
#   ./install.sh                                    ask a few questions, then install
#   ./install.sh --yes                              no questions: this host's LAN address, the default parts
#   ./install.sh --yes --bind 192.168.1.10 --with cve,backup,alerts,home,ai --llm http://192.168.1.20:8080/v1
#   ./install.sh --passwords                        show every address, user name and password again
#   ./install.sh --check                            only check that this machine can run it
#   ./install.sh --build                            build the images from this git checkout instead of downloading them
#
#   --bind IP      the address of this server the services listen on (LAN or VPN; 127.0.0.1 = this machine only)
#   --with LIST    comma-separated parts: cve, backup, alerts, home, ai (default: cve,backup,alerts, and ai when a model is given)
#   --llm URL      your OpenAI-compatible model server, up to /v1 (llama.cpp, Ollama, vLLM, ...); its key: LAB_LLM_KEY
#   --model NAME   which of its models to use (default: the only one, or you are asked)
#   Claude is optional: ANTHROPIC_API_KEY in the environment, or type it when asked. Keys are never options: other users
#   of the machine can read a command line.
#
# Safe to run again: a value or password that is already set in deploy/.env is kept. It never needs sudo when your user
# may use Docker, opens nothing to the internet and deletes nothing.
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$root/deploy"
env_file=.env

say()  { printf '\n== %s\n' "$*"; }
note() { printf '   %s\n' "$*"; }
die()  { printf '\ninstall: %s\n' "$*" >&2; exit 1; }
usage() { sed -n '2,19p' "$root/install.sh" | sed 's/^# \{0,1\}//'; }

yes=0; bind=""; parts=""; llm=""; model=""; mode=install; build=0
while [ $# -gt 0 ]; do
  case "$1" in
    --yes|-y) yes=1 ;;
    --bind|--with|--llm|--model) [ $# -ge 2 ] || die "$1 needs a value"
      case "$1" in --bind) bind=$2 ;; --with) parts=$2 ;; --llm) llm=$2 ;; --model) model=$2 ;; esac; shift ;;
    --passwords) mode=passwords ;;
    --check) mode=check ;;
    --build) build=1 ;;
    -h|--help) usage; exit 0 ;;
    *) usage >&2; die "unknown option: $1" ;;
  esac
  shift
done

get() { { grep -E "^$1=" "$env_file" 2>/dev/null || true; } | tail -1 | cut -d= -f2-; }
put() {   # NAME VALUE: set it in .env (mode 600). The value goes through stdin, never a command line.
  printf '%s' "$2" | python3 -c '
import os, sys
path, name, value = sys.argv[1], sys.argv[2], sys.stdin.read()
if "\n" in value or "\r" in value:
    sys.exit("a setting cannot hold a line break")
lines = open(path, encoding="utf-8").read().splitlines()
hit = [i for i, l in enumerate(lines) if l.startswith(name + "=")]
if hit:
    lines[hit[-1]] = name + "=" + value
else:
    lines.append(name + "=" + value)
fd = os.open(path + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "w", encoding="utf-8") as fh:
    fh.write("\n".join(lines) + "\n")
os.replace(path + ".tmp", path)' "$env_file" "$1"
}
port() { local v; v=$(get "LAB_PORT_$1"); echo "${v:-$2}"; }
has()  { case ",$(get COMPOSE_PROFILES)," in *",$1,"*|*,full,*) return 0 ;; *) return 1 ;; esac; }
ask()  {  # PROMPT DEFAULT -> $reply
  if [ "$yes" = 1 ]; then reply=$2; return; fi
  read -rp "   $1 [$2]: " reply || die "no answer (use --yes to install without questions)"
  reply=${reply:-$2}
}
ask_secret() {  # PROMPT -> $reply (not echoed)
  if [ "$yes" = 1 ]; then reply=""; return; fi
  read -rsp "   $1 (Enter to skip): " reply || reply=""; echo
}

home_url() { local u b s; u=$(get LAB_HOME_PUBLIC_URL); b=$(get LAB_BIND); s=$(get LAB_SCHEME); echo "${u:-${s:-http}://${b:-127.0.0.1}:$(port HOME 8091)}"; }
show_access() {
  local b s; b=$(get LAB_BIND); b=${b:-127.0.0.1}; s=$(get LAB_SCHEME); s=${s:-http}
  echo
  if [ "${1:-}" = secrets ]; then
    printf '   %-11s %-34s %-9s %s\n' Service Address User Password
    printf '   %-11s %-34s %-9s %s\n' "Console" "$s://$b:$(port ADMIN 8090)" admin "$(cat "${sec}/admin_password" 2>/dev/null || echo '(set by you; see docs/INSTALL.md)')"
    printf '   %-11s %-34s %-9s %s\n' "Grafana" "$s://$b:$(port GRAFANA 3000)" admin "$(get GRAFANA_ADMIN_PASSWORD)"
    if has home; then printf '   %-11s %-34s %-9s %s\n' "Start page" "$(home_url)" "(none)" "(no login)"; fi
    if has gateway; then printf '   %-11s %-34s %-9s %s\n' "OmniRoute" "http://$b:$(port OMNIROUTE 20128)" "(none)" "$(cat "${sec}/omniroute_password" 2>/dev/null || echo '(not set up)')"; fi
  else
    note "Console    $s://$b:$(port ADMIN 8090)   user admin"
    note "Grafana    $s://$b:$(port GRAFANA 3000)   user admin"
    if has home; then note "Start page $(home_url)   (no login)"; fi
    if has gateway; then note "OmniRoute  $s://$b:$(if [ "$s" = https ]; then port OMNIROUTE_TLS 30128; else port OMNIROUTE 20128; fi)   (the AI gateway)"; fi
    note "Passwords  ./install.sh --passwords"
  fi
}

if [ "$mode" = passwords ]; then
  [ -f "$env_file" ] || die "not installed yet: there is no deploy/.env"
  sec=${LAB_SECRETS_DIR:-$(get LAB_SECRETS_DIR)}; sec=${sec:-secrets}
  show_access secrets; exit 0
fi

# ---------------------------------------------------------------------------------------------------- 1. this machine
say "Checking this machine"
[ "$(uname -s)" = Linux ] || die "the server side needs Linux (Windows and Linux machines can be clients)"
for c in docker curl; do command -v "$c" >/dev/null || die "$c is missing: install it first (docs/INSTALL.md#before-you-start)"; done
docker compose version >/dev/null 2>&1 || die "Docker's compose plugin is missing (package docker-compose-plugin)"
docker info >/dev/null 2>&1 || die "this user cannot use Docker: is it running, and are you in the docker group? (log out and in after joining)"
if ! python3 -c 'import sys; sys.exit(sys.version_info < (3, 8))' >/dev/null 2>&1; then note "no Python 3.8+ here: using Docker's (python:3.13-slim) for the set-up"; fi
# shellcheck source=deploy/python.sh
. "$root/deploy/python.sh"
python3 -c 'pass' || die "Python did not run in a container either (see above): is there internet access?"
case "$(uname -m)" in x86_64|aarch64|arm64) ;; *) note "untested processor type: $(uname -m)" ;; esac
mem=$(awk '/^MemTotal/{print int($2/1024)}' /proc/meminfo); docker_dir=$(docker info --format '{{.DockerRootDir}}' 2>/dev/null || true)
disk=$(df -Pm "${docker_dir:-/}" 2>/dev/null | awk 'NR==2{print $4}'); disk=${disk:-$(df -Pm / | awk 'NR==2{print $4}')}
note "Docker $(docker version --format '{{.Server.Version}}' 2>/dev/null), ${mem} MB memory, ${disk} MB free disk"
[ "$mem" -ge 3500 ] || note "warning: 4 GB of memory is the practical minimum (8 GB with AI)"
[ "$disk" -ge 15000 ] || note "warning: less than 15 GB free: images, metrics and backups need room"

# Another copy of this stack on the machine? Same project name = the same containers and volumes.
project=${COMPOSE_PROJECT_NAME:-$(get COMPOSE_PROJECT_NAME)}; project=${project:-lab}
here=$(pwd -P)
other=$(docker ps -a --filter "label=com.docker.compose.project=$project" --format '{{.Label "com.docker.compose.project.working_dir"}}' | sort -u | grep -vxF "$here" | head -1 || true)
[ -z "$other" ] || die "a compose project called '$project' already runs from $other.
         Installing here would take over its containers and data. Run install.sh there, or give this copy its own name
         and ports in deploy/.env (COMPOSE_PROJECT_NAME, LAB_PORT_*)."
[ "$mode" = check ] && { note "this machine can run it"; exit 0; }

# ------------------------------------------------------------------------------------------------------- 2. settings
say "Settings (deploy/.env)"
fresh=0
if [ ! -f "$env_file" ]; then ( umask 177; cp .env.example "$env_file" ); fresh=1; else note "keeping the existing deploy/.env"; fi
chmod 600 "$env_file"
sec=${LAB_SECRETS_DIR:-$(get LAB_SECRETS_DIR)}; sec=${sec:-secrets}

if [ -z "$bind" ]; then
  if [ "$fresh" = 1 ]; then
    lan=$(ip -4 route get 192.0.2.1 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p' | head -1 || true)   # looks up a route, sends nothing
    note "The address your other machines reach this server on. 127.0.0.1 = try it on this machine only."
    ask "Listen on" "${lan:-127.0.0.1}"; bind=$reply
  else bind=$(get LAB_BIND); fi
fi
python3 - "$bind" <<'PY' || die "'$bind' is not usable: give an IPv4 address of this machine, never 0.0.0.0"
import ipaddress, socket, sys
try:
    a = ipaddress.IPv4Address(sys.argv[1])
except ValueError:
    sys.exit(1)
if a.is_unspecified:
    sys.exit(1)
if a.is_global:
    print("   WARNING: this is a public address. This product is not built to face the internet: use a LAN or VPN address.")
s = socket.socket()
try:
    s.bind((str(a), 0))
except OSError:
    sys.exit(1)
PY
put LAB_BIND "$bind"
if [ "$build" = 1 ]; then
  [ -f "$root/svc/admin/Dockerfile" ] || die "--build needs the source code: git clone https://github.com/omtoi101/homelab-xdr-kardinal"
  put LAB_IMAGE_REGISTRY localhost/lab      # remembered: a later run builds again. Blank it in .env to download instead
fi

had_ai=0; [ -z "$(get LAB_LLAMA_SERVERS)$(get ANTHROPIC_API_KEY)" ] || had_ai=1
if [ -n "${ANTHROPIC_API_KEY:-}" ] && [ -z "$(get ANTHROPIC_API_KEY)" ]; then put ANTHROPIC_API_KEY "$ANTHROPIC_API_KEY"; fi
if [ "$fresh" = 1 ] && [ -z "$llm" ]; then
  note "AI overview and proposed fixes need a model you choose; Enter skips this and you can add it later."
  ask "Your model server, e.g. http://192.168.1.20:8080/v1" "none"; [ "$reply" = none ] || llm=$reply
  if [ -n "$llm" ] && [ -z "${LAB_LLM_KEY:-}" ]; then ask_secret "Its API key"; LAB_LLM_KEY=$reply; fi
  if [ -z "$(get ANTHROPIC_API_KEY)" ]; then ask_secret "Claude API key, optional and paid"; [ -z "$reply" ] || put ANTHROPIC_API_KEY "$reply"; fi
fi
if [ -n "$llm" ]; then
  llm=${llm%/}
  [[ $llm =~ ^https?://[^[:space:],/]+(/[^[:space:],]*)?$ ]] || die "--llm wants a URL like http://192.168.1.20:8080/v1"
  [[ $llm == */v1 ]] || llm=$llm/v1
  # Which model? Most servers want its name. The key goes through the environment, never a command line.
  if [ -z "$model" ] && [ -z "$(get LAB_LLAMA_SERVERS)" ]; then
    models=$(LAB_LLM_KEY=${LAB_LLM_KEY:-} python3 - "$llm" <<'PY' || true
import json, os, sys, urllib.request
req = urllib.request.Request(sys.argv[1] + "/models")
if os.environ.get("LAB_LLM_KEY"):
    req.add_header("Authorization", "Bearer " + os.environ["LAB_LLM_KEY"])
try:
    with urllib.request.urlopen(req, timeout=10) as r:
        print("\n".join(str(m["id"]) for m in json.load(r)["data"]))
except Exception as e:
    print(f"   {sys.argv[1]}/models: {e}", file=sys.stderr)
PY
)
    model=$(head -1 <<<"$models")
    [ -n "$model" ] || die "the model server did not name a model. Is it running, is the key right (LAB_LLM_KEY)? Or name one: --model NAME"
    if [ "$(wc -l <<<"$models")" -gt 1 ]; then note "It serves:"; head -30 <<<"$models" | sed 's/^/     /'; ask "Model to use" "$model"; model=$reply; fi
  fi
  case "$model" in *[,\|\ ]*) die "a model name cannot contain a comma, a space or |" ;; esac
  # localhost inside a container is the container itself
  llm=$(sed -E 's#^(https?://)(localhost|127\.0\.0\.1)([:/])#\1host.docker.internal\3#' <<<"$llm")
  if [ -z "$(get LAB_LLAMA_SERVERS)" ]; then
    put LAB_LLAMA_SERVERS "main=$llm|$model"; note "model: $model"
    if [ -n "${LAB_LLM_KEY:-}" ]; then
      case "$LAB_LLM_KEY" in *,*) die "the model server's key contains a comma, which LAB_AI_KEYS cannot hold" ;; esac
      old=$(get LAB_AI_KEYS); put LAB_AI_KEYS "main=$LAB_LLM_KEY${old:+,$old}"
    fi
  else note "LAB_LLAMA_SERVERS is set already: --llm ignored"; fi
fi
ai=0; [ -z "$(get LAB_LLAMA_SERVERS)$(get ANTHROPIC_API_KEY)" ] || ai=1

if [ -z "$parts" ] && [ "$fresh" = 1 ]; then
  default=cve,backup,alerts; [ "$ai" = 0 ] || default=$default,ai
  note "Parts: cve (CVE detection), backup (backup server), alerts (Alertmanager), ai (overview and proposed fixes),"
  note "home (a start page with every service in the lab; it has no login, so anyone on your network can open it)"
  ask "Install" "$default"; parts=$reply
elif [ -z "$parts" ] && [ "$ai" = 1 ] && [ "$had_ai" = 0 ]; then parts=ai; fi
if [ -n "$parts" ]; then
  want=$(get COMPOSE_PROFILES); want=${want:-admin}
  for p in ${parts//,/ }; do
    case "$p" in
      cve|backup|alerts|home|admin) add=$p ;;
      ai) [ "$ai" = 1 ] || die "part 'ai' needs a model: --llm URL, or ANTHROPIC_API_KEY in the environment"; add="gateway cardinal" ;;
      none) add="" ;;
      *) die "unknown part: $p (cve, backup, alerts, home, ai)" ;;
    esac
    for a in $add; do case ",$want," in *",$a,"*) ;; *) want=$want,$a ;; esac; done
  done
  put COMPOSE_PROFILES "$want"
fi
# HTTPS for everything that leaves this machine: a host's audit lists its weak spots, and no agent enrols without it.
if [[ $bind != 127.* ]]; then
  want=$(get COMPOSE_PROFILES); want=${want:-admin}
  case ",$want," in *,https,*) ;; *) put COMPOSE_PROFILES "$want,https"; note "HTTPS on: Caddy, with its own certificate authority" ;; esac
  put LAB_SCHEME https
  [ -n "$(get LAB_UI_BIND)" ] || put LAB_UI_BIND 127.0.0.1
  [ -n "$(get LAB_OMNIROUTE_WEB_PORT)" ] || put LAB_OMNIROUTE_WEB_PORT "$(port OMNIROUTE_TLS 30128)"
fi
https=0; case ",$(get COMPOSE_PROFILES)," in *,https,*) https=1 ;; esac
note "listening on $bind, parts: $(get COMPOSE_PROFILES)"

# ------------------------------------------------------------------------------------------------------ 3. passwords
say "Passwords and tokens"
if [ -z "$(get GRAFANA_ADMIN_PASSWORD)" ]; then
  put GRAFANA_ADMIN_PASSWORD "$(python3 -c 'import secrets; print(secrets.token_urlsafe(18))')"; note "made Grafana's password"
fi
LAB_ENV_FILE=$env_file ./gen-secrets.sh >/dev/null || die "gen-secrets.sh failed: run it by hand in deploy/ to see why"
if has gateway && [ ! -s "$sec/omniroute_password" ]; then
  ( umask 177; python3 -c 'import secrets; print(secrets.token_urlsafe(24))' > "$sec/omniroute_password" ); note "made OmniRoute's password"
fi
note "every one is random, only on this machine: deploy/.env and deploy/$sec (kept if they were there)"
docker compose config -q || die "deploy/.env does not make a valid setup (see above)"

# Is a port taken by something else? Only asked before the first start; a running copy holds its own ports.
list=""
if [ "$https" = 1 ] && [ -z "$(docker compose ps -q caddy 2>/dev/null)" ]; then
  list="$bind:$(port HTTP 80):LAB_PORT_HTTP $bind:$(port HTTPS 443):LAB_PORT_HTTPS $bind:$(port XDR_TLS 18787):LAB_PORT_XDR_TLS"
  list="$list $bind:$(port BACKUP_TLS 18110):LAB_PORT_BACKUP_TLS $bind:$(port MCP_TLS 18095):LAB_PORT_MCP_TLS $bind:$(port OMNIROUTE_TLS 30128):LAB_PORT_OMNIROUTE_TLS"
fi
if [ -z "$(docker compose ps -q 2>/dev/null)" ]; then
  internal=$(get LAB_INTERNAL_BIND); internal=${internal:-127.0.0.1}
  ui=$(get LAB_UI_BIND); ui=${ui:-$bind}
  list="$list $bind:$(port XDR 8787):LAB_PORT_XDR $ui:$(port ADMIN 8090):LAB_PORT_ADMIN $ui:$(port GRAFANA 3000):LAB_PORT_GRAFANA"
  list="$list $internal:$(port PROMETHEUS 9090):LAB_PORT_PROMETHEUS $internal:$(port LOKI 3100):LAB_PORT_LOKI"
  if has alerts;  then list="$list $internal:$(port ALERTMANAGER 9093):LAB_PORT_ALERTMANAGER"; fi
  if has backup;  then list="$list $bind:$(port BACKUP 8110):LAB_PORT_BACKUP"; fi
  if has home;    then list="$list $ui:$(port HOME 8091):LAB_PORT_HOME"; fi
  if has gateway; then list="$list $bind:$(port OMNIROUTE 20128):LAB_PORT_OMNIROUTE"; fi
fi
if [ -n "$list" ]; then
  # shellcheck disable=SC2086  # one argument per port, split on purpose
  python3 - $list <<'PY' || die "free those ports, or set the names above to other numbers in deploy/.env, and run this again"
import socket, sys
bad = 0
for item in sys.argv[1:]:
    ip, port, name = item.split(":")
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        s.bind((ip, int(port)))
    except PermissionError:
        pass                                    # a low port: Docker may bind it
    except OSError:
        bad = 1
        print(f"   port {port} is in use ({name})")
    finally:
        s.close()
sys.exit(bad)
PY
fi

# ---------------------------------------------------------------------------------------------------------- 4. start
if [ "$(get LAB_IMAGE_REGISTRY)" = localhost/lab ]; then
  say "Building the images (the first time takes several minutes)"
  docker compose build -q || die "an image did not build (see above)"
else
  say "Downloading the images"
  # Only the lab's own: a third-party image changes when its tag here does, or when you run docker compose pull.
  mapfile -t own < <(docker compose config --services | grep -xE 'dashboard|labxdr|admin|cve-intel|mcp|cardinal|homepage|hermes-omni-egress')
  docker compose pull -q "${own[@]}" || die "an image could not be downloaded (see above). On a processor without a published
         image, or without access to ghcr.io: clone the repository and run ./install.sh --build"
  if has t3code; then note "building T3 Code (it is not published)"; docker compose build -q t3code || die "T3 Code did not build (see above)"; fi
fi

if has gateway; then
  say "Setting up the AI gateway"
  # On loopback until its password is set: a fresh OmniRoute lets the first visitor choose it.
  omni=http://127.0.0.1:$(port OMNIROUTE 20128)
  set_up=0; [ -n "$(get CARDINAL_OMNIROUTE_KEY)" ] && set_up=1
  if [ "$set_up" = 0 ]; then
    LAB_BIND=127.0.0.1 docker compose up -d redis omniroute
    for i in $(seq 1 90); do
      curl -fsS --max-time 3 "$omni/healthz" >/dev/null 2>&1 && break
      [ "$i" -lt 90 ] || die "OmniRoute did not start: docker compose logs omniroute (in deploy/)"
      sleep 2
    done
    tool=(python3 "$root/svc/gateway/lab-omniroute.py" --url "$omni" --env-file "$here/$env_file" --password-file "$(cd "$sec" && pwd)/omniroute_password")
    # A fresh OmniRoute prints its one-time set-up token only after a first attempt without it was refused.
    boot_token() { docker compose logs --no-color --no-log-prefix omniroute 2>&1 | grep 'ONE-TIME bootstrap token' | tail -1 | awk '{print $NF}' || true; }
    token=$(boot_token)
    if [ -z "$token" ]; then
      curl -s -o /dev/null --max-time 10 -X POST -H 'Content-Type: application/json' -H "Origin: $omni" -d '{"requireLogin":true}' "$omni/api/settings/require-login" || true
      for _ in 1 2 3 4 5; do token=$(boot_token); [ -z "$token" ] || break; sleep 1; done
    fi
    OMNIROUTE_BOOTSTRAP_TOKEN=$token "${tool[@]}" --key-out "$here/$env_file" --layout none || die "the AI gateway could not be set up (see above). Fix it and run install.sh again"
    "${tool[@]}" --client-key lab-admin --key-env LAB_ADMIN_OMNIROUTE_KEY || die "no key for the console's assistant (see above)"
    "${tool[@]}" --client-key cardinal --key-env CARDINAL_OMNIROUTE_KEY || die "no key for the AI fixer (see above)"
    "${tool[@]}" --key-policy --layout none || die "the client keys could not be fenced (see above)"
  else note "set up already (after changing models, see svc/gateway/README.md)"; fi
fi

say "Starting"
docker compose up -d || die "the stack did not start (see above)"
deadline=$((SECONDS + 240)); bad=""
while :; do
  bad=$(docker compose ps -a --format '{{.Service}} {{.State}} {{.Health}}' | awk '$2!="running" || $3=="starting" || $3=="unhealthy"{print $1}' | sort -u | tr '\n' ' ')
  if [ -z "$bad" ] && curl -fsS --max-time 4 "http://$bind:$(port XDR 8787)/healthz" >/dev/null 2>&1 \
     && { [ "$https" = 0 ] || docker compose exec -T labxdr lab-xdr trust-command >/dev/null 2>&1; }; then break; fi
  [ "$SECONDS" -lt "$deadline" ] || die "not healthy after 4 minutes: ${bad:-labxdr does not answer on $bind}
         Look at: cd deploy && docker compose ps && docker compose logs NAME"
  sleep 3
done
note "all $(docker compose ps -q | wc -l) services are up"

say "Installed"
show_access
cat <<TXT

   Next: 1. sign in to the console; Hosts > Add client gives one line to paste on each machine (this one too)
         2. connect Wazuh: docs/WAZUH.md
         3. back up deploy/.env and deploy/$sec somewhere safe: they are the only copy of your passwords
TXT
if [ "$https" = 1 ]; then
  echo
  note "Your browser warns about the certificate until the device trusts this lab. Machines you add as clients do so by"
  note "themselves. On another Linux device, run this line (phones, Windows, macOS: docs/INSTALL.md#trust-the-certificate):"
  echo; docker compose exec -T labxdr lab-xdr trust-command || true; echo
fi
if has cve; then note "      4. once your hosts have reported: cd deploy && docker compose restart cve-intel  (it then watches their software)"; fi

#!/usr/bin/env bash
# smoke.sh -- run the stack as an ISOLATED copy, prove every piece answers and talks to the others, then remove the copy.
#   cd deploy && ./smoke.sh             # core (labxdr, prometheus, grafana, loki, the internal dashboard) + the console
#   cd deploy && ./smoke.sh --full      # every profile too (cve-intel, alertmanager, omniroute + redis)
#   cd deploy && ./smoke.sh -k          # leave the copy running afterwards (it prints how to remove it)
#   SMOKE_BUILD=0 ./smoke.sh            # do not build: run the published images (LAB_IMAGE_TAG=v... picks a release)
# Safe on a host that runs the real stack: it never uses the real project, .env, secrets/, volumes or image tags.
# The copy is compose project `lab-smoke`, with its own env file and secrets in a temp dir, images tagged `smoke`,
# every port shifted by +20000 on 127.0.0.1, and a teardown (EXIT trap) that removes only that project and that dir.
set -uo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")" || exit 2
keep=0; full=0
for arg in "$@"; do
  case "$arg" in
    -k) keep=1 ;;
    --full) full=1 ;;
    *) echo "usage: $0 [-k] [--full]" >&2; exit 2 ;;
  esac
done
command -v docker >/dev/null || { echo "docker not found" >&2; exit 1; }
docker compose version >/dev/null || { echo "docker compose plugin not found" >&2; exit 1; }

project=lab-smoke
profiles=(--profile admin); [ "$full" -eq 1 ] && profiles=(--profile full)
build=(--build); [ "${SMOKE_BUILD:-1}" = 0 ] && build=()
tmp=$(mktemp -d "${TMPDIR:-/tmp}/lab-smoke.XXXXXX") || exit 1
env_file=$tmp/.env
dc() { docker compose -p "$project" --env-file "$env_file" ${profiles[@]+"${profiles[@]}"} "$@"; }
cleanup() {
  if [ "$keep" -eq 1 ]; then return; fi
  dc down -v --remove-orphans >/dev/null 2>&1
  rm -rf "$tmp"
}
trap cleanup EXIT

# The copy's own environment: loopback, shifted ports, its own secrets dir and image tags.
off=20000
{
  sed -e '/^LAB_BIND=/d' -e '/^LAB_INTERNAL_BIND=/d' -e '/^GRAFANA_ADMIN_PASSWORD=/d' -e '/^LAB_PORT_/d' -e '/^LAB_SECRETS_DIR=/d' -e '/^LAB_IMAGE_TAG=/d' -e '/^LAB_IMAGE_REGISTRY=/d' \
      -e '/^LAB_CVE_IMAGE_TAG=/d' -e '/^LAB_SPOOL_DIR=/d' -e '/^LAB_HOST_SPOOL_DIR=/d' -e '/^LABXDR_CONFIG_FILE=/d' -e '/^LAB_DASHBOARD_CONFIG_FILE=/d' \
      -e '/^LAB_ADMIN_CONFIG_FILE=/d' .env.example
  echo "LAB_BIND=127.0.0.1"
  echo "LAB_INTERNAL_BIND=127.0.0.1"
  echo "GRAFANA_ADMIN_PASSWORD=$(python3 -c 'import secrets; print(secrets.token_hex(16))')"
  echo "LAB_SECRETS_DIR=$tmp/secrets"
  for kv in DASHBOARD=8089 ADMIN=8090 XDR=8787 GRAFANA=3000 PROMETHEUS=9090 LOKI=3100 ALERTMANAGER=9093 \
            OMNIROUTE=20128 BACKUP=8110 T3CODE=8097 T3CODE_SSH=2222 FORGEJO=3001 T3_HERMES=9119 HOME=8091; do
    echo "LAB_PORT_${kv%%=*}=$(( ${kv#*=} + off ))"
  done
  if [ "${SMOKE_BUILD:-1}" != 0 ]; then echo "LAB_IMAGE_REGISTRY=localhost/lab"; echo "LAB_IMAGE_TAG=smoke"; echo "LAB_CVE_IMAGE_TAG=smoke"
  else echo "LAB_IMAGE_REGISTRY=${LAB_IMAGE_REGISTRY:-}"; echo "LAB_IMAGE_TAG=${LAB_IMAGE_TAG:-}"; fi
  echo "T3CODE_FORGEJO_URL=http://forgejo:3000"   # LAB_BIND is loopback here: inside t3code that is t3code itself
} > "$env_file"
chmod 600 "$env_file"
LAB_ENV_FILE=$env_file LAB_SECRETS_DIR=$tmp/secrets ./gen-secrets.sh >/dev/null || { echo "gen-secrets.sh failed" >&2; exit 1; }
envval() { local v; v=$(grep -E "^$1=" "$env_file" | tail -1 | cut -d= -f2-); echo "${v:-$2}"; }
bind=127.0.0.1
p_dash=$(envval LAB_PORT_DASHBOARD 0); p_xdr=$(envval LAB_PORT_XDR 0); p_prom=$(envval LAB_PORT_PROMETHEUS 0)
p_graf=$(envval LAB_PORT_GRAFANA 0); p_loki=$(envval LAB_PORT_LOKI 0)
p_am=$(envval LAB_PORT_ALERTMANAGER 0); p_omni=$(envval LAB_PORT_OMNIROUTE 0); p_admin=$(envval LAB_PORT_ADMIN 0)
p_bk=$(envval LAB_PORT_BACKUP 0)
p_t3=$(envval LAB_PORT_T3CODE 0); p_fj=$(envval LAB_PORT_FORGEJO 0); p_home=$(envval LAB_PORT_HOME 0)

fail=0
echo "== config validation =="
if dc config -q; then echo "ok   docker compose config"; else echo "FAIL docker compose config"; exit 1; fi
if docker compose -p "$project" --env-file "$env_file" --profile full config -q; then echo "ok   docker compose --profile full config"; else echo "FAIL --profile full config"; exit 1; fi

echo "== starting the copy as project $project on 127.0.0.1, ports +$off ($([ "$full" -eq 1 ] && echo "every profile" || echo "core + admin")) =="
if ! dc up -d ${build[@]+"${build[@]}"}; then echo "FAIL docker compose up"; exit 1; fi

# every probe runs, whatever the one before it did: a failure is recorded, never an early exit without teardown
wait_200() {   # name url [expected-substring] [extra curl args...]
  local name=$1 url=$2 want=${3:-} body
  shift 3 2>/dev/null || shift $#
  for _ in $(seq 1 60); do
    body=$(curl -fsS --max-time 4 "$@" "$url" 2>/dev/null) && { [ -z "$want" ] || grep -qF -- "$want" <<<"$body"; } && { echo "ok   $name ($url)"; return 0; }
    sleep 2
  done
  echo "FAIL $name ($url)"; fail=1; return 0
}

echo "== probing =="
read_tok=$(envval LABXDR_READ_TOKEN "")
admin_tok=$(envval LAB_ADMIN_TOKEN "")
wait_200 "the console's page"      "http://$bind:$p_admin/"              '<title>lab console</title>'
wait_200 "console /api/lab (the lab's data, from the internal dashboard)" "http://$bind:$p_admin/api/lab" '"headline"' -H "Authorization: Bearer $admin_tok"
if dc exec -T dashboard python3 -c 'import urllib.request; urllib.request.urlopen("http://127.0.0.1:8089/healthz", timeout=5)' >/dev/null 2>&1; then
  echo "ok   the dashboard answers inside the stack"; else echo "FAIL the internal dashboard does not answer"; fail=1; fi
if curl -s -o /dev/null --max-time 3 "http://$bind:$p_dash/healthz"; then echo "FAIL the dashboard is still published on $p_dash"; fail=1
else echo "ok   one web UI: the dashboard has no published port"; fi
wait_200 "labxdr /healthz"         "http://$bind:$p_xdr/healthz"         '"ok":true'
wait_200 "prometheus ready"        "http://$bind:$p_prom/-/ready"        ''
wait_200 "grafana health"          "http://$bind:$p_graf/api/health"     ''
wait_200 "loki ready"              "http://$bind:$p_loki/ready"          ''

echo "== cohesion: the dashboard's token reads labxdr's API =="
wait_200 "labxdr read API with the read token" "http://$bind:$p_xdr/api/v1/summary" '"hosts"' -H "Authorization: Bearer $read_tok"
wait_200 "labxdr's backups view for the console (read token)" "http://$bind:$p_xdr/api/v1/backups" '"hosts"' -H "Authorization: Bearer $read_tok"
if dc exec -T labxdr restic version 2>/dev/null | grep '^restic ' >/dev/null; then echo "ok   labxdr carries restic (the console's read-only backup browser)"
else echo "FAIL restic missing from the labxdr image"; fail=1; fi
echo "== add client: the line labxdr gives pins the installer it serves; the client files are not labxdr's to change =="
line=$(dc exec -T labxdr lab-xdr install-command 2>/dev/null | tr -d '\r' || true)
pin=$(sed -n 's/.*echo "\([0-9a-f]\{64\}\)  .*/\1/p' <<<"$line")
got=$(curl -fsS --max-time 5 "http://$bind:$p_xdr/install.sh" | sha256sum | cut -d' ' -f1 || true)
if [ -n "$pin" ] && [ "$pin" = "$got" ] && [[ $line == *"http://$bind:$p_xdr/install.sh"* ]]; then echo "ok   /install.sh is the script the update line pins (${got:0:12})"
else echo "FAIL install line and /install.sh disagree (pin '${pin:0:12}', served '${got:0:12}')"; fail=1; fi
if dc exec -T labxdr sh -c 'for f in /app/svc/xdr/agent/labagent.py /app/svc/backup/lab-backup /app/svc/xdr/deploy/client-files.txt; do [ -w "$f" ] && exit 1; [ "$(stat -c %u "$f")" = 0 ] || exit 1; done' >/dev/null 2>&1
then echo "ok   the client bundle in the image is root-owned and read-only to labxdr"
else echo "FAIL the labxdr user can change the client bundle"; fail=1; fi
bro=$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 -H "Authorization: Bearer $read_tok" "http://$bind:$p_xdr/api/v1/backup/repos" || true)
if [ "$bro" = 401 ] || [ "$bro" = 404 ]; then echo "ok   the read token never lists what is inside the backups ($bro)"; else echo "FAIL the read token reached the backup browser ($bro)"; fail=1; fi

echo "== cohesion: Prometheus scrapes labxdr and the dashboard with the bearer files =="
target_up() {   # job
  curl -fsS --max-time 4 "http://$bind:$p_prom/api/v1/targets?state=active" 2>/dev/null |
    python3 -c 'import sys,json; t=[x for x in json.load(sys.stdin)["data"]["activeTargets"] if x["labels"]["job"]==sys.argv[1]]; sys.exit(0 if t and t[0]["health"]=="up" else 1)' "$1"
}
for job in labxdr dashboard admin grafana loki; do
  ok=0
  for _ in $(seq 1 45); do target_up "$job" && { ok=1; break; }; sleep 2; done
  if [ "$ok" -eq 1 ]; then echo "ok   prometheus target $job is up"; else echo "FAIL prometheus cannot scrape $job (its secrets file readable by the container?)"; fail=1; fi
done

echo "== the admin panel: monitoring, settings applied end to end, XDR ops, control, audit =="
if ! python3 tests/smoke_admin.py "http://$bind:$p_admin" "$(envval LAB_ADMIN_TOKEN "")" "http://$bind:$p_admin" "http://$bind:$p_xdr" "$read_tok" "$project" "$full"; then fail=1; fi
echo "== decisions end to end: the console (password step-up) -> labxdr -> a real agent runs, rolls back =="
dtmp=$tmp/decisions; mkdir -p "$dtmp"
dhost=$(hostname | tr '[:upper:]' '[:lower:]')        # the audit fixture names its report after this machine
if dc exec -T labxdr lab-xdr enroll "$dhost" --controller "http://$bind:$p_xdr" > "$dtmp/enroll.json" 2>/dev/null \
   && python3 tests/smoke_decisions.py "http://$bind:$p_admin" "$tmp/secrets/admin_password" "$dtmp/enroll.json" "$dtmp" "$(cd .. && pwd)"; then :
else echo "FAIL the decision system (see above)"; fail=1; fi
echo "== the socket proxy refuses everything but list/stats/logs/events and start/stop/restart =="
# shellcheck disable=SC2016
if dc exec -T admin python3 -c '
import json, sys, urllib.request, urllib.error
base = "http://docker-proxy:2375"
cid = json.load(urllib.request.urlopen(base + "/containers/json"))[0]["Id"]
def code(method, path):
    try:
        with urllib.request.urlopen(urllib.request.Request(base + path, data=b"{}" if method == "POST" else None, method=method), timeout=10) as r:
            return r.status
    except urllib.error.HTTPError as e:
        e.close()
        return e.code
denied = [("GET", f"/containers/{cid}/json"), ("POST", "/containers/create"), ("POST", f"/containers/{cid}/exec"), ("GET", "/images/json"),
          ("GET", "/volumes"), ("GET", "/info"), ("POST", f"/containers/{cid}/kill"), ("GET", f"/containers/{cid}%2Fjson/logs")]
bad = [(m, p, c) for m, p in denied if (c := code(m, p)) != 403]
print("     ", len(denied) - len(bad), "of", len(denied), "refused with 403", bad or "")
sys.exit(1 if bad or code("GET", "/containers/json") != 200 else 0)'; then echo "ok   docker proxy allowlist holds (inspect, create, exec, images, volumes, info, kill refused)"; else echo "FAIL docker proxy allows more than it should"; fail=1; fi
echo "== Grafana and Prometheus carry the stack's dashboard and rules =="
graf_pw=$(envval GRAFANA_ADMIN_PASSWORD "")
wait_200 "Grafana 'Lab stack' dashboard provisioned" "http://$bind:$p_graf/api/dashboards/uid/lab-stack" '"uid":"lab-stack"' -u "admin:$graf_pw"
wait_200 "Grafana 'Lab hosts' dashboard (graphs per client)" "http://$bind:$p_graf/api/dashboards/uid/lab-hosts" '"uid":"lab-hosts"' -u "admin:$graf_pw"
wait_200 "Grafana 'Lab server' dashboard (the server itself)" "http://$bind:$p_graf/api/dashboards/uid/lab-server" '"uid":"lab-server"' -u "admin:$graf_pw"
wait_200 "Prometheus loaded the lab-stack alert rules" "http://$bind:$p_prom/api/v1/rules" '"name":"lab-stack"'

if [ "$full" -eq 1 ]; then
  echo "== optional profiles =="
  wait_200 "cve-intel through the console's Security page (its API inside the stack, token server side)" "http://$bind:$p_admin/api/cve" '"available":true' -H "Authorization: Bearer $admin_tok"
  if dc ps --format '{{.Service}} {{.Publishers}}' | grep '^cve-intel ' | grep '[0-9]->8080' >/dev/null; then echo "FAIL cve-intel publishes a port (its own UI)"; fail=1
  else echo "ok   one web UI: cve-intel has no published port"; fi
  wait_200 "alertmanager ready"    "http://$bind:$p_am/-/ready"     ''
  wait_200 "omniroute /healthz"    "http://$bind:$p_omni/healthz"   ''
  # The start page: served, it reads labxdr with its token, and lists this stack's own pages by itself
  wait_200 "start page" "http://$bind:$p_home/" 'id="sections"'
  wait_200 "the start page lists the console and Grafana" "http://$bind:$p_home/api/services" '"lab:grafana"'
  if curl -fsS --max-time 5 "http://$bind:$p_home/api/page" | grep '"problem":""' | grep -v 'not answering' >/dev/null; then echo "ok   the start page reads labxdr, its settings file is fine"
  else echo "FAIL the start page: $(curl -s --max-time 5 "http://$bind:$p_home/api/page" | head -c 400)"; fail=1; fi
  # Forgejo (the lab's git server): up, every page behind a login, and T3 Code signed in as its bot
  wait_200 "forgejo /api/healthz" "http://$bind:$p_fj/api/healthz" ''
  fjanon=$(curl -s -o /dev/null -w '%{http_code}' "http://$bind:$p_fj/api/v1/repos/search" || true)
  if [[ $fjanon == 401 || $fjanon == 403 ]]; then echo "ok   forgejo refuses an anonymous client ($fjanon)"; else echo "FAIL forgejo anonymous: $fjanon"; fail=1; fi
  fjok=""
  for _ in $(seq 1 30); do
    dc logs --no-color t3code 2>&1 | grep 'Forgejo at http://forgejo:3000: signed in' >/dev/null && { fjok=1; break; }
    sleep 5
  done
  if [ -n "$fjok" ]; then echo "ok   t3code signed in to Forgejo as its bot (token for fj and git)"; else echo "FAIL t3code Forgejo sign-in: $(dc logs --no-color t3code 2>&1 | grep -o 'Forgejo at [^:]*:[^:]*: .*' | tail -1)"; fail=1; fi
  # T3 Code: serves on its published port, pairs through the published address, never logs a pairing secret
  wait_200 "t3code serves its web app" "http://$bind:$p_t3/" ''
  t3log=$(dc logs --no-color t3code 2>&1 || true)
  if grep -q 'pairing details hidden' <<<"$t3log" && ! grep -qiE 'Token: |pair#token=|pairingUrl=' <<<"$t3log"; then
    echo "ok   t3code: no pairing secret in its logs"
  else echo "FAIL t3code logs a pairing secret (or did not start)"; fail=1; fi
  if grep -q 'sandbox off' <<<"$t3log"; then echo "ok   t3code: sandbox off without the t3-sandbox profile"; else echo "FAIL t3code sandbox state"; fail=1; fi
  t3pair=$(dc exec -T t3code lab-t3code pair --ttl 1m 2>&1 || true)
  if grep -q "Pairing URL: http://$bind:$p_t3/pair#token=" <<<"$t3pair"; then echo "ok   t3code: a pairing link names the published address"
  else echo "FAIL t3code pairing link: $(grep -o 'Pairing URL: http://[^/]*' <<<"$t3pair" || echo none)"; fail=1; fi
  t3id=$(dc exec -T t3code sh -c 'id -u; [ -S /var/run/docker.sock ] && echo SOCK || echo nosock' 2>&1 | tr '\n' ' ')
  if [ "$t3id" = "1000 nosock " ]; then echo "ok   t3code runs as uid 1000 with no Docker socket"; else echo "FAIL t3code: '$t3id'"; fail=1; fi
  t3rt=$(dc exec -T t3code sh -c 'readlink "$T3CODE_HOME/runtime/versions/$T3_VERSION"' 2>&1 | tr -d '\r')
  if [ "$t3rt" = /opt/t3code/runtime ]; then echo "ok   t3code runs the runtime baked into its image (no download)"; else echo "FAIL t3code runtime: '$t3rt'"; fail=1; fi
  t3st=$(dc exec -T admin python3 -c 'import urllib.request;print(urllib.request.urlopen("http://t3code:8098/status",timeout=10).read().decode())' 2>&1 || true)
  t3pub=$(dc ps --format '{{.Publishers}}' t3code 2>/dev/null || true)
  if grep -q '"service": "t3code"' <<<"$t3st" && ! grep -qiE 'sk-|token=|ANTHROPIC_AUTH' <<<"$t3st" && ! grep -qE '8098/tcp -> [^ ]*:[1-9]' <<<"$t3pub"; then
    echo "ok   t3code: the console reads its status page (no secret, not published)"
  else echo "FAIL t3code status page: $(head -c 200 <<<"$t3st") / $t3pub"; fail=1; fi
  echo "== cohesion: per-host backups: labxdr's derived logins open the backup server's private repositories =="
  bk_code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 8 "http://$bind:$p_bk/" || true)
  if [ "$bk_code" = 401 ]; then echo "ok   backup server up, and it refuses an anonymous client (401)"; else echo "FAIL backup server answered $bk_code"; fail=1; fi
  # regression: on a fresh volume rest-server used to start before labxdr wrote its user list, and crash-loop
  bk_restarts=$(docker inspect "$(dc ps -q backup-server)" --format '{{.RestartCount}}' 2>/dev/null || echo "?")
  if [ "$bk_restarts" = 0 ]; then echo "ok   backup server started once (labxdr wrote its user list first)"; else echo "FAIL backup server restarted $bk_restarts time(s) at start"; fail=1; fi
  dc exec -T labxdr lab-xdr enroll smokehost >/dev/null 2>&1 && dc exec -T labxdr lab-xdr enroll smokeother >/dev/null 2>&1 \
    && dc exec -T labxdr lab-xdr backup-htpasswd >/dev/null 2>&1 || { echo "FAIL enroll / backup-htpasswd"; fail=1; }
  if dc exec -T backup-server grep -q '^smokehost:{SHA}' /auth/.htpasswd && dc exec -T backup-server grep -q '^desktop:{SHA}' /auth/.htpasswd; then
    echo "ok   labxdr wrote the backup server's user list (one user per enrolled host + desktop)"; else echo "FAIL no backup users written"; fail=1; fi
  bk_env=$(dc exec -T labxdr lab-xdr backup-env smokehost 2>/dev/null | sed -n "s/^export \(RESTIC_[A-Z]*\)='\(.*\)'$/\1=\2/p")
  other_repo=$(dc exec -T labxdr lab-xdr backup-env smokeother 2>/dev/null | sed -n "s/^export RESTIC_REPOSITORY='\(.*\)'$/\1/p")
  # shellcheck disable=SC2046  # one -e per RESTIC_* line, split on purpose
  restic_run() { docker run --rm -i --network host $(printf -- '-e %s ' $bk_env) -e RESTIC_CACHE_DIR=/tmp/c "${SMOKE_RESTIC_IMAGE:-restic/restic:0.20.0}" "$@"; }
  ok=0
  for _ in $(seq 1 20); do      # rest-server re-reads its user list on its own (~30 s)
    restic_run init >/dev/null 2>&1 && { ok=1; break; }
    restic_run cat config >/dev/null 2>&1 && { ok=1; break; }
    sleep 3
  done
  if [ "$ok" -eq 1 ] && echo "smoke backup" | restic_run backup --quiet --host smokehost --tag lab-claude --stdin --stdin-filename smoke.txt >/dev/null 2>&1 \
     && [ "$(restic_run snapshots --json --tag lab-claude 2>/dev/null | python3 -c 'import json,sys; print(len(json.load(sys.stdin)))')" = 1 ]; then
    echo "ok   a host's derived credentials init, back up and list its repository (real restic)"
  else echo "FAIL restic could not use the derived credentials"; fail=1; fi
  ops_tok=$(envval LABXDR_OPS_TOKEN "")
  snaps=$(curl -fsS --max-time 60 -H "Authorization: Bearer $ops_tok" "http://$bind:$p_xdr/api/v1/backup/snapshots?repo=smokehost" 2>/dev/null || true)
  sid=$(printf '%s' "$snaps" | python3 -c 'import json,sys; s=json.load(sys.stdin)["snapshots"]; print(s[0]["id"] if s and s[0]["kind"]=="claude" else "")' 2>/dev/null || true)
  if [ -n "$sid" ] && curl -fsS --max-time 60 -H "Authorization: Bearer $ops_tok" "http://$bind:$p_xdr/api/v1/backup/ls?repo=smokehost&snapshot=$sid&path=/" 2>/dev/null | grep '"smoke.txt"' >/dev/null; then
    echo "ok   the console's browser lists that snapshot and its files through labxdr (rest-server, derived key, read-only)"
  else echo "FAIL labxdr could not list the snapshot for the console's browser"; fail=1; fi
  # private repositories: smokehost's login on smokeother's path is refused
  oth=$(printf '%s' "$other_repo" | sed 's#//smokeother:[^@]*@#//smokehost:x@#')
  smk_pw=$(printf '%s\n' $bk_env | sed -n 's#^RESTIC_REPOSITORY=rest:http://smokehost:\([^@]*\)@.*#\1#p')
  oth=$(printf '%s' "$oth" | sed "s#smokehost:x@#smokehost:$smk_pw@#")
  # (restic exits non-zero here by design: capture first, or pipefail turns the expected refusal into a failure)
  cross=$(docker run --rm --network host -e RESTIC_REPOSITORY="$oth" -e RESTIC_PASSWORD=x "${SMOKE_RESTIC_IMAGE:-restic/restic:0.20.0}" init 2>&1 || true)
  if [ -n "$smk_pw" ] && grep -q '(401)' <<<"$cross"; then
    echo "ok   private repositories: a host's login is refused on another host's repository (401)"
  else echo "FAIL a host could open another host's repository"; fail=1; fi
  echo "== cohesion: Alertmanager -> labxdr's relay (the alerts go out through the XDR's chat bot) =="
  curl -fsS --max-time 8 -X POST -H 'Content-Type: application/json' "http://$bind:$p_am/api/v2/alerts" \
    -d '[{"labels":{"alertname":"LabSmokeAlert","host":"smoke","severity":"warning"},"annotations":{"summary":"smoke test alert"}}]' >/dev/null 2>&1 || true
  ok=0
  for _ in $(seq 1 30); do     # group_wait is 30 s
    act=$(curl -fsS --max-time 8 -H "Authorization: Bearer $read_tok" "http://$bind:$p_xdr/api/v1/activity?kind=alert&n=50" 2>/dev/null || true)
    grep -q LabSmokeAlert <<<"$act" && { ok=1; break; }
    sleep 3
  done
  if [ "$ok" -eq 1 ]; then echo "ok   an Alertmanager alert reached labxdr's relay (activity kind=alert)"; else echo "FAIL Alertmanager did not deliver to labxdr's /api/v1/alerts"; fail=1; fi
  echo "== cohesion: the console's lab data sees every service =="
  ok=0
  for _ in $(seq 1 30); do
    curl -fsS --max-time 8 -H "Authorization: Bearer $admin_tok" "http://$bind:$p_admin/api/lab" 2>/dev/null |
      python3 -c 'import sys,json; h=json.load(sys.stdin)["headline"]; print("     ", h["services_up"], "of", h["services_total"], "up"); sys.exit(0 if h["services_up"]==h["services_total"] else 1)' && { ok=1; break; }
    sleep 3
  done
  if [ "$ok" -eq 1 ]; then echo "ok   every dashboard service tile is green"; else echo "FAIL not every service is up on the dashboard"; fail=1; fi
fi

if [ "$keep" -eq 1 ]; then
  echo "left running (-k): the console http://$bind:$p_admin (user admin, password in $tmp/secrets/admin_password)"
  echo "remove it: docker compose -p $project --env-file $env_file --profile full down -v && rm -rf $tmp"
else
  echo "== removing the copy (project $project only) =="
fi
[ "$fail" -eq 0 ] && echo "SMOKE OK" || { echo "SMOKE FAILED"; exit 1; }

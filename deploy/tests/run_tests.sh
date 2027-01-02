#!/usr/bin/env bash
# deploy suite: static + config checks for the unified compose stack. No containers are started (that is smoke.sh,
# which needs a Docker daemon and network). Guards the LAN-bind invariant, secret hygiene, and the bugs found when
# the stack was first brought up. Run: bash deploy/tests/run_tests.sh
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
fail=0
t() { local name=$1; shift; if "$@" >/tmp/deploy-test.$$ 2>&1; then echo "ok   $name"; else echo "FAIL $name"; tail -30 /tmp/deploy-test.$$; fail=1; fi; }
c=docker-compose.yml

# --- invariant 5: LAN/WireGuard only. Every published port binds ${LAB_BIND...}, never 0.0.0.0 or a bare port.
t "every published port binds \${LAB_BIND} (or, unauthenticated ones, \${LAB_INTERNAL_BIND:-127.0.0.1}), never 0.0.0.0" bash -c '
  ports=$(grep -E "^[[:space:]]+(ports: \[|- \")" '"$c"' | grep -E ":[0-9]+\"")      # every host:container mapping
  [ "$(echo "$ports" | grep -c .)" -ge 8 ] || { echo "expected >= 8 published ports, saw: $ports"; exit 1; }
  echo "$ports" | grep -vE "LAB_BIND|LAB_INTERNAL_BIND:-127\.0\.0\.1" && exit 1
  [ "$(echo "$ports" | grep -c LAB_INTERNAL_BIND)" = 3 ] || { echo "Prometheus, Loki and Alertmanager: LAB_INTERNAL_BIND"; exit 1; }
  ! grep -nE "0\.0\.0\.0:[0-9$]" '"$c"''

# --- regression: Prometheus/Alertmanager run as a non-root uid; mounting the 0700 secrets/ DIR hid the file from
#     them ("unable to read authorization credentials file"). Only the single file may be mounted.
t "secrets are mounted as single files, never the whole secrets/ dir" bash -c '
  ! grep -nE "(\./secrets|LAB_SECRETS_DIR:-\./secrets\}):/" '"$c"' &&
  for f in labxdr_metrics dashboard_metrics admin_metrics labxdr_alerts; do
    grep -qE "LAB_SECRETS_DIR:-\./secrets\}/$f:/etc/(prometheus|alertmanager)/secrets/$f:ro" '"$c"' || { echo "$f not mounted as a single file"; exit 1; }
  done'
# the dashboard job must send its bearer: with LAB_DASHBOARD_TOKEN set, /metrics answers 401 without it
t "Prometheus scrapes the dashboard with the dashboard_metrics bearer file" bash -c '
  python3 - prometheus/prometheus.yml <<"EOF"
import re, sys
text = open(sys.argv[1]).read()
job = text.split("job_name: dashboard", 1)[1].split("job_name:", 1)[0]
assert "credentials_file: /etc/prometheus/secrets/dashboard_metrics" in job, job
EOF'

# --- every file the stack mounts from the repo actually exists
t "every host path the compose mounts exists" bash -c '
  for p in config/labxdr.config.json config/dashboard.config.json prometheus/prometheus.yml \
           ../svc/xdr/telemetry/prometheus/rules ../svc/xdr/telemetry/compose/loki.yml \
           ../svc/xdr/telemetry/grafana/provisioning ../svc/xdr/telemetry/grafana/dashboards \
           alertmanager/alertmanager.yml ../svc/cve-intel/config \
           ../svc/xdr/Dockerfile ../svc/dashboard/Dockerfile ../svc/cve-intel/Dockerfile \
           ../svc/cve-intel/deploy/lab-entrypoint.py config/admin.config.json config/homepage.config.json ../svc/homepage/Dockerfile ../svc/admin/Dockerfile \
           ../svc/admin/deploy/haproxy.cfg ../svc/admin/telemetry/rules ../svc/admin/telemetry/dashboards; do
    [ -e "$p" ] || { echo "missing: $p"; exit 1; }
  done'

# --- the JSON configs parse and keep their secrets out
t "container configs are valid JSON" python3 -c 'import json; [json.load(open(f)) for f in ("config/labxdr.config.json","config/dashboard.config.json","config/admin.config.json","config/homepage.config.json")]'
t "no secret-looking literal in compose, configs or .env.example" bash -c '
  ! grep -nEi "(sk-[A-Za-z0-9]{16}|ghp_[A-Za-z0-9]{16}|xox[baprs]-[0-9]|discord(app)?\.com/api/webhooks/[0-9]+/[A-Za-z0-9_-]{20})" \
     '"$c"' .env.example config/*.json prometheus/prometheus.yml'
t "migrate-env.py brings an old .env into the current layout, values kept (tests/test_migrate_env.py)" python3 -I tests/test_migrate_env.py
t ".env.example leaves every secret blank (gen-secrets fills them)" bash -c '
  for k in LABXDR_READ_TOKEN LABXDR_METRICS_TOKEN SECRET_KEY CVE_INTEL_TOKEN LAB_DASHBOARD_TOKEN LABXDR_DISCORD_TOKEN GRAFANA_ADMIN_PASSWORD LAB_ADMIN_PASSWORD_HASH LAB_AI_KEYS ANTHROPIC_API_KEY LABXDR_VT_KEY LABXDR_ABUSECH_KEY \
           LAB_ADMIN_TOKEN LAB_ADMIN_METRICS_TOKEN LAB_ADMIN_VIEW_TOKEN LABXDR_OPS_TOKEN HERMES_OMNI_KEY CARDINAL_READ_TOKEN CARDINAL_OPS_TOKEN CARDINAL_OMNIROUTE_KEY LAB_ADMIN_OMNIROUTE_KEY; do
    grep -qE "^$k=$" .env.example || { echo "$k is not blank in .env.example"; exit 1; }
  done'
# regression: `LAB_PORT_X=   # 8089` made compose publish the literal "# 8089" (invalid hostPort)
t ".env.example: no inline comment on a value line; every compose \${VAR} is documented there" bash -c '
  ! grep -nE "^[A-Z_][A-Z0-9_]*=.*[[:space:]]#" .env.example &&
  for v in $(grep -oE "\\$\{[A-Z_][A-Z0-9_]*" '"$c"' | tr -d "\${" | sort -u); do grep -qE "^$v=" .env.example || { echo "$v used in compose, missing from .env.example"; exit 1; }; done'
t ".env and secrets/ are gitignored" bash -c 'grep -qxF ".env" .gitignore && grep -qxF "secrets/" .gitignore'
# A required secret must fail loudly (${VAR:?...}) everywhere it is used, never default to empty: an empty read token
# would leave the dashboard silently blind, an empty Grafana password would start Grafana with no admin password.
t "required secrets fail loudly (\${VAR:?}) at every use" bash -c '
  for k in LABXDR_READ_TOKEN LABXDR_METRICS_TOKEN GRAFANA_ADMIN_PASSWORD LAB_ADMIN_TOKEN LAB_ADMIN_METRICS_TOKEN; do
    uses=$(grep -cE "\\\$\{$k" '"$c"'); guarded=$(grep -cE "\\\$\{$k:\?" '"$c"')
    [ "$uses" -gt 0 ] && [ "$uses" = "$guarded" ] || { echo "$k: $guarded of $uses uses guarded"; exit 1; }
  done'

# --- gen-secrets.sh: fills blanks, is idempotent, writes a 0644 file in a 0700 dir, never prints a token
t "gen-secrets.sh fills blanks, is idempotent, sets modes" bash -c '
  d=$(mktemp -d); cp gen-secrets.sh .env.example "$d"/; cd "$d"; cp .env.example .env
  out=$(./gen-secrets.sh)
  echo "$out" | grep -qE "[0-9a-f]{64}" && { echo "a token was printed"; exit 1; }
  tok=$(grep ^LABXDR_READ_TOKEN= .env | cut -d= -f2); [ ${#tok} -eq 64 ] || { echo "token not generated"; exit 1; }
  ./gen-secrets.sh >/dev/null; [ "$(grep ^LABXDR_READ_TOKEN= .env | cut -d= -f2)" = "$tok" ] || { echo "re-run rotated a token"; exit 1; }
  [ "$(stat -c %a .env)" = 600 ] || { echo ".env mode $(stat -c %a .env)"; exit 1; }
  [ "$(stat -c %a secrets)" = 700 ] || { echo "secrets dir mode $(stat -c %a secrets)"; exit 1; }
  [ "$(stat -c %a secrets/labxdr_metrics)" = 644 ] || { echo "metrics file mode $(stat -c %a secrets/labxdr_metrics)"; exit 1; }
  [ "$(cat secrets/labxdr_metrics)" = "$(grep ^LABXDR_METRICS_TOKEN= .env | cut -d= -f2)" ] || { echo "metrics file != env"; exit 1; }
  grep -qE "^LAB_BIND=127.0.0.1$" .env || { echo "gen-secrets changed a non-secret line"; exit 1; }
  [ "$(cat secrets/dashboard_metrics)" = none ] || { echo "no dashboard token: dashboard_metrics should be the placeholder"; exit 1; }
  [ "$(cat secrets/admin_metrics)" = "$(grep ^LAB_ADMIN_METRICS_TOKEN= .env | cut -d= -f2)" ] && [ "$(stat -c %a secrets/admin_metrics)" = 644 ] || { echo "admin_metrics"; exit 1; }
  for k in LAB_ADMIN_TOKEN LAB_ADMIN_METRICS_TOKEN LABXDR_OPS_TOKEN LABXDR_ALERTS_TOKEN; do grep -qE "^$k=[0-9a-f]{64}$" .env || { echo "$k not generated"; exit 1; }; done
  grep -qE "^LAB_ADMIN_VIEW_TOKEN=$" .env || { echo "the optional view token must stay blank"; exit 1; }
  [ "$(stat -c %a secrets/dashboard_metrics)" = 644 ] || { echo "dashboard_metrics mode"; exit 1; }
  [ "$(cat secrets/labxdr_alerts)" = "$(grep ^LABXDR_ALERTS_TOKEN= .env | cut -d= -f2)" ] && [ "$(stat -c %a secrets/labxdr_alerts)" = 644 ] || { echo "labxdr_alerts"; exit 1; }
  # setting LAB_DASHBOARD_TOKEN later and re-running rewrites the file Prometheus reads
  sed -i "s/^LAB_DASHBOARD_TOKEN=$/LAB_DASHBOARD_TOKEN=dash123/" .env; ./gen-secrets.sh >/dev/null
  [ "$(cat secrets/dashboard_metrics)" = dash123 ] || { echo "dashboard_metrics not refreshed"; exit 1; }
  rm -rf "$d"'
# regression: an older/hand-written .env without a key line was left without it (compose then refused to start)
t "gen-secrets.sh adds a missing key line, keeps a value containing =, honours LAB_SECRETS_DIR from .env" bash -c '
  d=$(mktemp -d); cp gen-secrets.sh "$d"/; cd "$d"
  printf "LAB_BIND=127.0.0.1\nGRAFANA_ADMIN_PASSWORD=a=b=c\nLABXDR_READ_TOKEN=\nLAB_SECRETS_DIR=%s/s2" "$d" > .env   # no final newline
  ./gen-secrets.sh >/dev/null
  for k in LABXDR_READ_TOKEN LABXDR_METRICS_TOKEN SECRET_KEY CVE_INTEL_TOKEN LAB_ADMIN_TOKEN LAB_ADMIN_METRICS_TOKEN LABXDR_OPS_TOKEN CARDINAL_READ_TOKEN CARDINAL_OPS_TOKEN; do
    [ "$(grep -c "^$k=[0-9a-f]\{64\}$" .env)" = 1 ] || { echo "$k not exactly once with a token"; cat .env; exit 1; }
  done
  grep -qx "GRAFANA_ADMIN_PASSWORD=a=b=c" .env || { echo "a value with = was changed"; exit 1; }
  grep -qx "LAB_SECRETS_DIR=$d/s2" .env || { echo "the last line was mangled"; cat .env; exit 1; }
  [ -s "$d/s2/labxdr_metrics" ] && [ ! -e secrets ] || { echo "LAB_SECRETS_DIR in .env ignored"; exit 1; }
  rm -rf "$d"'
t "gen-secrets.sh: lab-mcp client tokens, hashes only for the server, a deleted client stays revoked" bash -c '
  d=$(mktemp -d); cp .env.example "$d/env"; g() { LAB_ENV_FILE="$d/env" LAB_SECRETS_DIR="$d/s" bash gen-secrets.sh >/dev/null; }
  g; [ "$(cut -d= -f1 "$d/s/lab_mcp_clients" | tr "\n" " ")" = "claude-code hermes openwebui " ] || exit 1
  [ "$(stat -c %a "$d/s/lab_mcp_clients")" = 600 ] || exit 1
  tok=$(grep "^hermes=" "$d/s/lab_mcp_clients" | cut -d= -f2-); ! grep -q "$tok" "$d/s/lab_mcp_tokens" || exit 1
  sed -i "/^openwebui=/d" "$d/s/lab_mcp_clients"; g; ! grep -q "^openwebui" "$d/s/lab_mcp_clients" "$d/s/lab_mcp_tokens" || exit 1
  LAB_MCP_CLIENTS=kali g; grep -q "^kali:" "$d/s/lab_mcp_tokens"; rc=$?; rm -rf "$d"; exit $rc'
t "gen-secrets.sh refuses to run without a .env" bash -c 'd=$(mktemp -d); cp gen-secrets.sh "$d"/; cd "$d"; ! ./gen-secrets.sh >/dev/null 2>&1; rc=$?; rm -rf "$d"; exit $rc'

# --- regression: the dashboard (uid 10003) read labxdr's 0640 spool files only because both images' useradd happened
#     to allocate gid 999. The sharing is now explicit: labxdr's gid is pinned and the dashboard joins that group.
t "spool sharing is explicit: labxdr gid 10002 pinned, dashboard group_add 10002, read-only mount" bash -c '
  grep -q -- "--gid 10002" ../svc/xdr/Dockerfile && grep -q "groupadd --system --gid 10002" ../svc/xdr/Dockerfile &&
  grep -qE "group_add: \[\"10002\"\]" '"$c"' && grep -qE "LAB_SPOOL_DIR:-lab-spool\}:/var/lib/lab/spool:ro" '"$c"''
# regression: one spool dir shared by labxdr (0640, uid 10002) and host producers (their own uid/umask) let whoever
# created the day file first lock the other out (EACCES). One writer per dir; the dashboard reads both, read-only.
t "one writer per spool dir: host producers get their own, read-only in the dashboard and never mounted in labxdr" bash -c '
  grep -qE "LAB_HOST_SPOOL_DIR:-lab-host-spool\}:/var/lib/lab/spool-host:ro" '"$c"' &&
  [ "$(grep -c "spool-host" '"$c"')" = 1 ] &&
  python3 -c "import json; s=json.load(open(\"config/dashboard.config.json\"))[\"spool\"]; assert s == [\"/var/lib/lab/spool\", \"/var/lib/lab/spool-host\"], s"'
# --- enroll must never hand an agent http://0.0.0.0 (the controller listens on 0.0.0.0 inside the container)
t "labxdr gets LABXDR_PUBLIC_URL / LABXDR_PUBLISHED_ON from LAB_BIND" bash -c '
  grep -qE "LABXDR_PUBLIC_URL: http://\\\$\{LAB_BIND" '"$c"' && grep -qE "LABXDR_PUBLISHED_ON: \\\$\{LAB_BIND" '"$c"''
# --- labxdr's generated watchlist reaches cve-intel through a dedicated volume (not labxdr's data dir: host secrets)
t "watchlist loop: shared volume, read-only in cve-intel, entrypoint mounted; labxdr data never mounted elsewhere" bash -c '
  grep -q "lab-watchlist:/var/lib/lab/watchlist" '"$c"' && grep -q "lab-watchlist:/lab/watchlist:ro" '"$c"' &&
  grep -q "../svc/cve-intel/deploy/lab-entrypoint.py:/lab-entrypoint.py:ro" '"$c"' &&
  grep -q "\"watchlist_out\": \"/var/lib/lab/watchlist/watchlist.lab.yaml\"" config/labxdr.config.json &&
  [ "$(grep -c "labxdr-data:" '"$c"')" = 2 ]'      # one mount + the volume declaration
# (the entrypoint's merge tests live with cve-intel: svc/cve-intel/tests/test_lab_entrypoint.py, `run_tests.sh cve-intel`)

# regression: smoke.sh ran in the operator's own project and its cleanup did `down -v` -- deleting the real stack's
# volumes (ledger, enrolled hosts). It must use a private project, env file and secrets dir, and only ever tear down
# that project.
t "smoke.sh is isolated: private project/env/secrets, never touches the real stack" python3 - smoke.sh <<'EOF'
import re, sys
src = open(sys.argv[1]).read()
assert re.search(r"^project=lab-smoke$", src, re.M), "project is not lab-smoke"
assert 'LAB_ENV_FILE=$env_file LAB_SECRETS_DIR=$tmp/secrets ./gen-secrets.sh' in src, "gen-secrets not pointed at the private pair"
for n, line in enumerate(src.splitlines(), 1):
    code = line.split("#", 1)[0] if not line.lstrip().startswith(("echo", 'echo')) else ""
    code = re.sub(r"echo \"[^\"]*\"", "", code)                       # messages may name commands
    if "docker compose" in code and "docker compose version" not in code:
        assert '-p "$project" --env-file "$env_file"' in code, f"line {n}: compose call outside the lab-smoke project: {line}"
    assert not re.search(r"(?<![\w$/.])(\./)?\.env(?![\w.])", code), f"line {n}: touches the real .env: {line}"
    assert not re.search(r"(?<![\w$/])(\./)?secrets/", code), f"line {n}: touches the real secrets/: {line}"
EOF
# --- the admin panel: only the socket proxy touches docker.sock, the proxy publishes nothing and runs the repo's
#     allowlist; the panel writes the overrides volume, labxdr and the dashboard only read it
t "docker.sock: only docker-proxy mounts it (read-only), with svc/admin/deploy/haproxy.cfg and no published port" python3 - "$c" <<'EOF'
import re, sys
text = open(sys.argv[1]).read()
blocks = dict(re.findall(r"^  ([a-z][a-z0-9-]*):\n((?:    .*\n|\s*\n)+)", text, re.M))
users = [n for n, b in blocks.items() if "docker.sock" in b]
assert users == ["docker-proxy"], users
b = blocks["docker-proxy"]
assert "/var/run/docker.sock:/var/run/docker.sock:ro" in b and "../svc/admin/deploy/haproxy.cfg:/etc/lab/haproxy.cfg:ro" in b, b
assert 'command: ["haproxy", "-f", "/etc/lab/haproxy.cfg"]' in b and "ports:" not in b and "cap_drop: [ALL]" in b, b
assert "profiles: [admin, full]" in b and "profiles: [admin, full]" in blocks["admin"]
assert "lab-overrides:/var/lib/lab/overrides\n" in blocks["admin"] or "lab-overrides:/var/lib/lab/overrides " in blocks["admin"]
assert "lab-overrides:/etc/labxdr/override:ro" in blocks["labxdr"] and "lab-overrides:/etc/lab-dashboard/override:ro" in blocks["dashboard"]
assert [n for n, b in blocks.items() if "lab-overrides:" in b and ":ro" not in b.split("lab-overrides:")[1].split("\n")[0]] == ["admin"]
EOF
t "privileged: only t3-sandbox (its own opt-in profile, not full), no published port, private network; t3code has no Docker access" python3 - "$c" <<'EOF'
import re, sys
text = open(sys.argv[1]).read()
blocks = dict(re.findall(r"^  ([a-z][a-z0-9-]*):\n((?:    .*\n|\s*\n)+)", text, re.M))
priv = [n for n, b in blocks.items() if re.search(r"^\s*privileged:\s*true", b, re.M)]
assert priv == ["t3-sandbox"], priv
b = blocks["t3-sandbox"]
assert "profiles: [t3-sandbox]" in b and "ports:" not in b and "networks: [t3-sandbox]" in b and "hostname: t3-sandbox" in b, b
assert "docker.sock" not in b and "DOCKER_TLS_CERTDIR: /certs" in b, b
assert "image: docker:${T3_SANDBOX_DIND_TAG:-28-dind-rootless}" in b and "/home/rootless/.local/share/docker" in b, b   # its daemon is not root
t = blocks["t3code"]
assert "profiles: [t3code, full]" in t and "docker.sock" not in t and "privileged" not in t, t
assert "cap_drop: [ALL]" in t and "no-new-privileges:true" in t and "read_only: true" in t, t
assert 'T3_SANDBOX_USER: "0:0"' in t, t
assert "lab-t3-sandbox-certs:/certs:ro" in t and 'DOCKER_TLS_VERIFY: "1"' in t and "tcp://t3-sandbox:2376" in t, t
assert '"${LAB_UI_BIND:-${LAB_BIND:-127.0.0.1}}:${LAB_PORT_T3CODE:-8097}:8097"' in t, t
assert '"${LAB_BIND:-127.0.0.1}:${LAB_PORT_T3CODE_SSH:-2222}:22"' in t and "hostname: t3code" in t, t
assert "/t3code_ssh:/run/lab-ssh:ro" in t, t   # who may log in is the host's to say: no agent can add a key
for svc in ("t3code", "t3-sandbox"):   # the same paths on both sides: a sandbox's bind mount names a path in the daemon
    assert "lab-t3code:/var/lib/t3code" in blocks[svc] and "${T3CODE_WORK_DIR:-lab-t3code-work}:/work" in blocks[svc], svc
others = [n for n, b in blocks.items() if "t3-sandbox" in b and n not in ("t3code", "t3-sandbox")]
assert not others, others
EOF
t "backup server: private repos, read-only user list written by labxdr only, LAN bind, labxdr given its URL" python3 - "$c" <<'EOF'
import re, sys
text = open(sys.argv[1]).read()
blocks = dict(re.findall(r"^  ([a-z][a-z0-9-]*):\n((?:    .*\n|\s*\n)+)", text, re.M))
b = blocks["backup-server"]
assert "--private-repos" in b and "--htpasswd-file /auth/.htpasswd" in b, b            # a host can never touch another's
assert "--no-auth" not in b and "--append-only" not in b, b
assert "lab-backup-auth:/auth:ro" in b and "profiles: [backup, full]" in b, b
assert '"${LAB_BIND:-127.0.0.1}:${LAB_PORT_BACKUP:-8110}:8000"' in b, b
writers = [n for n, x in blocks.items() if "lab-backup-auth:" in x and ":ro" not in x.split("lab-backup-auth:")[1].split("\n")[0]]
assert writers == ["labxdr"], writers
assert "LABXDR_BACKUP_URL: http://${LAB_BIND:-127.0.0.1}:${LAB_PORT_BACKUP:-8110}" in blocks["labxdr"]
EOF
t "labxdr's image owns the backup user-list dir (a fresh volume inherits it), and its config points there" bash -c '
  grep -q "/var/lib/lab/backup-auth" ../svc/xdr/Dockerfile && grep -q "\"htpasswd\": \"/var/lib/lab/backup-auth/.htpasswd\"" config/labxdr.config.json'
t "docker-compose.cifs.yml: credentials only from .env (required, never a literal), and it resolves" bash -c '
  ! grep -nE "(username|password)=[^$]" docker-compose.cifs.yml &&
  grep -q "LAB_BACKUP_CIFS_PASSWORD:?" docker-compose.cifs.yml && grep -q "LAB_BACKUP_CIFS_SHARE:?" docker-compose.cifs.yml &&
  for v in $(grep -oE "\\$\\{[A-Z_][A-Z0-9_]*" docker-compose.cifs.yml | tr -d "\${" | sort -u); do grep -q "^$v=" .env.example || { echo "$v not in .env.example"; exit 1; }; done &&
  { ! command -v docker >/dev/null || env -i PATH="$PATH" HOME="$HOME" LAB_BACKUP_CIFS_ADDR=192.0.2.1 LAB_BACKUP_CIFS_SHARE=//h/s LAB_BACKUP_CIFS_USER=u LAB_BACKUP_CIFS_PASSWORD=p GRAFANA_ADMIN_PASSWORD=x \
      LABXDR_READ_TOKEN=x LABXDR_METRICS_TOKEN=x LAB_ADMIN_TOKEN=x LAB_ADMIN_METRICS_TOKEN=x LABXDR_OPS_TOKEN=x CARDINAL_READ_TOKEN=x CARDINAL_OPS_TOKEN=x SECRET_KEY=x \
      docker compose --env-file /dev/null -f docker-compose.yml -f docker-compose.cifs.yml --profile backup config -q; }'
t "the overrides volume is writable by the admin whoever creates it (mountpoints owned by uid 10004)" bash -c '
  grep -q "install -d -o 10004 -g 10004 -m 0755 /etc/labxdr/override" ../svc/xdr/Dockerfile &&
  grep -q "install -d -o 10004 -g 10004 -m 0755 /etc/lab-dashboard/override" ../svc/dashboard/Dockerfile &&
  grep -q "install -d -o 10004 -g 10004 -m 0755 /var/lib/lab/overrides" ../svc/admin/Dockerfile &&
  grep -q "useradd --system --uid 10004" ../svc/admin/Dockerfile'
t "Prometheus: admin found by DNS (no phantom target), stack rules and dashboard mounted" bash -c '
  grep -q "dns_sd_configs: \[{names: \[admin\], type: A, port: 8090" prometheus/prometheus.yml &&
  grep -q "credentials_file: /etc/prometheus/secrets/admin_metrics" prometheus/prometheus.yml &&
  grep -q "/etc/prometheus/rules-stack/\*.yml" prometheus/prometheus.yml &&
  grep -q "../svc/admin/telemetry/rules:/etc/prometheus/rules-stack:ro" '"$c"' &&
  grep -q "../svc/admin/telemetry/dashboards:/var/lib/grafana/dashboards/stack:ro" '"$c"' &&
  grep -q "path: /var/lib/grafana/dashboards}" ../svc/xdr/telemetry/grafana/provisioning/dashboards/lab.yml'

t "lab-ca.sh: trusts only the certificate that was checked, without openssl (tests/test_lab_ca.sh)" bash tests/test_lab_ca.sh
if command -v shellcheck >/dev/null; then t "shellcheck" shellcheck -S warning gen-secrets.sh smoke.sh ingest.sh lab-ca.sh tests/run_tests.sh tests/test_lab_ca.sh
else echo "skip shellcheck (not installed)"; fi

# --- the compose file itself (needs the docker compose plugin; no daemon or images are required for `config`)
if command -v docker >/dev/null && docker compose version >/dev/null 2>&1; then
  envf=$(mktemp); sed 's/^GRAFANA_ADMIN_PASSWORD=$/GRAFANA_ADMIN_PASSWORD=x/; s/^\(LABXDR_[A-Z]*_TOKEN\)=$/\1=x/; s/^\(LAB_ADMIN_[A-Z_]*TOKEN\)=$/\1=x/; s/^SECRET_KEY=$/SECRET_KEY=x/' .env.example > "$envf"
  t "docker compose config (core)" docker compose --env-file "$envf" config -q
  t "docker compose config (--profile full)" docker compose --env-file "$envf" --profile full config -q
  t "the default .env runs the core + the admin panel; a blank COMPOSE_PROFILES only the core" bash -c '
    [ "$(docker compose --env-file '"$envf"' config --services | sort | tr "\n" " ")" = "admin dashboard docker-proxy grafana labxdr loki prometheus " ] &&
    coref=$(mktemp) && sed "s/^COMPOSE_PROFILES=.*/COMPOSE_PROFILES=/" '"$envf"' > "$coref" &&
    [ "$(docker compose --env-file "$coref" config --services | sort | tr "\n" " ")" = "dashboard grafana labxdr loki prometheus " ]; rc=$?; rm -f "$coref"; exit $rc'
  t "compose refuses to start without the generated tokens" bash -c '! docker compose --env-file .env.example config -q 2>/dev/null'
  # the resolved config, every profile, with a LAN address: each published port binds exactly LAB_BIND (the grep guard
  # above reads the file; this reads what compose will actually do)
  lanf=$(mktemp); sed 's/^LAB_BIND=.*/LAB_BIND=192.168.1.10/' "$envf" > "$lanf"
  t "resolved config (--profile full): every published port binds LAB_BIND (Prometheus/Loki/Alertmanager loopback)" bash -c '
    docker compose --env-file '"$lanf"' --profile full config --format json | python3 -c "
import json, sys
cfg = json.load(sys.stdin); n = 0
internal = {\"prometheus\", \"loki\", \"alertmanager\"}      # no auth of their own: loopback by default
for name, svc in cfg[\"services\"].items():
    for p in svc.get(\"ports\") or []:
        n += 1
        assert p.get(\"host_ip\") == (\"127.0.0.1\" if name in internal else \"192.168.1.10\"), (name, p)
assert n >= 8, n
print(n, \"published ports: LAB_BIND, the unauthenticated three on loopback\")"'
  # profile https: Caddy takes the web UIs' ports on LAB_BIND, the UIs themselves move to LAB_UI_BIND, URLs say https
  httpsf=$(mktemp); sed -e 's/^LAB_BIND=.*/LAB_BIND=192.168.1.10/' -e 's/^LAB_SCHEME=.*/LAB_SCHEME=https/' -e 's/^LAB_UI_BIND=.*/LAB_UI_BIND=127.0.0.1/' "$envf" > "$httpsf"
  t "profile https: Caddy on LAB_BIND (every port it maps is a site), the UIs on loopback, https URLs, CA public part only" bash -c '
    docker compose --env-file '"$httpsf"' --profile full --profile https --profile t3-hermes config --format json | python3 -c "
import json, re, sys
cfg = json.load(sys.stdin)[\"services\"]
caddy = cfg[\"caddy\"]
mapped = {int(p[\"target\"]) for p in caddy[\"ports\"]}
assert all(p[\"host_ip\"] == \"192.168.1.10\" for p in caddy[\"ports\"]), caddy[\"ports\"]
site = open(\"caddy/Caddyfile\").read()
ports = {int(x) for x in re.findall(r\"^https?://\\{\\\$LAB_BIND\\}:(\\d+)\", site, re.M)} | {int(x) for x in re.findall(r\", https?://\\{\\\$LAB_BIND\\}:(\\d+)\", site)}
assert mapped == ports, (sorted(mapped), sorted(ports))
for up in re.findall(r\"reverse_proxy ([a-z0-9-]+):\\d+\", site):
    assert up in cfg, up
for ui in (\"admin\", \"grafana\", \"t3code\", \"t3-hermes\", \"forgejo\", \"homepage\"):
    assert [p[\"host_ip\"] for p in cfg[ui][\"ports\"] if p[\"target\"] != 22] == [\"127.0.0.1\"], (ui, cfg[ui][\"ports\"])
for machine in (\"labxdr\", \"backup-server\", \"omniroute\", \"mcp\"):
    assert all(p[\"host_ip\"] == \"192.168.1.10\" for p in cfg[machine][\"ports\"]), machine
assert cfg[\"forgejo\"][\"environment\"][\"FORGEJO__server__ROOT_URL\"].startswith(\"https://192.168.1.10:\")
assert cfg[\"t3code\"][\"environment\"][\"T3CODE_PUBLIC_URL\"].startswith(\"https://\")
assert cfg[\"labxdr\"][\"environment\"][\"LAB_CONSOLE_URL\"].startswith(\"https://\")
e = cfg[\"labxdr\"][\"environment\"]                                   # agents: through Caddy; the port on the LAN is the one that only redirects
assert e[\"LAB_SCHEME\"] == \"https\" and e[\"LABXDR_HTTPS_URL\"] == \"https://192.168.1.10:18787\" and e[\"LABXDR_AGENTS_LISTEN\"].endswith(\":8788\"), e
assert [int(p[\"target\"]) for p in cfg[\"labxdr\"][\"ports\"]] == [8788], cfg[\"labxdr\"][\"ports\"]
assert cfg[\"labxdr\"][\"environment\"][\"LABXDR_PUBLIC_URL\"].startswith(\"http://\")    # agents: plain http, unchanged
for n, s in cfg.items():
    vols = [v.get(\"source\") for v in s.get(\"volumes\") or []]
    if \"caddy-data\" in vols:
        assert n == \"caddy\", n                                   # the CA key stays in Caddy
    for v in s.get(\"volumes\") or []:
        if v.get(\"source\") == \"lab-ca\" and n != \"caddy\":
            assert v.get(\"read_only\"), n
print(len(mapped), \"ports through Caddy\")"'
  # names (another proxy in front, LAB_*_PUBLIC_URL): every link the console and the dashboard show uses them
  namesf=$(mktemp); sed -E 's#^(LAB_HOME|LAB_GRAFANA|LAB_FORGEJO|LAB_T3_HERMES|LAB_OMNIROUTE|LAB_CONSOLE|T3CODE)_PUBLIC_URL=.*#\1_PUBLIC_URL=https://\1.home.lan/#' "$httpsf" > "$namesf"
  t "browser links: the public URLs when set, else scheme://LAB_BIND:port" bash -c '
    for f in '"$httpsf"' '"$namesf"'; do
      docker compose --env-file "$f" --profile full --profile https --profile t3-hermes config --format json | python3 -I -c "
import json, os, sys
names = sys.argv[1] == \"names\"
cfg = json.load(sys.stdin)[\"services\"]
links = []
for svc, path, pkg in ((\"admin\", \"../svc/admin\", \"admin\"), (\"dashboard\", \"../svc/dashboard\", \"dashboard\")):
    os.environ.update({k: str(v) for k, v in cfg[svc][\"environment\"].items() if v is not None and k.startswith(\"LAB_\") and \"CONFIG\" not in k})
    sys.path.insert(0, path)
    c = __import__(pkg + \".config\").config.load(\"config/%s.config.json\" % svc)
    links += [c[\"grafana\"]] + list(c[\"links\"].values()) if svc == \"admin\" else [t[\"url\"] for t in c[\"services\"] if t[\"url\"]]
assert len(links) == 13, links
for u in links:
    assert \"\$\" not in u and \"//\" not in u[8:], u
    assert (\".home.lan\" in u and \"192.168\" not in u) if names else u.startswith(\"https://192.168.1.10:\"), u
print(len(links), \"links\", sys.argv[1])" "$([ "$f" = '"$namesf"' ] && echo names || echo ip)" || exit 1
    done'
  t "profile https is not in full (it takes the UIs ports), and its settings are in .env.example" bash -c '
    ! docker compose --env-file '"$envf"' --profile full config --services | grep -qx caddy &&
    for v in LAB_SCHEME LAB_UI_BIND LAB_PORT_HTTP LAB_PORT_HTTPS LAB_PORT_XDR_TLS LAB_OMNIROUTE_WEB_PORT CADDY_TAG; do grep -q "^$v=$" .env.example || { echo "$v"; exit 1; }; done'
  t "the Caddyfile validates" bash -c '
    ! docker image inspect caddy:2.11.9-alpine >/dev/null 2>&1 && { echo "skip: caddy image not pulled"; exit 0; }
    docker run --rm -e LAB_BIND=192.168.1.10 -v "$PWD/caddy/Caddyfile:/etc/caddy/Caddyfile:ro" caddy:2.11.9-alpine caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile'
  t "Caddy: no HTTP/3 (UDP is not published), and a client cannot write its own address into X-Forwarded-For" bash -c '
    ! docker image inspect caddy:2.11.9-alpine >/dev/null 2>&1 && { echo "skip: caddy image not pulled"; exit 0; }
    docker run --rm -e LAB_BIND=192.168.1.10 -v "$PWD/caddy/Caddyfile:/etc/caddy/Caddyfile:ro" caddy:2.11.9-alpine caddy adapt --config /etc/caddy/Caddyfile --adapter caddyfile 2>/dev/null | python3 -I -c "
import json, sys
for n, s in json.load(sys.stdin)[\"apps\"][\"http\"][\"servers\"].items():
    assert \"h3\" not in s.get(\"protocols\", [\"h3\"]), (n, s.get(\"protocols\"))
    assert \":80\" in s[\"listen\"] or s.get(\"trusted_proxies_strict\") == 1, n"'
  rm -f "$lanf" "$httpsf" "$namesf"
  rm -f "$envf"
else
  echo "skip docker compose config (docker compose plugin not installed)"
fi

# --- the release download (scripts/release.sh) and its installer script
if git rev-parse HEAD >/dev/null 2>&1; then
  rel=$(mktemp -d)
  t "release: the download, its checksums and get.sh are made" bash -c 'bash ../scripts/release.sh bundle v0.0.0-beta.1 "$0" && cd "$0" && sha256sum -c SHA256SUMS && ! grep -q "@[A-Z0-9]*@" get.sh && bash -n get.sh' "$rel"
  t "release: every repo file the compose mounts is in the download, and nothing private is" bash -c '
    tar -tzf "$0"/*.tar.gz | sed "s#^[^/]*/##" > "$0/list"
    for p in $(grep -oE "^ +- (\.\./|\./)[^:]+:" docker-compose.yml | sed -E "s/^ +- //; s/:$//"); do
      case "$p" in ../*) p=${p#../} ;; ./*) p=deploy/${p#./} ;; esac
      grep -qE "^$p(/|$)" "$0/list" || { echo "not in the download: $p (scripts/release.sh, bundle_files)"; exit 1; }
    done
    for p in install.sh LICENSE deploy/.env.example deploy/gen-secrets.sh deploy/config/labxdr.config.json svc/gateway/lab-omniroute.py svc/t3code/Dockerfile svc/xdr/deploy/install-agent.ps1 svc/xdr/agent/labagent.py svc/xdr/audit/lab-audit.ps1; do
      grep -qx "$p" "$0/list" || { echo "not in the download: $p"; exit 1; }; done
    ! grep -E "(^|/)(\.env|secrets|tests)(/|$)" "$0/list"' "$rel"
  t "get.sh: unpacks, keeps .env and a changed config, refuses a wrong checksum and a foreign directory" bash -c '
    cd "$0"; export LAB_RELEASE_URL="file://$0" LAB_DIR="$0/in"
    bash get.sh --help >/dev/null && [ -x in/install.sh ] || exit 1
    echo mine > in/deploy/.env; echo "{}" > in/deploy/config/labxdr.config.json
    bash get.sh --help >/dev/null && grep -qx mine in/deploy/.env && grep -qx "{}" in/deploy/config/labxdr.config.json && [ -s in/deploy/config/labxdr.config.json.new ] || exit 1
    mkdir other && touch other/x && ! LAB_DIR="$0/other" bash get.sh --help || exit 1
    echo x >> homelab-xdr-kardinal-v0.0.0-beta.1.tar.gz; ! LAB_DIR="$0/bad" bash get.sh --help && [ ! -e bad ]' "$rel"
  rm -rf "$rel"
fi
t "a server without Python: the set-up runs it in a container, as this user, with only the files it needs and no value on the command line" bash -c '
  d=$(mktemp -d); trap "rm -rf \"$d\"" EXIT; mkdir "$d/bin" "$d/out"
  printf "#!/bin/sh\nexit 1\n" > "$d/bin/python3"; printf "#!/bin/sh\n[ \"\$1\" = info ] || echo \"\$*\"\n" > "$d/bin/docker"; chmod 755 "$d"/bin/*
  got=$(PATH="$d/bin:$PATH" LAB_LLM_KEY=sekrit bash -c ". ./python.sh; python3 x.py \"$d/out/file\"") &&
  [[ $got == "run --rm -i "*"--user $(id -u):$(id -g) "*"-v $d/out:$d/out "*" python3 x.py $d/out/file" ]] && [[ $got != *sekrit* ]] && [[ $got != *docker.sock* ]]'
t "install.sh: HTTPS for every address but loopback" bash -c '
  grep -q "^if \[\[ \$bind != 127\.\* \]\]; then" ../install.sh && grep -q "put LAB_SCHEME https" ../install.sh && grep -q "LAB_PORT_XDR_TLS" ../install.sh'
t "the guides name one release, and the agent prompt keeps to the installer" bash -c '
  [ "$(grep -ohE "download/v[0-9][^/]*/get.sh" ../README.md ../docs/INSTALL.md ../docs/AGENT-INSTALL.md | sort -u | wc -l)" = 1 ] &&
  grep -q "get.sh --yes --bind" ../docs/AGENT-INSTALL.md && ! grep -qE "sudo |--privileged|chmod 777" <(sed -n "/^\`\`\`text/,/^\`\`\`$/p" ../docs/AGENT-INSTALL.md)'
t "the lab's images come from one registry setting; T3 Code (it holds Claude Code) is never published or pulled" bash -c '
  [ "$(grep -cE "image: \\$\{LAB_IMAGE_REGISTRY:-ghcr\.io/omtoi101/kardinal\}/" docker-compose.yml)" = 9 ] &&
  grep -A1 "image: lab-t3code:" docker-compose.yml | grep -q "pull_policy: never" && ! sed -n "/^images=/,/\"$/p" ../scripts/release.sh | grep t3code'

rm -f /tmp/deploy-test.$$
[ $fail -eq 0 ] && echo "deploy: all passed" || echo "deploy: FAILED"
exit $fail

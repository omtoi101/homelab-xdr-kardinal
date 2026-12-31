#!/usr/bin/env bash
# gen-secrets.sh -- fill the blank or missing tokens in deploy/.env and write the files Prometheus/Alertmanager read.
# Idempotent: a token that already has a value is left alone, so re-running never rotates a live secret.
#   cd deploy && cp .env.example .env && chmod 600 .env && ./gen-secrets.sh
# LAB_ENV_FILE / LAB_SECRETS_DIR point it at another env file / secrets dir (smoke.sh uses a private pair); relative
# paths are taken from deploy/. Re-run it after changing LAB_DASHBOARD_TOKEN: it rewrites secrets/dashboard_metrics.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
# shellcheck source=deploy/python.sh
[ ! -f python.sh ] || . ./python.sh
env_file=${LAB_ENV_FILE:-.env}
[ -f "$env_file" ] || { echo "no $env_file here -- run: cp .env.example .env && chmod 600 .env" >&2; exit 1; }
chmod 600 "$env_file"

rand() { python3 -c 'import secrets; print(secrets.token_hex(32))'; }
value() { { grep -E "^$1=" "$env_file" || true; } | tail -1 | cut -d= -f2-; }
# Same precedence as compose: the environment, then .env, then the default (compose mounts ${LAB_SECRETS_DIR:-./secrets}).
secrets=${LAB_SECRETS_DIR:-$(value LAB_SECRETS_DIR)}
secrets=${secrets:-secrets}

# Fill KEY with a fresh random hex token when its line is empty ("KEY=") or missing; leave a set value alone.
fill() {
  local key=$1 val
  if grep -qE "^${key}=$" "$env_file"; then
    val=$(rand)
    # Replace only the exact empty line; `print` emits $0 verbatim, so lines with '=' in their value are untouched.
    ( umask 177; awk -v line="${key}=" -v repl="${key}=${val}" '$0==line{print repl; next} {print}' "$env_file" > "$env_file.tmp" ) &&
      mv "$env_file.tmp" "$env_file"
    echo "set $key"
  elif ! grep -qE "^${key}=" "$env_file"; then
    val=$(rand)
    # an older or hand-written .env without the line: add it rather than leave compose asking for it forever
    { [ -z "$(tail -c1 "$env_file")" ] || echo; echo "${key}=${val}"; } >> "$env_file"
    echo "added $key (it was missing from $env_file)"
  else
    echo "kept $key (already set)"
  fi
}

for k in LABXDR_READ_TOKEN LABXDR_METRICS_TOKEN SECRET_KEY CVE_INTEL_TOKEN LAB_ADMIN_TOKEN LAB_ADMIN_METRICS_TOKEN LABXDR_OPS_TOKEN LABXDR_ALERTS_TOKEN CARDINAL_READ_TOKEN CARDINAL_OPS_TOKEN FORGEJO_SECRET_KEY T3_HERMES_DASHBOARD_PASSWORD; do fill "$k"; done
chmod 600 "$env_file"

# Prometheus reads its bearers from files (credentials_file), never from its config.
# The secrets dir is 0700 (so other host users can't read it), but the files themselves are 0644: the Prometheus
# and Alertmanager containers run as an unprivileged, non-root uid (nobody, 65534) and must be able to read the
# bind-mounted file. On a trusted LAN/VPN host this is the right trade; lock the host down, not the file mode.
install -d -m 700 "$secrets"
write() {   # file content description
  ( umask 133; printf '%s' "$2" > "$secrets/$1" )
  chmod 644 "$secrets/$1"
  echo "wrote $secrets/$1 ($3)"
}
metrics_tok=$(value LABXDR_METRICS_TOKEN)
[ -n "$metrics_tok" ] || { echo "LABXDR_METRICS_TOKEN is still empty in $env_file" >&2; exit 1; }
write labxdr_metrics "$metrics_tok" "Prometheus scrapes labxdr with it"
# The dashboard's /metrics needs LAB_DASHBOARD_TOKEN only when that is set. Without one the API is open and any
# bearer is ignored, so a placeholder keeps the file (and Prometheus' config) valid either way.
dash_tok=$(value LAB_DASHBOARD_TOKEN)
write dashboard_metrics "${dash_tok:-none}" "Prometheus scrapes the dashboard with it"
admin_tok=$(value LAB_ADMIN_METRICS_TOKEN)
write admin_metrics "$admin_tok" "Prometheus scrapes the admin panel with it"

# Alertmanager (profile: alerts) relays every alert to labxdr's POST /api/v1/alerts with this bearer; labxdr posts it
# with its chat bot. (An older stack used a Discord webhook file here; it is no longer mounted and can be deleted.)
alerts_tok=$(value LABXDR_ALERTS_TOKEN)
write labxdr_alerts "$alerts_tok" "Alertmanager relays alerts to labxdr with it"

# The console's login password for "admin": made once, its pbkdf2 hash in .env (no "$": compose leaves it alone), the
# password itself in secrets/admin_password (0600) for you to read. Never replaced once set.
if [ -z "$(value LAB_ADMIN_PASSWORD_HASH)" ]; then
  pw=$(python3 -c 'import secrets; print(secrets.token_urlsafe(15))')
  hash=$(printf '%s' "$pw" | python3 -c '
import hashlib, secrets, sys
pw, salt, n = sys.stdin.read(), secrets.token_bytes(16), 310000
print("pbkdf2-sha256:%d:%s:%s" % (n, salt.hex(), hashlib.pbkdf2_hmac("sha256", pw.encode(), salt, n).hex()))')
  ( umask 177; printf '%s\n' "$pw" > "$secrets/admin_password" ); unset pw
  if grep -qE "^LAB_ADMIN_PASSWORD_HASH=" "$env_file"; then
    ( umask 177; awk -v repl="LAB_ADMIN_PASSWORD_HASH=$hash" '/^LAB_ADMIN_PASSWORD_HASH=/{print repl; next} {print}' "$env_file" > "$env_file.tmp" ) && mv "$env_file.tmp" "$env_file"
  else
    { [ -z "$(tail -c1 "$env_file")" ] || echo; echo "LAB_ADMIN_PASSWORD_HASH=$hash"; } >> "$env_file"
  fi
  chmod 600 "$env_file"
  echo "set LAB_ADMIN_PASSWORD_HASH (the console's admin password is in $secrets/admin_password)"
fi

# lab-mcp's clients (profile mcp): one token each, in secrets/lab_mcp_clients (0600, name=token: for you to paste into
# Claude Code / Hermes / Open WebUI); lab-mcp mounts only secrets/lab_mcp_tokens, their SHA-256 hashes. The defaults
# (claude-code, hermes, openwebui) are issued once, into a new file. After that: LAB_MCP_CLIENTS="name ..." issues
# those names a token (an existing one keeps its own); delete a client's line and re-run to revoke it for good.
clients_file="$secrets/lab_mcp_clients"
[ -s "$clients_file" ] && mcp_default="" || mcp_default="claude-code hermes openwebui"
( umask 177; touch "$clients_file" ); chmod 600 "$clients_file"
for c in ${LAB_MCP_CLIENTS:-$mcp_default}; do
  [[ $c =~ ^[a-z0-9][a-z0-9-]{0,39}$ ]] || { echo "skipped lab-mcp client name: $c" >&2; continue; }
  grep -qE "^$c=" "$clients_file" || { printf '%s=%s\n' "$c" "$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')" >> "$clients_file"; echo "lab-mcp client $c: token issued (in $clients_file)"; }
done
write lab_mcp_tokens "$(python3 -c '
import hashlib, sys
for line in open(sys.argv[1], encoding="utf-8"):
    name, sep, tok = line.strip().partition("=")
    if sep and tok:
        print(name + ":" + hashlib.sha256(tok.encode()).hexdigest())' "$clients_file")" "lab-mcp checks client tokens against these hashes"

# T3 Code's Hermes bridges (one token per agent: one agent can never drive another) and Forgejo's two accounts (svc/forgejo):
# made once, never replaced (delete a file and re-run to rotate it, then restart what mounts it). 0644 like the other
# mounted files: the containers read them as their own unprivileged users; the 0700 dir keeps other host users out.
once() {   # file description
  if [ -s "$secrets/$1" ]; then echo "kept $secrets/$1"; return; fi
  ( umask 133; python3 -c 'import secrets; print(secrets.token_urlsafe(32))' > "$secrets/$1" )
  chmod 644 "$secrets/$1"
  echo "wrote $secrets/$1 ($2)"
}
once t3_hermes_token "T3 Code <-> its Hermes coding agent (t3-hermes)"
once t3_hermes_omni_token "T3 Code <-> hermes-omni, when HERMES_OMNI_T3=1"
once forgejo_admin_password "your Forgejo login, user LAB_FORGEJO_ADMIN (labadmin)"
once forgejo_t3code_password "Forgejo's t3code bot (T3 Code makes its own token with it)"

# Who may open T3 Code's projects in VS Code (SSH, by key only): one public key a line, yours to edit (lab-t3code ssh).
install -d -m 755 "$secrets/t3code_ssh"
if [ ! -e "$secrets/t3code_ssh/authorized_keys" ]; then
  ( umask 133; echo "# T3 Code over SSH: one public key a line (docker compose exec t3code lab-t3code ssh)" > "$secrets/t3code_ssh/authorized_keys" )
  echo "wrote $secrets/t3code_ssh/authorized_keys (no key yet: SSH stays off)"
fi

echo "done. Next: docker compose up -d   (then open the console: http://LAB_BIND:8090, user admin)"

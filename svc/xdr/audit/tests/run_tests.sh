#!/usr/bin/env bash
# Tests for lab-audit.sh against mocks (nvidia-smi, ss, docker, a llama endpoint) and a fake home with planted secrets.
# Usage: bash tests/run_tests.sh      (no root, no network, nothing outside a temp dir)
set -uo pipefail
HERE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd); AUDIT="$HERE/../lab-audit.sh"
T=$(mktemp -d); trap 'kill "${MOCK:-0}" "${MOCK_OPEN:-0}" "${MOCK_KEY:-0}" 2>/dev/null; rm -rf "$T"' EXIT
PASS=0; FAIL=0
t() { local name=$1; shift; if "$@" >/dev/null 2>&1; then PASS=$((PASS+1)); echo "ok   $name"; else FAIL=$((FAIL+1)); echo "FAIL $name"; fi; }

# ---- fake home with planted secrets
H="$T/home"; mkdir -p "$H/.hermes" "$H/stack" "$H/.ssh"; chmod 700 "$H/.ssh"
cat > "$H/.env" <<'X'
OPENAI_API_KEY=sk-abcdefghijklmnopqrstuvwxyz123456
APP_BIND_HOST=0.0.0.0
REQUIRE_API_KEY=false
URL=https://discord.com/api/webhooks/000000000000000000/FAKE-webhook-token-for-the-redaction-test-0000000000000000000000000000
X
cp "$H/.env" "$H/stack/.env"; chmod 644 "$H/stack/.env"
cat > "$H/notes.yml" <<'X'
db: postgres://admin:SuperSecretPw@10.0.0.5/db
api_key: "ghp_abcdefghijklmnopqrstuvwxyz0123456789"
max_tokens: 4096
Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc123def456ghi
X
cat > "$H/.hermes/config.yaml" <<'X'
model:
  api_key: sk-ant-api03-REALLYSECRETVALUEHERE1234567890
mcp_servers:
  hexstrike:
    command: python
X
echo '{ bad json' > "$H/broken.json"
cat > "$T/auth.log" <<'X'
Nov 22 10:00:01 vm sshd[1]: Failed password for invalid user admin from 203.0.113.5 port 4000 ssh2
Nov 22 10:00:03 vm sshd[1]: Accepted password for root from 192.168.1.50 port 4001 ssh2
X
printf 'ggml_cuda_init: found 1 CUDA devices:\nllama_context: n_ctx = 40960\n       eval time =    5000.00 ms /   100 runs   (   50.00 ms per token,    20.00 tokens per second)\nCUDA error: out of memory at ggml-cuda.cu:123\n' > "$T/llama.log"

# ---- mock llama endpoint
PORT=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')
python3 "$HERE/mocks/mock_llama.py" "$PORT" >/dev/null 2>&1 & MOCK=$!; sleep 1

# ---- run (mocks first on PATH; auth log overridden)
PATH="$HERE/mocks:$PATH" LAB_AUTH_LOG="$T/auth.log" bash "$AUDIT" --home "$H" --llama "mock=http://127.0.0.1:$PORT" --llama-log "$T/llama.log" -o "$T/out" >"$T/run.log" 2>&1
MD=$(ls "$T"/out/*.md 2>/dev/null | head -1); JS=$(ls "$T"/out/*.json 2>/dev/null | head -1)
# the same on a minimal system: Debian's perl-base and Fedora's perl come without JSON::PP (and Digest::MD5)
mkdir -p "$T/noperl/JSON" "$T/noperl/Digest"; echo 'die "hidden by the test"' | tee "$T/noperl/JSON/PP.pm" > "$T/noperl/Digest/MD5.pm"; echo '{"ok": [1, 2]}' > "$H/fine.json"
PERL5LIB="$T/noperl" PATH="$HERE/mocks:$PATH" LAB_AUTH_LOG="$T/auth.log" bash "$AUDIT" --home "$H" --llama "mock=http://127.0.0.1:$PORT" --llama-log "$T/llama.log" -o "$T/out-min" >"$T/run-min.log" 2>&1
MINJS=$(ls "$T"/out-min/*.json 2>/dev/null | head -1)
same_findings() { python3 -I - "$JS" "$MINJS" <<'P'
import hashlib, json, sys
a, b = (json.load(open(f)) for f in sys.argv[1:3])
for d in (a, b):        # each id is the MD5 of its own finding, whichever module made it
    for f in d["findings"]:
        assert f["id"] == hashlib.md5("|".join((d["host"], f["area"], f["text"])).encode()).hexdigest()[:12], f
# two audits of one live machine: load and temperatures (their value is in the text) may differ, nothing else
ids = lambda d: {(f["severity"], f["area"], f["text"]) for f in d["findings"] if f["area"] not in ("load", "thermal", "gpu")}
assert ids(a) and ids(a) == ids(b), sorted(ids(a) ^ ids(b))
assert not any("fine.json" in f["text"] for f in b["findings"])
P
}

# ---- fleet runner, unmodified, against a fake ssh/scp: two users on ONE host must not overwrite each other's reports
FB="$T/fleetbin"; mkdir -p "$FB"
cat > "$FB/ssh" <<'X'
#!/bin/bash
# fake ssh: run the remote command locally; the "audit" step writes a fixed-name report holding the ssh user
args=(); while [ $# -gt 0 ]; do case "$1" in -p|-o) shift 2;; -O) exit 0;; -t|-q) shift;; *) args+=("$1"); shift;; esac; done
target=${args[0]}; cmd="${args[*]:1}"
if [[ "$cmd" == *"lab-audit.sh' -o '"* ]]; then out=${cmd##*-o \'}; out=${out%%\'*}; mkdir -p "$out"; echo "${target%@*}" > "$out/lab-audit-homeserver-20261126-1200.md"; exit 0; fi
[ -n "$cmd" ] && bash -c "$cmd"; exit 0
X
cat > "$FB/scp" <<'X'
#!/bin/bash
# fake scp: [user@]host:PATH -> PATH (globs expanded locally)
src=(); while [ $# -gt 0 ]; do case "$1" in -P|-o) shift 2;; -q) shift;; *) src+=("$1"); shift;; esac; done
dst="${src[-1]}"; unset 'src[-1]'; [[ "$dst" == *@*:* ]] && dst=${dst#*:}
for s in "${src[@]}"; do [[ "$s" == *@*:* ]] && s=${s#*:}; for f in $s; do [ -e "$f" ] || exit 1; cp "$f" "$dst"; done; done
X
chmod +x "$FB/ssh" "$FB/scp"
printf 'labe2ea@127.0.0.9 homeserver\nlabe2eb@127.0.0.9 hermes\nlabe2ec@127.0.0.9 windows-desktop\n' > "$T/fleet-hosts.txt"
PATH="$FB:$PATH" FLEET_OUT="$T/fleetout" bash "$HERE/../lab-audit-fleet.sh" "$T/fleet-hosts.txt" > "$T/fleet.log" 2>&1
t "fleet: two users on one host keep both reports" bash -c "[ \"\$(cat '$T'/fleetout/labe2ea-lab-audit-homeserver-20261126-1200.md)\" = labe2ea ] && [ \"\$(cat '$T'/fleetout/labe2eb-lab-audit-homeserver-20261126-1200.md)\" = labe2eb ]"
t "fleet: windows role skipped, remote scratch removed" bash -c "grep -q 'windows): run lab-audit.ps1 there, skipping' '$T/fleet.log' && [ ! -e /tmp/.lab-audit-labe2ea ] && [ ! -e /tmp/.lab-audit-labe2eb ]"
t "report and json written"                    test -s "$MD" -a -s "$JS"
t "bash syntax: audit"                         bash -n "$AUDIT"
t "bash syntax: fleet"                         bash -n "$HERE/../lab-audit-fleet.sh"
for secret in sk-abcdefghijklmnop ghp_abcdefghij SuperSecretPw x1L5gTRBzhoqRgfkXwVbATp9kCvsPWm REALLYSECRETVALUE eyJhbGciOiJIUzI1NiJ9; do
  t "no leak of $secret (md+json)"             bash -c "! grep -q '$secret' '$MD' '$JS'"
done
t "max_tokens left readable"                   grep -q 'max_tokens: 4096' "$MD"
t "prohibit-password not mangled by redactor"  bash -c "printf 'x prohibit-password | PasswordAuthentication yes\n' | perl <(awk '/cat > \"\\\$WORK\\/redact.pl\"/{f=1;next} /^PERL/{if(f)exit} f' '$AUDIT') | grep -q 'prohibit-password | Password'"
t "finding: REQUIRE_API_KEY=false"             grep -q 'REQUIRE_API_KEY=false' "$MD"
t "finding: docker.sock mount"                 grep -q 'mounts docker.sock' "$MD"
t "finding: privileged container"              grep -q 'runs --privileged' "$MD"
t "finding: port 8888 on all interfaces"       grep -q '8888' "$MD"
t "finding: gpu throttling"                    grep -q 'thermally throttling' "$MD"
t "finding: litellm malware version"           grep -q 'known-malicious' "$MD"
t "finding: password ssh login"                grep -q 'logins succeeded by PASSWORD' "$MD"
t "llama endpoint probe parsed"                grep -q 'n_ctx=40960' "$MD"
t "llama metrics tok/s computed"               grep -q 'gen_avg=20.0 tok/s' "$MD"
t "llama log digest: OOM + speed"              bash -c "grep -q 'CUDA error: out of memory' '$MD' && grep -q 'generation:' '$MD'"
t "broken json reported"                       grep -q 'BROKEN' "$MD"
t "environments section present"               grep -q '^## Running environments and load' "$MD"
t "containers grouped by project"              grep -q 'litellm-proxy' "$MD"
t "json: schema lab.audit/1"                   python3 -c "import json,sys; d=json.load(open('$JS')); assert d['schema']=='lab.audit/1' and d['findings'] and 'software' in d and 'listeners' in d"
t "json: software inventory is clean (no table junk, no tabs)" python3 -c "import json; d=json.load(open('$JS')); sw=d['software']; assert sw and all('\\t' not in (s['name']+s['version']+s['source']) for s in sw), sw; assert 'NAMES' not in [s['name'] for s in sw]"
t "json: image refs parsed (tag, registry port, digest)" python3 -c "import json; d=json.load(open('$JS')); a={s['name']:s['version'] for s in d['software'] if s['kind']=='application'}; assert a=={'omniroute':'latest','litellm':'main-stable','open-webui':'sha256:0123456789ab'}, a"
t "json: listeners have valid ports" python3 -c "import json; d=json.load(open('$JS')); assert d['listeners'] and all(isinstance(l['port'],int) and l['port']>=1 for l in d['listeners'])"
t "json: a published port names its container and image, nothing else does" python3 -c "import json; d=json.load(open('$JS')); c={(l['port'],l['proto']):(l.get('container'),l.get('image')) for l in d['listeners']}; assert c[(20128,'tcp')]==('omniroute','diegosouzapw/omniroute:latest') and c[(6379,'tcp')]==('cache','redis:7') and c[(22,'tcp')]==(None,None) and c[(8080,'tcp')]==(None,None), c"
P1="$HERE/../lab-audit.ps1"
t "ps1: JSON written without a BOM (5.1 Set-Content adds one)" bash -c "! grep -qE 'Set-Content[^|]*\\\$js|Out-File[^|]*\\\$js' '$P1' && grep -q 'UTF8Encoding(\\\$false)' '$P1'"
t "ps1: sidecar carries software + listeners" bash -c "grep -q 'software = @(\\\$sw); listeners = @(\\\$ls)' '$P1'"
t "ps1: no -and/-or precedence trap in the firewall filter" bash -c "! grep -qE \"LocalPort -contains .* -or .*-eq 'Any' -and\" '$P1'"
t "ps1: admin group by SID (localised names)" bash -c "grep -q \"S-1-5-32-544\" '$P1'"
t "ps1: log search is bounded (no -Recurse over \$HOME; budget + reparse points skipped)" bash -c "! grep -vE '^[[:space:]]*#' '$P1' | grep -qE 'Get-ChildItem[^|]*-Recurse' && grep -q 'ReparsePoint' '$P1' && grep -q 'budgetSec' '$P1'"
t "ps1: Windows lifecycle table covers the current releases" bash -c "grep -q '26200 = ' '$P1' && grep -q '26100 = ' '$P1'"
t "ps1: lifecycle table is a hashtable (an [ordered] dict indexed by [int] is positional: false HIGH on build 26300)" bash -c "grep -q '^\$eos = @{' '$P1' && ! grep -q '^\$eos = \[ordered\]' '$P1' && grep -q 'ContainsKey' '$P1'"
# llama api-key detection from ANOTHER host's view: needs a non-loopback address (loopback endpoints are exempt by design)
LANIP=$(hostname -I 2>/dev/null | awk '{print $1}')
if [ -n "$LANIP" ] && python3 -c "import socket,sys; s=socket.socket(); s.bind((sys.argv[1],0))" "$LANIP" 2>/dev/null; then
  P2=$(python3 -c 'import socket,sys; s=socket.socket(); s.bind((sys.argv[1],0)); print(s.getsockname()[1])' "$LANIP")
  P3=$(python3 -c 'import socket,sys; s=socket.socket(); s.bind((sys.argv[1],0)); print(s.getsockname()[1])' "$LANIP")
  python3 "$HERE/mocks/mock_llama.py" "$P2" - "$LANIP" >/dev/null 2>&1 & MOCK_OPEN=$!
  python3 "$HERE/mocks/mock_llama.py" "$P3" sekrit "$LANIP" >/dev/null 2>&1 & MOCK_KEY=$!; sleep 1
  PATH="$HERE/mocks:$PATH" LAB_AUTH_LOG="$T/auth.log" bash "$AUDIT" --home "$H" --no-sudo --brief --llama "lanopen=http://$LANIP:$P2" --llama "lankey=http://$LANIP:$P3" -o "$T/out2" >"$T/run2.log" 2>&1
  JS2=$(ls "$T"/out2/*.json 2>/dev/null | head -1)
  t "llama without a key on the LAN is a finding"     python3 -c "import json; d=json.load(open('$JS2')); assert any('lanopen' in f['text'] and 'WITHOUT' in f['text'] for f in d['findings'])"
  t "llama WITH a key is not (/health, /v1/models stay public)" python3 -c "import json; d=json.load(open('$JS2')); assert not any('lankey' in f['text'] for f in d['findings']), [f['text'] for f in d['findings'] if 'lankey' in f['text']]"
else
  echo "skip llama api-key detection (no non-loopback address)"
fi
same_findings 2>"$T/diff" || tail -3 "$T/diff"
t "minimal perl (no JSON::PP, no Digest::MD5): the same findings with the same ids, and no good file called broken" same_findings
t "json: finding ids are stable 12-hex"        python3 -c "import json,re; d=json.load(open('$JS')); assert all(re.fullmatch(r'[0-9a-f]{12}',f['id']) for f in d['findings'])"
echo; echo "$PASS passed, $FAIL failed"; [ "$FAIL" -eq 0 ]

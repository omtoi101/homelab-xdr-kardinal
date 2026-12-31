#!/usr/bin/env bash
# Tests for bashrc, config/claude-endpoints.sh and install.sh.
# Everything runs under throwaway HOMEs (mktemp); the real claude is never started
# (CLAUDE_BIN points at a stub). Keys are sentinel strings. Run: bash tests/run_tests.sh
set -u
root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
T=$(mktemp -d); trap 'rm -rf "$T"; [ -n "${SRV:-}" ] && kill "$SRV" 2>/dev/null' EXIT
pass=0 fail=0 skip=0
ok()   { pass=$((pass + 1)); echo "PASS $1"; }
bad()  { fail=$((fail + 1)); echo "FAIL $1${2:+ -- $2}"; }
skp()  { skip=$((skip + 1)); echo "SKIP $1${2:+ -- $2}"; }
check(){ if [ "$2" = 0 ]; then ok "$1"; else bad "$1" "${3:-}"; fi; }   # name rc [detail]

S_LOCAL=SENTINEL_LOCAL_k1x9 S_OMNI=SENTINEL_OMNI_q7w2 S_ESC=SENTINEL_ESC_m3z8 S_ANTH=SENTINEL_ANTH_p5v4
SENTS=("$S_LOCAL" "$S_OMNI" "$S_ESC" "$S_ANTH")

# stub "claude": prints what it would run with, never key values
cat >"$T/claude-stub" <<'S'
#!/usr/bin/env bash
echo "STUB args=[$*]"
for v in ANTHROPIC_BASE_URL ANTHROPIC_AUTH_TOKEN ANTHROPIC_API_KEY ANTHROPIC_MODEL ANTHROPIC_DEFAULT_OPUS_MODEL ANTHROPIC_DEFAULT_SONNET_MODEL ANTHROPIC_DEFAULT_HAIKU_MODEL CLAUDE_CODE_OAUTH_TOKEN; do
  if [ -z "${!v+x}" ]; then echo "STUB $v=<unset>"
  else x=${!v}; case $v in *KEY|*TOKEN) echo "STUB $v=<${#x} chars>" ;; *) echo "STUB $v=$x" ;; esac; fi
done
S
chmod +x "$T/claude-stub"

mkhome() { H=$(mktemp -d "$T/home.XXXX"); cp "$root/bashrc" "$H/.bashrc"
  mkdir -p "$H/.config/shell" "$H/.config/secrets"; chmod 700 "$H/.config/shell" "$H/.config/secrets"
  cp "$root/config/claude-endpoints.sh" "$H/.config/shell/claude-endpoints.sh"; }
withkeys() { cat >"$H/.config/secrets/anthropic.env" <<K
export LOCAL_LLAMA_KEY=$S_LOCAL
export OMNIROUTE_KEY=$S_OMNI
export OMNIROUTE_ESCALATE_KEY=$S_ESC
export ANTHROPIC_API_KEY=$S_ANTH
K
  chmod 600 "$H/.config/secrets/anthropic.env"; }
# run in an interactive shell with a clean env; drops bash's no-tty job-control noise
sh_i() { env -i HOME="$H" PATH="$PATH" TERM=dumb NO_PROXY=127.0.0.1,localhost CLAUDE_BIN="$T/claude-stub" \
    "${@:2}" bash -ic "$1" 2>&1 | grep -v -e 'no job control' -e 'cannot set terminal process group' -e 'Inappropriate ioctl'; }
leaks() { local s n=0 c; for s in "${SENTS[@]}"; do c=$(grep -c "$s" <<<"$1"); n=$((n + c)); done; echo "$n"; }

# ------------------------------------------------------------------ 1. syntax / lint
for f in bashrc install.sh config/claude-endpoints.sh tests/run_tests.sh; do
  bash -n "$root/$f" 2>/dev/null; check "bash -n $f" $?; done
if command -v shellcheck >/dev/null 2>&1; then
  out=$(shellcheck -s bash -S warning "$root/bashrc" "$root/install.sh" "$root/config/claude-endpoints.sh" 2>&1); rc=$?
  check "shellcheck (warnings and up)" $rc "$out"
else skp "shellcheck" "not installed"; fi

# ------------------------------------------------------------------ 2. startup, status, no keys
mkhome; out=$(sh_i 'claude-endpoint status')
[[ $out == *"profile : hybrid"* && $out == *"http://127.0.0.1:20128"* && $out == *"ANTHROPIC_MODEL=t2-brain"* && $out == *"ANTHROPIC_AUTH_TOKEN=<empty>"* ]]
check "startup without secrets: hybrid default, empty token" $? "$out"
[[ $(sh_i 'true' | wc -l) = 0 ]]; check "startup prints nothing" $?

# ------------------------------------------------------------------ 3. leak check
mkhome; withkeys
srvlog="$T/srv.log"; : >"$srvlog"
cat >"$T/srv.py" <<'P'
import http.server, sys
log = sys.argv[1]
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        with open(log, "a") as f:
            f.write("%s auth=%s xkey=%s\n" % (self.path, self.headers.get("Authorization"), self.headers.get("x-api-key")))
        self.send_response(200 if self.path == "/v1/models" else 404); self.end_headers(); self.wfile.write(b"{}")
    def log_message(self, *a): pass
s = http.server.HTTPServer(("127.0.0.1", 0), H)
print(s.server_address[1], flush=True); s.serve_forever()
P
python3 "$T/srv.py" "$srvlog" >"$T/srv.port" & SRV=$!
for _ in 1 2 3 4 5 6 7 8 9 10; do [ -s "$T/srv.port" ] && break; sleep 0.3; done
PORT=$(cat "$T/srv.port" 2>/dev/null)
out=$(sh_i "claude-endpoint status; claude-endpoint print local; claude-endpoint print direct; claude-endpoint hybrid escalate; claude-endpoint status; claude-endpoint list; claude-endpoint help; claude-endpoint direct; claude-endpoint status; claude-with hybrid -- -p x; claude-with direct; claude-with hybrid escalate --model t3-sonnet; claude-hybrid --version; claude-endpoint local; claude-endpoint print hybrid" 2>&1)
n=$(leaks "$out"); [ "$n" = 0 ]; check "leak check: 0 sentinel occurrences in status/print/list/switch/launch output" $? "found $n"
[[ $out == *"ANTHROPIC_API_KEY=<set, "* && $out == *"STUB ANTHROPIC_AUTH_TOKEN=<"* ]]; check "masked output still reports key presence" $? 

# ping: reaches fake server, key goes in header only, never printed
if [ -n "$PORT" ]; then
  mkdir -p "$H/.config/shell"
  echo "fake | http://127.0.0.1:$PORT | OMNIROUTE_KEY | m1" >"$H/.config/shell/claude-profiles.conf"
  echo "fakeapi | http://127.0.0.1:$PORT | ANTHROPIC_API_KEY | m2 | - | - | - | apikey" >>"$H/.config/shell/claude-profiles.conf"
  # `local` points at a closed loopback port: the test must never reach the real llama-server (its default URL)
  out=$(sh_i 'claude-endpoint ping fake; echo rc=$?; claude-endpoint ping fakeapi; echo rc=$?; claude-endpoint ping local; echo rc=$?' LOCAL_LLAMA_URL=http://127.0.0.1:9)
  [[ $out == *"fake "*"OK"* && $out == *"fakeapi"*"OK"* ]]; check "ping ok against local stub server (token + apikey styles)" $? "$out"
  [ "$(leaks "$out")" = 0 ]; check "ping output has no keys" $?
  grep -q "auth=Bearer $S_OMNI" "$srvlog" && grep -q "xkey=$S_ANTH" "$srvlog"; check "ping sent keys in headers only (server saw them)" $? "$(sed "s/SENTINEL[A-Za-z0-9_]*/<sentinel>/g" "$srvlog")"
  [[ $out == *"local"*"UNREACHABLE"*"rc=1"* ]]; check "ping reports unreachable endpoint (rc=1)" $? "$out"
else skp "ping tests" "python test server did not start"; fi

# ------------------------------------------------------------------ 4. switching sequence
mkhome; withkeys
names='env | grep "^ANTHROPIC_\|^CLAUDE_CODE_OAUTH" | cut -d= -f1 | sort | tr "\n" " "'
seq_out=$(sh_i "export CLAUDE_CODE_OAUTH_TOKEN=x_oauth; claude-endpoint hybrid >/dev/null; echo H:\$($names)\|; claude-endpoint local >/dev/null; echo L:\$($names)\|; claude-endpoint direct >/dev/null; echo D:\$($names)\|; echo DM:\${ANTHROPIC_MODEL-unset}; claude-endpoint hybrid >/dev/null; echo H2:\$($names)\|; echo URL:\$ANTHROPIC_BASE_URL TOK:\${ANTHROPIC_AUTH_TOKEN:+set} KEY:[\$ANTHROPIC_API_KEY]")
all='ANTHROPIC_API_KEY ANTHROPIC_AUTH_TOKEN ANTHROPIC_BASE_URL ANTHROPIC_DEFAULT_HAIKU_MODEL ANTHROPIC_DEFAULT_OPUS_MODEL ANTHROPIC_DEFAULT_SONNET_MODEL ANTHROPIC_MODEL'
[[ $seq_out == *"H:$all |"* && $seq_out == *"L:$all |"* ]]; check "hybrid and local export the full var set; OAuth var cleared" $? "$seq_out"
[[ $seq_out == *"D:ANTHROPIC_API_KEY |"* && $seq_out == *"DM:unset"* ]]; check "direct leaves only ANTHROPIC_API_KEY (no stale gateway vars)" $? "$seq_out"
[[ $seq_out == *"H2:$all |"* && $seq_out == *"URL:http://127.0.0.1:20128 TOK:set KEY:[]"* ]]; check "back to hybrid: gateway vars, API_KEY empty" $? "$seq_out"
out=$(sh_i 'claude-endpoint nosuch; echo rc=$?'); [[ $out == *"unknown"*"rc=2"* || $out == *"usage"*"rc=2"* ]]; check "unknown profile rejected (rc 2)" $?

# apex refusal / model override
out=$(sh_i 'claude-endpoint hybrid --model t3-sonnet >/dev/null; echo M1:$ANTHROPIC_MODEL; claude-endpoint hybrid --model t5-apex; echo rc=$?; echo M2:$ANTHROPIC_MODEL; claude-endpoint print hybrid --model=t1-long | grep ANTHROPIC_MODEL; claude-endpoint local --model qwen-x >/dev/null; echo L:$ANTHROPIC_MODEL/$ANTHROPIC_DEFAULT_HAIKU_MODEL')
[[ $out == *"M1:t3-sonnet"* && $out == *"t5-apex is human-requested"* && $out == *"rc=1"* && $out == *"M2:t3-sonnet"* && $out == *"ANTHROPIC_MODEL=t1-long"* && $out == *"L:qwen-x/qwen-x"* ]]
check "--model override works; t5-apex refused and refusal changes nothing" $? "$out"
out=$(sh_i 'echo X:$ANTHROPIC_MODEL' OMNIROUTE_DEFAULT_TIER=t5-apex); [[ $out == *"t5-apex is human-requested"* ]] ; check "apex as default tier refused at startup" $? "$out"
out=$(sh_i 'echo X:$ANTHROPIC_MODEL' OMNIROUTE_DEFAULT_TIER=t5-apex OMNIROUTE_ALLOW_APEX=1); [[ $out == *"X:t5-apex"* ]]; check "OMNIROUTE_ALLOW_APEX=1 permits apex" $? "$out"

# claude-with / claude / launch guard
out=$(sh_i 'before=$(env | grep ^ANTHROPIC_ | sort | md5sum); claude-with direct -- -p hi; after=$(env | grep ^ANTHROPIC_ | sort | md5sum); [ "$before" = "$after" ] && echo SHELL_UNTOUCHED; claude-with local --model zz | grep -e MODEL=zz -e args; claude-with hybrid escalate | grep AUTH_TOKEN; claude() { :; }; true')
[[ $out == *"STUB args=[-p hi]"* && $out == *"SHELL_UNTOUCHED"* && $out == *"ANTHROPIC_MODEL=zz"* ]]; check "claude-with: one shot, args pass through, live shell untouched" $? "$out"
mkhome   # no keys at all
out=$(sh_i 'claude-with hybrid; echo rc=$?; claude-direct; echo rc=$?; claude-with local | head -1'); [[ $out == *"refusing to start"*"rc=3"* && $out == *"STUB args=[]"* ]]
check "launch refused without credentials (no OAuth fallback); local uses placeholder" $? "$out"
withkeys
out=$(sh_i 'claude-endpoint hybrid escalate --model t1-long >/dev/null; claude --version | grep -e args -e MODEL; echo CE:$CLAUDE_ENDPOINT_ESCALATED')
[[ $out == *"STUB args=[--version]"* && $out == *"STUB ANTHROPIC_MODEL=t1-long"* && $out == *"CE:1"* ]]; check "claude keeps escalate + model override" $? "$out"

# ------------------------------------------------------------------ 5. extra profiles, list, edit, completion
mkhome; withkeys
cat >"$H/.config/shell/claude-profiles.conf" <<'P'
# comment
lab-gpu1 | http://192.168.1.20:8080 | OMNIROUTE_KEY | qwen3-4b | - | - | tiny
bad name | http://x | - | m
nourl | ftp://x | - | m
hyb2 | http://h:1 | $(touch PWNED) | m
local | http://x | - | m
apexp | http://z:1 | - | t5-apex
P
out=$(sh_i 'claude-endpoint list; claude-endpoint lab-gpu1 >/dev/null; env | grep ^ANTHROPIC_ | sed "s/\(KEY\|TOKEN\)=.*/\1=<masked>/" | sort; type -t claude-lab-gpu1; claude-endpoint apexp; echo rc=$?; claude-with lab-gpu1 | grep -e HAIKU -e BASE_URL')
[[ $out == *"lab-gpu1"* && $out == *"ANTHROPIC_DEFAULT_HAIKU_MODEL=tiny"* && $out == *"ANTHROPIC_DEFAULT_OPUS_MODEL=qwen3-4b"* && $out == *"function"* && $out == *"rc=1"* ]]
check "declarative extra profile: list, switch, claude-<name>, apex refused" $? "$out"
[[ $out == *"bad or reserved profile name 'bad name'"* && $out == *"base_url must be http"* && $out == *"must be a variable NAME"* && $out == *"reserved profile name 'local'"* && ! -e "$H/PWNED" ]]
check "invalid extra lines are skipped with a warning; no code injection" $? "$out"
printf '#!/bin/sh\necho "newp | http://q:2 | - | mm" >> "$1"\n' >"$T/ed-append"; chmod +x "$T/ed-append"
out=$(sh_i "VISUAL=$T/ed-append"' claude-endpoint edit profiles >/dev/null; claude-endpoint newp >/dev/null && echo ANTHROPIC_MODEL=$ANTHROPIC_MODEL; VISUAL=true claude-endpoint edit | tail -1')
: #="$ED_APPEND" claude-endpoint edit profiles >/dev/null; claude-endpoint newp >/dev/null && echo ANTHROPIC_MODEL=$ANTHROPIC_MODEL; VISUAL=true claude-endpoint edit | tail -1')
[[ $out == *"ANTHROPIC_MODEL=mm"* && $out == *"reloaded"* ]]; check "edit profiles + edit endpoints (stub editors) reload and pick up changes" $? "$out"
out=$(sh_i 'comp() { COMP_WORDS=("$@"); COMP_CWORD=$(($#-1)); __ce_complete; echo "${COMPREPLY[*]}"; }; comp claude-endpoint h; comp claude-endpoint ""; comp claude-endpoint ping ""; comp claude-with "" ; comp claude-endpoint hybrid --model t3; comp claude-with hybrid ""; complete -p claude-endpoint claude-with')
[[ $out == *$'help hybrid\n'* && $out == *"lab-gpu1"* && $out == *"all"* && $out == *"t3-haiku t3-sonnet"* && $out == *"escalate --model"* && $out == *"complete -F __ce_complete claude-endpoint"* ]]
check "tab completion: profiles, commands, --model tiers, registered for both commands" $? "$out"
out=$(sh_i 'alias ce ces cel cep | wc -l' | tail -1); [ "$out" = 4 ]; check "short aliases defined" $? "$out"

# ------------------------------------------------------------------ 6. idempotence
mkhome; withkeys; mkdir -p "$H/.local/bin" "$H/.opencode/bin"
probe='printf "PATH=%s\nPC=%s\nALIASES=%s\nFUNCS=%s\nCEP=%s\nMODEL=%s\n" "$PATH" "$PROMPT_COMMAND" "$(alias | md5sum)" "$(declare -F | md5sum)" "$(claude-endpoint list | md5sum)" "$ANTHROPIC_MODEL"'
a=$(sh_i "$probe"); b=$(sh_i ". ~/.bashrc; . ~/.bashrc; . ~/.bashrc; $probe")
[ "$a" = "$b" ]; check "sourcing bashrc 3 more times changes nothing (PATH, PROMPT_COMMAND, aliases, functions, profiles)" $? "$(diff <(echo "$a") <(echo "$b"))"
pc=$(sh_i '. ~/.bashrc; . ~/.bashrc; echo "$PROMPT_COMMAND"'); [ "$(grep -o __bashrc_prompt <<<"$pc" | wc -l)" = 1 ]; check "PROMPT_COMMAND holds the hook once" $? "$pc"
a=$(sh_i 'PROMPT_COMMAND="echo pre"; . ~/.bashrc; . ~/.bashrc; echo "$PROMPT_COMMAND"' ); [[ $a == *"__bashrc_prompt; echo pre"* ]]; check "existing PROMPT_COMMAND kept, hook goes first" $? "$a"
a=$(sh_i 'PROMPT_COMMAND=(x y); . ~/.bashrc; . ~/.bashrc; declare -p PROMPT_COMMAND'); [[ $a == *'[0]="__bashrc_prompt"'* && $a == *'[1]="x"'* && $a != *'[3]'* ]]; check "array-form PROMPT_COMMAND handled, no duplicates" $? "$a"
base=$(E=$(mktemp -d "$T/empty.XXXX"); : >"$E/.bashrc"; env -i HOME="$E" PATH="$PATH" TERM=dumb bash -ic 'echo $PATH | tr ":" "\n" | sort | uniq -d | wc -l' 2>/dev/null | tail -1)
a=$(sh_i 'echo $PATH | tr ":" "\n" | sort | uniq -d | wc -l'); [ "$a" -le "$base" ]; check "bashrc adds no duplicate PATH entries (system baseline dups: $base)" $? "$a"
a=$(sh_i 'claude-endpoint hybrid escalate --model t1-long >/dev/null; . ~/.bashrc; claude-endpoint status | head -3'); [[ $a == *"escalated"* && $a == *"t1-long"* ]]; check "re-source keeps the live profile, escalation and override" $? "$a"
a=$(sh_i 'false; __bashrc_prompt; printf %s "$PS1"' | tr -d '\\' ); [[ $a == *"Exit Code"*"1"* ]]; check "prompt shows the real exit code (hook preserves \$?)" $? "$a"
a=$(sh_i '__setprompt; echo ok; true' ); [[ $a == *ok* ]]; check "__setprompt callable directly" $?
# fnm guard: fake fnm that counts evals
mkdir -p "$H/fakebin"; printf '#!/bin/sh\necho "echo FNM_EVAL >> $HOME/fnm.count"\n' >"$H/fakebin/fnm"; chmod +x "$H/fakebin/fnm"
sh_i '. ~/.bashrc; . ~/.bashrc; true' PATH="$H/fakebin:$PATH" >/dev/null; [ "$(wc -l <"$H/fnm.count")" = 1 ]; check "fnm env evaluated once per shell" $? "$(cat "$H/fnm.count" 2>/dev/null)"

# ------------------------------------------------------------------ 7. missing pieces / drop-ins
mkhome; rm -rf "$H/.config"; out=$(sh_i 'true'); [ -z "$out" ]; check "startup with no ~/.config at all: silent" $? "$out"
out=$(sh_i 'type claude-endpoint >/dev/null 2>&1 && echo has || echo none; type -t path_prepend'); [[ $out == *none* ]]; check "without the endpoint file the shell works (switcher absent)" $? "$out"
mkhome; rm -rf "$H/.config/secrets"; out=$(sh_i 'claude-endpoint status | head -1'); [[ $out == "profile : hybrid" ]]; check "missing secrets dir tolerated" $? "$out"
mkhome; withkeys; echo 'export DROP_A=a' >"$H/.config/shell/10-a.sh"; echo 'export DROP_B=$DROP_A-b; if then' >"$H/.config/shell/20-broken.sh"
echo 'export DROP_C=c' >"$H/.config/shell/30-c.sh"; echo 'export DROP_X=x' >"$H/.config/shell/40-skip.sh.bak"; echo 'export DROP_L=l' >"$H/.bashrc.local"
echo 'export LATE=$DROP_C' >"$H/.config/shell/99-late.sh"
out=$(sh_i 'echo "A=$DROP_A C=$DROP_C X=${DROP_X-none} L=$DROP_L LATE=$LATE ORDER_OK=${ANTHROPIC_MODEL}"; claude-endpoint status | head -1')
[[ $out == *"A=a C=c X=none L=l LATE=c"* && $out == *"profile : hybrid"* ]]; check "drop-ins: sorted, .bak ignored, .bashrc.local last, broken file does not stop the rest" $? "$out"
out=$(sh_i 'echo "A=${DROP_A-none} L=${DROP_L-none} CE=$(type -t claude-endpoint)"' BASHRC_SAFE=1); [[ $out == *"A=none L=none CE="* ]]; check "BASHRC_SAFE=1 skips drop-ins, .bashrc.local, secrets" $? "$out"
out=$(env -i HOME="$H" PATH="$PATH" bash -c '. ~/.bashrc; echo fine' 2>&1); [ "$out" = fine ]; check "non-interactive source is a silent no-op" $?
out=$(env -i HOME="$H" PATH="$PATH" TERM=dumb bash -ic 'echo $FOO' FOO=1 2>&1 | grep -c 'unbound\|command not found'); [ "$out" = 0 ]; check "no 'command not found' noise at startup" $?

# ------------------------------------------------------------------ 8. install.sh
D="$T/inst"; mkdir -p "$D"
"$root/install.sh" --dry-run "$D" >"$T/dry.out" 2>&1; [ -z "$(ls -A "$D")" ] && grep -q 'would' "$T/dry.out"; check "install --dry-run changes nothing" $?
"$root/install.sh" "$D" >"$T/i1.out" 2>&1; check "install into empty dir" $? "$(cat "$T/i1.out")"
m() { stat -c %a "$1"; }
[ "$(m "$D/.config/secrets")" = 700 ] && [ "$(m "$D/.config/shell")" = 700 ] && [ "$(m "$D/.config/secrets/anthropic.env")" = 600 ] && [ -f "$D/.bashrc.local" ] && [ -f "$D/.config/shell/claude-profiles.conf" ]
check "install: modes 700/600, .bashrc.local + profiles stub created" $?
cp "$D/.bashrc" "$T/b1"; echo 'export MY_KEEP=1' >>"$D/.bashrc.local"; echo 'extra | http://e:1 | - | m' >>"$D/.config/shell/claude-profiles.conf"
"$root/install.sh" "$D" >"$T/i2.out" 2>&1; ls "$D"/.bashrc.bak.* >/dev/null 2>&1 && bak=1 || bak=0
[ "$bak" = 0 ] && cmp -s "$T/b1" "$D/.bashrc" && grep -q 'MY_KEEP' "$D/.bashrc.local" && grep -q '^extra' "$D/.config/shell/claude-profiles.conf" && ! grep -q 'back up' "$T/i2.out"
check "second install is a no-op (no backups, user files untouched)" $? "$(cat "$T/i2.out")"
# local edit of managed part + unmanaged tail
printf '\n# my tail\nexport TAIL=1\n' >>"$D/.bashrc"; sed -i 's/^alias da=/alias da2=/' "$D/.bashrc"
"$root/install.sh" "$D" >"$T/i3.out" 2>&1
n=$(ls "$D"/.bashrc.bak.* 2>/dev/null | wc -l)
[ "$n" = 1 ] && grep -q '^alias da=' "$D/.bashrc" && ! grep -q 'alias da2=' "$D/.bashrc" && grep -q '^export TAIL=1' "$D/.bashrc" && [ "$(grep -c 'END MANAGED bashrc' "$D/.bashrc")" = 1 ]
check "reinstall: backup made, managed part refreshed, unmanaged tail kept, one END marker" $? "$(cat "$T/i3.out")"
printf 'export OLD=1\n' >"$T/old" ; cp "$D/.bashrc" "$T/cur"
# plain old bashrc (no markers) is backed up and replaced
D2="$T/inst2"; mkdir -p "$D2"; cp "$T/old" "$D2/.bashrc"; "$root/install.sh" "$D2" >/dev/null 2>&1
cmp -s "$D2"/.bashrc.bak.* "$T/old" && grep -q 'MANAGED' "$D2/.bashrc"; check "pre-existing plain .bashrc is backed up then replaced" $?
"$root/install.sh" --uninstall --dry-run "$D2" >"$T/u0.out" 2>&1; grep -q 'MANAGED' "$D2/.bashrc" && grep -q 'would restore' "$T/u0.out"; check "uninstall --dry-run changes nothing" $?
"$root/install.sh" --uninstall "$D2" >"$T/u1.out" 2>&1; cmp -s "$D2/.bashrc" "$T/old" && [ ! -e "$D2/.config/shell/claude-endpoints.sh" ] && [ -e "$D2/.config/secrets/anthropic.env" ] && [ -e "$D2/.bashrc.local" ]
check "uninstall restores latest .bashrc backup, removes endpoint file, keeps secrets/local" $? "$(cat "$T/u1.out")"
D3="$T/inst3"; mkdir -p "$D3"; "$root/install.sh" "$D3" >/dev/null 2>&1; "$root/install.sh" --uninstall "$D3" >/dev/null 2>&1; [ ! -e "$D3/.bashrc" ]; check "uninstall with no backup removes only our own .bashrc" $?
D4="$T/inst4"; mkdir -p "$D4"; echo 'mine' >"$D4/.bashrc.x"; echo 'foreign' >"$D4/.bashrc"; "$root/install.sh" --uninstall "$D4" >/dev/null 2>&1; [ "$(cat "$D4/.bashrc")" = foreign ]; check "uninstall leaves a foreign .bashrc alone" $?
# installed result actually works as a login-less interactive shell
out=$(env -i HOME="$D" PATH="$PATH" TERM=dumb bash -ic 'claude-endpoint status | sed -n 1p' 2>&1 | grep -v -e 'job control' -e 'process group' -e ioctl); [ "$out" = "profile : hybrid" ]; check "installed files start cleanly" $? "$out"

# ------------------------------------------------------------------ 9. portability / secrets hygiene
! grep -nE '/home/[a-z]|laptop1|admin|/Users/' "$root/bashrc" "$root/config/claude-endpoints.sh" "$root/install.sh" "$root/config/claude-profiles.example.conf" >"$T/hc.out"; check "no hardcoded user, host or home path in bashrc/endpoints/install" $? "$(cat "$T/hc.out")"
! grep -rnE "(KEY|TOKEN|SECRET|PASSWORD)=['\"]?[A-Za-z0-9_./+-]{8,}" "$root" --include='*.sh' --include=bashrc --include='*.conf' --exclude-dir=tests >"$T/sec.out"
check "no literal key/token assignments in shipped files" $? "$(cat "$T/sec.out")"
! grep -rnE 'sk-(ant|or)-|llama_api_key=' "$root" --exclude-dir=tests --exclude=README.md >"$T/old.out"; check "no key shapes and no old llama_api_key assignment anywhere" $? "$(cat "$T/old.out")"
! grep -rn 'SENTINEL_' "$root" --exclude-dir=tests >/dev/null; check "no sentinels in shipped files" $?
RED="$root/../lib/redact.py"
if [ -r "$RED" ]; then
  r=0; for f in bashrc config/claude-endpoints.sh; do python3 -I "$RED" "$root/$f" | cmp -s - "$root/$f" || { r=1; echo "redactor would alter $f"; }; done
  check "backup_computer redactor leaves bashrc and endpoint file unchanged" $r
else skp "redactor compatibility" "backup_computer/lib/redact.py not found"; fi

echo; echo "passed=$pass failed=$fail skipped=$skip"
[ "$fail" = 0 ]

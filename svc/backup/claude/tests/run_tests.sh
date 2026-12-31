#!/usr/bin/env bash
# svc/backup/claude (Claude Code environment snapshot, formerly svc/claude-backup): syntax, secrets, and a real
# backup -> restore round trip in a throwaway $HOME (memory kept, transcripts never, --claude-only drops the extras).
set -uo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
pass=0; fail=0
t() { local n=$1; shift; if "$@" >/tmp/claude-bk-t.$$ 2>&1; then echo "ok   $n"; pass=$((pass+1)); else echo "FAIL $n"; tail -20 /tmp/claude-bk-t.$$; fail=$((fail+1)); fi; }
for f in *.sh; do [ -f "$f" ] && t "bash -n $f" bash -n "$f"; done
if command -v shellcheck >/dev/null; then t "shellcheck -S warning" shellcheck -x -S warning *.sh; fi
t "no tokens in config" bash -c "! grep -rEi 'sk-ant-[A-Za-z0-9]|ghp_[A-Za-z0-9]{20}' config *.sh"
t "uses the shared svc/backup/lib (no private copy)" bash -c '[ ! -e lib ] && grep -q "LIB_DIR=\"\$SCRIPT_DIR/../lib\"" backup.sh restore.sh'
t "redactor: 'KEY= \\' continuation kept, real value masked" bash -c "printf 'env K_API_KEY= \\\\\n  M=x c\nexport MY_API_KEY=\nexport N=1\nexport MY_API_KEY=realvalue123\n' | python3 ../lib/redact.py /dev/stdin | grep -v '^# \\[claude' | diff - <(printf 'env K_API_KEY= \\\\\n  M=x c\nexport MY_API_KEY=\nexport N=1\nexport MY_API_KEY=__REDACTED__\n')"

# --- round trip ---------------------------------------------------------------------------------------------------
w=$(mktemp -d); trap 'rm -rf "$w" /tmp/claude-bk-t.$$' EXIT
H="$w/home"; mkdir -p "$H/.claude/projects/-home-u-lab/memory" "$H/.claude/projects/-home-u-x" "$H/.codex" "$H/.basic-memory/notes"
fake_key="sk-or-v1-$(printf '0123456789abcdef%.0s' 1 2)"     # built at run time: no key-shaped literal in the repo
printf '{"env": {"OPENROUTER_API_KEY": "%s"}, "model": "opus"}\n' "$fake_key" > "$H/.claude/settings.json"
printf -- '- [Trial](t.md) - gpu1\n' > "$H/.claude/projects/-home-u-lab/memory/MEMORY.md"
printf '{"secret transcript": 1}\n' > "$H/.claude/projects/-home-u-lab/session.jsonl"
printf '{"other": 1}\n' > "$H/.claude/projects/-home-u-x/s.jsonl"
printf 'model = "x"\n' > "$H/.codex/config.toml"
printf 'note\n' > "$H/.basic-memory/notes/a.md"
mkdir -p "$w/spool"
t "backup --claude-only runs in a throwaway HOME" env HOME="$H" LAB_SPOOL="$w/spool" bash backup.sh --claude-only --no-tar --out "$w/out" --quiet
snap=$(ls -d "$w"/out/*/ 2>/dev/null | head -1)
t "project memory captured" test -f "$snap/claude/projects/-home-u-lab/memory/MEMORY.md"
t "transcripts never captured" bash -c "! find '$snap' -name '*.jsonl' | grep -q ."
t "basic-memory captured" test -f "$snap/memory/basic-memory/notes/a.md"
t "--claude-only leaves out the extras (codex)" test ! -e "$snap/codex"
t "settings.json redacted, still valid JSON" bash -c "! grep -q sk-or-v1 '$snap/claude/settings.json' && python3 -c 'import json,sys; json.load(open(sys.argv[1]))' '$snap/claude/settings.json'"
t "snapshot is self-restoring (restore.sh + lib/)" test -f "$snap/restore.sh" -a -f "$snap/lib/common.sh"
t "one backup.completed event, counts only" python3 - "$w/spool" <<'EOF'
import json, sys, glob
ev = [json.loads(l) for f in glob.glob(sys.argv[1] + "/events-*.jsonl") for l in open(f) if l.strip()]
assert len(ev) == 1 and ev[0]["type"] == "backup.completed", ev
assert ev[0]["data"]["action"] == "claude-backup", ev[0]
assert "/" not in json.dumps(ev[0]["data"]), ev[0]
EOF
H2="$w/home2"; mkdir -p "$H2/.claude/projects/-home-u-lab"; printf 'keep me\n' > "$H2/.claude/projects/-home-u-lab/live.jsonl"
t "restore --only memory writes the memory back" env HOME="$H2" bash "$snap/restore.sh" --only memory </dev/null
t "restored memory matches" cmp "$H/.claude/projects/-home-u-lab/memory/MEMORY.md" "$H2/.claude/projects/-home-u-lab/memory/MEMORY.md"
t "restore leaves the target's transcripts alone" test -f "$H2/.claude/projects/-home-u-lab/live.jsonl"
echo; echo "$pass passed, $fail failed"; [ $fail -eq 0 ]

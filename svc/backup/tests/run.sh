#!/usr/bin/env bash
#
# tests/run.sh — end-to-end tests for capture / restore / prune.
#
# Everything runs against throwaway directories: it never writes to the real
# $HOME, /etc, or a running docker daemon. Safe to run on any machine and in CI.
#
#   tests/run.sh            run all
#   tests/run.sh restore    run only groups whose name contains "restore"
#
set -uo pipefail
REPO="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO" || exit 1   # the unittest modules below are cwd-relative (tests.*); callers run this from anywhere
FILTER="${1:-}"
export NO_COLOR=1 PYTHONDONTWRITEBYTECODE=1
# The restore tests below check restore SEMANTICS byte-for-byte against the snapshot's own files, so
# the automatic user/home remap is off for them; the identity/image groups switch it on explicitly.
export BACKUP_REMAP=0
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
mkdir -p "$T/tmp"; export TMPDIR="$T/tmp"      # restore.sh scratch dirs land here, so tests can assert they are cleaned up
# ROOT is a copy of the tools with an invented snapshot beside them; REPO is the checkout itself.
ROOT="$T/stage"; bash "$REPO/tests/make_snapshot.sh" "$ROOT" || exit 1
PASS=0; FAIL=0; FAILED=()

t() {  # t <name> <command...>   passes when the command exits 0
  local name="$1"; shift
  if "$@" >"$T/out" 2>&1; then PASS=$((PASS+1)); printf '  ok    %s\n' "$name"
  else FAIL=$((FAIL+1)); FAILED+=("$name"); printf '  FAIL  %s\n' "$name"; { [ "$(wc -l < "$T/out")" -le 60 ] || grep -A12 '^FAIL' "$T/out" | head -60; tail -60 "$T/out"; } | sed 's/^/        | /'; fi
}
tn() { # tn <name> <command...>  passes when the command exits NON-zero
  local name="$1"; shift
  if "$@" >"$T/out" 2>&1; then FAIL=$((FAIL+1)); FAILED+=("$name"); printf '  FAIL  %s (expected failure)\n' "$name"
  else PASS=$((PASS+1)); printf '  ok    %s\n' "$name"; fi
}
group() { [[ -z "$FILTER" || "$1" == *"$FILTER"* ]] || return 1; printf '\n== %s\n' "$1"; }
has()   { grep -q -- "$1" "$T/out"; }
fresh_repo() { rm -rf "$T/repo"; mkdir -p "$T/repo"; cp -r "$ROOT/capture.sh" "$ROOT/capture-system.sh" "$ROOT/restore.sh" "$ROOT/lib" "$ROOT/config" "$T/repo/"; }

# ------------------------------------------------------------------ syntax
if group syntax; then
  for f in capture.sh capture-system.sh restore.sh lib/prune.sh lib/common.sh lib/image.sh tests/make_snapshot.sh tests/run.sh; do
    t "bash -n $f" bash -n "$ROOT/$f"
  done
  for f in lib/identity.py lib/backup_images.py; do t "$f compiles" python3 -c "import sys; compile(open(sys.argv[1]).read(), sys.argv[1], 'exec')" "$ROOT/$f"; done
  t "exec bits" bash -c "cd $REPO && for f in capture.sh capture-system.sh restore.sh; do test -x \$f || { echo \$f not executable; exit 1; }; done"
fi

# ----------------------------------------------------------------- restore
if group restore; then
  H="$T/home"; mkdir -p "$H"
  t "list runs"                 env HOME="$H" "$ROOT/restore.sh" --list
  t "dry-run writes nothing"    bash -c "HOME=$H $ROOT/restore.sh --dry-run --class core,extras,desktop >/dev/null && [ -z \"\$(ls -A $H)\" ]"
  t "apply into empty home"     env HOME="$H" "$ROOT/restore.sh" --apply --class core,extras,desktop
  t "files were created"        bash -c "[ \$(find $H -type f | wc -l) -ge 20 ]"
  t "idempotent re-run"         bash -c "HOME=$H $ROOT/restore.sh --apply --class core,extras,desktop | grep -E '^  new files +0\$'"
  echo "local edit" >> "$H/.config/picom.conf"
  t "existing file -> sidecar"  bash -c "HOME=$H $ROOT/restore.sh --apply --class desktop >/dev/null 2>&1; test -f $H/.config/picom.conf.restore-new && tail -1 $H/.config/picom.conf | grep -q 'local edit'"
  t "--replace overwrites"      bash -c "HOME=$H $ROOT/restore.sh --apply --class desktop --replace >/dev/null 2>&1; cmp -s $H/.config/picom.conf $ROOT/home/desktop/picom.conf"
  printf '{"machineID":"FRESH-1","hasCompletedOnboarding":true}' > "$H/.claude.json"
  t "claude.json merge keeps machineID" bash -c "HOME=$H $ROOT/restore.sh --apply --class core >/dev/null 2>&1; python3 -c \"import json,sys;d=json.load(open('$H/.claude.json'));sys.exit(0 if d['machineID']=='FRESH-1' and len(d)>2 else 1)\""
  t "merge backup kept when changed" bash -c "ls $H/.claude.json.restore-bak-* >/dev/null"
  rm -f "$H"/.claude.json.restore-bak-*
  t "no-op merge leaves no backup" bash -c "HOME=$H $ROOT/restore.sh --apply --class core >/dev/null 2>&1; ! ls $H/.claude.json.restore-bak-* 2>/dev/null"
  HS="$T/home-sys"; mkdir -p "$HS"
  t "never tier skipped"        bash -c "HOME=$HS $ROOT/restore.sh --dry-run --class system | grep -E 'skip +system/(fstab|default-grub|mkinitcpio.conf|hostname) \(never\)' | wc -l | grep -qx 4"
  t "--include cannot beat never" bash -c "HOME=$HS $ROOT/restore.sh --dry-run --class system --include 'system/fstab' | grep -q 'skip     system/fstab (never)'"
  tn "refuses snapshot == HOME" env HOME="$ROOT" "$ROOT/restore.sh" --list
  t "debloat: nothing pruned is restored" bash -c "! find $H \( -name '*.bak*' -o -path '*/.codex/skills/.system' -o -path '*/.claude/plans' \) | grep -q ."
fi

# --------------------------------------------------------- capture-system
if group capture-system; then
  fresh_repo; SRC="$T/src"; rm -rf "$SRC"; mkdir -p "$SRC/wg"; echo KEY > "$SRC/keyfile"; echo PRIV > "$SRC/wg/wg0.conf"; ln -s keyfile "$SRC/wg/link"
  mkdir -p "$T/repo/home"   # a real snapshot always has home/ or system/
  printf 'systemsecret | %s | system/crypto_keyfile.bin | plain\nsystemsecret | %s | system/wireguard/ | plain\nsystemsecret | %s | system/none | plain\n' "$SRC/keyfile" "$SRC/wg" "$SRC/missing" > "$T/repo/config/items.conf"
  t "--list"                    "$T/repo/capture-system.sh" --list
  t "--dry-run writes nothing"  bash -c "$T/repo/capture-system.sh --dry-run && [ ! -e $T/repo/secrets ]"
  if [[ "$EUID" -eq 0 ]]; then
    t "capture as root"         "$T/repo/capture-system.sh"
    t "keyfile mode 600"        bash -c "[ \$(stat -c %a $T/repo/secrets/system/crypto_keyfile.bin) = 600 ]"
    t "secrets dir mode 700"    bash -c "[ \$(stat -c %a $T/repo/secrets/system) = 700 ]"
    t "symlink preserved"       bash -c "[ -L $T/repo/secrets/system/wireguard/link ]"
    t "idempotent (no nesting)" bash -c "$T/repo/capture-system.sh >/dev/null && [ ! -e $T/repo/secrets/system/wireguard/wireguard ]"
    mv "$SRC" "$SRC.orig"; mkdir -p "$T/tgt"
    t "restore finds secrets/system" bash -c "cd $T/repo && HOME=$T/tgt ./restore.sh --apply --include-optional | grep -q 'new      .*keyfile'"
    t "restored keyfile intact + 600" bash -c "[ \"\$(cat $SRC/keyfile)\" = KEY ] && [ \$(stat -c %a $SRC/keyfile) = 600 ]"
  else
    tn "non-root capture is refused" "$T/repo/capture-system.sh"
    echo "  skip  root-only capture/restore round trip (not root)"
  fi
  rm -rf "$T/repo"
fi

# ------------------------------------------------------------- config-dir
if group config-dir; then
  t "backup.conf sets + exports it"     bash -c ". $ROOT/config/backup.conf && [ \"\$BACKUP_CONFIG_DIR\" = $ROOT ] && bash -c 'test -n \"\$BACKUP_CONFIG_DIR\"'"
  t "resolves from another directory"   bash -c "cd / && . $ROOT/config/backup.conf && [ \"\$BACKUP_CONFIG_DIR\" = $ROOT ]"
  t "capture.sh --config-dir"           bash -c "[ \"\$($ROOT/capture.sh --config-dir)\" = $ROOT ]"
  t "restore.sh --config-dir"           bash -c "[ \"\$($ROOT/restore.sh --config-dir)\" = $ROOT ]"
  t "capture-system.sh --config-dir"    bash -c "[ \"\$($ROOT/capture-system.sh --config-dir)\" = $ROOT ]"
  fresh_repo
  t "a copy of the repo reports ITSELF"  bash -c "[ \"\$($T/repo/capture.sh --config-dir)\" = $T/repo ]"
  t "a stale env value cannot redirect a script" bash -c "[ \"\$(BACKUP_CONFIG_DIR=/etc/stale $T/repo/capture.sh --config-dir)\" = $T/repo ]"
  rm -f "$T/repo/config/backup.conf"
  t "falls back to the checkout if backup.conf is absent" bash -c "[ \"\$($T/repo/capture.sh --config-dir)\" = $T/repo ]"
  t "snapshot bashrc sources it"        grep -q 'config/backup.conf' "$ROOT/home/shell/bashrc"
  # run the REAL stanza from the snapshot bashrc, with HOME pointing at a fake ~/backup_computer
  mkdir -p "$T/fh"; ln -sfn "$ROOT" "$T/fh/backup_computer"
  grep -A3 '^# backup_computer: exports' "$ROOT/home/shell/bashrc" > "$T/stanza.sh"
  t "bashrc stanza exports the var and defines a bcd function" bash -c "HOME=$T/fh; . $T/stanza.sh; [ -n \"\$BACKUP_CONFIG_DIR\" ] && [ \"\$(type -t bcd)\" = function ]"
  t "bcd jumps to the config dir"        bash -c "HOME=$T/fh; . $T/stanza.sh; cd /; bcd; [ \"\$(pwd -P)\" = \"\$(cd $ROOT && pwd -P)\" ]"
  t "stanza is harmless when the repo is absent" bash -c "HOME=$T/nope; . $T/stanza.sh"
  rm -rf "$T/repo"
fi

# ---------------------------------------------------------------- secrets
if group secrets; then
  t "no credentials in any tracked file"  python3 "$REPO/tests/secret_scan.py" "$REPO"
  mkdir -p "$T/notgit"
  t "scanner outside a git repo fails cleanly (exit 2, no traceback)" bash -c "python3 $ROOT/tests/secret_scan.py $T/notgit 2>$T/err; [ \$? = 2 ] && grep -q 'not a git checkout' $T/err && ! grep -q Traceback $T/err"
  # Fixtures are INVENTED values with the same shape as the real leaks; never paste a real key here.
  FAKE_UUID_KEY="a1b2c3d4-e5f6-4789-8abc-def012345678"
  FAKE_BARE_KEY="AbCdEfGhIjKlMnOpQrStUvWxYz012345"
  mkdir -p "$T/ss/n" "$T/ss/b"; (cd "$T/ss/n" && git init -q .); (cd "$T/ss/b" && git init -q .)
  printf '"env": {"EXA_API_KEY": "%s"}\n' "$FAKE_UUID_KEY" > "$T/ss/n/a.json"
  printf 'ENDPOINTS=( "pve|192.168.1.30:8080|%s|m" )\n' "$FAKE_BARE_KEY" > "$T/ss/b/b.sh"
  (cd "$T/ss/n" && git add -A); (cd "$T/ss/b" && git add -A)
  tn "scanner flags a named key (EXA_API_KEY: <uuid>)"  python3 "$ROOT/tests/secret_scan.py" "$T/ss/n"
  tn "scanner flags a bare pipe-delimited key"          python3 "$ROOT/tests/secret_scan.py" "$T/ss/b"
  # redactor: a prefixed JSON name used to slip through, and its header used to break JSON
  printf '{"env":{"EXA_API_KEY":"%s","OPENAI_API_KEY":"%s"}}' "$FAKE_UUID_KEY" "$FAKE_BARE_KEY" > "$T/in.json"
  t "redact: prefixed JSON key names are masked"  bash -c "python3 $ROOT/lib/redact.py $T/in.json | grep -o __REDACTED__ | wc -l | grep -qx 2 && ! python3 $ROOT/lib/redact.py $T/in.json | grep -q a1b2c3d4"
  t "redact: JSON output is still valid JSON"     bash -c "python3 $ROOT/lib/redact.py $T/in.json | python3 -c 'import sys,json; json.load(sys.stdin)'"
  printf 'export OPENAI_API_KEY=%s\n' "$FAKE_BARE_KEY" > "$T/in.sh"
  t "redact: non-JSON still gets the header"      bash -c "python3 $ROOT/lib/redact.py $T/in.sh | head -1 | grep -q 'claude_backup'"
  t "snapshot settings.json is valid + masked"    python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); sys.exit(0 if d["env"]["EXA_API_KEY"]=="__REDACTED__" else 1)' "$ROOT/home/claude/settings.json"
  t "every captured JSON survives redaction"      bash -c "cd $ROOT && for f in \$(find home -name '*.json'); do python3 lib/redact.py \$f | python3 -c 'import sys,json; json.load(sys.stdin)' || { echo bad \$f; exit 1; }; done"
  rm -rf "$T/ss"
fi

# ---------------------------------------------------------- restore flags
if group restore-flags; then
  RH="$T/rf"; mkdir -p "$RH"; env HOME="$RH" "$ROOT/restore.sh" --apply --class desktop >/dev/null 2>&1
  echo "local edit" >> "$RH/.config/picom.conf"
  t "--exclude glob skips matching items"  bash -c "HOME=$T/rf2 $ROOT/restore.sh --dry-run --class desktop --exclude 'home/desktop/i3*' | grep -qE 'skip +home/desktop/i3 \\(excluded\\)'"
  t "--only-missing: no sidecar for identical files" bash -c "HOME=$RH $ROOT/restore.sh --apply --class desktop --only-missing >/dev/null 2>&1; [ \$(find $RH -name '*.restore-new' | wc -l) = 0 ]"
  t "--only-missing: a differing file is kept untouched" bash -c "tail -1 $RH/.config/picom.conf | grep -q 'local edit'"
  t "--only-missing: reports what it kept"  bash -c "HOME=$RH $ROOT/restore.sh --apply --class desktop --only-missing 2>&1 | grep -qE 'kept +1 '"
  t "default mode still writes the sidecar" bash -c "HOME=$RH $ROOT/restore.sh --apply --class desktop >/dev/null 2>&1; [ \$(find $RH -name '*.restore-new' | wc -l) = 1 ]"
  t "--suffix renames the sidecar"          bash -c "HOME=$RH $ROOT/restore.sh --apply --class desktop --suffix pending >/dev/null 2>&1; test -f $RH/.config/picom.conf.pending"
  t "--threshold shrinks the default tier"  bash -c "a=\$(HOME=$RH $ROOT/restore.sh --list | awk '\$1==\"optional\" && \$2!=\"secret\" && \$2!=\"userdata\"' | wc -l); b=\$(HOME=$RH $ROOT/restore.sh --list --threshold 1K | awk '\$1==\"optional\" && \$2!=\"secret\" && \$2!=\"userdata\"' | wc -l); [ \$b -gt \$a ]"
  t "bad snapshot error names the path"    bash -c "$ROOT/restore.sh --snapshot /nonexistent/x 2>&1 | grep -q 'not found: /nonexistent/x'"
  tn "bad --threshold is rejected"         "$ROOT/restore.sh" --threshold 5X
  tn "--list with --apply is rejected"     "$ROOT/restore.sh" --apply --list
fi

# ------------------------------------------------------------------ events
# Opt-in lab.event/1 records (backup.completed / backup.failed) for the lab spool. Stdlib only.
if group events; then
  t "events: emitter, contract, scripts (capture / restore / capture-system)" timeout 300 python3 -m unittest -q tests.test_events
fi

# ------------------------------------------------------------------- tui
if group tui; then
  # core (actions/CLI/status/runner) needs nothing; the app tests skip themselves when textual is missing
  t "TUI core: actions, CLI, status, runner, settings, plain menu" timeout 600 python3 -m unittest -q tests.test_tui_core tests.test_tui_settings tests.test_tui_menu
  # the Backups screen: logic + commands always; the widget tests skip themselves without textual
  t "TUI backups: listing, metadata, selection, commands" timeout 600 python3 -m unittest -q tests.test_tui_backups
  if python3 -c 'import textual' 2>/dev/null; then
    t "TUI app: navigation, preview, run, confirm, stop, sizes" timeout 900 python3 -m unittest -q tests.test_tui_app
    t "TUI in a real pty: start, run, quit, SIGTERM/SIGHUP, resize" timeout 600 python3 -m unittest -q tests.test_tui_pty
  else
    echo "  skip  TUI app tests (pip install textual)"
  fi
fi
# every TUI group has a hard `timeout`: a hang must FAIL with output, never sit silent for hours.
# lab's rule is "stdlib-only Python 3.8+". The stdlib layer (actions, runner, status, cli, scripts) must
# run on the OLDEST supported interpreter, not just the newest: a module-level `list[str]` once broke
# the runner on 3.8 and nothing noticed because every test ran on 3.12/3.13.
# Point PYTHON_MIN at an interpreter (e.g. `uv python install 3.8`), or have python3.8 on PATH.
if group tui-py-min; then
  PYMIN="${PYTHON_MIN:-$(command -v python3.8 || true)}"
  if [[ -n "$PYMIN" ]]; then
    t "TUI stdlib core on the minimum Python ($("$PYMIN" -c 'import sys;print("%d.%d" % sys.version_info[:2])'))" timeout 600 "$PYMIN" -m unittest -q tests.test_tui_core tests.test_tui_settings tests.test_tui_menu tests.test_events
  else
    echo "  skip  minimum-Python check (set PYTHON_MIN=/path/to/python3.8)"
  fi
fi
# stress is slow (~3 min): opt in with TUI_STRESS=1 or `tests/run.sh tui-stress` (CI does)
if [[ "$FILTER" == tui-stress* || -n "${TUI_STRESS:-}" ]] && group tui-stress; then
  if python3 -c 'import textual' 2>/dev/null; then
    t "TUI stress: races, fuzzing, leaks, responsiveness" timeout 1500 python3 -m unittest -q tests.test_tui_stress
  else
    echo "  skip  TUI stress tests (pip install textual)"
  fi
fi

# ---------------------------------------------------------------- ark / kio
if group ark-kio; then
  for f in .config/arkrc .config/kiorc .config/kdeglobals .local/share/mime/packages; do
    t "manifest has $f" grep -qF "$f " "$ROOT/config/items.conf"
  done
  fresh_repo; mkdir -p "$T/repo/home" "$T/h1/.config" "$T/h1/.local/share/mime/packages" "$T/h2"
  cp "$ROOT/restore.sh" "$T/repo/restore.sh"
  echo "[General]" > "$T/h1/.config/arkrc"; echo "<x/>" > "$T/h1/.local/share/mime/packages/a.xml"
  t "capture picks up present configs" bash -c "HOME=$T/h1 $T/repo/capture.sh --out $T/repo --desktop --no-image >/dev/null 2>&1; [ -f $T/repo/home/desktop/arkrc ] && [ -f $T/repo/home/desktop/mime-packages/a.xml ]"
  t "absent config is skipped, not an error" bash -c "[ ! -e $T/repo/home/desktop/kiorc ]"
  t "restore writes them into a fresh home" bash -c "cd $T/repo && HOME=$T/h2 ./restore.sh --apply --class desktop >/dev/null 2>&1; [ -f $T/h2/.config/arkrc ] && [ -f $T/h2/.local/share/mime/packages/a.xml ]"
  rm -rf "$T/repo" "$T/h1" "$T/h2"
fi

# ------------------------------------------------------------------- prune
if group prune; then
  fresh_repo; R="$T/repo"; mkdir -p "$R/home/desktop/i3" "$R/home/codex/skills/.system/x" "$R/home/claude/plans" "$R/home/x/__pycache__" "$R/system"
  : > "$R/home/desktop/i3/config"; : > "$R/home/desktop/i3/config.bak-2026-01-01"; : > "$R/home/codex/skills/.system/x/a"
  : > "$R/home/claude/plans/p.md"; : > "$R/home/x/__pycache__/m.pyc"; : > "$R/home/x/keep.txt"
  t "dry-run deletes nothing"   bash -c "cd $R && ./capture.sh --out $R --prune --dry-run | grep -q 'would prune' && [ -e $R/home/desktop/i3/config.bak-2026-01-01 ]"
  t "prune removes matches"     bash -c "cd $R && ./capture.sh --out $R --prune >/dev/null && [ ! -e home/desktop/i3/config.bak-2026-01-01 ] && [ ! -e home/codex/skills/.system ] && [ ! -e home/claude/plans ] && [ ! -e home/x/__pycache__ ]"
  t "prune keeps real config"   bash -c "cd $R && [ -e home/desktop/i3/config ] && [ -e home/x/keep.txt ]"
  t "prune is idempotent"       bash -c "cd $R && ./capture.sh --out $R --prune | grep -q '0 path'"
  t "a clean snapshot has nothing to prune" bash -c "cd $ROOT && ./capture.sh --prune --dry-run | grep -q ' 0 path'"
  # strip treatment, via a manifest that points at scratch files
  printf '# c\n\n; c2\nTheme = x\n' > "$T/stock.conf"; printf '# only\n\n' > "$T/empty.conf"
  printf 'desktop | %s | desktop/s.conf | strip\ndesktop | %s | desktop/e.conf | strip\n' "$T/stock.conf" "$T/empty.conf" > "$R/config/items.conf"
  t "strip keeps active lines"  bash -c "cd $R && ./capture.sh --out $R --desktop --no-image >/dev/null 2>&1; [ \"\$(cat home/desktop/s.conf)\" = 'Theme = x' ]"
  t "strip skips all-comment file" bash -c "[ ! -e $R/home/desktop/e.conf ]"
  rm -rf "$R"
fi


# ---------------------------------------------------- identity / user remap
# A snapshot made by user `sam` restored by user `newbie`. Paths are scratch paths, never /home.
if group identity; then
  OLDH="$T/oldfs/home/sam"; NEWH="$T/newfs/home/newbie"; FIX="$T/fix"
  rm -rf "$FIX" "$T/oldfs" "$T/newfs"; mkdir -p "$FIX"/{config,home/shell,home/desktop,system,packages} "$NEWH"
  printf 'core | ~/.bashrc | shell/bashrc | plain\ndesktop | ~/.config/i3conf | desktop/i3conf | plain\ndesktop | ~/.config/blob.bin | desktop/blob.bin | plain\ndesktop | ~/.config/lnk | desktop/lnk | plain\ndesktop | %s/abs.conf | desktop/abs.conf | plain\n' "$OLDH" > "$FIX/config/items.conf"
  printf 'export PATH=%s/bin:$PATH\nexport KEEP=%s/../admin/x\n' "$OLDH" "$OLDH" > "$FIX/home/shell/bashrc"
  printf 'exec %s/.config/start.sh\nUser=sam\nssh sam@laptop1\nwho=sam\n%s\n' "$OLDH" "${OLDH}toi/other" > "$FIX/home/desktop/i3conf"
  printf 'abs %s/x\n' "$OLDH" > "$FIX/home/desktop/abs.conf"
  printf 'BIN\0%s/secret\0\377\376' "$OLDH" > "$FIX/home/desktop/blob.bin"
  ln -s "$OLDH/data" "$FIX/home/desktop/lnk"
  printf 'host:      laptop1\n' > "$FIX/MANIFEST.txt"
  printf '{"schema":"backup_computer.source/1","user":"sam","uid":1000,"gid":1000,"home":"%s","host":"laptop1","os":"x"}\n' "$OLDH" > "$FIX/SOURCE.json"
  tree_sum() { (cd "$1" && find . -type f -o -type l | sort | xargs -d '\n' sha256sum 2>/dev/null | sha256sum); }
  RS_BEFORE="$(tree_sum "$FIX")"
  rs() { env BACKUP_REMAP=1 HOME="$NEWH" USER=newbie "$ROOT/restore.sh" --snapshot "$FIX" "$@"; }
  ID="python3 $ROOT/lib/identity.py"

  t "detect honours USER/HOME and overrides" bash -c "[ \"\$(HOME=/h/x USER=zed $ID detect --shell | tr '\n' ' ')\" = \"ID_USER=zed ID_UID=\$(id -u) ID_HOME=/h/x ID_HOST=\$(hostname -s) \" ] && $ID detect --user q --home /srv/q --json | grep -q '\"user\": \"q\"'"
  tn "detect rejects a bad --user"  $ID detect --user 'a b'
  tn "detect rejects a relative --home" $ID detect --home rel/path
  t "source read from SOURCE.json"  bash -c "$ID source $FIX | grep -q 'sam@laptop1.*SOURCE.json'"
  mv "$FIX/SOURCE.json" "$T/SOURCE.json.keep"
  t "old snapshot: source inferred from its files" bash -c "$ID source $FIX --json | python3 -c 'import json,sys; d=json.load(sys.stdin); sys.exit(0 if d[\"user\"]==\"sam\" and d[\"home\"]==\"/home/sam\" and \"inferred\" in d[\"origin\"] and d[\"host\"]==\"laptop1\" else 1)'"
  t "inference ignores placeholder names" bash -c "mkdir -p $T/ph/home && echo '/home/user/x /home/user/y /home/real/z' > $T/ph/home/f && [ \"\$($ID source $T/ph --json | python3 -c 'import json,sys; print(json.load(sys.stdin)[\"user\"])')\" = real ]"
  mv "$T/SOURCE.json.keep" "$FIX/SOURCE.json"

  rs --dry-run > "$T/dry.out" 2>&1
  t "dry-run says what would be remapped" bash -c "grep -q 'user   sam -> newbie' $T/dry.out && grep -q 'path   $OLDH -> $NEWH' $T/dry.out && grep -q 'text file(s) change' $T/dry.out"
  t "dry-run lists binary files it refuses to touch" grep -q "1 binary file(s) mention the old home" "$T/dry.out"
  t "dry-run wrote nothing to the target" bash -c "[ -z \"\$(ls -A $NEWH)\" ]"
  t "the snapshot itself is never modified" test "$(tree_sum "$FIX")" = "$RS_BEFORE"
  t "apply writes remapped files" bash -c "HOME=$NEWH USER=newbie BACKUP_REMAP=1 $ROOT/restore.sh --snapshot $FIX --apply >/dev/null 2>&1; grep -qx 'export PATH=$NEWH/bin:\$PATH' $NEWH/.bashrc"
  t "home matched as a whole path component only" bash -c "grep -q 'export KEEP=$NEWH/../admin/x' $NEWH/.bashrc && grep -qx '${OLDH}toi/other' $NEWH/.config/i3conf"
  t "username changes only in unambiguous spots" bash -c "grep -qx 'User=newbie' $NEWH/.config/i3conf && grep -qx 'ssh newbie@laptop1' $NEWH/.config/i3conf && grep -qx 'who=sam' $NEWH/.config/i3conf"
  t "binary file is byte-identical" cmp "$FIX/home/desktop/blob.bin" "$NEWH/.config/blob.bin"
  t "absolute symlink target re-pointed" bash -c "[ \"\$(readlink $NEWH/.config/lnk)\" = $NEWH/data ]"
  t "absolute manifest path lands in the new home" bash -c "grep -qx 'abs $NEWH/x' $NEWH/abs.conf"
  t "re-run is idempotent" bash -c "HOME=$NEWH USER=newbie BACKUP_REMAP=1 $ROOT/restore.sh --snapshot $FIX --apply | grep -E '^  new files +0\$'"
  echo "mine" > "$NEWH/.bashrc"
  t "existing file kept, remapped copy as sidecar" bash -c "HOME=$NEWH USER=newbie BACKUP_REMAP=1 $ROOT/restore.sh --snapshot $FIX --apply >/dev/null 2>&1; [ \"\$(cat $NEWH/.bashrc)\" = mine ] && grep -q '$NEWH/bin' $NEWH/.bashrc.restore-new"
  t "--replace keeps the old file as .restore-bak" bash -c "HOME=$NEWH USER=newbie BACKUP_REMAP=1 $ROOT/restore.sh --snapshot $FIX --apply --replace >/dev/null 2>&1; grep -q '$NEWH/bin' $NEWH/.bashrc && grep -qx mine \$(ls $NEWH/.bashrc.restore-bak-* | head -1)"
  H3="$T/newfs/h3"; mkdir -p "$H3"
  t "--no-remap restores text as captured" bash -c "HOME=$H3 USER=newbie $ROOT/restore.sh --snapshot $FIX --apply --no-remap >/dev/null 2>&1; grep -q '$OLDH/bin' $H3/.bashrc"
  H4="$T/newfs/h4"; mkdir -p "$H4"
  t "--user overrides the detected account" bash -c "HOME=$H4 USER=newbie BACKUP_REMAP=1 $ROOT/restore.sh --snapshot $FIX --apply --user custom >/dev/null 2>&1; grep -qx 'User=custom' $H4/.config/i3conf"
  H5="$T/newfs/h5"; mkdir -p "$H5"
  t "--map adds a path remap" bash -c "printf 'x /srv/old/data\n' > $FIX/home/shell/bashrc2 && printf 'core | ~/.bashrc2 | shell/bashrc2 | plain\n' >> $FIX/config/items.conf && HOME=$H5 USER=newbie BACKUP_REMAP=1 $ROOT/restore.sh --snapshot $FIX --apply --map /srv/old=/srv/new >/dev/null 2>&1; grep -qx 'x /srv/new/data' $H5/.bashrc2"
  tn "--map rejects nonsense"     env HOME="$H5" USER=newbie BACKUP_REMAP=1 "$ROOT/restore.sh" --snapshot "$FIX" --dry-run --map "bad"
  tn "--user rejects a bad name"  env HOME="$H5" USER=newbie BACKUP_REMAP=1 "$ROOT/restore.sh" --snapshot "$FIX" --dry-run --user "a;b"
  t "same user and home: nothing to remap" bash -c "HOME=$OLDH USER=sam BACKUP_REMAP=1 $ROOT/restore.sh --snapshot $FIX --dry-run | grep -q 'nothing to do'; rm -rf $T/oldfs"
  t "--info on a snapshot shows its source" bash -c "$ROOT/restore.sh --snapshot $FIX --info | grep -q 'sam@laptop1'"
  t "scratch dir is removed afterwards" bash -c "! ls $T/tmp | grep -q restore-scratch"
  t "a whole snapshot is detected as sam (/home/sam)" bash -c "$ID source $ROOT | grep -q 'sam@laptop1  home /home/sam'"
  rm -rf "$FIX" "$T/newfs"
fi

# --------------------------------------------------------- backup image
if group image; then
  IH="$T/img-old/home/sam"; IR="$T/img-repo"; IW="$T/img-cwd"; NH="$T/img-new/home/newbie"
  rm -rf "$T/img-old" "$IR" "$IW" "$T/img-new"; mkdir -p "$IH/.config" "$IW" "$NH" "$T/img-new/bin"
  KEYVAL="sk-or-v1-0123456789abcdef0123456789abcdef"
  printf 'export OPENROUTER_API_KEY=%s\nexport PATH=%s/bin:$PATH\n' "$KEYVAL" "$IH" > "$IH/.bashrc"
  printf 'theme=%s/themes/x\n' "$IH" > "$IH/.config/app.conf"
  printf 'TOKEN=raw-secret-value-1234567890\n' > "$IH/.envfile"
  fresh_repo; mv "$T/repo" "$IR"
  printf 'core | %s/.bashrc | shell/bashrc | redact\ncore | %s/.config/app.conf | shell/app.conf | plain\nsecret | %s/.envfile | env/envfile | plain\n' "$IH" "$IH" "$IH" > "$IR/config/items.conf"
  cap() { (cd "$IW" && env HOME="$IH" USER=sam "$IR/capture.sh" --out "$IR" "$@"); }
  mk() { cap "$@" >"$T/cap.out" 2>&1; }

  t "capture --dry-run builds nothing"  bash -c "cd $IW && HOME=$IH USER=sam $IR/capture.sh --out $IR --dry-run | grep -q 'would build an image' && [ ! -e $IW/backups ]"
  t "--no-image builds nothing"         bash -c "cd $IW && HOME=$IH USER=sam $IR/capture.sh --out $IR --no-image >/dev/null 2>&1; [ ! -e $IW/backups ]"
  t "capture writes ./backups in the CURRENT directory" bash -c "cd $IW && HOME=$IH USER=sam $IR/capture.sh --out $IR >/dev/null 2>&1; ls $IW/backups/backup-*-sam-*Z.tar.* | grep -vc sha256 | grep -qx 1"
  IMG="$(ls "$IW"/backups/backup-*.tar.* | grep -v sha256 | head -1)"
  t "name is backup-<host>-<user>-<UTC>.tar.<ext>" bash -c "basename $IMG | grep -Eq '^backup-[A-Za-z0-9._-]+-sam-[0-9]{8}T[0-9]{6}Z\.tar\.(zst|xz|gz)\$'"
  t "sha256 sidecar verifies with sha256sum -c" bash -c "cd $IW/backups && sha256sum -c $(basename $IMG).sha256"
  t "image is private (0600) in a 0700 dir" bash -c "[ \$(stat -c %a $IMG) = 600 ] && [ \$(stat -c %a $IW/backups) = 700 ]"
  t "best available compressor was used" bash -c "want=gz; command -v xz >/dev/null && want=xz; command -v zstd >/dev/null && want=zst; case $IMG in *.tar.\$want) ;; *) echo got $IMG want \$want; exit 1;; esac"
  t "metadata is embedded and read back" bash -c "python3 $ROOT/lib/backup_images.py meta $IMG | python3 -c 'import json,sys; d=json.load(sys.stdin); sys.exit(0 if d[\"user\"]==\"sam\" and d[\"home\"]==\"$IH\" and d[\"secrets\"]==\"excluded\" and d[\"schema\"].startswith(\"backup_computer.image\") else 1)'"
  t "BACKUP-META.json is the first archive member" python3 "$ROOT/tests/image_check.py" first-member "$IMG"
  t "snapshot holds restore.sh + lib (self-restoring)" bash -c "python3 $ROOT/lib/backup_images.py info $IMG | grep -q ' lib ' && python3 $ROOT/lib/backup_images.py info $IMG | grep -q ' config '"
  tn "redacted image never contains the key"    python3 "$ROOT/tests/image_check.py" contains "$IMG" "$KEYVAL"
  tn "secrets/ is NOT in the image by default"  python3 "$ROOT/tests/image_check.py" has-part "$IMG" secrets
  tn "the raw secret value is not in the image"  python3 "$ROOT/tests/image_check.py" contains "$IMG" raw-secret-value
  mk --with-secrets
  SIMG="$(ls -t "$IW"/backups/backup-*.tar.* | grep -v sha256 | head -1)"
  t "--with-secrets puts secrets/ in (mode 0600), says so" bash -c "python3 $ROOT/tests/image_check.py has-part $SIMG secrets && python3 $ROOT/lib/backup_images.py meta $SIMG | grep -q '\"secrets\": \"included\"' && [ \$(stat -c %a $SIMG) = 600 ] && grep -q 'UNREDACTED' $T/cap.out"
  t "the secret bundle really holds the raw value" python3 "$ROOT/tests/image_check.py" contains "$SIMG" raw-secret-value
  tn "even then the redacted key stays redacted" python3 "$ROOT/tests/image_check.py" contains "$SIMG" "$KEYVAL" --member-suffix home/shell/bashrc
  t "secret class is still optional-tier on restore" bash -c "HOME=$NH USER=newbie BACKUP_REMAP=1 $ROOT/restore.sh --image $SIMG --dry-run | grep -q 'skip     secrets/env/envfile (optional)'"

  # ---- compression selection and fallback
  for c in zstd xz gzip; do
    case $c in zstd) ext=zst;; xz) ext=xz;; gzip) ext=gz;; esac
    if command -v "$c" >/dev/null 2>&1; then
      t "--compress $c -> .tar.$ext, detected by magic" bash -c "cd $IW && HOME=$IH USER=sam $IR/capture.sh --out $IR --image-only --compress $c --image-dir $T/cz-$c >/dev/null 2>&1; f=\$(ls $T/cz-$c/*.tar.$ext) && [ \"\$(python3 $ROOT/lib/backup_images.py kind \$f)\" = $c ] && cp \$f $T/cz-$c/renamed.bin && [ \"\$(python3 $ROOT/lib/backup_images.py kind $T/cz-$c/renamed.bin)\" = $c ]"
    else
      echo "  skip  --compress $c (not installed here)"
    fi
  done
  t "zstd missing -> xz"        bash -c "cd $IW && HOME=$IH USER=sam BACKUP_IMAGE_DENY=zstd $IR/capture.sh --out $IR --image-only --image-dir $T/fb1 >/dev/null 2>&1; ls $T/fb1/*.tar.xz"
  t "zstd+xz missing -> gzip"   bash -c "cd $IW && HOME=$IH USER=sam BACKUP_IMAGE_DENY='zstd xz' $IR/capture.sh --out $IR --image-only --image-dir $T/fb2 >/dev/null 2>&1; ls $T/fb2/*.tar.gz"
  tn "nothing available -> clear failure" bash -c "cd $IW && HOME=$IH USER=sam BACKUP_IMAGE_DENY='zstd xz gzip' $IR/capture.sh --out $IR --image-only --image-dir $T/fb3"
  tn "explicit --compress of a missing tool fails (no silent switch)" bash -c "cd $IW && HOME=$IH USER=sam BACKUP_IMAGE_DENY=zstd $IR/capture.sh --out $IR --image-only --compress zstd --image-dir $T/fb4"
  t "failed build leaves no partial file" bash -c "! ls $T/fb3 $T/fb4 2>/dev/null | grep -q ."
  if ! command -v zstd >/dev/null 2>&1 && python3 -c 'import zstandard' 2>/dev/null; then
    # no zstd binary here: a PATH shim over python-zstandard exercises the zstd branch (compress, magic, decode)
    mkdir -p "$T/zshim"; cat > "$T/zshim/zstd" <<'PYEOF'
#!/usr/bin/env python3
import sys, zstandard
a = sys.argv[1:]
if "-dc" in a or "-d" in a:
    sys.stdout.buffer.write(b"".join(zstandard.ZstdDecompressor().stream_reader(open(a[-1], "rb"))) if False else zstandard.ZstdDecompressor().stream_reader(open(a[-1], "rb")).read())
else:
    lvl = next((int(x[1:]) for x in a if x[:1] == "-" and x[1:].isdigit()), 3)
    sys.stdout.buffer.write(zstandard.ZstdCompressor(level=lvl, threads=0).compress(sys.stdin.buffer.read()))
PYEOF
    chmod +x "$T/zshim/zstd"
    t "zstd branch via python-zstandard shim: .tar.zst, magic, verify, extract" bash -c "export PATH=$T/zshim:\$PATH; cd $IW && HOME=$IH USER=sam $IR/capture.sh --out $IR --image-only --image-dir $T/zs >/dev/null 2>&1; f=\$(ls $T/zs/*.tar.zst) && [ \"\$(python3 $ROOT/lib/backup_images.py kind \$f)\" = zstd ] && python3 $ROOT/lib/backup_images.py verify \$f && HOME=$NH USER=newbie BACKUP_REMAP=1 $ROOT/restore.sh --image \$f --dry-run | grep -q 'user   sam -> newbie'"
    tn "zstd image without a zstd program says so" bash -c "f=\$(ls $T/zs/*.tar.zst); PATH=/usr/bin:/bin python3 -I $ROOT/lib/backup_images.py meta \$f 2>&1 | grep -q 'zstd. program is not installed' && exit 1 || exit 0"
  fi

  # ---- checksum, tampering, bad input
  CP="$T/img-bad"; rm -rf "$CP"; mkdir -p "$CP"; cp "$IMG" "$IMG.sha256" "$CP/"; BAD="$CP/$(basename $IMG)"
  t "verify: untouched image passes" python3 "$ROOT/lib/backup_images.py" verify "$BAD"
  python3 - "$BAD" <<'PYEOF'
import sys
p = sys.argv[1]; b = bytearray(open(p, "rb").read()); b[len(b)//2] ^= 0xFF; open(p, "wb").write(b)
PYEOF
  tn "verify: a flipped byte fails"           python3 "$ROOT/lib/backup_images.py" verify "$BAD"
  t  "restore --image refuses a checksum mismatch and writes nothing" bash -c "HOME=$NH USER=newbie BACKUP_REMAP=1 $ROOT/restore.sh --image $BAD --apply >$T/mm.out 2>&1; rc=\$?; [ \$rc -ne 0 ] && grep -q 'mismatch' $T/mm.out && [ -z \"\$(ls -A $NH)\" ]"
  tn "--no-verify cannot override a mismatch" env HOME="$NH" USER=newbie "$ROOT/restore.sh" --image "$BAD" --no-verify --dry-run
  rm -f "$BAD.sha256"
  tn "no sidecar: refused by default"         env HOME="$NH" USER=newbie "$ROOT/restore.sh" --image "$BAD" --dry-run
  cp "$IMG" "$CP/ok.tar.${IMG##*.tar.}"; rm -f "$CP/ok.tar.${IMG##*.tar.}.sha256"
  t  "no sidecar: --no-verify accepts, with a warning" bash -c "HOME=$NH USER=newbie BACKUP_REMAP=1 $ROOT/restore.sh --image $CP/ok.tar.${IMG##*.tar.} --no-verify --dry-run 2>&1 | grep -q 'integrity NOT checked'"
  head -c 300 "$IMG" > "$CP/trunc.tar.${IMG##*.tar.}"; (cd "$CP" && sha256sum trunc.tar.* > trunc.sha && mv trunc.sha trunc.tar.${IMG##*.tar.}.sha256)
  t  "truncated image (valid sha): clean error, no traceback" bash -c "HOME=$NH USER=newbie $ROOT/restore.sh --image $CP/trunc.tar.${IMG##*.tar.} --dry-run >$T/tr.out 2>&1; [ \$? -ne 0 ] && ! grep -q Traceback $T/tr.out"
  printf 'plain text' > "$CP/junk.tar.gz"
  tn "not an archive is refused"              python3 "$ROOT/lib/backup_images.py" meta "$CP/junk.tar.gz"
  t  "extraction refuses ../, absolute paths and symlink escapes" python3 - "$ROOT/lib" "$CP" <<'PYEOF'
import io, sys, tarfile, os
sys.path.insert(0, sys.argv[1]); import backup_images as b
cp = sys.argv[2]
def build(name, members):
    p = os.path.join(cp, name)
    with tarfile.open(p, "w:gz") as tf:
        for kind, n, data in members:
            ti = tarfile.TarInfo(n)
            if kind == "file": ti.size = len(data); tf.addfile(ti, io.BytesIO(data))
            elif kind == "link": ti.type = tarfile.SYMTYPE; ti.linkname = data; tf.addfile(ti)
            elif kind == "hard": ti.type = tarfile.LNKTYPE; ti.linkname = data; tf.addfile(ti)
    return p
cases = {
  "dotdot.tar.gz": [("file", "snap/../../escape.txt", b"x")],
  "abs.tar.gz": [("file", "/tmp/abs-escape.txt", b"x")],
  "link.tar.gz": [("link", "snap/l", cp + "/outside"), ("file", "snap/l/pwned", b"x")],
  "two.tar.gz": [("file", "a/x", b"1"), ("file", "b/y", b"2")],
  "hard.tar.gz": [("file", "snap/a", b"1"), ("hard", "snap/b", "snap/a")],
}
os.makedirs(cp + "/outside", exist_ok=True)
for n, m in cases.items():
    p = build(n, m); d = os.path.join(cp, "dest-" + n)
    try:
        b.safe_extract(p, d)
    except b.ImageError:
        continue
    sys.exit("accepted unsafe archive: " + n)
bad = [x for x in ("../escape.txt", "outside/pwned", "../../../tmp/abs-escape.txt") if os.path.exists(os.path.join(cp, x))]
sys.exit("escaped: %s" % bad if bad else 0)
PYEOF
  t "setuid bits are dropped on extract" python3 - "$ROOT/lib" "$CP" <<'PYEOF'
import io, os, sys, tarfile
sys.path.insert(0, sys.argv[1]); import backup_images as b
p = os.path.join(sys.argv[2], "suid.tar.gz")
with tarfile.open(p, "w:gz") as tf:
    ti = tarfile.TarInfo("snap/f"); ti.size = 1; ti.mode = 0o4755; tf.addfile(ti, io.BytesIO(b"x"))
top = b.safe_extract(p, os.path.join(sys.argv[2], "suid-dest"))
sys.exit(0 if (os.stat(top + "/f").st_mode & 0o7777) == 0o755 else 1)
PYEOF

  # ---- round trip: image made by `sam`, restored by `newbie` into a different fake $HOME
  t "--info shows the image's metadata and contents" bash -c "$ROOT/restore.sh --image $IMG --info | grep -E 'user +sam' >/dev/null && $ROOT/restore.sh --image $IMG --info | grep -q 'sha256 ok'"
  t "--verify (image) passes"         "$ROOT/restore.sh" --image "$IMG" --verify
  tn "--verify needs --image"         "$ROOT/restore.sh" --verify
  tn "--image and --snapshot conflict" "$ROOT/restore.sh" --image "$IMG" --snapshot "$IR"
  t "--list works on an image"        bash -c "HOME=$NH USER=newbie BACKUP_REMAP=1 $ROOT/restore.sh --image $IMG --list --class core | grep -q 'core .*home/shell/bashrc'"
  t "--dry-run on an image: plan + remap, writes nothing" bash -c "HOME=$NH USER=newbie BACKUP_REMAP=1 $ROOT/restore.sh --image $IMG --dry-run --class core >$T/rt.out 2>&1; grep -q 'path   $IH -> $NH' $T/rt.out && grep -q 'user   sam -> newbie' $T/rt.out && [ -z \"\$(ls -A $NH)\" ]"
  t "--apply restores remapped files for the new user" bash -c "HOME=$NH USER=newbie BACKUP_REMAP=1 $ROOT/restore.sh --image $IMG --apply --class core >/dev/null 2>&1; grep -q 'PATH=$NH/bin' $NH/.bashrc && grep -qx 'theme=$NH/themes/x' $NH/.config/app.conf"
  t "redacted value arrives still redacted" bash -c "! grep -q '$KEYVAL' $NH/.bashrc"
  t "round trip: the old home was never written to" bash -c "! find $IH -name '*.restore-*' | grep -q . && grep -q 'theme=$IH/themes/x' $IH/.config/app.conf"
  echo "keep me" > "$NH/.config/app.conf"
  t "second restore: existing file untouched, sidecar written" bash -c "HOME=$NH USER=newbie BACKUP_REMAP=1 $ROOT/restore.sh --image $IMG --apply --class core >/dev/null 2>&1; [ \"\$(cat $NH/.config/app.conf)\" = 'keep me' ] && grep -q '$NH/themes' $NH/.config/app.conf.restore-new"
  t "scratch is cleaned up" bash -c "! ls $T/tmp | grep -q restore-scratch"
  t "--keep-scratch keeps it (and says where)" bash -c "HOME=$NH USER=newbie $ROOT/restore.sh --image $IMG --dry-run --keep-scratch --class core 2>&1 | grep -o 'scratch kept: [^ ]*' | cut -d' ' -f3 | tee $T/keep.path | xargs test -d && rm -rf \$(cat $T/keep.path)"
  t "--list-backups finds images" bash -c "cd $IW && $ROOT/restore.sh --list-backups | grep -q 'image .* sam .*backup-'"
  t "images work with xz and gzip too (restored identically)" bash -c "for d in fb1 fb2; do f=\$(ls $T/\$d/*.tar.*|grep -v sha256); h=$T/img-new/\$d; mkdir -p \$h; HOME=\$h USER=newbie BACKUP_REMAP=1 $ROOT/restore.sh --image \$f --apply --class core >/dev/null 2>&1; grep -q \"PATH=\$h/bin\" \$h/.bashrc || exit 1; done"
  rm -rf "$IR" "$IW" "$T/img-old" "$T/img-new" "$CP"
fi

# ------------------------------------------------------------- shell-setup (bashrc + endpoint switcher)
if group shell-setup; then
  t "shell-setup/tests/run_tests.sh" bash "$REPO/shell-setup/tests/run_tests.sh"
  t "shell-setup/fish-greeting/test.sh" bash "$REPO/shell-setup/fish-greeting/test.sh"
fi

# ------------------------------------------------ shell setup round trip (real manifest)
if group unreadable; then
  # root reads everything, so this can only be exercised as a normal user (CI runs as one; locally use a non-root account)
  if [[ "$(id -u)" -eq 0 ]]; then
    printf '  skip  unreadable: running as root, nothing is unreadable (CI covers it)\n'
  else
    U="$T/unr"; rm -rf "$U"; mkdir -p "$U/src/d" "$U/home" "$U/out"; fresh_repo; mv "$T/repo" "$U/repo"
    echo ok > "$U/src/plain.conf"; echo secret > "$U/src/rootonly.conf"; chmod 000 "$U/src/rootonly.conf"
    echo a > "$U/src/d/a.conf"; echo b > "$U/src/d/b.conf"; chmod 000 "$U/src/d/b.conf"
    printf 'core | %s | system/plain.conf | plain\ncore | %s | system/rootonly.conf | plain\ncore | %s | system/d/ | plain\n' \
      "$U/src/plain.conf" "$U/src/rootonly.conf" "$U/src/d" > "$U/repo/config/items.conf"
    (cd "$U" && HOME="$U/home" "$U/repo/capture.sh" --out "$U/repo" > "$U/log" 2>&1); echo "$?" > "$U/rc"
    t "an unreadable (root-only) file does not abort the capture" bash -c "[ \"\$(cat $U/rc)\" = 0 ]"
    t "readable files and the readable part of a dir are captured" bash -c "test -f $U/repo/home/system/plain.conf && test -f $U/repo/home/system/d/a.conf"
    t "root-only entries are left out, not copied empty" bash -c "test ! -e $U/repo/home/system/rootonly.conf && test ! -e $U/repo/home/system/d/b.conf"
    t "the report points at capture-system.sh for them" bash -c "grep -q 'capture-system.sh' $U/log && grep -q 'rootonly.conf' $U/log"
    chmod -R u+rwX "$U/src"
  fi
fi

if group shell-roundtrip; then
  RH="$T/rt-old/home/sam"; RW="$T/rt-cwd"; RN="$T/rt-new/home/newbie"; RR="$T/rt-repo"
  rm -rf "$T/rt-old" "$RW" "$T/rt-new" "$RR"; mkdir -p "$RH/.config/shell/profiles.d" "$RH/.config/secrets" "$RW" "$RN"
  RKEY="sk-ant-SENTINEL-0123456789abcdef0123456789"
  # the real shell setup, then a user line below the managed part
  mkdir -p "$T/rt-stub"; printf '#!/bin/sh\necho "BASE=$ANTHROPIC_BASE_URL MODEL=$ANTHROPIC_MODEL TOKEN=$ANTHROPIC_AUTH_TOKEN ARGS=$*"\n' > "$T/rt-stub/claude"; chmod +x "$T/rt-stub/claude"
  HOME="$RH" bash "$ROOT/shell-setup/install.sh" >/dev/null 2>&1
  printf 'export PATH=%s/.local/bin:$PATH\n' "$RH" >> "$RH/.bashrc"
  printf 'alias proj="cd %s/proj"   # keep\n' "$RH" > "$RH/.bashrc.local"
  printf 'lab | http://10.0.0.5:8080 | LAB_KEY | m\n' > "$RH/.config/shell/claude-profiles.conf"
  printf 'echo dropin\n' > "$RH/.config/shell/profiles.d/10-x.sh"
  printf 'export OMNIROUTE_KEY=%s\n' "$RKEY" > "$RH/.config/secrets/anthropic.env"; chmod 600 "$RH/.config/secrets/anthropic.env"
  fresh_repo; mv "$T/repo" "$RR"
  rcap() { (cd "$RW" && env HOME="$RH" USER=sam "$RR/capture.sh" --out "$RR" "$@"); }

  t "redactor: 'KEY= \\' continuation is not a value, next line not eaten" bash -c "printf 'env ANTHROPIC_API_KEY= \\\\\n  M=x claude\nexport MY_API_KEY=\nexport NEXT=1\n' | python3 $ROOT/lib/redact.py /dev/stdin | grep -v '^# \\[claude_backup' | diff - <(printf 'env ANTHROPIC_API_KEY= \\\\\n  M=x claude\nexport MY_API_KEY=\nexport NEXT=1\n')"
  t "redactor: a real value is still masked" bash -c "printf 'export MY_API_KEY=realvalue123\n' | python3 $ROOT/lib/redact.py /dev/stdin | grep -q 'MY_API_KEY=__REDACTED__'"
  t "redactor: a name made of words (icon_theme=) is kept" bash -c "printf 'icon_theme=Papirus-Adapta-Nokto-Maia\n' | python3 $ROOT/lib/redact.py /dev/stdin | grep -qx 'icon_theme=Papirus-Adapta-Nokto-Maia'"
  t "redactor: random values under an innocent name are still masked" bash -c "for v in aB3dE6gH9jK2mN5pQ8sT1vW4 QwErTyUiOpAsDfGhJkLzXcVb Kx-vBq-RtYp-LmNw-ZsDf-Gh; do printf 'SOME_ID=%s\n' \$v | python3 $ROOT/lib/redact.py /dev/stdin | grep -qx 'SOME_ID=__REDACTED__' || exit 1; done"
  t "manifest drops trailing '# comment' on file entries" bash -c "source $ROOT/lib/common.sh; read_manifest $ROOT/config/items.conf | grep -F '.bashrc.local' | grep -qx 'core|.bashrc.local|shell/bashrc.local|redact'"
  t "manifest lists .config/shell and secrets env" bash -c "$ROOT/capture.sh --list | grep -q '.config/shell|shell/config-shell/|redact' && $ROOT/capture.sh --list | grep -q 'secret|.config/secrets|secrets-env/|plain'"
  t "capture (no secrets) takes switcher, drop-ins, .bashrc.local" bash -c "cd $RW && HOME=$RH USER=sam $RR/capture.sh --out $RR >/dev/null 2>&1 && test -f $RR/home/shell/config-shell/claude-endpoints.sh && test -f $RR/home/shell/config-shell/profiles.d/10-x.sh && test -f $RR/home/shell/bashrc.local"
  t "redaction leaves the switcher byte-identical" cmp "$RH/.config/shell/claude-endpoints.sh" "$RR/home/shell/config-shell/claude-endpoints.sh"
  tn "no key anywhere in the repo copy without --with-secrets" grep -rF "$RKEY" "$RR/home" "$RR/system"
  IMG0="$(ls "$RW"/backups/backup-*.tar.* | grep -v sha256 | head -1)"
  tn "no key in the default image" python3 "$ROOT/tests/image_check.py" contains "$IMG0" "$RKEY"
  rcap --with-secrets >/dev/null 2>&1
  RIMG="$(ls -t "$RW"/backups/backup-*.tar.* | grep -v sha256 | head -1)"
  t "--with-secrets image carries the env file" python3 "$ROOT/tests/image_check.py" contains "$RIMG" "$RKEY"
  t "restore as new user: files land under the new home, remapped" bash -c "HOME=$RN USER=newbie BACKUP_REMAP=1 $ROOT/restore.sh --image $RIMG --apply --class core >/dev/null 2>&1 && test -f $RN/.config/shell/claude-endpoints.sh && test -f $RN/.config/shell/profiles.d/10-x.sh && grep -q 'cd $RN/proj' $RN/.bashrc.local && grep -q 'PATH=$RN/.local/bin' $RN/.bashrc && ! grep -rq /home/sam $RN/.bashrc $RN/.bashrc.local $RN/.config/shell"
  t "restored switcher is byte-identical (no home refs to remap)" cmp "$RH/.config/shell/claude-endpoints.sh" "$RN/.config/shell/claude-endpoints.sh"
  t "secrets env is optional-tier: not restored by default" bash -c "test ! -e $RN/.config/secrets"
  t "secrets env restored with --include-optional, mode 600" bash -c "HOME=$RN USER=newbie BACKUP_REMAP=1 $ROOT/restore.sh --image $RIMG --apply --class secret --include-optional >/dev/null 2>&1; f=\$(ls $RN/.config/secrets/*.env 2>/dev/null | head -1); test -n \"\$f\" && grep -qF $RKEY \"\$f\" && [ \$(stat -c %a \"\$f\") = 600 ] && [ \$(stat -c %a $RN/.config/secrets) = 700 ]"
  t "restored shell: the endpoint switcher works for the new user" bash -c "bash -n $RN/.bashrc && o=\$(HOME=$RN USER=newbie PATH=$T/rt-stub:\$PATH bash -ic 'type -t claude-endpoint; claude-endpoint status | head -1' 2>/dev/null); echo \"\$o\"; echo \"\$o\" | grep -qx function && echo \"\$o\" | grep -q 'profile : hybrid'"
  t "second apply is non-destructive (sidecar, original untouched)" bash -c "echo mine > $RN/.bashrc.local; HOME=$RN USER=newbie BACKUP_REMAP=1 $ROOT/restore.sh --image $RIMG --apply --class core >/dev/null 2>&1; [ \"\$(cat $RN/.bashrc.local)\" = mine ] && test -f $RN/.bashrc.local.restore-new"
  rm -rf "$T/rt-old" "$RW" "$T/rt-new" "$RR"
fi

# ---------------------------------------- lab-backup (per-host scheduled backups into restic; needs restic)
if group lab-backup; then
  t "desktop sync client: parts, host fixes, links, ask/auto, undo, the picker in a pty" timeout 300 python3 -m unittest -q tests.test_desktop_client
  if command -v restic >/dev/null; then
    t "lab-backup: claude / full / desktop publish + verified sync, against real restic" bash "$REPO/tests/test_lab_backup.sh"
  else
    printf '  SKIP  lab-backup (restic not installed: apt install restic)\n'
  fi
fi

# ---------------------------------------- claude/ (Claude Code env snapshot, formerly svc/claude-backup)
if group claude; then
  t "claude/: lint, secrets, backup -> restore round trip (memory, --claude-only)" bash "$REPO/claude/tests/run_tests.sh"
fi

printf '\n%s passed, %s failed\n' "$PASS" "$FAIL"
(( FAIL == 0 )) || { printf 'failed: %s\n' "${FAILED[@]}"; exit 1; }

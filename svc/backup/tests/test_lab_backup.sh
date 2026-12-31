#!/usr/bin/env bash
# lab-backup (the per-host scheduled backups the XDR agent installs): every mode against REAL restic, with local
# repositories in a throwaway dir (no server, never the real $HOME). Skips (exit 77) when restic is not installed.
set -uo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
LB="$ROOT/lab-backup"
command -v restic >/dev/null || { echo "skip: restic not installed (apt install restic)"; exit 77; }
W="$(mktemp -d)"; trap 'rm -rf "$W"' EXIT
pass=0; fail=0
t()  { local n=$1; shift; if "$@" >"$W/out" 2>&1; then echo "ok   $n"; pass=$((pass+1)); else echo "FAIL $n"; tail -15 "$W/out"; fail=$((fail+1)); fi; }
tn() { local n=$1; shift; if "$@" >"$W/out" 2>&1; then echo "FAIL $n (expected failure)"; tail -15 "$W/out"; fail=$((fail+1)); else echo "ok   $n"; pass=$((pass+1)); fi; }
st() { python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(d.get(sys.argv[2]))' "$1/.local/state/lab-backup/$2.json" "$3"; }

export RESTIC_REPOSITORY="$W/repo-host" RESTIC_PASSWORD="host-pw" RESTIC_CACHE_DIR="$W/cache"
export LAB_BACKUP_DESKTOP_REPOSITORY="$W/repo-desktop" LAB_BACKUP_DESKTOP_PASSWORD="desk-pw"
export LAB_BACKUP_FSTAB_FILE="$W/fstab"          # the fileserver-mount source (a fixture, never the CI host's /etc/fstab)
host="$(hostname -s 2>/dev/null || uname -n)"; host="${host%%.*}"; host="${host,,}"

H="$W/src"; mkdir -p "$H/.claude/projects/-p/memory" "$H/.claude/skills/s" "$H/.config/i3" "$H/.config/polybar" "$H/.cache/big" "$H/docs" "$H/models" "$H/.codex"
echo '{"model": "opus"}' > "$H/.claude/settings.json"; echo "- note" > "$H/.claude/projects/-p/memory/MEMORY.md"
echo '{"t": 1}' > "$H/.claude/projects/-p/transcript.jsonl"; echo skill > "$H/.claude/skills/s/SKILL.md"; echo 'x = 1' > "$H/.codex/config.toml"
printf 'exec feh --bg-fill %s/Pictures/w.png\n' "$H" > "$H/.config/i3/config"
fake_key="sk-$(printf '0123456789abcdef%.0s' 1 2)"        # built at run time: no key-shaped literal in the repo
printf 'api_key = "%s"\n' "$fake_key" > "$H/.config/polybar/config.ini"
printf '#!/bin/sh\necho launch polybar\n' > "$H/.config/polybar/launch.sh"; chmod 0755 "$H/.config/polybar/launch.sh"   # an executable the look runs
echo cache > "$H/.cache/big/x"; echo doc > "$H/docs/a.txt"; echo weights > "$H/models/m.gguf"
# a .bashrc: a known-shape key, a high-entropy value under an innocent name, and benign lines that must survive
bashrc_hi="svc_$(printf '0123456789abcdef%.0s' 1 2)"          # innocent name, random-looking value
{ printf "alias ll='ls -la'\n"; printf 'export EDITOR=vim\n';
  printf 'export MY_SERVICE_ID=%s\n' "$bashrc_hi";
  printf 'export ANTHROPIC_API_KEY=sk-ant-%s\n' "$(printf '0123456789abcdef%.0s' 1 2)";
  printf 'export OTHER_API_KEY=""\nexport LAB_BACKUP_DESKTOP_ROLE="publish"\nif true; then\n  export SOME_AUTH_TOKEN="%s"\nfi\nexport AFTER=1\n' "$bashrc_hi"; } > "$H/.bashrc"
# ~/.local/bin: what the i3/polybar configs run (by path, by bare name, through another script) and what must stay here
mkdir -p "$H/.local/bin" "$H/.config/qt5ct"
printf '#!/bin/sh\n# calls a helper\nexec pop-helper "$1"\n' > "$H/.local/bin/volume-pop"
printf '#!/bin/sh\nAPI_KEY=%s\necho pop\n' "$fake_key" > "$H/.local/bin/pop-helper"
printf '#!/bin/sh\necho bright\n' > "$H/.local/bin/brightness-step"
printf '#!/bin/sh\necho unrelated\n' > "$H/.local/bin/unrelated"; printf '#!/bin/sh\necho old\n' > "$H/.local/bin/commented-out"
printf '#!/bin/sh\necho other\n' > "$H/.local/bin/decoy"   # the config runs /usr/bin/decoy by its full path, not this one
printf '\177ELF\0\0' > "$H/.local/bin/a-binary"; ln -s /bin/sh "$H/.local/bin/a-link"; chmod 0755 "$H/.local/bin/"[!a]*
{ printf 'bindsym F1 exec %s/.local/bin/volume-pop up\nbindsym F2 exec --no-startup-id brightness-step up 5%%\n' "$H"
  printf 'exec a-binary\nexec a-link\n# exec commented-out\nexec /usr/bin/decoy\n'; } >> "$H/.config/i3/config"
printf 'icon_theme=Papirus-Adapta-Nokto-Maia\n' > "$H/.config/qt5ct/qt5ct.conf"
# a fake fstab whose CIFS line carries an inline password (it must never leave this host)
fstab_pw="pw_$(printf '0123456789abcdef%.0s' 1 2)"
{ printf 'UUID=deadbeef / ext4 defaults 0 1\n';
  printf '//192.168.1.60/share /mnt/fileserver cifs username=bob,password=%s,uid=1000,gid=1000,iocharset=utf8 0 0\n' "$fstab_pw"; } > "$W/fstab"

# --- usage ---------------------------------------------------------------------------------------------------------
tn "an unknown mode is refused" env HOME="$H" "$LB" nope
tn "claude without a repository is refused" env -u RESTIC_REPOSITORY HOME="$H" "$LB" claude
tn "desktop without a role is refused" env HOME="$H" "$LB" desktop
t  "--dry-run writes no snapshot" bash -c "HOME='$H' '$LB' full --dry-run && ! restic cat config >/dev/null 2>&1"

# --- claude --------------------------------------------------------------------------------------------------------
mkdir -p "$W/spool"
t "claude: snapshot into a fresh repository (initialised on first use)" env HOME="$H" LAB_SPOOL="$W/spool" "$LB" claude
t "claude: state says ok, with a snapshot id" bash -c "[ \"\$(st() { python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))[\"ok\"])' \"\$1\"; }; st '$H/.local/state/lab-backup/claude.json')\" = True ]"
t "claude: memory and skills are in, transcripts are not, nor the codex extras" bash -c "
  restic ls latest --tag lab-claude > '$W/ls' && grep -q 'memory/MEMORY.md' '$W/ls' && grep -q 'skills/s/SKILL.md' '$W/ls' &&
  ! grep -q transcript '$W/ls' && ! grep -q codex '$W/ls'"
t "claude: tagged and attributed to this host" bash -c "restic snapshots --json --tag lab-claude | python3 -c 'import json,sys; s=json.load(sys.stdin); assert s and s[0][\"hostname\"]==\"$host\"'"
t "claude: one backup.completed event, counts only (the snapshot tool's own is not doubled)" python3 - "$W/spool" <<'EOF'
import glob, json, sys
ev = [json.loads(l) for f in glob.glob(sys.argv[1] + "/events-*.jsonl") for l in open(f) if l.strip()]
assert [e["type"] for e in ev] == ["backup.completed"], ev
assert ev[0]["data"]["action"] == "lab-backup-claude" and "/" not in json.dumps(ev[0]["data"]), ev[0]
EOF
t "claude: the staging copy is removed afterwards" test ! -e "$H/.local/state/lab-backup/stage/claude"

# --- full ----------------------------------------------------------------------------------------------------------
t "full: whole home" env HOME="$H" "$LB" full
t "full: documents in, caches and model weights out" bash -c "
  restic ls latest --tag lab-full > '$W/lsf' && grep -q '/docs/a.txt' '$W/lsf' && ! grep -q '/.cache/' '$W/lsf' && ! grep -q 'm.gguf' '$W/lsf'"
mkdir -p "$H/.config/lab-backup"; echo "$H/docs" > "$H/.config/lab-backup/exclude"
t "full: the user's own exclude file is honoured" bash -c "HOME='$H' '$LB' full && ! restic ls latest --tag lab-full | grep -q '/docs/a.txt'"
rm -f "$H/.config/lab-backup/exclude"

# --- desktop: publish ----------------------------------------------------------------------------------------------
t "desktop publish" env HOME="$H" LAB_BACKUP_DESKTOP_ROLE=publish "$LB" desktop
sha="$(st "$H" desktop sha256)"
t "desktop publish: the state carries the set's sha256" bash -c "[[ '$sha' =~ ^[0-9a-f]{64}$ ]]"
t "desktop publish: stored as /desktop.tar, tagged with the hash, credentials redacted" bash -c "
  RESTIC_REPOSITORY='$W/repo-desktop' RESTIC_PASSWORD=desk-pw restic dump --tag sha-${sha:0:16} latest /desktop.tar > '$W/d.tar' &&
  [ \"\$(sha256sum '$W/d.tar' | cut -d' ' -f1)\" = '$sha' ] && tar -xOf '$W/d.tar' ./.config/polybar/config.ini | grep -q __REDACTED_ &&
  ! tar -xOf '$W/d.tar' ./.config/polybar/config.ini | grep -q 'sk-0123' && ! tar -xOf '$W/d.tar' ./.config/polybar/config.ini | grep -q claude_backup"
t "desktop publish: i3 config is mirrored to both ~/.config/i3 and ~/.i3 (so it lands wherever the target's i3 reads)" bash -c "
  tar -tf '$W/d.tar' | grep -qx './.config/i3/config' && tar -tf '$W/d.tar' | grep -qx './.i3/config'"
t "desktop publish: .bashrc is carried, its secrets redacted, its benign lines kept" bash -c "
  tar -xOf '$W/d.tar' ./.bashrc > '$W/br' &&
  grep -q \"alias ll='ls -la'\" '$W/br' && grep -q 'export EDITOR=vim' '$W/br' &&
  grep -q 'MY_SERVICE_ID=__REDACTED__' '$W/br' && grep -q 'ANTHROPIC_API_KEY=__REDACTED' '$W/br' &&
  ! grep -q '$bashrc_hi' '$W/br' && ! grep -q 'sk-ant-0123' '$W/br' && ! grep -q claude_backup '$W/br'"
t "desktop publish: the fileserver fstab line is carried with credentials stripped" bash -c "
  tar -xOf '$W/d.tar' ./.config/lab/fileserver.fstab > '$W/fs' &&
  grep -q '/mnt/fileserver' '$W/fs' && grep -q 'credentials=/etc/lab/fileserver.smbcreds' '$W/fs' &&
  ! grep -q '$fstab_pw' '$W/fs' && ! grep -q 'password=' '$W/fs' && ! grep -q 'username=' '$W/fs'"
t "desktop publish: a natural-scroll autostart is carried, executable, and wired into both i3 configs exactly once" bash -c "
  tar -tf '$W/d.tar' | grep -qx './.config/lab/natural-scroll.sh' &&
  tar -xf '$W/d.tar' -C '$W' ./.config/lab/natural-scroll.sh && [ -x '$W/.config/lab/natural-scroll.sh' ] &&
  [ \"\$(tar -xOf '$W/d.tar' ./.config/i3/config | grep -c 'exec_always --no-startup-id .*natural-scroll.sh')\" = 1 ] &&
  [ \"\$(tar -xOf '$W/d.tar' ./.i3/config | grep -c 'exec_always --no-startup-id .*natural-scroll.sh')\" = 1 ]"

# run the published script against a fake xinput: device 1 is a mouse, device 2 a touchpad
mkdir -p "$W/fakex"; cat > "$W/fakex/xinput" <<'EOX'
#!/bin/sh
case "$1 $2" in
  "list --id-only") printf '1\n2\n' ;;
  "list-props 2") printf '\tlibinput Tapping Enabled (1):\t0\n' ;;
  set-prop*) echo "$2=$4" >> "$FAKE_XLOG" ;;
esac
EOX
chmod 0755 "$W/fakex/xinput"
t "desktop publish: natural scrolling goes on for touchpads and off for mice" bash -c "
  FAKE_XLOG='$W/x.log' PATH='$W/fakex':\$PATH sh '$W/.config/lab/natural-scroll.sh' &&
  [ \"\$(sort '$W/x.log' | tr '\n' ' ')\" = '1=0 2=1 ' ]"

t "desktop publish: the scripts the configs run are carried (by path, by name, and what they call), nothing else" bash -c "
  [ \"\$(tar -tf '$W/d.tar' | grep '^./.local/bin/.' | sort | tr '\n' ' ')\" = './.local/bin/brightness-step ./.local/bin/pop-helper ./.local/bin/volume-pop ' ]"
t "desktop publish: those scripts are redacted too" bash -c "
  tar -xOf '$W/d.tar' ./.local/bin/pop-helper > '$W/ph' && grep -q __REDACTED '$W/ph' && ! grep -q 'sk-0123' '$W/ph'"
t "desktop publish: a theme name is not mistaken for a key" bash -c "
  tar -xOf '$W/d.tar' ./.config/qt5ct/qt5ct.conf | grep -qx 'icon_theme=Papirus-Adapta-Nokto-Maia'"
t "desktop publish: .bashrc sets no redacted or empty credential and no LAB_BACKUP_* on a client, and still parses" bash -c "
  bash -n '$W/br' && env -i ANTHROPIC_API_KEY=mine OTHER_API_KEY=mine SOME_AUTH_TOKEN=mine bash --norc -c '. \"$W/br\";
    [ \"\$ANTHROPIC_API_KEY\$OTHER_API_KEY\$SOME_AUTH_TOKEN\" = mineminemine ] && [ -z \"\${LAB_BACKUP_DESKTOP_ROLE:-}\" ] && [ \"\$AFTER\$EDITOR\" = 1vim ]'"
t "desktop publish: the source's own .bashrc is untouched" grep -qx 'export LAB_BACKUP_DESKTOP_ROLE="publish"' "$H/.bashrc"

# --- desktop: sync -------------------------------------------------------------------------------------------------
C="$W/client"; mkdir -p "$C/.config/i3"; echo "client's own" > "$C/.config/i3/config"
exp() { printf '{"source": "%s", "sha256": "%s"}\n' "$1" "$2" > "$W/expected.json"; }
sync() { env HOME="$C" LAB_BACKUP_DESKTOP_ROLE=sync LAB_BACKUP_DESKTOP_SOURCE="${1:-$host}" LAB_BACKUP_DESKTOP_EXPECTED="$W/expected.json" "$LB" desktop; }
exp "$host" "$sha"
LD() { env HOME="$C" LAB_DESKTOP_PATH="/usr/bin:/bin" "$ROOT/lab-desktop" "$@" < /dev/null; }
t "desktop sync: the first set waits for the user's pick (nothing applied yet)" sync
t "desktop sync: waiting is recorded, the client's own file untouched" bash -c "
  grep -q 'lab-desktop' '$C/.local/state/lab-backup/desktop.json' && grep -qx \"client's own\" '$C/.config/i3/config' && [ ! -e '$C/.bashrc' ]"
t "desktop sync: the verified set is kept as pending, with its hash" bash -c "
  [ \"\$(sha256sum '$C/.local/state/lab-backup/desktop-pending/desktop.tar' | cut -d' ' -f1)\" = '$sha' ] &&
  grep -q '$sha' '$C/.local/state/lab-backup/desktop-pending/pending.json'"
t "desktop sync: a lab-desktop launcher lands on the user's PATH" bash -c "test -x '$C/.local/bin/lab-desktop' && grep -q '$ROOT/lab-desktop' '$C/.local/bin/lab-desktop'"
t "lab-desktop --list shows the parts the set carries, nothing picked yet" bash -c "
  LD() { env HOME='$C' LAB_DESKTOP_PATH=/usr/bin:/bin '$ROOT/lab-desktop' \"\$@\" < /dev/null; }
  LD --list > '$W/ld.txt' && grep -q '^\[x\] i3 ' '$W/ld.txt' && grep -q 'shell' '$W/ld.txt' && grep -q 'no pick saved yet' '$W/ld.txt'"
tn "lab-desktop refuses a part the set does not have" LD --apply i3,nonsense
printf 'tampered' >> "$C/.local/state/lab-backup/desktop-pending/desktop.tar"
tn "lab-desktop refuses a pending set that no longer matches its hash" LD --list
t "desktop sync: the next run fetches it again" sync
t "lab-desktop --apply all applies the set and saves the pick" LD --apply all
t "desktop sync: the source's home path is remapped to this user's" grep -q "feh --bg-fill $C/Pictures/w.png" "$C/.config/i3/config"
t "desktop sync: an executable script keeps its +x bit (polybar launcher runs)" test -x "$C/.config/polybar/launch.sh"
t "desktop sync: the scripts land executable, so the synced i3 shortcuts work" bash -c "
  [ \"\$('$C/.local/bin/brightness-step')\" = bright ] && [ -x '$C/.local/bin/volume-pop' ]"
t "desktop sync: a plain config is not made executable" bash -c "[ ! -x '$C/.config/polybar/config.ini' ]"
t "desktop sync: the i3 config also lands at ~/.i3 (the other distro's layout)" test -f "$C/.i3/config"
t "desktop sync: .bashrc lands, still redacted, aliases intact" bash -c "
  grep -q \"alias ll='ls -la'\" '$C/.bashrc' && grep -q '__REDACTED' '$C/.bashrc' && ! grep -q '$bashrc_hi' '$C/.bashrc'"
t "desktop sync: the fileserver fstab lands for the client to install by hand (the agent never mounts)" bash -c "
  grep -q '/mnt/fileserver' '$C/.config/lab/fileserver.fstab' && grep -q 'credentials=/etc/lab/fileserver.smbcreds' '$C/.config/lab/fileserver.fstab'"
t "desktop sync: the natural-scroll autostart lands executable and i3 is wired to run it" bash -c "
  test -x '$C/.config/lab/natural-scroll.sh' && grep -q 'exec_always --no-startup-id .*natural-scroll.sh' '$C/.config/i3/config'"
t "desktop sync: the file it replaced is kept" bash -c "grep -rq \"client's own\" '$C/.local/state/lab-backup/desktop-previous/'"
t "desktop sync: a second run changes nothing" bash -c "sync() { env HOME='$C' LAB_BACKUP_DESKTOP_ROLE=sync LAB_BACKUP_DESKTOP_SOURCE='$host' LAB_BACKUP_DESKTOP_EXPECTED='$W/expected.json' '$LB' desktop; }; sync && [ \"\$(python3 -c 'import json;print(json.load(open(\"$C/.local/state/lab-backup/desktop.json\"))[\"files\"])')\" = 0 ]"
chmod 0644 "$C/.config/polybar/launch.sh"      # as a lab-backup from before the exec-bit fix delivered it
t "desktop sync: an unchanged script that lost its +x gets it back" bash -c "env HOME='$C' LAB_BACKUP_DESKTOP_ROLE=sync LAB_BACKUP_DESKTOP_SOURCE='$host' LAB_BACKUP_DESKTOP_EXPECTED='$W/expected.json' '$LB' desktop && test -x '$C/.config/polybar/launch.sh'"
exp "$host" "${sha:0:16}$(printf '0%.0s' $(seq 48))"
tn "desktop sync refuses a set whose full hash differs (same tag prefix)" sync
t  "desktop sync: the refusal is recorded (ok false, sha mismatch)" bash -c "grep -q '\"ok\": false' '$C/.local/state/lab-backup/desktop.json' && grep -q 'mismatch' '$C/.local/state/lab-backup/desktop.json'"
exp "$host" "$sha"; tn "desktop sync refuses when the source is not the expected host" sync otherhost
rm -f "$W/expected.json"; tn "desktop sync refuses without an expected hash" sync
# poisoned sets: the right hash in the controller's hand, but an entry that escapes $HOME, or a link
python3 - "$W" <<'PYEOF'
import io, sys, tarfile
w = sys.argv[1]
for name, members in (("dotdot", [("../escape", "file")]), ("link", [("./link", "/etc/passwd")])):
    with tarfile.open(f"{w}/evil-{name}.tar", "w") as t:
        for n, kind in members:
            ti = tarfile.TarInfo(n)
            if kind == "file":
                data = b"pwn\n"; ti.size = len(data); t.addfile(ti, io.BytesIO(data))
            else:
                ti.type = tarfile.SYMTYPE; ti.linkname = kind; t.addfile(ti)
PYEOF
for kind in dotdot link; do
  esha="$(sha256sum "$W/evil-$kind.tar" | cut -d' ' -f1)"
  RESTIC_REPOSITORY="$W/repo-desktop" RESTIC_PASSWORD=desk-pw restic backup --quiet --host "evil-$kind" --tag lab-desktop --tag "sha-${esha:0:16}" --stdin --stdin-filename desktop.tar < "$W/evil-$kind.tar"
  exp "evil-$kind" "$esha"
  tn "desktop sync refuses a ${kind} entry, even with the right hash" sync "evil-$kind"
  t  "desktop sync refused before anything was written ($kind)" grep -q 'unsafe entry' "$C/.local/state/lab-backup/desktop.json"
done
t  "nothing escaped" bash -c "[ ! -e '$W/escape' ] && [ ! -e '$C/../escape' ] && [ ! -L '$C/link' ]"

# --- sync: home folders across hosts, never destructive -------------------------------------------------------------
OPT="$W/sync-options.json"
printf '{"paths": ["Documents", "Projects", ".ssh"], "exclude": ["*.tmp", "node_modules"], "max_mb": 64}\n' > "$OPT"
A="$W/sa"; B="$W/sb"; mkdir -p "$A/Documents" "$B/Documents" "$A/.ssh" "$B/Projects/app/node_modules"
echo "from a" > "$A/Documents/a.txt"; echo "from b" > "$B/Documents/b.txt"; echo junk > "$B/Documents/x.tmp"
echo "private" > "$A/.ssh/id_test"; echo dep > "$B/Projects/app/node_modules/d.js"; echo code > "$B/Projects/app/main.py"
sexp() { python3 - "$W/sync-expected.json" "$@" <<'EOF'
import json, sys
peers = {}
for pair in sys.argv[2:]:
    h, home = pair.split("=", 1)
    try:
        peers[h] = json.load(open(home + "/.local/state/lab-backup/sync.json"))["sha256"]
    except (OSError, KeyError, ValueError):
        pass
json.dump({"peers": peers}, open(sys.argv[1], "w"))
EOF
}
srun() { local name=$1 home=$2; env HOME="$home" LAB_BACKUP_HOST_NAME="$name" LAB_BACKUP_OPTIONS="$OPT" LAB_BACKUP_SYNC_EXPECTED="$W/sync-expected.json" "$LB" sync; }
sexp; t "sync: the first host publishes with no peers yet" srun sa "$A"
t "sync: its state carries the set's sha256" bash -c "[[ \"$(st "$A" sync sha256 2>/dev/null)\" =~ ^[0-9a-f]{64}$ ]] || python3 -c 'import json;assert len(json.load(open(\"$A/.local/state/lab-backup/sync.json\"))[\"sha256\"])==64'"
t "sync: a credential folder is never in the set (.ssh is refused in the options)" bash -c "
  RESTIC_REPOSITORY='$W/repo-desktop' RESTIC_PASSWORD=desk-pw restic dump --host sa --tag lab-sync latest /sync.tar | tar -tf - > '$W/sa.lst' &&
  grep -qx 'Documents/a.txt' '$W/sa.lst' && ! grep -q ssh '$W/sa.lst'"
sexp sa="$A"; t "sync: the second host merges the first's set, then publishes its own" srun sb "$B"
t "sync: b took a.txt" grep -qx "from a" "$B/Documents/a.txt"
t "sync: excluded files and folders stay out of the published set" bash -c "
  RESTIC_REPOSITORY='$W/repo-desktop' RESTIC_PASSWORD=desk-pw restic dump --host sb --tag lab-sync latest /sync.tar | tar -tf - > '$W/sb.lst' &&
  grep -qx 'Projects/app/main.py' '$W/sb.lst' && ! grep -q node_modules '$W/sb.lst' && ! grep -q 'x.tmp' '$W/sb.lst'"
sexp sb="$B"; t "sync: the first host takes the second's files" srun sa "$A"
t "sync: both now have both" bash -c "grep -qx 'from b' '$A/Documents/b.txt' && grep -qx 'code' '$A/Projects/app/main.py' && grep -qx 'from a' '$B/Documents/a.txt'"
t "sync: a's private file never left it" test ! -e "$B/.ssh/id_test"

# an edit on one side reaches the other; the replaced copy is kept
echo "a edit 2" > "$A/Documents/a.txt"; touch -d '2 minutes ago' "$A/Documents/a.txt"
sexp sb="$B"; t "sync: a publishes its edit (b's set already merged: not fetched again)" srun sa "$A"
sexp sa="$A"; t "sync: b takes a's edit" srun sb "$B"
t "sync: b has the edit" grep -qx "a edit 2" "$B/Documents/a.txt"
t "sync: b's old version is kept in sync-previous" bash -c "grep -rqx 'from a' '$B/.local/state/lab-backup/sync-previous/'"
t "sync: no conflict copy for a plain update" bash -c "! find '$A' '$B' -name '*sync-conflict*' | grep -q ."

# both sides edit the same file: the newer keeps the name, the other is kept beside it, on both hosts in the end
echo "a edit 3" > "$A/Documents/a.txt"; touch -d '1 minute ago' "$A/Documents/a.txt"
echo "b edit 4" > "$B/Documents/a.txt"
sexp sb="$B"; t "sync: a publishes its edit" srun sa "$A"
sexp sa="$A"; t "sync: b merges a conflicting edit (and the run says so)" srun sb "$B"
t "sync: b keeps its newer version under the name" grep -qx "b edit 4" "$B/Documents/a.txt"
t "sync: a's version is kept beside it as a conflict copy" bash -c "grep -qx 'a edit 3' '$B'/Documents/a.sync-conflict-sa-*.txt"
t "sync: the run's note counts the conflict" grep -q '1 conflict' "$B/.local/state/lab-backup/sync.json"
sexp sb="$B"; t "sync: a converges on the newer version" srun sa "$A"
t "sync: a has b's newer version and the conflict copy" bash -c "grep -qx 'b edit 4' '$A/Documents/a.txt' && ls '$A'/Documents/a.sync-conflict-sa-*.txt >/dev/null"

# deletions never travel
rm "$A/Documents/b.txt"
sexp sb="$B"; t "sync: a runs after deleting a file" srun sa "$A"
sexp sa="$A"; t "sync: b runs" srun sb "$B"
t "sync: b still has the file a deleted" test -f "$B/Documents/b.txt"
sexp sb="$B"; t "sync: a runs again" srun sa "$A"
t "sync: and a does not get it back while b leaves it unchanged" test ! -e "$A/Documents/b.txt"

# refusals: a set whose hash the controller did not pass on, an unsafe set, a symlink here
python3 -c 'import json,sys; json.dump({"peers": {"sb": "0"*64}}, open(sys.argv[1], "w"))' "$W/sync-expected.json"
tn "sync: a set whose sha256 nobody reported is never fetched (the run fails)" srun sa "$A"
t  "sync: ... and says why" grep -q 'not fetched' "$A/.local/state/lab-backup/sync.json"
python3 - "$W/evil-sync.tar" <<'EOF'
import io, sys, tarfile
with tarfile.open(sys.argv[1], "w") as t:
    for name in ("Documents/ok.txt", ".bashrc"):
        ti = tarfile.TarInfo(name); data = b"pwned\n"; ti.size = len(data); t.addfile(ti, io.BytesIO(data))
EOF
esha="$(sha256sum "$W/evil-sync.tar" | cut -d' ' -f1)"
RESTIC_REPOSITORY="$W/repo-desktop" RESTIC_PASSWORD=desk-pw restic backup --quiet --host evil --tag lab-sync --tag "sha-${esha:0:16}" --stdin --stdin-filename sync.tar < "$W/evil-sync.tar"
python3 -c 'import json,sys; json.dump({"peers": {"evil": sys.argv[2]}}, open(sys.argv[1], "w"))' "$W/sync-expected.json" "$esha"
tn "sync: a verified set with a file outside the sync folders is refused whole" srun sa "$A"
t  "sync: nothing from it was written" bash -c "[ ! -e '$A/Documents/ok.txt' ] && [ ! -e '$A/.bashrc' ] && grep -q 'unsafe entry' '$A/.local/state/lab-backup/sync.json'"
mkdir -p "$W/outside"; ln -s "$W/outside" "$A/Projects/app/linked"
python3 - "$W/link-sync.tar" <<'EOF'
import io, sys, tarfile
with tarfile.open(sys.argv[1], "w") as t:
    ti = tarfile.TarInfo("Projects/app/linked/x.txt"); data = b"through a link\n"; ti.size = len(data); t.addfile(ti, io.BytesIO(data))
EOF
lsha="$(sha256sum "$W/link-sync.tar" | cut -d' ' -f1)"
RESTIC_REPOSITORY="$W/repo-desktop" RESTIC_PASSWORD=desk-pw restic backup --quiet --host linker --tag lab-sync --tag "sha-${lsha:0:16}" --stdin --stdin-filename sync.tar < "$W/link-sync.tar"
python3 -c 'import json,sys; json.dump({"peers": {"linker": sys.argv[2]}}, open(sys.argv[1], "w"))' "$W/sync-expected.json" "$lsha"
t  "sync: a file under a symlinked folder here is skipped, never written through it" bash -c "HOME='$A' LAB_BACKUP_HOST_NAME=sa LAB_BACKUP_OPTIONS='$OPT' LAB_BACKUP_SYNC_EXPECTED='$W/sync-expected.json' '$LB' sync; [ ! -e '$W/outside/x.txt' ]"
rm -f "$A/Projects/app/linked"
t  "sync: the state file holds no path and no secret" bash -c "! grep -qE '$W|desk-pw' '$A/.local/state/lab-backup/sync.json'"

# --- console options: retention and the full backup's extra excludes ------------------------------------------------
printf '{"exclude": ["models", "docs/a.txt"], "keep": [2, 1, 1]}\n' > "$W/full-options.json"
t "full: the console's extra excludes (a name anywhere, a path under home)" bash -c "
  HOME='$H' LAB_BACKUP_OPTIONS='$W/full-options.json' '$LB' full && restic ls latest --tag lab-full > '$W/lso' &&
  ! grep -q '/docs/a.txt' '$W/lso' && ! grep -q '/models' '$W/lso' && grep -q '/.config/i3/config' '$W/lso'"
printf '{"keep": [1, 0, 0]}\n' > "$W/keep-options.json"
t "retention from the console: keep-daily 1 leaves one full snapshot" bash -c "
  HOME='$H' LAB_BACKUP_OPTIONS='$W/keep-options.json' '$LB' full &&
  [ \"\$(restic snapshots --json --tag lab-full | python3 -c 'import json,sys; print(len(json.load(sys.stdin)))')\" = 1 ]"
printf '{"keep": [1, "0; rm -rf ~", 0]}\n' > "$W/bad-options.json"
t "retention: a malformed keep is ignored (the defaults apply)" env HOME="$H" LAB_BACKUP_OPTIONS="$W/bad-options.json" "$LB" full

# --- failures are recorded -----------------------------------------------------------------------------------------
tn "a wrong repository password fails the run" env HOME="$H" RESTIC_PASSWORD=wrong "$LB" claude
t  "the failure is in the state the agent reports" bash -c "grep -q '\"ok\": false' '$H/.local/state/lab-backup/claude.json'"
t  "status prints every mode's last result" bash -c "HOME='$H' '$LB' status | grep -c '\"mode\"' | grep -qx 3"
t  "state files hold no path and no secret" bash -c "! grep -rqE '$W|host-pw|desk-pw' '$H/.local/state/lab-backup/'*.json"

echo; echo "lab-backup: $pass passed, $fail failed"; [ "$fail" -eq 0 ]

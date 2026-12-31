# svc/backup

Three things in one place:

- **Scheduled backups per host** (`lab-backup`), switched on in the console: Claude Code settings, the whole home, home
  sync, and one machine's desktop look on the others.
- **Workstation capture and restore**: a reviewable snapshot of a hand-built workstation (dotfiles, packages, `/etc`),
  restored on another machine and for another user.
- **The Claude Code snapshot** on its own: [`claude/`](claude/README.md).

> Capture and restore are tested against scratch directories only, never on a real bare-metal target. Try yours before
> you depend on it.

## Per-host scheduled backups (`lab-backup`): switched on in the admin panel

The lab backs up every host the same way, from one place: the lab console's **Backups** page. Per host you switch each
kind on (on the kind's schedule, or one of the host's own); *What's included* sets the sync folders and what full
backups leave out; *Schedules & retention* how often each kind runs and how many snapshots stay; *Sizes* shows what each
home holds and what each repository takes on the server; *Browse* is a read-only explorer of every snapshot.

| Mode | What it keeps | How |
|---|---|---|
| **Claude Code** (`claude`) | `~/.claude` settings, skills, agents, commands, hooks, plugin manifests, MCP config, `CLAUDE.md`, and the **memory**: `~/.claude/projects/*/memory` and `~/.basic-memory` (never session transcripts). Secrets redacted. | [`claude/backup.sh --claude-only`](claude/README.md), then restic |
| **Full** (`full`) | the whole home folder, minus caches, package-manager trees and model weights ([`config/full.exclude`](config/full.exclude), plus your own `~/.config/lab-backup/exclude`) | restic |
| **Desktop sync** (`desktop`) | your i3 look and feel: i3, polybar, picom, dunst, rofi, xborders, Tabby, terminals, GTK/Qt themes, icons, fonts, wallpaper, desktop entries ([`config/desktop-sync.conf`](config/desktop-sync.conf)). The source host (`backup.desktop_source`, none by default: *Backups > Hosts > Make source* in the console) **publishes** it; every other host with the switch on downloads it, and **applies the parts its user picked** in `lab-desktop`. | restic + a verified hash |
| **Home sync** (`sync`) | the folders you choose (`backup.sync_paths`, default `Documents`), kept the same on **every** host with sync on, in all directions, never destructively (below) | restic (shared repository) + verified hashes, [`lib/home_sync.py`](lib/home_sync.py) |

What happens when you tick a box and save:
1. labxdr sees a difference between what you switched on and what that host's agent runs, and **asks you in chat**
   (`config.change`, playbook `backup.schedule`, tier 1) like every other change.
2. After your ✅ the host's agent writes a systemd timer + service that runs [`lab-backup`](lab-backup) `MODE` as the
   home's owner (never root, never a user the controller names), daily by default, and starts a first run.
3. Each run stores into **restic** on the stack's backup server (`deploy/`, profile `backup`: restic's rest-server,
   whose data can live on the fileserver). One private repository per host: a host can never read or delete another's.
4. The result goes back with the agent's next poll: the dashboard shows it per host, Prometheus gets `lab_backup_*`,
   and `LabBackupFailed` / `LabBackupStale` alert through the same Discord bot.

Unticking a box asks to remove the timer (the repository is kept). Every step can be rolled back with
`lab-xdr rollback ID`.

**Credentials.** Nothing is sent for them: the host's restic password and its backup-server login are derived from
its XDR enrollment secret, on the agent and on the controller alike. The controller can therefore always give them
back for a restore: `docker compose exec labxdr lab-xdr backup-env HOST` prints the `RESTIC_*` exports (keep them
secret). The shared desktop repository's credentials travel once, sealed with the host's secret inside a signed poll.

**Desktop sync is verified end to end.** A client applies a desktop set only if its sha256 is the one the source
host's own agent reported to the controller, and refuses an archive with absolute paths, `..`, links or devices, so
neither the backup server nor another host can push a poisoned i3 config (an `exec` line runs at every login).
Paths under the source's home are rewritten to the client's, and every file it replaces is kept in
`~/.local/state/lab-backup/desktop-previous/<time>/`. The packages themselves (i3, polybar...) are not installed by the
timer: on Arch-family hosts `/opt/labagent/backup/desktop-deps.sh --install` finds and installs what the look needs. To do
both at once, run the console's *Update or repair a client* line with `--sync-now` before its closing quote (on the source
host it publishes, on the others it downloads the set for `lab-desktop`).
The set also carries the `~/.local/bin` scripts its configs run (plain-text ones, redacted, and only those). In
`.bashrc` and `.bash_aliases`, a line that would set a redacted credential or a `LAB_BACKUP_*` setting becomes a
no-op, so a client keeps its own ([`lib/desktop_set.py`](lib/desktop_set.py)).

**A client picks what it takes: `lab-desktop`.** The timer only downloads and verifies the set (kept in
`~/.local/state/lab-backup/desktop-pending/`); nothing touches the home until its user has picked parts once. A
notification says a set is waiting; run `lab-desktop` in a terminal (the timer puts a launcher in `~/.local/bin`):

```
 lab desktop · the look from laptop2 (CachyOS Linux) → this host (Manjaro Linux)
 set 3fa2c1d09b7e verified · first pick: choose the parts you want, then Enter

  [x] i3 window manager                       14 files · 3 new, 2 changed · 6 fixed for this host
  [x] Polybar                                 22 files · 0 new, 4 changed
  [x] Picom compositor                        1 files · 1 new, 1 changed
  [x] xborders window borders                 1 files · 1 new, 0 changed · needs xborders
  [ ] Shell: .bashrc, aliases, readline       2 files · 0 new, 2 changed
  ...
  [x] Adapt to this host: fix paths, use installed equivalents, repair links
  [A] Future syncs: apply my pick automatically
 ───────────────────────────────────────────── (details of the part under the cursor)
 ↑↓ move  space tick  a all  n none  d defaults  v what changes  Enter apply  i install missing  u undo  q quit
```

`v` shows a diff of what a part would change; `i` installs what the ticked parts lack (`pacman`, AUR through
`paru`/`yay`); `u` puts back the last apply's replaced files. Without a terminal: `lab-desktop --list`,
`--apply i3,polybar,picom` (or `all`, `default`, `saved`) `[--mode auto|ask] [--no-fixes]`, `--deps [--install]`,
`--undo`. In **auto** mode (the default) each new set applies the saved pick on its own; in **ask** mode it waits and
notifies. A part the source adds later is never applied before it is ticked. The parts are
[`config/desktop-features.json`](config/desktop-features.json) ([`lib/desktop_client.py`](lib/desktop_client.py)).

Applying is a merge made to fit the host (Manjaro and CachyOS differ in more than the theme):
- the source's home path becomes this user's; i3 is published at both `~/.config/i3` (CachyOS) and `~/.i3` (Manjaro);
- an i3 / polybar `exec`, or a synced script's command, that this host lacks is pointed at where it lives here, or at an
  installed equivalent (polkit agents, `blurlock`→`i3lock`, Manjaro's `terminal` wrapper, file managers...); `i3exit`
  (Manjaro's) gets a lab fallback; the other distro's own autostarts (`pamac-tray`, `cachyos-hello`...) are commented
  out; `~/.local/bin` scripts are called by full path (CachyOS's default shell is fish, and a display manager's session
  may lack `~/.local/bin` on PATH). Each changed line keeps the original above it, marked `[lab-desktop]`;
- a config of this host that would be read instead of the synced one (picom reads `~/.config/picom.conf` before
  `~/.config/picom/picom.conf`) is moved aside;
- links: the publisher turns them into data (a link into the set travels as a relative link, one elsewhere in its
  home is copied in, one to an installed system file is recreated only where that file exists, a broken one is
  dropped). On the client a broken link is replaced, a link into `$HOME` (a dotfiles repo) is written through, and one
  leading out of `$HOME` is left alone;
- what a part still needs (a program, a GTK theme, an icon set) is listed with its package.

**Home sync never destroys anything.** Each run first merges what the other sync hosts published (only the set
whose sha256 that host's own agent reported to the controller, only plain files inside the sync folders), then
publishes its own set. A file is judged three-way: this host's copy at the end of its last run, and each peer's copy
when it was last merged.
- changed on one side only: that version wins; a copy it replaces is kept in `~/.local/state/lab-backup/sync-previous/<time>/`;
- changed on both: the newer keeps the name and the other is kept beside it as `NAME.sync-conflict-HOST-TIME.EXT`
  (that copy syncs too, so every host shows the conflict);
- deleted on one host: it stays on the others, and is not brought back where it was deleted unless it changes again;
- never written through a symlink or outside home; credential stores (`.ssh`, `.gnupg`, `.password-store`, cloud and
  browser profiles, `.claude`...) are refused as sync folders by the console, labxdr and the agent alike.
Excludes (`backup.sync_exclude`: `.git`, `node_modules`, caches, swap files...) stay out, and a host whose set is over
`backup.sync_max_mb` does not publish. A changed folder list or exclude is a new approval per host: the agent keeps
the old ones until you approve, and a rollback restores them.

**On a host:** `restic` must be installed (`apt install restic`, `pacman -S restic`), and the agent's
`/etc/labagent/policy.json` must list `backup.schedule` in `playbooks` (new installs do; add it to an older one).
`lab-backup status` shows the last result of each mode. Restore by hand with restic:

```bash
eval "$(docker compose exec -T labxdr lab-xdr backup-env gpu1)"    # on the stack host
restic snapshots                                                      # lab-claude / lab-full snapshots (or: the console's Backups -> Browse)
restic restore latest --tag lab-full --target /tmp/restore           # or: restic mount /mnt/r
```

Tests: `tests/test_lab_backup.sh` runs every mode against real restic (local repositories in a temp dir): what is
in and out of each backup, redaction, the desktop round trip and every refusal (wrong hash, wrong source, `..` and
link entries), and home sync between hosts: merge both ways, edits, conflicts, deletions, refusals and the console's
retention and exclude options. The scheduling side is tested in `svc/xdr` (agent + controller), the server side by `deploy/smoke.sh --full`.

## Capturing a workstation

| Layer | Holds | Kept in |
|---|---|---|
| snapshot | portable config: dotfiles, `/etc`, package lists | `home/`, `system/`, `packages/`: plain files with secrets redacted, so you can review and version them |
| secrets | LUKS keyfile, Wi-Fi PSKs, keys | `secrets/`, only with `--with-secrets` / `capture-system.sh`; encrypt it yourself |

A snapshot describes **your** machine, so this repo ignores all of it. Keep yours in a private repo or on your own disk:
`./capture.sh --out DIR`. Capture is idempotent: in a private git repo, an empty `git diff` means nothing changed.

| File | What it does |
|---|---|
| `capture.sh` | refresh the snapshot (no root), then write one compressed image to `./backups` |
| `capture-system.sh` | the root-only `/etc` files; you run it with sudo |
| `restore.sh` | apply a snapshot or an image, for whoever runs it |
| `config/items.conf` | what is captured, and how (`redact`, `strip`, ...) |
| `config/items.local.conf` | the same format, for your own paths; gitignored |
| `config/restore.conf` | restore policy: `default`, `optional`, `never` |
| `config/exclude.conf` | what never enters a snapshot |
| `shell-setup/` | a portable `~/.bashrc` and a Claude Code endpoint switcher ([README](shell-setup/README.md)); a fish greeting that fits the window ([README](shell-setup/fish-greeting/README.md)) |
| `backup-tui` | a terminal UI for all of it |

## Restoring to a new machine

`restore.sh` reads the same `config/items.conf` as `capture.sh`, then applies
`config/restore.conf` to decide what is offered:

```bash
./restore.sh --list                 # tiers, sizes, and what would happen
./restore.sh --dry-run              # per-file plan; writes nothing
./restore.sh --apply                # do it
```

**Non-destructive by default.** A file that already exists on the target is never
replaced in place: restore writes `<path>.restore-new` beside it (pacman's own
`.pacnew` convention) so the installer's version survives untouched. `--replace`
opts into overwriting and is the only destructive flag (even then the old file is kept beside it as `<path>.restore-bak-<stamp>`). For `/etc`, review the
sidecars with `sudo pacdiff -s`.

**Tiers.** `default` items are restored but individually deselectable with
`--exclude <glob>`; `optional` items (large files, boot-adjacent config,
credentials, userdata) need `--include-optional`; `never` items need `--force`.
The four `never` items are the ones that can stop a boot: `system/fstab`,
`system/default-grub`, `system/mkinitcpio.conf`, `system/hostname`. Their
contents name the old machine's disk UUIDs and keyfile, so the installer's own files are
the correct ones.

Common selections:

```bash
./restore.sh --apply --class core,extras,desktop   # user config only
./restore.sh --apply --include-optional --class system   # /etc, minus never
./restore.sh --apply --include 'system/sshd_config'      # one optional item
./restore.sh --apply --threshold 1M                # treat >1M as large
```

`~/.claude.json` is **merged**, never replaced — a fresh machine's `machineID`
and onboarding state must survive. The previous file is kept as
`.restore-bak-<stamp>`.

**The `--snapshot DIR` flag** points at a copy elsewhere (e.g. a network mount
on the target). The script refuses to run when the snapshot *is* `$HOME`.

## Backup images and restoring as a different user

```bash
./capture.sh --desktop                 # refresh the repo AND write ./backups/backup-<host>-<user>-<UTC>.tar.zst (+ .sha256)
./capture.sh --no-image                # repo only;  --image-only: image from the snapshot already here
./restore.sh --list-backups            # what is in ./backups and ./snapshots
./restore.sh --image FILE --info       # metadata (host, user, home, date, size, secrets) + contents
./restore.sh --image FILE --dry-run    # verify sha256, extract to scratch, show what would be remapped and written
./restore.sh --image FILE --apply      # restore for the CURRENT user (non-destructive: .restore-new sidecars)
./restore.sh --image FILE --apply --user newbie --map /srv/old=/srv/new
```

The backup remembers who made it (here `sam` on `laptop1`, `/home/sam`). On a fresh install with another account,
restore detects `$USER`/`$HOME`, rewrites `/home/sam` and the username **inside text files** (unambiguous spots only;
binary files are never touched, only listed) in a scratch copy, and restores that. The image or snapshot is
never modified, and existing files are never overwritten (`--replace` keeps the old file as `.restore-bak-*`).
Secrets stay as before: redacted unless `--with-secrets`, and `secrets/` only enters an image with that flag.
Compression choice and measurements, the exact remap rules and the list of things not verified:
[docs/backup-image.md](docs/backup-image.md).

## Terminal UI (`./backup-tui`)

```bash
pip install --user -r requirements-tui.txt   # optional: the full-screen UI (or: sudo pacman -S python-textual)
./backup-tui                                 # full-screen UI; no Textual installed -> the plain menu below
./backup-tui --menu                          # plain-terminal menu: stdlib only, also works with piped input
./backup-tui --action restore                # open on one action
./backup-tui --list                          # no Textual needed: list actions
./backup-tui --print restore mode=--apply    # no Textual needed: print the exact command
./backup-tui --check-config                  # validate your settings; exit 1 if anything was ignored
```

**Two front ends, one engine.** Both use the same action catalogue, validation, confirmation rules and runner,
so a value refused in one is refused in the other. The scripts and `--menu` are **stdlib-only, Python 3.8+**
(lab's rule; tested on 3.8.20). Only the full-screen UI needs Textual (Python 3.9+, `requirements-tui.txt`).

A [Textual](https://textual.textualize.io) app in the lazygit/k9s style: a sidebar of actions, the chosen
action's options, the **exact command** it will run, a live log, and every key in the footer.

| key | does |
|---|---|
| `↑ ↓` / `j k` | pick an action |
| `Tab` / `Shift+Tab` | move between sidebar, options, buttons |
| `r` | run the action shown |
| `Esc` | stop the running command (the whole process group, children included) |
| `l` | clear the log |
| `ctrl+p` | find any action by name |
| `?` | help |
| `q` | quit (stops a running command first) |

Actions: capture, prune, root-only capture (sudo), restore, **restore from a backup** (pick an image or snapshot from
the list, see its host/user/date/size, then inspect / verify / dry-run / apply), tests, secret scan, show config dir.

Design rules, all covered by tests:
- **It never reimplements the scripts.** It builds the same command you would type, as an argv *list*
  (no shell, so a value like `; rm -rf ~` is just an argument) and shows it before running.
- **Safe by default.** Dry run is pre-selected wherever one exists. Anything destructive (`restore --apply`,
  `--replace`, `--force`, `--with-secrets`, a non-dry prune) opens a confirm dialog
  with **No** focused, so Enter cannot approve it.
- **Invalid input blocks Run** and says why next to the command (bad size, conflicting switches, a pattern
  starting with `-`, control characters, unknown values).
- **Steps that need your terminal** (sudo) hand it over and return to the TUI.
- **One command at a time.** Starting is claimed synchronously, so a double press cannot start two.
- **Output is bounded.** Lines are capped, invalid UTF-8 is replaced, the log keeps the last 5000 lines and is
  painted on a timer, so a command that floods output cannot freeze the UI.
- **Stop means stop.** SIGTERM then SIGKILL to the whole process group; quitting also cleans up.
- **Your terminal is always given back.** `q`, `SIGTERM` and `SIGHUP` all quit through the same path: the running
  command's process group is killed and the terminal leaves the alternate screen. An `atexit` hook covers crashes.

### Customising it (`config/tui.json`, `~/.config/backup-tui/settings.json`)

Optional JSON, two layers: `config/tui.json` (shared with the checkout) then your own file (`$BACKUP_TUI_CONFIG`
or `~/.config/backup-tui/settings.json`), which wins. Start from `config/tui.example.json`.

```json
{
  "start": "restore",
  "theme": "nord",
  "defaults": {"restore": {"threshold": "2M"}},
  "actions": [{"id": "sync-nas", "section": "Mine", "title": "Sync to the NAS",
               "command": ["rsync", "-a", "@home/", "/mnt/fileserver/backup/"], "confirm": true, "timeout": 600}]
}
```

- `defaults` pre-fill options; they go through the same validation as typed values, and a set that would not
  build a valid command is dropped with a warning.
- `actions` adds your own entries: a fixed argv list (no shell; a leading `@` means "relative to the checkout",
  a trailing `/` is kept). They ask for confirmation unless you say `"confirm": false`, and **actions from the
  shared `config/tui.json` always ask**, so a checkout you cloned cannot run anything without your yes.
- It never breaks the tool: a missing, huge, non-JSON or wrongly-typed file, or a bad value, becomes a warning
  (shown in the log and by `--check-config`) and only that piece is ignored.

```bash
tests/run.sh tui               # core, settings, plain menu, UI and real-terminal tests (~3 min)
tests/run.sh tui-stress        # races, key fuzzing, leaks, responsiveness (~4 min)
PYTHON_MIN=$(command -v python3.8) tests/run.sh tui-py-min   # the stdlib layer on the minimum Python
```

## Lab events (`LAB_SPOOL`, opt-in)

Part of the lab monorepo's contract: the backup service reports `backup.completed` / `backup.failed` as
`lab.event/1` records, so audit can later flag a stale backup (`docs/ARCHITECTURE.md` interaction #7).

```bash
export LAB_SPOOL=/var/spool/lab          # unset (the default) = nothing is written, nothing changes
./capture.sh --desktop                   # appends one line to $LAB_SPOOL/events-YYYYMMDD.jsonl on exit
sudo LAB_SPOOL="$LAB_SPOOL" ./capture-system.sh   # sudo drops the variable: pass it through (the file is handed back to you)
```

- Emitted by `capture.sh`, `capture-system.sh` and `restore.sh --apply`. **Never** by `--dry-run`, `--list`,
  `--help` or `--prune`. Any non-zero exit, `ctrl+c` and `SIGTERM` are `backup.failed` (severity `MED`).
- **Counts and status only**: `files`, `skipped`, `bytes`, `exit_code`, ... Never a path, command output or secret
  (lab's redaction-at-the-producer rule); a value containing `/` or `\` is dropped.
- It can never fail or slow a backup: an unwritable spool prints one warning and the run carries on.
- Validated against lab's real `contracts/event.schema.json` (copied to `tests/fixtures/`; keep it in sync).

## `BACKUP_CONFIG_DIR`

`config/backup.conf` defines and exports `BACKUP_CONFIG_DIR`, the checkout that
holds this backup's config. It is worked out from the file's own location, so it
follows the repo when you move or clone it.

```bash
source ~/lab/svc/backup/config/backup.conf   # once, e.g. in ~/.bashrc
cd "$BACKUP_CONFIG_DIR"                       # or just: bcd
$EDITOR "$BACKUP_CONFIG_DIR/config/items.conf"
./capture.sh --config-dir                     # prints it; also on restore.sh / capture-system.sh
```

The scripts source it and export it to what they run. It is *assigned*, never
"default if unset", on purpose: a stale value left in your shell cannot redirect a
script to a different checkout. To pin a fixed path, edit the one line in the file.

## Tests

```bash
tests/run.sh               # everything
tests/run.sh restore       # one group: syntax | restore | restore-flags | secrets | capture-system | config-dir | ark-kio | prune | identity | image
```

Runs only against temp directories (never your real `$HOME` or `/etc`).
Restore is tested on an invented snapshot (`tests/make_snapshot.sh`). The root-only capture round trip needs root and is
skipped otherwise.

## Using it

```bash
./capture.sh --dry-run --all     # see what would be captured
./capture.sh --desktop           # capture home/ + system/ + packages/ (prunes per config/exclude.conf)
./capture.sh --prune --dry-run   # preview pruning an existing snapshot

sudo ./capture-system.sh         # root-only /etc (needs your password)
```

Restoring those root-only items is `optional` tier (`class:systemsecret`), so it
needs `--include-optional`, and must run as root to write `/etc`.

Flags: `--desktop` (WM/GUI config), `--with-secrets` (unredacted bundle,
gitignored), `--all`, `--dry-run`, `--list`.

## Secrets

`lib/redact.py` masks credential-shaped values by **variable name** — you can see
*that* `OPENROUTER_API_KEY` was set, never its value. The unredacted half goes to
the gitignored `secrets/` tree, which restic ships.

**Redaction is not encryption.** Always run the leak check before pushing:

```bash
grep -rIn -E 'sk-[A-Za-z0-9]{20,}|ghp_|AKIA[0-9A-Z]{16}|BEGIN [A-Z ]*PRIVATE KEY' \
  home system packages --exclude-dir=.git     # must be empty
```

## Things that bite (found the hard way)

- **A network share under `$HOME` hangs recursive scans.** `capture.sh` refuses to walk one and records the mount table in
  `system/network-mounts.txt` instead.
- **`cp -a src dst/` nests inside `dst` when `dst` exists.** Since this repo is
  re-captured *in place*, a naive re-run nested one level deeper each time. Fixed.
- **Never clone `/etc/machine-id`, the hostname, or disk UUIDs.** Regenerate per target.
- **The repo lives inside `$HOME`** — walks must exclude it and `secrets/`.
- Big things are left out on purpose: large binaries, wallpapers, browser profiles, games, toolchains.

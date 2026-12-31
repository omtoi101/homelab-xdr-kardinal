# claude_backup (`svc/backup/claude`)

Snapshot and redeploy a Claude Code workstation: shell environment, Claude Code
settings, MCP servers, plugins, skills, **project memory**, and the other agent
tooling installed alongside it.

Part of [`svc/backup`](../README.md) since 2026-12 (it was `svc/claude-backup`): it
uses the backup service's shared `lib/`, and it is what the lab's scheduled
**Claude Code** backup runs (`lab-backup claude` = `backup.sh --claude-only`, then
restic). `bash tests/run_tests.sh claude-backup` (repo root) runs its tests alone.

Two scripts, one manifest:

```
backup.sh   →  snapshots/<host>-<timestamp>/   (+ .tar.gz)
restore.sh  →  applies a snapshot onto a machine
config/items.conf  →  what gets captured (edit this to add things)
```

## Quick start

```bash
./backup.sh                  # snapshot, secrets redacted
./backup.sh --all            # + secrets bundle + desktop/WM configs
./backup.sh --dry-run        # see what it would grab, write nothing
./backup.sh --claude-only    # Claude Code only: core + memory, no codex/gemini/opencode extras

./restore.sh --dry-run       # plan a restore from the snapshot you're inside
./restore.sh --archive ~/claude-backup.tar.gz
```

## What gets captured

| Class     | Contents                                                          |
|-----------|-------------------------------------------------------------------|
| `core`    | `.bashrc`, `.gitconfig`, `.claude/settings.json`, MCP config, plugin manifests, skills, plans, `~/.agents` |
| `memory`  | Claude Code project memory (`~/.claude/projects/*/memory`, only that dir of each project: never the transcripts) and `~/.basic-memory` |
| `extras`  | `.codex/`, `.gemini/`, opencode, token-savior, `~/.local/bin` scripts |
| `desktop` | `.i3`, polybar, dunst, rofi, alacritty, gtk, xinitrc (`--desktop` only) |
| `secret`  | credentials + auth tokens, into a gitignored `secrets/` (`--with-secrets` only) |

Deliberately **excluded** — large, regenerable, or machine-specific:

- `~/.claude/plugins/cache/` (223 MB — reinstall from `restore-plugins.sh`)
- `~/.claude/projects/`, `sessions/`, `file-history/`, `shell-snapshots/` (transcripts)
- `~/.claude/.credentials.json` and other auth files, unless `--with-secrets`
- `node_modules`, caches, logs, `bash_history`

## Secrets

The snapshot is built to be safe to commit, sync, or copy to another machine.

1. **Redaction (default).** Files that commonly carry credentials —
   `.bashrc`, `settings.json`, `.gitconfig`, `.codex/config.toml` — are passed
   through `lib/redact.py`, which replaces key-shaped strings with
   `__REDACTED_*__` placeholders and leaves the variable name visible. You can
   still see *that* `OPENROUTER_API_KEY` was set, never its value.

2. **Secrets bundle (`--with-secrets`).** Writes *unredacted* copies of
   credential-bearing files to `secrets/` (mode `600`, gitignored), so you can
   carry credentials out-of-band. `restore.sh` applies them over the redacted
   values when the bundle is present.

> **`~/.bashrc:706` currently holds a live OpenRouter key.** The default backup
> redacts it. If that key has ever been in a shared file, rotate it at
> <https://openrouter.ai/keys>.

### Permissions

Both scripts run under `umask 077`, so every directory they create is `0700` and
every file `0600` — including the redacted snapshot and the tarball. That's
deliberate: it means an interrupted or `--with-secrets` run never leaves
credentials group- or world-readable, and it's why the default snapshot is not
immediately shareable by path.

Note that `umask` alone is not sufficient here, because `cp -a` preserves the
source mode — a `0644` `.bashrc` would be copied in as `0644`. `capture()`
therefore `chmod 600`s each secret the instant it lands, and the `0700`
directory blocks traversal into `secrets/` regardless of file modes inside.

To share a redacted snapshot:

```bash
chmod -R go+rX snapshots/<name>          # loosen the tree
tar -czf share.tar.gz -C snapshots <name> --owner=0 --group=0
```

## What restore does and doesn't do

Does:

- copies files into place, backing up anything it overwrites to
  `~/.claude-restore-backup-<timestamp>/`
- **merges** `~/.claude.json` rather than replacing it — a fresh machine's
  `machineID`, `userID`, onboarding state and project history must survive
  (see `lib/merge_claude_json.py`)
- merges directory trees (skills, plans) so machine-local extras aren't lost
- preserves symlinks — `~/.claude/skills/*` point into `~/.agents/skills/*`, and
  that relative shape survives the round trip
- sets mode `600` on anything restored from `secrets/`
- generates `restore-plugins.sh` from the snapshot's plugin manifests

Doesn't:

- run `claude plugin install` unless you pass `--plugins`
- download marketplaces, themes, or plugin caches
- delete anything that isn't in the snapshot
- touch `~/.claude/projects/` or any conversation history

## Adding things to the backup

Append a line to `config/items.conf`:

```
class|source|dest|treatment
```

`source` is relative to `$HOME` (or absolute). `treatment` is `plain`, `redact`,
or `filter`. Missing sources are skipped with a note in `MANIFEST.txt`, so it's
safe to list files that only exist on some machines.

## The snapshot is self-contained

Each snapshot carries its own `restore.sh`, `lib/`, `items.conf`,
`restore-plugins.sh`, and a `MANIFEST.txt` with sizes and SHA-256 prefixes. You
can hand someone the tarball and they can run it without this repo.

## Verifying a snapshot

```bash
tar -tzf snapshots/<name>.tar.gz | head        # list contents
cat snapshots/<name>/MANIFEST.txt              # sizes, hashes, skips
grep -rn __REDACTED snapshots/<name>/          # confirm no cleartext secrets
```
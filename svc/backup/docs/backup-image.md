# Backup images, user remap and the Backups screen

What this adds on top of the git snapshot, how it behaves, and what has **not** been verified.

## 1. One compressed image per backup

`./capture.sh` still refreshes the repo in place (that is the `git diff` review surface). A normal run now
ends by building **one file** from that snapshot, in `./backups` relative to the directory you ran it from
(created mode 0700):

```
backups/backup-<host>-<user>-<UTC yyyymmddThhmmssZ>.tar.zst
backups/backup-<host>-<user>-<UTC yyyymmddThhmmssZ>.tar.zst.sha256     # `sha256sum -c` compatible
```

| flag | meaning |
|---|---|
| `--no-image` | capture into the repo only |
| `--image-only` | build an image from the snapshot already in the repo (no live-machine access) |
| `--image-dir DIR` | write somewhere other than `./backups` |
| `--compress auto\|zstd\|xz\|gzip` | default `auto` |
| `--dry-run` | says which compressor and directory it would use; writes nothing |

Contents (one top directory `backup-<host>-<user>-<ts>/`): `BACKUP-META.json` (**first** member, so reading it never
decompresses the rest), `home/ system/ packages/ config/`, `MANIFEST.txt`, `SOURCE.json`, and `restore.sh` + `lib/`
so an image can restore itself. `secrets/` is included **only** with `--with-secrets`/`--all`; the image is then
announced as containing unredacted secrets and stays mode 0600. Without that flag a redacted capture produces a
redacted image: the same files the git snapshot holds, nothing more. The `secret`, `systemsecret` and `userdata`
classes keep their `optional` tier on restore, so a restored image does not suddenly restore credentials.

`BACKUP-META.json` (`backup_computer.image/1`): `host, user, uid, gid, home, os, created_utc, compression, secrets,
desktop, files, uncompressed_bytes, name`. `SOURCE.json` (`backup_computer.source/1`) is the same identity
without a timestamp, so capture stays idempotent (a clean `git status` still means nothing changed).

### Why zstd, then xz, then gzip

Order: `zstd -19 --long=27 -T0` → `xz -9e -T0` → `gzip -9`, first one installed. Measured on this repo's own
snapshot (`lib/bench-compress.sh`; 1,300,480-byte tar of `home system packages config`, 245 files):

| method | bytes | ratio | compress | decompress |
|---|---:|---:|---:|---:|
| gzip -9 | 358,516 | 3.63x | 0.06 s | 0.01 s |
| xz -9e | 282,520 | 4.60x | 0.48 s | 0.02 s |
| zstd -3 (default level) | 338,832 | 3.84x | 0.01 s | 0.001 s |
| zstd -19 | 292,663 | 4.44x | 0.25 s | 0.001 s |
| zstd -19 --long=27 | 292,594 | 4.44x | 0.31 s | 0.001 s |
| zstd -22 --long=27 | 291,907 | 4.46x | 0.42 s | 0.001 s |

**How these were measured, honestly:** gzip and xz are the real command-line tools. There was **no `zstd`
program** in the sandbox, so the zstd rows come from the Python `zstandard` bindings (libzstd 1.5.7, same
algorithm and parameters, not the CLI). Timings are one run on a 4-core VM, on a *small* text corpus. Treat
them as indicative; re-run `lib/bench-compress.sh` on the real machine (it uses the CLI tools and prints
"(not installed)" for missing ones).

What they say, and what the choice rests on:
- On this small text corpus **xz -9e is the smallest** (about 3.5% under zstd -19). If you want the absolute
  smallest file and do not mind slower restores, `--compress xz`.
- zstd -19 gets within a few percent of xz, decompresses 10-20x faster (matters when a restore is the thing
  you are waiting for), and is multi-threaded for compression. That is why it is the default, as requested.
- `--long=27` (128 MiB match window) did nothing measurable here (the input is 1.3 MB). It matters for the
  large, repetitive inputs this backup is meant to grow into (browser profiles, `~/.local/opt`, VM images). Its
  cost is memory: about 1 GiB to compress at level 19; the decoder needs about 128 MiB, which `zstd -d` accepts
  by default (no flag needed on the restore machine).
- `--ultra -22` gained 0.3% for noticeably more time and memory, and would need `--long=31`-class decoder
  memory to be safe to restore elsewhere. Not worth it; not used.
- On a machine with under about 1.5 GB available, `lib/image.sh` steps down to `-12 --long=24` instead of
  inviting the OOM killer. `BACKUP_ZSTD_ARGS` overrides the arguments entirely.
- gzip is the universal fallback (nothing to install on a rescue USB).

An explicit `--compress zstd` with zstd missing **fails**; it does not silently pick another tool.
`BACKUP_IMAGE_DENY="zstd xz"` makes tools count as missing (used by the tests).

## 2. Who made it, and who is restoring it

At capture time the source is recorded (`SOURCE.json`, `BACKUP-META.json`, and `user:`/`home:` in
`MANIFEST.txt`): user, uid, home, host, OS.

At restore time (`restore.sh`, any source: the checkout, `--snapshot DIR`, or `--image FILE`) the **target** is
detected from `$USER` and `$HOME` (override with `--user NAME`, `--home PATH`). If they differ from the
source, a copy of the snapshot is written to a private scratch directory with references rewritten, and the
normal restore runs on that copy. The snapshot/image is never modified.

Older snapshots with no `SOURCE.json` (including the committed one in this repo) are handled by inference: the
most common `/home/<name>` in the snapshot's text files, ignoring placeholders such as `/home/user`. The origin
is printed (`[inferred from 91 reference(s) to /home/sam ...]`), so you can see how sure the guess was and
override it with `--map`.

### What gets rewritten (text files only)

| rewritten | example |
|---|---|
| the old home, as a whole path component | `/home/sam/bin` → `/home/newbie/bin`; **not** `/home/admin`, not `/mnt/home/sam` |
| the username in unambiguous places | `sam@laptop1`, `~sam/`, `User=sam`, `USER=sam`, `autologin-user=sam`, `--user sam`, `chown sam:` |
| `/run/user/<olduid>` | when the uid differs |
| absolute symlink targets under the old home | re-pointed |
| `--map /old/path=/new/path`, `--map oldname=newname` | repeatable; user maps use the same unambiguous spots |
| absolute `src` paths in the copied `config/items.conf` | so a manifest entry under the old home lands in the new one |

A bare `sam` anywhere else is **not** touched (it is a substring of too many words). The hostname is never
remapped (`system/hostname` is a `never`-tier item); `--map` can force a string if you really want one.

**Binary files are never remapped.** A file is binary if it has a NUL byte, is not valid UTF-8, or is over
8 MiB. It is copied verbatim; if it contains the old home it is *listed* so you can deal with it (in the
committed snapshot that is `home/desktop/dconf/user`: `dconf load` it, or `dconf write`, by hand).

`--dry-run` (and `--list`) print the identity pair, every rule, how many text files/replacements change, the
12 busiest files (`--verbose`: all), and the binary files left alone. `--no-remap` (or `BACKUP_REMAP=0`) turns it
off. Restoring as root makes the target user `root`; the script warns, because you almost certainly want
`--user`/running as the new account.

### Non-destructive, still

Existing files are never replaced in place: a `<path>.restore-new` sidecar is written beside them, as before.
`--replace` is the one destructive flag and **now keeps what it overwrites** as `<path>.restore-bak-<stamp>`.
`~/.claude.json` is merged with a `.restore-bak-<stamp>` kept, as before. Files written as root get the
extracting user's ownership, not the archive's (ownership is never restored from an archive).

## 3. Restoring an image

```bash
./restore.sh --list-backups                      # images in ./backups + snapshots in ./snapshots
./restore.sh --image backups/backup-laptop1-sam-20261124T101500Z.tar.zst --info     # metadata + contents, no changes
./restore.sh --image FILE --verify               # sha256 only
./restore.sh --image FILE --dry-run              # verify, extract to scratch, remap, show the per-file plan
./restore.sh --image FILE --apply                # do it (same flags as before: --class, --include-optional, ...)
./restore.sh --image FILE --apply --user newbie --map /srv/old=/srv/new
```

Order of events: the `.sha256` sidecar is checked **before anything is read**; a mismatch is fatal and
`--no-verify` cannot override it. A missing sidecar is refused unless you pass `--no-verify` (it then warns that
integrity was not checked). The format is detected from magic bytes (zstd `28 B5 2F FD`, xz `FD 37 7A 58 5A 00`,
gzip `1F 8B`), not the extension, so a renamed file still opens. Extraction is done by `lib/backup_images.py`
into a mode-0700 scratch dir and refuses absolute paths, `..`, hard links, devices/fifos, more than one top-level
entry, anything that would be written through a symlink, and drops setuid/setgid bits. The scratch dir (which can
hold unredacted secrets if the image was made with `--with-secrets`) is deleted on exit unless `--keep-scratch`.

A zstd image needs the `zstd` program (or Python 3.14+) on the restoring machine; if it is missing the error
says so. gzip and xz use Python's own modules.

## 4. The Backups screen in `./backup-tui`

Sidebar → **Restore → Restore from a backup**. The list shows images in `./backups` of the directory you started
the TUI from (and `<repo>/backups`), then snapshots (this checkout and `snapshots/*`), newest first; each row is
`kind date user@host size name`. Moving the highlight shows host, user, home, date, size, secrets, checksum status
and the path; **Enter selects**. Then pick what to do: *Inspect* (default), *Verify sha256*, *List the plan*,
*Dry run*, or *APPLY* (asks first, No focused). `--user`, `--map`, `--no-remap`, classes, `--include-optional` and
`--replace` are on the same screen, and the exact command is shown before it runs. With nothing selected the
command is `restore.sh --list-backups`. *Rescan* (or finishing a Capture) refreshes the list. Capture got
**Skip the image / Compression / Image directory** options. `backup-tui --print backups backup=FILE op=--verify`
prints the command without Textual.

## 5. Not verified

- **No real bare-metal or fresh-install run.** Everything here ran in a sandbox against scratch directories and
  fake `$HOME`s (`tests/run.sh identity`, `tests/run.sh image`, `tests/test_tui_backups.py`).
- **The real `zstd` CLI was not available** to run. The zstd code path was exercised through a shim that wraps the
  Python `zstandard` module (the `-19`/`--long=27` flags are accepted by the shim, not interpreted), and the
  zstd benchmark rows come from the bindings. The first run on a machine with `zstd` is the real test:
  `./capture.sh --image-only --compress zstd`, then `./restore.sh --image FILE --verify`.
- The uid remap, the `User=`/`--user`/`chown` rules and the `/home/<user>` inference are tested on fixtures, not on a
  real second account. Whether an application's own config needs more than these rules (a username embedded in a
  binary database, a keyring, a `dconf` blob) is out of reach by design; binary files are reported, not edited.
- Restoring as root writes root-owned files into the target home. Run the restore as the new user.
- Large images were not tried; the scratch copy needs free space of roughly the uncompressed snapshot (twice
  with remap), in `$TMPDIR`.

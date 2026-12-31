"""actions.py — what the TUI can do, as data.

Every action is a base command plus options. `build_argv` turns the chosen option
values into an argv LIST; there is no shell string anywhere, so a pattern like
`; rm -rf ~` is just a (harmless) argument. Validation happens here, not in the
widgets, so the same rules protect `backup-tui --print` and the tests.

The TUI never reimplements capture/restore logic. It builds the exact
command the scripts already document and shows it before running it.
"""
from __future__ import annotations

import os
import re
import shlex
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping

CLASSES = ("core", "extras", "desktop", "system", "secret", "systemsecret", "userdata")
TEST_GROUPS = ("", "syntax", "restore", "restore-flags", "secrets", "capture-system", "config-dir",
               "ark-kio", "prune", "identity", "image", "tui")

MAX_TEXT = 4096
_SIZE = re.compile(r"^\d+[KkMmGg]?$")
_SUFFIX = re.compile(r"^[A-Za-z0-9_.-]{1,32}$")
_ACCOUNT = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]{0,63}$")
_PLAIN_PATH = re.compile(r"^/[^\x00-\x1f\"'\\ ]*$")


class ActionError(ValueError):
    """A value the action refuses (shown to the user next to the command preview)."""


@dataclass(frozen=True)
class Opt:
    key: str
    label: str
    kind: str = "bool"                 # bool | text | choice | multi | backup (a path picked from the Backups list)
    flag: str | None = None            # CLI flag for bool/text/multi (choice carries flags in `choices`)
    choices: tuple[tuple[str, str], ...] = ()   # (value, label); for kind=choice `value` IS the flag ("" = none)
    default: object = False
    help: str = ""
    danger: str = ""                   # non-empty = shown in the confirm dialog
    placeholder: str = ""
    conflicts: tuple[str, ...] = ()    # option keys that cannot be combined with this one
    role: str = "flag"                 # choice only: flag (value IS a flag) | sub (a sub-command) | arg (a plain argument)


@dataclass(frozen=True)
class Action:
    id: str
    section: str
    title: str
    help: str
    base: tuple[str, ...]              # relative to the repo root; element 0 is the program
    opts: tuple[Opt, ...] = ()
    needs_tty: bool = False            # sudo / claude: hand the real terminal over instead of capturing
    sudo: bool = False
    destructive_when: tuple[str, ...] = ()   # option keys/values that make the run need confirmation
    always_confirm: bool = False
    timeout: float | None = None


def _bool(key, label, flag, default=False, help="", danger="", conflicts=()):
    return Opt(key, label, "bool", flag, (), default, help, danger, "", tuple(conflicts))


def _text(key, label, flag, help="", placeholder="", danger=""):
    return Opt(key, label, "text", flag, (), "", help, danger, placeholder)


ACTIONS: tuple[Action, ...] = (
    # ------------------------------------------------------------------ capture
    Action("capture", "Capture", "Capture this machine",
           "Refresh the repo from the live machine (no root). Read `git diff` afterwards.",
           ("@capture.sh",),
           (_bool("dry", "Dry run (write nothing)", "--dry-run", True, "Report what would be captured."),
            _bool("desktop", "Include desktop / WM config", "--desktop", False),
            _bool("secrets", "Also write the unredacted secrets/ bundle", "--with-secrets", False,
                  danger="Writes UNREDACTED credentials into the gitignored secrets/ tree, and into the backup image."),
            _bool("no_image", "Skip the compressed backup image (./backups)", "--no-image", False,
                  help="By default a capture ends by writing backups/backup-<host>-<user>-<UTC>.tar.zst + .sha256."),
            _text("compress", "Image compression", "--compress", "auto (zstd, else xz, else gzip), zstd, xz or gzip", "auto"),
            _text("image_dir", "Image directory", "--image-dir", "Default: ./backups under the repo (the TUI runs from there).", "backups"))),
    Action("prune", "Capture", "Prune snapshot",
           "Apply config/exclude.conf to the existing snapshot (editor backups, vendor files, state).",
           ("@capture.sh", "--prune"),
           (_bool("dry", "Dry run (delete nothing)", "--dry-run", True),),
           destructive_when=("!dry",)),
    Action("system-secrets", "Capture", "Root-only files (sudo)",
           "LUKS keyfile, crypttab, WireGuard, Wi-Fi. Needs your sudo password, so this hands you the terminal.",
           ("@capture-system.sh",),
           (_bool("dry", "Dry run (no root needed)", "--dry-run", True),),
           needs_tty=True, sudo=True, destructive_when=("!dry",)),
    # ------------------------------------------------------------------ restore
    Action("restore", "Restore", "Restore",
           "Non-destructive by default: an existing file gets a .restore-new copy beside it.",
           ("@restore.sh",),
           (Opt("mode", "What to do", "choice", None,
                (("--list", "List the plan"), ("--dry-run", "Dry run (per-file plan)"), ("--apply", "APPLY (write files)")),
                "--dry-run", role="flag"),
            Opt("classes", "Only these classes (none = all)", "multi", "--class",
                tuple((c, c) for c in CLASSES), ()),
            _bool("optional", "Include optional-tier items", "--include-optional"),
            _bool("only_missing", "Only create absent files (never sidecar)", "--only-missing",
                  conflicts=("replace",)),
            _bool("replace", "REPLACE existing files in place", "--replace", conflicts=("only_missing",),
                  danger="--replace overwrites files that already exist. This is the only destructive restore flag."),
            _bool("force", "Include never-tier (boot-breaking) files", "--force",
                  danger="--force restores fstab/grub/mkinitcpio/hostname, which can stop the machine booting."),
            _text("include", "Opt in optional items (patterns)", "--include", "Space-separated globs.", "system/sshd_config"),
            _text("exclude", "Deselect items (patterns)", "--exclude", "Space-separated globs.", "home/desktop/i3*"),
            _text("threshold", "Large-item threshold", "--threshold", "e.g. 512K, 5M, 2G", "5M"),
            _text("suffix", "Sidecar suffix", "--suffix", "", "restore-new"),
            _text("snapshot", "Snapshot directory", "--snapshot", "A copy of this repo elsewhere.", "(this repo)")),
           destructive_when=("mode=--apply",)),
    Action("backups", "Restore", "Restore from a backup",
           "Pick a backup image (./backups) or snapshot, read its metadata, then inspect, verify or restore it "
           "for this user. Nothing is selected = list what exists.",
           ("@restore.sh",),
           (Opt("backup", "Backup", "backup", None),
            Opt("op", "What to do", "choice", None,
                (("--info", "Inspect (metadata + contents)"), ("--verify", "Verify sha256 only (images)"),
                 ("--list", "List the restore plan"), ("--dry-run", "Dry run (per-file plan + remap)"),
                 ("--apply", "APPLY (write files)")), "--info", role="flag"),
            _text("user", "Restore for user (default: you)", "--user", "Account name to rewrite the old user to.", "(detected: $USER)"),
            _text("map", "Extra remaps OLD=NEW (space-separated)", "--map",
                  "/old/path=/new/path or oldname=newname.", "/home/old=/home/me old=me"),
            _bool("no_remap", "Do not remap user/home inside files", "--no-remap"),
            _bool("no_verify", "Accept an image with no .sha256 sidecar", "--no-verify",
                  help="A checksum MISMATCH is always refused."),
            Opt("classes", "Only these classes (none = all)", "multi", "--class",
                tuple((c, c) for c in CLASSES), ()),
            _bool("optional", "Include optional-tier items", "--include-optional"),
            _bool("replace", "REPLACE existing files in place (old copy kept as .restore-bak-*)", "--replace",
                  danger="--replace overwrites files that already exist (the previous file is kept beside it).")),
           destructive_when=("op=--apply",)),
    # -------------------------------------------------------------------- tests
    Action("tests", "Tests", "Run tests",
           "tests/run.sh against throwaway directories. Safe to run anywhere.",
           ("@tests/run.sh",),
           (Opt("group", "Group", "choice", None, tuple((g, g or "(all)") for g in TEST_GROUPS), "", role="sub"),),
           timeout=900),
    Action("secret-scan", "Tests", "Scan for leaked keys",
           "Fails if any tracked file looks like it holds a live key.",
           ("python3", "@tests/secret_scan.py", "@.")),
    # ----------------------------------------------------------------- config
    Action("config-dir", "Config", "Show config dir",
           "Where this backup's config lives. Source config/backup.conf in your shell to get the variable.",
           ("@capture.sh", "--config-dir")),
)

BY_ID: Mapping[str, Action] = {a.id: a for a in ACTIONS}
SECTIONS: tuple[str, ...] = tuple(dict.fromkeys(a.section for a in ACTIONS))


def wants_terminal(action: Action, values: Mapping[str, object]) -> bool:
    """Hand the real terminal over? Only when it is needed: a sudo action in dry-run mode needs no
    password, so it streams into the log like everything else."""
    if not action.needs_tty:
        return False
    if action.sudo and {**default_values(action), **values}.get("dry"):
        return False
    return True


def default_values(action: Action) -> dict[str, object]:
    out: dict[str, object] = {}
    for o in action.opts:
        # choose by kind BEFORE evaluating: a dict of all four would run tuple(True) on a bool default
        if o.kind == "bool":
            out[o.key] = bool(o.default)
        elif o.kind == "text":
            out[o.key] = str(o.default or "")
        elif o.kind == "multi":
            out[o.key] = tuple(o.default or ())
        elif o.kind == "backup":
            out[o.key] = ""
        else:
            out[o.key] = o.default
    return out


# ------------------------------------------------------------------ validation
def _clean_text(label: str, v: object) -> str:
    s = str(v or "").strip()
    if len(s) > MAX_TEXT:
        raise ActionError(f"{label}: too long (max {MAX_TEXT} characters)")
    if "\x00" in s or "\n" in s or "\r" in s:
        raise ActionError(f"{label}: control characters are not allowed")
    return s


def _validate_text(opt: Opt, s: str) -> list[str]:
    """-> the argv tokens for a non-empty text value."""
    if opt.flag in ("--include", "--exclude"):
        pats = s.split()
        for p in pats:
            if p.startswith("-"):
                raise ActionError(f"{opt.label}: a pattern may not start with '-' ({p})")
        return [t for p in pats for t in (opt.flag, p)]
    if opt.flag == "--threshold" and not _SIZE.match(s):
        raise ActionError(f"{opt.label}: use a size like 512K, 5M or 2G")
    if opt.flag == "--suffix" and not _SUFFIX.match(s):
        raise ActionError(f"{opt.label}: letters, digits, . _ - only (max 32)")
    if opt.flag == "--compress" and s not in ("auto", "zstd", "xz", "gzip"):
        raise ActionError(f"{opt.label}: auto, zstd, xz or gzip")
    if opt.flag == "--user" and not _ACCOUNT.match(s):
        raise ActionError(f"{opt.label}: letters, digits, . _ - only, starting with a letter or _")
    if opt.flag == "--image-dir" and s.startswith("-"):
        raise ActionError(f"{opt.label}: a path may not start with '-'")
    if opt.flag == "--map":
        toks = s.split()
        for t in toks:
            old, sep, new = t.partition("=")
            paths = old.startswith("/") and new.startswith("/") and _PLAIN_PATH.match(old) and _PLAIN_PATH.match(new)
            names = _ACCOUNT.match(old) and _ACCOUNT.match(new)
            if not sep or not (paths or names):
                raise ActionError(f"{opt.label}: “{t}” is not /old/path=/new/path or oldname=newname")
        return [x for t in toks for x in (opt.flag, t)]
    if opt.flag == "--snapshot":
        if s.startswith("-"):
            raise ActionError(f"{opt.label}: a path may not start with '-'")
    return [opt.flag, s]


def build_argv(action: Action, values: Mapping[str, object], root: str | Path) -> list[str]:
    """The exact command for these option values. Raises ActionError if they are not allowed."""
    root = str(root)
    vals = {**default_values(action), **values}
    extra = set(values) - {o.key for o in action.opts}
    if extra:
        raise ActionError(f"unknown option(s): {', '.join(sorted(extra))}")

    for o in action.opts:                                   # mutually exclusive switches
        if o.kind == "bool" and vals[o.key]:
            for other in o.conflicts:
                if vals.get(other):
                    raise ActionError(f"“{o.label}” cannot be combined with “{_label(action, other)}”")

    target: list[str] | None = None   # kind=backup: None = no backup picked
    sub: list[str] = []      # sub-commands, straight after the program
    args: list[str] = []     # plain arguments after them
    flags: list[str] = []    # everything else
    for o in action.opts:
        v = vals[o.key]
        if o.kind == "backup":
            target = _backup_flags(o, v, vals)
        elif o.kind == "bool":
            if v and o.flag:
                flags.append(o.flag)
        elif o.kind == "text":
            s = _clean_text(o.label, v)
            if s:
                flags += _validate_text(o, s)
        elif o.kind == "multi":
            allowed = {c[0] for c in o.choices}
            bad = [str(c) for c in (v or ()) if c not in allowed]
            if bad:
                raise ActionError(f"{o.label}: unknown value(s) {', '.join(bad)}")
            if v:
                flags += [o.flag, ",".join(v)]
        elif o.kind == "choice":
            if v not in {c[0] for c in o.choices}:
                raise ActionError(f"{o.label}: {v!r} is not an allowed choice")
            if v:
                {"flag": flags, "sub": sub, "arg": args}[o.role].append(str(v))

    # os.path.join, not Path(root) / x: pathlib drops a trailing slash, which means something to
    # tools like rsync ("dir/" copies the contents, "dir" copies the directory itself).
    argv = [(os.path.join(root, a[1:]) if a.startswith("@") else a) for a in action.base]
    if any(o.kind == "backup" for o in action.opts):
        if not target:                         # nothing picked: the safe, read-only answer is "what exists?"
            return argv + ["--list-backups"]
        if vals.get("no_remap") and (str(vals.get("user") or "").strip() or str(vals.get("map") or "").strip()):
            raise ActionError("“Do not remap” cannot be combined with a user or a remap")
        flags = target + flags
    argv += sub + args + flags
    if action.sudo and not vals.get("dry"):
        argv = ["sudo", *argv]
    return argv


def _backup_flags(opt: Opt, v: object, vals: Mapping[str, object]) -> list[str]:
    """A picked backup -> `--image FILE` or `--snapshot DIR`; nothing picked -> []. Checks the path
    exists and that the chosen operation makes sense for that kind of backup."""
    s = _clean_text(opt.label, v)
    if not s:
        return []
    if s.startswith("-"):
        raise ActionError(f"{opt.label}: a path may not start with '-'")
    p = Path(s)
    if p.is_dir():
        if vals.get("op") == "--verify":
            raise ActionError("Verify checks an image's sha256; a snapshot directory has none")
        if vals.get("no_verify"):
            raise ActionError("“Accept an image with no sidecar” only applies to images")
        return ["--snapshot", s]
    if p.is_file():
        return ["--image", s]
    raise ActionError(f"{opt.label}: not found: {s}")


def _label(action: Action, key: str) -> str:
    return next((o.label for o in action.opts if o.key == key), key)


def needs_confirmation(action: Action, values: Mapping[str, object]) -> bool:
    vals = {**default_values(action), **values}
    if action.always_confirm:
        return True
    if any(o.kind == "backup" for o in action.opts) and not str(vals.get(next(o.key for o in action.opts if o.kind == "backup")) or "").strip():
        return False                            # no backup picked: the command only lists backups
    for cond in action.destructive_when:
        if cond.startswith("!"):
            if not vals.get(cond[1:]):
                return True
        elif "=" in cond:
            k, want = cond.split("=", 1)
            if str(vals.get(k)) == want:
                return True
        elif vals.get(cond):
            return True
    return any(o.danger and vals.get(o.key) for o in action.opts if o.kind == "bool")


def danger_notes(action: Action, values: Mapping[str, object]) -> list[str]:
    vals = {**default_values(action), **values}
    return [o.danger for o in action.opts if o.danger and vals.get(o.key)]


def preview(action: Action, values: Mapping[str, object], root: str | Path) -> str:
    """One-line shell-quoted rendering for display and copy/paste, relative to the root."""
    argv = build_argv(action, values, root)
    rootp = str(root).rstrip("/") + "/"
    shown = []
    for n, a in enumerate(argv):
        if a.startswith(rootp):
            rel = a[len(rootp):]
            shown.append(("./" + rel) if " " not in rel and (n == 0 or argv[n - 1] == "sudo") else rel)
        else:
            shown.append(a)
    return shlex.join(shown)

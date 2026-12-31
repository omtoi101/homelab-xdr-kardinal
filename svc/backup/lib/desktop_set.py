#!/usr/bin/env python3
"""desktop_set.py - two steps `lab-backup desktop` runs on the staged copy of the set it is about to publish.

    desktop_set.py scripts HOME TREE    add the ~/.local/bin scripts the staged desktop configs run; prints their names
    desktop_set.py shell-env FILE...    neutralise assignments in synced shell files that only make sense on the source
    desktop_set.py links HOME TREE      turn the links in the staged copy into data a client accepts (see convert_links)

`scripts`: an i3 config that runs ~/.local/bin/volume-pop is broken on every client unless the script travels too. The
whole folder must not (it holds other tools, and links, which a client refuses), so only plain-text `#!` scripts that a
window-manager config names are taken, plus whatever those scripts call in turn. Links are never followed.

`shell-env` runs after redaction. `export TOKEN=__REDACTED__` is worse than no line at all: it replaces the client's own
working credential with a placeholder. The same goes for an exported but empty credential, and for LAB_BACKUP_*, which
configures this host's backups. Each such line becomes a `:` no-op carrying the original as a comment, so an `if` or a
function whose only statement it was still parses.

Only the staged copy is changed, never the source host's own files.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import sys

sys.dont_write_bytecode = True   # installed root-owned under /opt

from redact import SENSITIVE_NAME  # noqa: E402

BIN = ".local/bin"
# what launches programs in the set; .bashrc is left out on purpose (it names far more than the desktop needs)
LAUNCHERS = (".i3", ".config/i3", ".config/polybar", ".config/rofi", ".config/dunst", ".config/morc_menu", ".dmenurc",
             ".config/picom", ".config/xborders", ".local/share/applications")
SYSTEM_LINK_PREFIXES = ("/usr/share/", "/usr/lib/", "/usr/bin/", "/usr/local/share/", "/opt/")   # as desktop_client.py
MAX_DEREF = 64 * 1024 * 1024     # a link into $HOME outside the set is copied in, up to this much per link
MAX_SCRIPT = 256 * 1024          # well under the size up to which lab-backup redacts a file
WORD = re.compile(r"[~$\w{}./@+-]+")


def read_text(path: str) -> str | None:
    try:
        with open(path, "rb") as fh:
            data = fh.read(4 * MAX_SCRIPT)
    except OSError:
        return None
    return None if b"\0" in data else data.decode("utf-8", "replace")


def candidates(home: str) -> dict[str, str]:
    """name -> text of every script in ~/.local/bin that may travel."""
    folder, out = os.path.join(home, BIN), {}
    try:
        entries = sorted(os.scandir(folder), key=lambda e: e.name)
    except OSError:
        return out
    for e in entries:
        if not e.is_file(follow_symlinks=False) or e.stat(follow_symlinks=False).st_size > MAX_SCRIPT:
            continue
        text = read_text(e.path)
        if text and text.startswith("#!"):
            out[e.name] = text
    return out


def named_in(text: str, names) -> set[str]:
    """The names a config or script runs: bare (found through PATH) or by a path that ends in .local/bin/NAME."""
    found = set()
    for line in text.splitlines():
        if line.lstrip().startswith(("#", ";")):
            continue
        for word in WORD.findall(line):
            folder, _, base = word.rpartition("/")
            if base in names and (not folder or folder == BIN or folder.endswith("/" + BIN)):
                found.add(base)
    return found


def launcher_texts(tree: str):
    for rel in LAUNCHERS:
        top = os.path.join(tree, rel)
        paths = [top] if os.path.isfile(top) else [os.path.join(d, f) for d, _, fs in os.walk(top) for f in fs]
        for p in paths:
            if ".bak" in os.path.basename(p) or os.path.islink(p):
                continue
            text = read_text(p)
            if text:
                yield text


def add_scripts(home: str, tree: str) -> list[str]:
    have = candidates(home)
    if not have:
        return []
    todo = set().union(*(named_in(t, have) for t in launcher_texts(tree)))
    taken: set[str] = set()
    while todo:
        name = todo.pop()
        taken.add(name)
        todo |= named_in(have[name], have) - taken
    dest = os.path.join(tree, BIN)
    for name in taken:
        os.makedirs(dest, exist_ok=True)
        src, dst = os.path.join(home, BIN, name), os.path.join(dest, name)
        if os.path.lexists(dst):
            continue
        with open(src, "rb") as i, open(dst, "wb") as o:
            o.write(i.read())
        os.chmod(dst, 0o755 if os.stat(src).st_mode & 0o100 else 0o644)
    return sorted(taken)


def _inside(path: str, root: str) -> bool:
    return path == root or path.startswith(root.rstrip("/") + "/")


def _size(path: str) -> int:
    if os.path.isfile(path):
        return os.path.getsize(path)
    total = 0
    for d, _, fs in os.walk(path):
        for f in fs:
            p = os.path.join(d, f)
            if not os.path.islink(p):
                total += os.path.getsize(p)
    return total


def convert_links(home: str, tree: str) -> list[str]:
    """A client refuses any link in the set (it could point anywhere), so links leave as data. Resolved on THIS host:
    a link into the set becomes a relative entry of .lab-desktop-links.json; one into $HOME outside the set is copied
    in (its content is what the look uses); one to a system file (/usr/share/icons/..., an installed theme) becomes an
    absolute entry the client recreates only if it has that file; a broken one, or one elsewhere, is dropped.
    Returns notes for the log."""
    home = os.path.realpath(home)
    manifest, notes = {}, []
    for _ in range(8):                                   # copied-in folders can hold links of their own
        found = []
        for d, dirs, files in os.walk(tree):
            for name in files + dirs:
                p = os.path.join(d, name)
                if os.path.islink(p):
                    found.append(os.path.relpath(p, tree))
        if not found:
            break
        for rel in sorted(found):
            p = os.path.join(tree, rel)
            if not os.path.islink(p):                      # a folder above it was already replaced
                continue
            real = os.path.realpath(os.path.join(home, rel))
            os.unlink(p)
            if not os.path.exists(real):
                notes.append(f"dropped broken link {rel}")
            elif _inside(real, home):
                real_rel = os.path.relpath(real, home)
                if os.path.lexists(os.path.join(tree, real_rel)) and not _inside(os.path.join(tree, real_rel), p):
                    manifest[rel] = os.path.relpath(real_rel, os.path.dirname(rel) or ".")
                elif _size(real) <= MAX_DEREF:
                    if os.path.isdir(real):
                        shutil.copytree(real, p, symlinks=True)
                    else:
                        shutil.copyfile(real, p)
                        shutil.copymode(real, p)
                    notes.append(f"copied in {rel} (a link to ~/{real_rel})")
                else:
                    notes.append(f"dropped link {rel}: ~/{real_rel} is over {MAX_DEREF >> 20} MB")
            elif (real + "/").startswith(SYSTEM_LINK_PREFIXES):
                manifest[rel] = real
            else:
                notes.append(f"dropped link {rel}: points outside $HOME")
    if manifest:
        with open(os.path.join(tree, ".lab-desktop-links.json"), "w", encoding="utf-8") as fh:
            json.dump(manifest, fh, indent=0, sort_keys=True)
    return notes


def drop_tabby_vault(tree: str) -> bool:
    """Tabby's config.yaml may hold its encrypted vault (SSH passwords, keys): never published (the redactor would only
    mangle it, and it is this host's); the client keeps its own (desktop_client.keep_tabby_vault)."""
    p = os.path.join(tree, ".config/tabby/config.yaml")
    if not os.path.isfile(p) or os.path.islink(p):
        return False
    with open(p, encoding="utf-8", errors="surrogateescape") as fh:
        lines = fh.read().split("\n")
    out, inblock, dropped = [], False, False
    for line in lines:
        if re.match(r"^vault\s*:", line):
            inblock = dropped = True
            continue
        if inblock and line and not line[0].isspace() and not line.startswith("#"):
            inblock = False
        if not inblock:
            out.append(line)
    if dropped:
        with open(p, "w", encoding="utf-8", errors="surrogateescape") as fh:
            fh.write("\n".join(out))
    return dropped


ASSIGN = re.compile(
    r"^(?P<indent>[ \t]*)(?P<export>(?:export|declare[ \t]+-x|typeset[ \t]+-x)[ \t]+)?"
    r"(?P<name>[A-Za-z_][A-Za-z0-9_]*)="
    r"(?P<val>\"[^\"]*\"|'[^']*'|[^\s\"';&|]*)[ \t]*;?[ \t]*(?:#.*)?$")
PLACEHOLDER = re.compile(r"^__REDACTED[A-Z_]*__$")
CREDENTIAL = re.compile(SENSITIVE_NAME, re.IGNORECASE)


def neutralise(text: str) -> str:
    out, continued = [], False
    for line in text.split("\n"):
        m = None if continued else ASSIGN.match(line)
        continued = line.endswith("\\")
        if m:
            val = m.group("val").strip("\"'")
            why = ""
            if m.group("name").startswith("LAB_BACKUP_"):
                why = "set per host"
            elif PLACEHOLDER.match(val) or (not val and m.group("export") and CREDENTIAL.search(m.group("name"))):
                why = "a credential"
            if why:
                line = f"{m.group('indent')}: # [lab-desktop] {why}, not synced: {line.strip()}"
        out.append(line)
    return "\n".join(out)


def main(argv: list[str]) -> int:
    if len(argv) == 4 and argv[1] == "scripts":
        for name in add_scripts(argv[2], argv[3]):
            print(name)
        return 0
    if len(argv) == 4 and argv[1] == "links":
        for note in convert_links(argv[2], argv[3]):
            print(note)
        if drop_tabby_vault(argv[3]):
            print("left out Tabby's vault (it stays on this host)")
        return 0
    if len(argv) >= 3 and argv[1] == "shell-env":
        for path in argv[2:]:
            with open(path, encoding="utf-8", errors="surrogateescape", newline="") as fh:
                text = fh.read()
            new = neutralise(text)
            if new != text:
                with open(path, "w", encoding="utf-8", errors="surrogateescape", newline="") as fh:
                    fh.write(new)
        return 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))

#!/usr/bin/env python3
"""desktop_client.py - the receiving side of the desktop sync: which features of a verified desktop set to apply, and
how to make them fit this host. Used by `lab-backup desktop` (role sync, from its timer) and by `lab-desktop` (the
feature picker the user runs).

    desktop_client.py check TAR                       refuse a set with an absolute, .., link or device entry
    desktop_client.py auto STATE HOME                 the timer's step after it verified and saved the set as pending:
                                                      apply the user's saved pick, or wait for one (prints a JSON note)

The flow on a client: the timer fetches the set the source published, checks its sha256 against the one the
controller passed on, and keeps it in STATE/desktop-pending/. Nothing is applied until the user has picked features
once in `lab-desktop`; from then on each new set applies those features on its own ("auto"), or waits for the user
again ("ask"). A feature the source adds later is never applied before the user ticks it.

Applying is a merge, never a wipe: files the set does not carry are left alone; every file it replaces is copied to
STATE/desktop-previous/<time>/ first (`lab-desktop --undo` puts the last batch back). Host fixes (on by default):
  - the source's home path becomes this user's (always);
  - a program an i3 / polybar config or a synced script runs that this host lacks is swapped for an installed
    equivalent (desktop-features.json "alternatives"), an absolute path that moved is pointed at where it is here,
    a ~/.local/bin script is called by its full path (a display manager's session often lacks ~/.local/bin in PATH),
    i3exit gets a lab fallback, and a distro's own autostart (pamac-tray, cachyos-hello, ...) is commented out. Each
    changed line keeps the original above it as a "[lab-desktop] was:" comment;
  - a config of this host that the program would read INSTEAD of the synced one (picom reads ~/.config/picom.conf
    before ~/.config/picom/picom.conf) is moved aside, so the synced look is the one that shows;
  - links: a link here that is broken is replaced; one that points inside $HOME is written through (your dotfiles
    repo keeps working); one that points outside $HOME is skipped. Links the source had travel as a manifest
    (.lab-desktop-links.json) and are recreated only inside $HOME or to an existing system file.
"""

from __future__ import annotations

import fcntl
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import time

sys.dont_write_bytecode = True   # installed root-owned under /opt

HERE = os.path.dirname(os.path.abspath(__file__))
SPEC_FILE = os.environ.get("LAB_DESKTOP_FEATURES") or os.path.join(HERE, "..", "config", "desktop-features.json")
META, LINKS = ".lab-desktop-meta.json", ".lab-desktop-links.json"
OTHER = {"id": "other", "label": "Everything else in the set", "default": False, "paths": [], "needs": {}}
CHOICE_REL = ".config/lab-backup/desktop-choice.json"
SYSTEM_LINK_PREFIXES = ("/usr/share/", "/usr/lib/", "/usr/bin/", "/usr/local/share/", "/opt/")
# programs read the first of these that exists: the synced one must not lose to an older one of this host
SHADOWS = [[".config/picom.conf", ".config/picom/picom.conf", ".picom.conf"],
           [".config/polybar/config.ini", ".config/polybar/config"],
           [".config/i3/config", ".i3/config"]]
I3_CONFIGS = (".config/i3/config", ".i3/config")
I3_EXIT = """#!/bin/sh
# i3exit fallback (lab-backup desktop sync): the synced i3 config calls i3exit, which this host does not have.
lock() { if command -v blurlock >/dev/null; then blurlock; elif command -v i3lock-fancy >/dev/null; then i3lock-fancy; else i3lock -c 1d1f21; fi; }
case "$1" in
  lock) lock ;;
  logout) i3-msg exit ;;
  switch_user) dm-tool switch-to-greeter 2>/dev/null || loginctl lock-session ;;
  suspend) lock & sleep 1; systemctl suspend ;;
  hibernate) lock & sleep 1; systemctl hibernate ;;
  reboot) systemctl reboot ;;
  shutdown) systemctl poweroff ;;
  *) echo "usage: $0 lock|logout|switch_user|suspend|hibernate|reboot|shutdown" >&2; exit 2 ;;
esac
"""

I3_EXEC = re.compile(r"^(?P<pre>\s*(?:(?:bindsym|bindcode)\s+(?:\S+\s+)*?)?exec(?:_always)?\s+(?:--no-startup-id\s+)?)"
                     r"(?P<q>[\"']?)(?P<cmd>[^\s\"';,]+)")
POLY_EXEC = re.compile(r"^(?P<pre>\s*(?:exec|exec-if|click-(?:left|middle|right)|double-click-(?:left|middle|right)"
                       r"|scroll-(?:up|down))\s*=\s*)(?P<q>[\"']?)(?P<cmd>[^\s\"';]+)")
SH_EXEC = re.compile(r"^(?P<pre>\s*(?:(?:exec|nohup|setsid)\s+)*)(?P<q>)(?P<cmd>(?:/|\$HOME/|~/)[^\s\"';|&]+)")
TABBY = ".config/tabby/config.yaml"
GTK_THEME = re.compile(r"^\s*gtk-(theme|icon-theme|cursor-theme)-name\s*=\s*\"?([^\"\n]+?)\"?\s*$", re.M)


class Unsafe(Exception):
    pass


# ---------------------------------------------------------------------------------------------------- spec + state
def load_spec(path: str | None = None) -> dict:
    with open(path or SPEC_FILE, encoding="utf-8") as fh:
        spec = json.load(fh)
    spec["features"] = [dict(f, needs=f.get("needs") or {}) for f in spec.get("features", [])] + [dict(OTHER)]
    return spec


def feature_of(rel: str, spec: dict) -> str:
    for f in spec["features"]:
        for p in f["paths"]:
            if rel == p or rel.startswith(p.rstrip("/") + "/"):
                return f["id"]
    return "other"


def choice_path(home: str) -> str:
    return os.path.join(home, CHOICE_REL)


def load_choice(home: str) -> dict | None:
    try:
        with open(choice_path(home), encoding="utf-8") as fh:
            c = json.load(fh)
    except (OSError, ValueError):
        return None
    if not isinstance(c, dict) or not isinstance(c.get("features"), list):
        return None
    c["mode"] = c.get("mode") if c.get("mode") in ("auto", "ask") else "auto"
    c["fixes"] = c.get("fixes") is not False
    c["known"] = [x for x in c.get("known", []) if isinstance(x, str)]
    return c


def save_choice(home: str, features, mode: str, fixes: bool, known) -> None:
    path = choice_path(home)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    doc = {"features": sorted(set(features)), "mode": mode, "fixes": bool(fixes), "known": sorted(set(known)),
           "time": int(time.time())}
    with open(path + ".tmp", "w", encoding="utf-8") as fh:
        json.dump(doc, fh, indent=1)
    os.replace(path + ".tmp", path)


def pending_dir(state: str) -> str:
    return os.path.join(state, "desktop-pending")


def load_pending(state: str) -> dict | None:
    """The verified set the timer saved, re-hashed: None when there is none, or it no longer matches its record."""
    d = pending_dir(state)
    try:
        with open(os.path.join(d, "pending.json"), encoding="utf-8") as fh:
            info = json.load(fh)
    except (OSError, ValueError):
        return None
    tar = os.path.join(d, "desktop.tar")
    if not re.fullmatch(r"[0-9a-f]{64}", str(info.get("sha256", ""))) or not os.path.isfile(tar):
        return None
    import hashlib
    h = hashlib.sha256()
    with open(tar, "rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            h.update(block)
    if h.hexdigest() != info["sha256"]:
        return None
    info["tar"] = tar
    return info


def save_pending_note(state: str, **kw) -> None:
    path = os.path.join(pending_dir(state), "pending.json")
    try:
        with open(path, encoding="utf-8") as fh:
            info = json.load(fh)
    except (OSError, ValueError):
        return
    info.update(kw)
    with open(path + ".tmp", "w", encoding="utf-8") as fh:
        json.dump(info, fh)
    os.replace(path + ".tmp", path)


def os_release(path: str | None = None) -> str:
    path = path or os.environ.get("LAB_DESKTOP_OS_RELEASE") or "/etc/os-release"
    vals = {}
    try:
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                k, _, v = line.strip().partition("=")
                vals[k] = v.strip("\"'")
    except OSError:
        pass
    return vals.get("NAME") or vals.get("ID") or "Linux"


# ---------------------------------------------------------------------------------------------------- the set
def check_tar(path: str) -> list[str]:
    """Raise Unsafe on an entry that could escape or is not a plain file or folder; return the executable files."""
    execs = []
    with tarfile.open(path) as t:
        for m in t.getmembers():
            if m.name.startswith("/") or ".." in m.name.split("/") or not (m.isfile() or m.isdir()):
                raise Unsafe(f"unsafe entry: {m.name!r}")
            if m.isfile() and (m.mode & 0o100):
                execs.append(m.name[2:] if m.name.startswith("./") else m.name)
    return sorted(set(execs))


def extract(path: str, dest: str) -> dict:
    """Unpack a checked set into dest (permissions dropped); returns meta, links and the executables' names."""
    execs = set(check_tar(path))
    os.makedirs(dest, exist_ok=True)
    with tarfile.open(path) as t:
        for m in t.getmembers():
            rel = m.name[2:] if m.name.startswith("./") else m.name
            if not rel or rel == ".":
                continue
            out = os.path.join(dest, rel)
            if m.isdir():
                os.makedirs(out, exist_ok=True)
                continue
            os.makedirs(os.path.dirname(out), exist_ok=True)
            src = t.extractfile(m)
            with open(out, "wb") as fh:
                shutil.copyfileobj(src, fh)
            os.chmod(out, 0o644)
    meta, links = {}, {}
    for name, box in ((META, "meta"), (LINKS, "links")):
        p = os.path.join(dest, name)
        if os.path.isfile(p):
            try:
                with open(p, encoding="utf-8") as fh:
                    val = json.load(fh)
                if box == "meta" and isinstance(val, dict):
                    meta = val
                elif box == "links" and isinstance(val, dict):
                    links = {str(k): str(v) for k, v in val.items()}
            except (OSError, ValueError):
                pass
            os.remove(p)
    return {"meta": meta, "links": links, "execs": execs}


def walk_files(tree: str):
    """Every file (and link) under tree, relative; a link to a folder is listed, never entered."""
    for d, dirs, files in os.walk(tree):
        dirs.sort()
        for f in sorted(files) + sorted(x for x in dirs if os.path.islink(os.path.join(d, x))):
            yield os.path.relpath(os.path.join(d, f), tree)


def is_text(data: bytes) -> bool:
    if b"\0" in data[:8192]:
        return False
    try:
        data[:65536].decode("utf-8")
        return True
    except UnicodeDecodeError:
        return False


def remap(data: bytes, src_home: str, home: str) -> bytes:
    if not src_home or src_home == home or not src_home.startswith("/"):
        return data
    s, h = src_home.encode(), home.encode()
    data = data.replace(s + b"/", h + b"/")
    return re.sub(re.escape(s) + rb"(?![\w./-])", h.replace(b"\\", b"\\\\"), data)


def inside(path: str, home: str) -> bool:
    return path == home or path.startswith(home.rstrip("/") + "/")


# ---------------------------------------------------------------------------------------------------- host fixes
class Host:
    """What this host has: commands on PATH (plus ~/.local/bin and the scripts the set brings)."""

    def __init__(self, home: str, incoming=()):
        self.home = home
        path = os.environ.get("LAB_DESKTOP_PATH")
        dirs = path.split(":") if path is not None else (os.environ.get("PATH", "").split(":") + ["/usr/local/bin", "/usr/bin", "/bin"])
        self.dirs = [d for d in dict.fromkeys(dirs) if d]
        self.local_bin = os.path.join(home, ".local/bin")
        self.rels = set(incoming)                     # what the set will write under $HOME
        self.incoming = {r[len(".local/bin/"):] for r in self.rels if r.startswith(".local/bin/") and r.count("/") == 2}

    def which(self, name: str) -> str | None:
        """Full path of a bare command name, or None."""
        if name in self.incoming:
            return os.path.join(self.local_bin, name)
        for d in self.dirs:
            p = os.path.join(d, name)
            if os.path.isfile(p) and os.access(p, os.X_OK):
                return p
        p = os.path.join(self.local_bin, name)
        if os.path.isfile(p) and os.access(p, os.X_OK):
            return p
        return None

    def has(self, cmd: str) -> bool:
        if cmd.startswith("/"):
            if inside(cmd, self.home) and os.path.relpath(cmd, self.home) in self.rels:
                return True
            return os.path.isfile(cmd) and os.access(cmd, os.X_OK)
        return self.which(cmd) is not None


def fix_kind(rel: str) -> str | None:
    if rel in I3_CONFIGS:
        return "i3"
    if rel.startswith(".config/polybar/") and rel.endswith((".ini", "/config")):
        return "polybar"
    if rel.startswith(".local/bin/") or (rel.endswith(".sh") and rel.startswith((".config/", ".local/"))):
        return "sh"
    return None


def adapt(text: str, kind: str, host: Host, spec: dict, notes: list, extras: dict) -> str:
    """Point the programs a config or script runs at what this host has. Appends (what, detail) to notes."""
    rx = {"i3": I3_EXEC, "polybar": POLY_EXEC, "sh": SH_EXEC}[kind]
    comment = ";" if kind == "polybar" else "#"
    groups = [g for g in spec.get("alternatives", []) if isinstance(g, list)]
    distro_only = set(spec.get("distro_only", []))
    fallbacks = spec.get("fallbacks", {})
    out = []
    for line in text.split("\n"):
        s = line.lstrip()
        if s.startswith(("#", ";")) or "[lab-desktop]" in line:
            out.append(line)
            continue
        m = rx.match(line)
        if not m:
            out.append(line)
            continue
        cmd = m.group("cmd")
        exp = cmd.replace("$HOME/", host.home + "/").replace("~/", host.home + "/", 1) if cmd.startswith(("$HOME/", "~/")) else cmd
        name = os.path.basename(exp)
        new = None
        if host.has(exp):
            # a bare ~/.local/bin script: call it by full path (a display manager's session may lack it on PATH)
            if kind != "sh" and not exp.startswith("/"):
                w = host.which(exp)
                if w and w.startswith(host.local_bin + "/") and not any(os.path.isfile(os.path.join(d, exp)) for d in host.dirs):
                    new = w
            if new is None:
                out.append(line)
                continue
            why = f"{name} is in ~/.local/bin"
        else:
            why = f"{cmd} is not on this host"
            if exp.startswith("/") and host.which(name):
                new = host.which(name)
            else:
                for g in groups:
                    if cmd in g or name in g or exp in g:
                        new = next((c if c.startswith("/") else host.which(c) for c in g
                                    if c not in (cmd, name, exp) and host.has(c)), None)
                        if new:
                            break
                if new is None and name in fallbacks:
                    new = os.path.join(host.home, fallbacks[name])
                    extras[fallbacks[name]] = I3_EXIT if name == "i3exit" else ""
        if new is None:
            if name in distro_only and kind == "i3" and re.match(r"\s*exec(_always)?\s", line):
                out.append(f"{line[:len(line) - len(s)]}{comment} [lab-desktop] {name} belongs to the source's distro, not this one: {s}")
                notes.append(("off", f"{name}: autostart commented out (not on this distro)"))
            else:
                out.append(line)
                notes.append(("missing", name))
            continue
        a, b = m.span("cmd")
        out.append(f"{line[:len(line) - len(s)]}{comment} [lab-desktop] was ({why}): {s}")
        out.append(line[:a] + new + line[b:])
        notes.append(("fixed", f"{cmd} -> {new.replace(host.home, '~')}"))
    return "\n".join(out)


def yaml_block(text: str, key: str) -> tuple[str, str]:
    """(text without the top-level `key:` block, that block). Enough YAML for Tabby's flat top-level keys."""
    lines, keep, block, inblock = text.split("\n"), [], [], False
    for line in lines:
        if re.match(rf"^{re.escape(key)}\s*:", line):
            inblock = True
        elif inblock and line and not line[0].isspace() and not line.startswith("#"):
            inblock = False
        (block if inblock else keep).append(line)
    return "\n".join(keep), "\n".join(block)


def keep_tabby_vault(data: bytes, dst: str) -> bytes:
    """Tabby's encrypted vault is this host's own: the synced settings never carry one (the publisher drops it), and the
    one already here is kept."""
    text, _ = yaml_block(data.decode("utf-8", "surrogateescape"), "vault")
    try:
        with open(dst, encoding="utf-8", errors="surrogateescape") as fh:
            _, mine = yaml_block(fh.read(), "vault")
    except OSError:
        mine = ""
    if mine.strip():
        text = text.rstrip("\n") + "\n" + mine.rstrip("\n") + "\n"
    return text.encode("utf-8", "surrogateescape")


def theme_notes(text: str, home: str) -> list:
    """GTK theme / icon / cursor names a settings.ini uses that this host does not have."""
    out = []
    for kind, name in GTK_THEME.findall(text):
        sub = "themes" if kind == "theme" else "icons"
        places = [os.path.join(home, "." + sub), os.path.join(home, ".local/share", sub), os.path.join("/usr/share", sub)]
        if not any(os.path.isdir(os.path.join(p, name)) for p in places):
            out.append(("missing-theme", f"{kind.replace('-', ' ')} '{name}'"))
    return out


# ---------------------------------------------------------------------------------------------------- the plan
class Item:
    __slots__ = ("rel", "feature", "kind", "status", "reason", "data", "mode", "dst", "target")

    def __init__(self, rel, feature, kind, status, reason="", data=None, mode=0o644, dst=None, target=None):
        self.rel, self.feature, self.kind, self.status, self.reason = rel, feature, kind, status, reason
        self.data, self.mode, self.dst, self.target = data, mode, dst, target

    def as_dict(self):
        return {"rel": self.rel, "feature": self.feature, "kind": self.kind, "status": self.status, "reason": self.reason}


def plan(tree: str, home: str, ext: dict, spec: dict, fixes: bool = True) -> dict:
    """Everything applying the set would do, per feature, without touching $HOME."""
    home = os.path.realpath(home)
    src_home = str(ext["meta"].get("home", ""))
    host = Host(home, list(walk_files(tree)) + list(ext["links"]) + list(spec.get("fallbacks", {}).values()))
    items, notes, extras = [], {}, {}
    for rel in walk_files(tree):
        feat = feature_of(rel, spec)
        with open(os.path.join(tree, rel), "rb") as fh:
            data = fh.read()
        if is_text(data):
            data = remap(data, src_home, home)
            text = data.decode("utf-8", "surrogateescape")
            kind = fix_kind(rel)
            fnotes = notes.setdefault(feat, [])
            if kind and fixes:
                new = adapt(text, kind, host, spec, fnotes, extras)
                data = new.encode("utf-8", "surrogateescape")
            if rel.endswith("settings.ini") and rel.startswith(".config/gtk-"):
                fnotes.extend(theme_notes(text, home))
            if rel == TABBY:
                data = keep_tabby_vault(data, os.path.realpath(os.path.join(home, rel)))
        mode = 0o755 if rel in ext["execs"] else 0o644
        items.append(file_item(rel, feat, data, mode, home))
    for rel, body in sorted(extras.items()):
        if not any(i.rel == rel for i in items):
            items.append(file_item(rel, feature_of(I3_CONFIGS[0], spec), body.encode(), 0o755, home))
    for rel, target in sorted(ext["links"].items()):
        items.append(link_item(rel, target, feature_of(rel, spec), home))
    have = {i.rel for i in items}
    for group in SHADOWS:
        provided = [k for k, r in enumerate(group) if r in have]
        if not provided or group[0] == ".config/i3/config":
            continue
        for r in group[:provided[0]]:
            p = os.path.join(home, r)
            if os.path.isfile(p) and not os.path.islink(p):
                items.append(Item(r, feature_of(group[provided[0]], spec), "shadow", "move",
                                  f"read before the synced {group[provided[0]]}: moved aside", dst=p))
    # missing programs per feature, with the package that has them when known
    needs = {}
    for f in spec["features"]:
        needs.update({k: v for k, v in f["needs"].items()})
    missing = {}
    for feat, ns in notes.items():
        for what, detail in ns:
            if what == "missing":
                missing.setdefault(feat, {})[detail] = needs.get(detail, "")
    for f in spec["features"]:      # the feature's own program (i3, polybar, picom, ...)
        if f["id"] in f["needs"] and any(i.feature == f["id"] for i in items) and not host.has(f["id"]):
            missing.setdefault(f["id"], {})[f["id"]] = f["needs"][f["id"]]
    return {"items": items, "notes": notes, "missing": missing, "src_home": src_home,
            "source": str(ext["meta"].get("host", "")), "source_os": str(ext["meta"].get("os", ""))}


def file_item(rel, feat, data, mode, home) -> Item:
    dst = os.path.join(home, rel)
    parent = os.path.realpath(os.path.dirname(dst))
    if not inside(parent, home):
        return Item(rel, feat, "file", "skip", "its folder here is a link that leaves $HOME")
    reason = ""
    if os.path.islink(dst):
        real = os.path.realpath(dst)
        if not os.path.exists(dst):
            reason = "broken link here: replaced"
        elif inside(real, home) and os.path.isfile(real):
            dst, reason = real, f"written through the link to ~/{os.path.relpath(real, home)}"
        else:
            return Item(rel, feat, "file", "skip", "a link here points outside $HOME: left alone")
    elif os.path.isdir(dst):
        return Item(rel, feat, "file", "skip", "a folder here has this name: left alone")
    if os.path.isfile(dst) and not os.path.islink(dst):
        try:
            with open(dst, "rb") as fh:
                same = fh.read() == data
        except OSError:
            same = False
        if same:
            st = "mode" if mode == 0o755 and not os.access(dst, os.X_OK) else "same"
            return Item(rel, feat, "file", st, reason, data, mode, dst)
        return Item(rel, feat, "file", "changed", reason, data, mode, dst)
    return Item(rel, feat, "file", "changed" if reason else "new", reason, data, mode, dst)


def link_item(rel, target, feat, home) -> Item:
    dst = os.path.join(home, rel)
    if rel.startswith("/") or ".." in rel.split("/"):
        return Item(rel, feat, "link", "skip", "unsafe link name")
    if target.startswith("/"):
        if not (target.rstrip("/") + "/").startswith(SYSTEM_LINK_PREFIXES) or ".." in target.split("/"):
            return Item(rel, feat, "link", "skip", "points outside $HOME and the system folders")
        if not os.path.exists(target):
            return Item(rel, feat, "link", "skip", f"{target} is not on this host (install what provides it)")
    else:
        real = os.path.realpath(os.path.join(os.path.dirname(dst), target))
        if not inside(real, home):
            return Item(rel, feat, "link", "skip", "would point outside $HOME")
    if not inside(os.path.realpath(os.path.dirname(dst)), home):
        return Item(rel, feat, "link", "skip", "its folder here is a link that leaves $HOME")
    if os.path.islink(dst):
        if os.readlink(dst) == target:
            return Item(rel, feat, "link", "same", target=target, dst=dst)
        return Item(rel, feat, "link", "changed", "link retargeted", target=target, dst=dst)
    if os.path.isdir(dst):
        return Item(rel, feat, "link", "skip", "a folder here has this name: left alone")
    return Item(rel, feat, "link", "changed" if os.path.exists(dst) else "new",
                "a file here becomes the source's link" if os.path.exists(dst) else "", target=target, dst=dst)


def summary(p: dict, spec: dict) -> list[dict]:
    """One row per feature the set carries: counts, fixes and what is missing."""
    rows = []
    for f in spec["features"]:
        its = [i for i in p["items"] if i.feature == f["id"]]
        if not its:
            continue
        c = {k: sum(1 for i in its if i.status == k) for k in ("new", "changed", "same", "skip", "move", "mode")}
        ns = p["notes"].get(f["id"], [])
        rows.append({"id": f["id"], "label": f["label"], "default": bool(f.get("default")), "files": len(its), **c,
                     "fixed": list(dict.fromkeys(d for w, d in ns if w in ("fixed", "off"))),
                     "themes": list(dict.fromkeys(d for w, d in ns if w == "missing-theme")),
                     "missing": p["missing"].get(f["id"], {}),
                     "notes": sorted({i.reason for i in its if i.reason})})
    return rows


# ---------------------------------------------------------------------------------------------------- apply
def apply(p: dict, chosen, home: str, state: str) -> dict:
    """Do what the plan says for the chosen features. Replaced files go to STATE/desktop-previous/<time>/."""
    chosen = set(chosen)
    os.makedirs(state, exist_ok=True)
    with open(os.path.join(state, "desktop-apply.lock"), "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)          # the timer and lab-desktop never apply at the same time
        return _apply(p, chosen, home, state)


def _apply(p: dict, chosen: set, home: str, state: str) -> dict:
    prev = os.path.join(state, "desktop-previous", time.strftime("%Y%m%d-%H%M%S"))
    n = 1
    while os.path.exists(prev):                   # two applies in the same second keep separate undo batches
        prev = os.path.join(state, "desktop-previous", time.strftime("%Y%m%d-%H%M%S") + f"-{n}")
        n += 1
    home = os.path.realpath(home)
    changed = 0

    def keep(path):
        if not os.path.lexists(path):
            return
        rel = os.path.relpath(path, home)
        dst = os.path.join(prev, rel)
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        if os.path.islink(path):
            os.symlink(os.readlink(path), dst)
        else:
            shutil.copy2(path, dst)

    for i in p["items"]:
        if i.feature not in chosen or i.status in ("same", "skip"):
            continue
        if i.kind == "file":
            if i.status == "mode":
                os.chmod(i.dst, 0o755)
                changed += 1
                continue
            path = i.dst
            if os.path.islink(path):                  # a broken link: keep it, then replace it with the file
                keep(path)
                os.unlink(path)
            else:
                keep(path)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path + ".lab-new", "wb") as fh:
                fh.write(i.data)
            os.chmod(path + ".lab-new", i.mode)
            os.replace(path + ".lab-new", path)
            changed += 1
        elif i.kind == "link":
            keep(i.dst)
            os.makedirs(os.path.dirname(i.dst), exist_ok=True)
            tmp = i.dst + ".lab-new"
            if os.path.lexists(tmp):
                os.unlink(tmp)
            os.symlink(i.target, tmp)
            os.replace(tmp, i.dst)
            changed += 1
        elif i.kind == "shadow":
            keep(i.dst)
            os.unlink(i.dst)
            changed += 1
    return {"files": changed, "previous": os.path.basename(prev) if os.path.isdir(prev) else ""}


def undo(home: str, state: str) -> dict:
    """Put back the files the last apply replaced (or moved aside)."""
    root = os.path.join(state, "desktop-previous")
    try:
        last = sorted(os.listdir(root))[-1]
    except (OSError, IndexError):
        return {"files": 0, "previous": ""}
    base, n = os.path.join(root, last), 0
    home = os.path.realpath(home)
    for rel in walk_files(base) if os.path.isdir(base) else []:
        src, dst = os.path.join(base, rel), os.path.join(home, rel)
        if not inside(os.path.realpath(os.path.dirname(dst)), home):
            continue
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        if os.path.lexists(dst) and (os.path.islink(dst) or os.path.isfile(dst)):
            os.unlink(dst)
        if os.path.islink(src):
            os.symlink(os.readlink(src), dst)
        else:
            shutil.copy2(src, dst)
        n += 1
    shutil.rmtree(base, ignore_errors=True)
    return {"files": n, "previous": last}


def notify(summary_text: str, body: str) -> None:
    """A desktop notification, best effort (the timer runs outside the session: point it at the session bus)."""
    if not shutil.which("notify-send"):
        return
    env = dict(os.environ)
    bus = f"/run/user/{os.getuid()}/bus"
    if "DBUS_SESSION_BUS_ADDRESS" not in env and os.path.exists(bus):
        env["DBUS_SESSION_BUS_ADDRESS"] = f"unix:path={bus}"
    try:
        subprocess.run(["notify-send", "-a", "lab desktop sync", "-i", "preferences-desktop-theme", summary_text, body],
                       env=env, timeout=5, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
    except (OSError, subprocess.SubprocessError):
        pass


# ---------------------------------------------------------------------------------------------------- the timer's step
def auto(state: str, home: str) -> dict:
    spec = load_spec()
    info = load_pending(state)
    if not info:
        return {"ok": False, "files": 0, "note": "the saved desktop set is missing or does not match its hash"}
    src = info.get("source", "?")
    tmp = os.path.join(state, "stage", "desktop-client")
    shutil.rmtree(tmp, ignore_errors=True)
    try:
        ext = extract(info["tar"], tmp)
        p = plan(tmp, home, ext, spec, fixes=True)
        available = {r["id"] for r in summary(p, spec)}
        choice = load_choice(home)
        if not choice or choice["mode"] == "ask":
            why = "pick what to apply" if not choice else "your choice is to be asked first"
            if info.get("notified") != info["sha256"]:
                notify(f"New desktop look from {src}", f"Run lab-desktop in a terminal to {why}.")
                save_pending_note(state, notified=info["sha256"])
            return {"ok": True, "files": 0, "waiting": True,
                    "note": f"{src}'s desktop set {info['sha256'][:16]} is waiting: run lab-desktop to {why}"}
        if not choice["fixes"]:
            p = plan(tmp, home, ext, spec, fixes=False)
        chosen = set(choice["features"]) & available
        res = apply(p, chosen, home, state)
        new = sorted(available - set(choice["known"]) - chosen)
        note = f"applied {src}'s set {info['sha256'][:16]} ({', '.join(sorted(chosen)) or 'nothing picked'}): {res['files']} change(s)"
        if res["previous"]:
            note += f"; replaced files saved in {res['previous']}"
        if new:
            note += f"; new in the set, not applied until you tick it in lab-desktop: {', '.join(new)}"
            if info.get("notified") != info["sha256"]:
                notify(f"Desktop look from {src}: new parts", f"{', '.join(new)}: run lab-desktop to add them.")
                save_pending_note(state, notified=info["sha256"])
        save_pending_note(state, applied=info["sha256"])
        return {"ok": True, "files": res["files"], "note": note}
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def main(argv: list[str]) -> int:
    if len(argv) == 3 and argv[1] == "check":
        try:
            print("\n".join(check_tar(argv[2])))
        except (Unsafe, tarfile.TarError) as e:
            print(e, file=sys.stderr)
            return 1
        return 0
    if len(argv) == 4 and argv[1] == "auto":
        res = auto(argv[2], argv[3])
        print(json.dumps(res))
        return 0 if res["ok"] else 1
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))

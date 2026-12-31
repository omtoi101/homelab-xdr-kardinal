#!/usr/bin/env python3
"""identity.py — who a snapshot came from, who is restoring it, and how to remap between them.

A backup taken on laptop1 as user `sam` (home /home/sam) names that user and home all over the
place. On a fresh install with a different user those references are wrong. This module:

  * records the SOURCE identity at capture time          (write-source, image-meta)
  * detects the TARGET identity at restore time          (detect)
  * works out the SOURCE of an older snapshot that has no record (source: SOURCE.json,
    BACKUP-META.json, else the most common /home/<name> in its text files)
  * copies a snapshot to a scratch directory with references rewritten (remap)

Remapping is deliberately conservative (see TEXT RULES). It never touches binary files, never
writes anywhere but the --dest directory, and reports every file it changed or refused to change.

    identity.py detect [--user U] [--home H] [--json|--shell]
    identity.py source SNAPDIR [--json]
    identity.py write-source FILE
    identity.py image-meta --compression C --secrets yes|no --desktop yes|no --root DIR [--name N]
    identity.py remap SNAPDIR --dest DIR [--user U] [--home H] [--map OLD=NEW]... [--plan-only]
                              [--quiet] [--verbose]       exit 10 = nothing to remap

TEXT RULES (what is rewritten inside a text file):
  1. the old home directory, as a whole path component:  /home/sam -> /home/new
     (not /home/admin, not /mnt/home/sam)
  2. the old username in unambiguous spots only:
       user@oldhost, ~user/, `User=sam`, `USER=sam`, `autologin-user=sam`, `--user sam`, `chown sam:`
     A bare `sam` anywhere else is NOT touched: too many words contain it.
  3. /run/user/<olduid> -> /run/user/<newuid>
  4. every explicit --map OLD=NEW with absolute paths on both sides (path prefix, same boundary rule)
BINARY FILES (a NUL byte, invalid UTF-8, or over 8 MiB) are copied verbatim and listed if they
contain the old home. Symlink targets that start with the old home are re-pointed.

Stdlib only, Python 3.8+.
"""
import argparse
import json
import os
import re
import shlex
import shutil
import socket
import sys
from collections import Counter

SOURCE_SCHEMA = "backup_computer.source/1"
META_SCHEMA = "backup_computer.image/1"
EXIT_NOTHING = 10
MAX_TEXT_BYTES = 8 * 1024 * 1024
SCAN_LIMIT_FILES = 4000
NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]{0,63}$")
# Directories (and files) of a snapshot that restore.sh reads; the rest of a checkout is not copied.
SNAPSHOT_PARTS = ("config", "home", "system", "secrets", "packages")
SNAPSHOT_FILES = ("MANIFEST.txt", "SOURCE.json", "BACKUP-META.json")
PLACEHOLDER_NAMES = {"user", "username", "name", "me", "you", "your", "yourname", "example", "foo",
                     "bar", "test", "nobody", "root", "packages", "sources", "srcpackages",
                     "makepkglogs", "custompkgs", "isomountdir", "ubuntu", "build", "builder"}


class IdentityError(ValueError):
    pass


# ----------------------------------------------------------------- validation
def valid_name(s):
    return bool(s) and bool(NAME_RE.match(s))


def valid_path(s):
    return (bool(s) and s.startswith("/") and len(s) < 4096
            and not any(c in s for c in "\x00\n\r\"'\\"))


# ------------------------------------------------------------------ detection
def _passwd_name(uid):
    try:
        import pwd
        return pwd.getpwuid(uid).pw_name
    except Exception:
        return None


def _os_pretty():
    try:
        with open("/etc/os-release", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                if line.startswith("PRETTY_NAME="):
                    return line.split("=", 1)[1].strip().strip('"')
    except OSError:
        pass
    return ""


def detect_current(user=None, home=None):
    """The identity of whoever is running this: $USER/$HOME unless overridden."""
    uid = os.getuid()
    u = user or os.environ.get("USER") or os.environ.get("LOGNAME") or _passwd_name(uid) or ""
    h = home or os.environ.get("HOME") or ""
    if user and not valid_name(user):
        raise IdentityError("--user %r is not a valid account name" % user)
    if home and not valid_path(home):
        raise IdentityError("--home %r is not a plain absolute path" % home)
    return {"user": u, "uid": uid, "gid": os.getgid(), "home": h.rstrip("/") or h,
            "host": socket.gethostname().split(".")[0], "os": _os_pretty()}


def _read_json(path):
    try:
        with open(path, encoding="utf-8") as fh:
            d = json.load(fh)
        return d if isinstance(d, dict) else None
    except (OSError, ValueError):
        return None


def _manifest_host(snap):
    try:
        with open(os.path.join(snap, "MANIFEST.txt"), encoding="utf-8", errors="replace") as fh:
            for line in fh:
                if line.startswith("host:"):
                    return line.split(":", 1)[1].strip()
    except OSError:
        pass
    return ""


def _looks_text(data):
    if b"\0" in data[:8192]:
        return None
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return None


def infer_home_user(snap):
    """Most common /home/<name> in the snapshot's text files -> (name, count) or (None, 0)."""
    counts = Counter()
    seen = 0
    rx = re.compile(r"/home/([A-Za-z_][A-Za-z0-9_.-]*)")
    for part in ("home", "system", "config", "packages"):
        for dp, dns, fns in os.walk(os.path.join(snap, part)):
            dns.sort()
            for fn in sorted(fns):
                p = os.path.join(dp, fn)
                if os.path.islink(p):
                    continue
                seen += 1
                if seen > SCAN_LIMIT_FILES:
                    break
                try:
                    if os.path.getsize(p) > MAX_TEXT_BYTES:
                        continue
                    with open(p, "rb") as fh:
                        text = _looks_text(fh.read())
                except OSError:
                    continue
                if text:
                    for m in rx.finditer(text):
                        name = m.group(1).rstrip(".")
                        if name.lower() not in PLACEHOLDER_NAMES and valid_name(name):
                            counts[name] += 1
    if not counts:
        return None, 0
    name, n = counts.most_common(1)[0]
    return name, n


def source_identity(snap):
    """Who made this snapshot. Always returns a dict with `origin` saying how we know."""
    for fname, origin in (("SOURCE.json", "SOURCE.json"), ("BACKUP-META.json", "BACKUP-META.json")):
        d = _read_json(os.path.join(snap, fname))
        if d and valid_name(str(d.get("user", ""))) and valid_path(str(d.get("home", ""))):
            return {"user": d["user"], "uid": d.get("uid"), "gid": d.get("gid"),
                    "home": str(d["home"]).rstrip("/"), "host": str(d.get("host", "")),
                    "os": str(d.get("os", "")), "origin": origin}
    name, n = infer_home_user(snap)
    host = _manifest_host(snap)
    if name:
        return {"user": name, "uid": None, "gid": None, "home": "/home/" + name, "host": host,
                "os": "", "origin": "inferred from %d reference(s) to /home/%s in the snapshot's text files" % (n, name)}
    return {"user": "", "uid": None, "gid": None, "home": "", "host": host, "os": "",
            "origin": "unknown (no SOURCE.json and no /home/<user> references found)"}


# ---------------------------------------------------------------------- plan
class Plan:
    def __init__(self, src, dst, maps=()):
        self.src, self.dst = src, dst
        self.paths = []      # (old, new) absolute prefixes
        self.users = []      # (old, new) account names
        self.uids = []       # (old, new)
        self.notes = []
        if src.get("home") and dst.get("home") and src["home"] != dst["home"]:
            self.paths.append((src["home"], dst["home"]))
        if src.get("user") and dst.get("user") and src["user"] != dst["user"]:
            self.users.append((src["user"], dst["user"]))
        su, du = src.get("uid"), dst.get("uid")
        if isinstance(su, int) and isinstance(du, int) and su != du:
            self.uids.append((su, du))
        for m in maps:
            if "=" not in m:
                raise IdentityError("--map expects OLD=NEW, got %r" % m)
            old, new = m.split("=", 1)
            if old.startswith("/") and new.startswith("/"):
                if not (valid_path(old) and valid_path(new)):
                    raise IdentityError("--map %r: paths must be plain absolute paths" % m)
                pair = (old.rstrip("/") or "/", new.rstrip("/") or "/")
                if pair[0] == "/":
                    raise IdentityError("--map %r: refusing to remap /" % m)
                if pair not in self.paths:
                    self.paths.append(pair)
            elif valid_name(old) and valid_name(new):
                if (old, new) not in self.users:
                    self.users.append((old, new))
            else:
                raise IdentityError("--map %r: use /old/path=/new/path or oldname=newname" % m)
        # an identity pair that maps to itself is not a remap
        self.paths = [p for p in self.paths if p[0] != p[1]]
        self.users = [p for p in self.users if p[0] != p[1]]
        self.paths.sort(key=lambda p: -len(p[0]))
        self._compile()

    def _compile(self):
        self.path_rx = [(re.compile(r"(?<![A-Za-z0-9_.~-])" + re.escape(o) + r"(?![A-Za-z0-9_-])"), n)
                        for o, n in self.paths]
        self.user_rx = []
        host = self.src.get("host") or ""
        for o, n in self.users:
            e = re.escape(o)
            if host:
                self.user_rx.append((re.compile(r"(?<![A-Za-z0-9_.-])" + e + r"(?=@(?:" + re.escape(host) + r"|localhost)(?![A-Za-z0-9_-]))"), n))
            self.user_rx.append((re.compile(r"~" + e + r"(?=/|\s|$)"), "~" + n))
            self.user_rx.append((re.compile(
                r"(?im)^(\s*(?:export\s+)?(?:USER|LOGNAME|User|Group|username|user|autologin-user|AutoLoginUser)[ \t]*[=:][ \t]*[\"']?)"
                + e + r"(?=[\"']?[ \t]*(?:#.*)?$)"), r"\g<1>" + n.replace("\\", "\\\\")))
            self.user_rx.append((re.compile(r"(?<![A-Za-z0-9_.-])(--user[ =]|chown\s+(?:-[A-Za-z]+\s+)*)" + e + r"(?![A-Za-z0-9_-])"),
                                 r"\g<1>" + n.replace("\\", "\\\\")))
        self.uid_rx = [(re.compile(r"/run/user/%d(?![0-9])" % o), "/run/user/%d" % n) for o, n in self.uids]

    @property
    def empty(self):
        return not (self.paths or self.users or self.uids)

    def apply_text(self, text):
        n = 0
        for rx, new in self.path_rx:
            text, k = rx.subn(lambda m, new=new: new, text)
            n += k
        for rx, new in self.user_rx:
            text, k = rx.subn(new, text)
            n += k
        for rx, new in self.uid_rx:
            text, k = rx.subn(lambda m, new=new: new, text)
            n += k
        return text, n

    def apply_link(self, target):
        for o, n in self.paths:
            if target == o or target.startswith(o + "/"):
                return n + target[len(o):]
        return target

    def old_home_bytes(self):
        return [o.encode() for o, _ in self.paths]

    def describe(self):
        out = []
        for o, n in self.paths:
            out.append("path   %s -> %s" % (o, n))
        for o, n in self.users:
            out.append("user   %s -> %s   (only in unambiguous spots: user@host, ~user/, User=, --user, chown)" % (o, n))
        for o, n in self.uids:
            out.append("uid    %d -> %d   (/run/user/%d)" % (o, n, o))
        return out


# --------------------------------------------------------------------- remap
def _copy_stat(src, dst):
    try:
        shutil.copystat(src, dst, follow_symlinks=False)
    except OSError:
        pass


def remap_tree(snap, dest, plan):
    """Copy the snapshot's restorable parts to `dest`, rewriting references per `plan`.
    Returns a report dict. Never modifies `snap`."""
    rep = {"files": 0, "changed": [], "replacements": 0, "binary_with_old_home": [],
           "too_large": [], "links_changed": 0, "links": 0}
    old_homes = plan.old_home_bytes()
    os.makedirs(dest, mode=0o700, exist_ok=True)
    for fname in SNAPSHOT_FILES:
        p = os.path.join(snap, fname)
        if os.path.isfile(p):
            shutil.copy2(p, os.path.join(dest, fname))
    for part in SNAPSHOT_PARTS:
        root = os.path.join(snap, part)
        if not os.path.isdir(root) or os.path.islink(root):
            continue
        for dp, dns, fns in os.walk(root, followlinks=False):
            dns.sort()
            rel_dir = os.path.relpath(dp, snap)
            out_dir = os.path.join(dest, rel_dir)
            os.makedirs(out_dir, exist_ok=True)
            _copy_stat(dp, out_dir)
            for dn in list(dns):                      # symlinked dirs are links, not directories
                if os.path.islink(os.path.join(dp, dn)):
                    dns.remove(dn)
                    fns.append(dn)
            for fn in sorted(fns):
                p, q = os.path.join(dp, fn), os.path.join(out_dir, fn)
                rel = os.path.join(rel_dir, fn)
                if os.path.islink(p):
                    t = os.readlink(p)
                    nt = plan.apply_link(t)
                    rep["links"] += 1
                    if nt != t:
                        rep["links_changed"] += 1
                    os.symlink(nt, q)
                    continue
                if not os.path.isfile(p):
                    continue                          # sockets, fifos, devices: not part of a snapshot
                rep["files"] += 1
                size = os.path.getsize(p)
                if size > MAX_TEXT_BYTES:
                    shutil.copy2(p, q)
                    rep["too_large"].append(rel)
                    continue
                with open(p, "rb") as fh:
                    data = fh.read()
                text = _looks_text(data)
                if text is None:                      # binary: verbatim, but say if it names the old home
                    if any(o in data for o in old_homes):
                        rep["binary_with_old_home"].append(rel)
                    _write_like(p, q, data)
                    continue
                new, n = plan.apply_text(text)
                if n:
                    rep["changed"].append((rel, n))
                    rep["replacements"] += n
                    _write_like(p, q, new.encode("utf-8"))
                else:
                    _write_like(p, q, data)
    return rep


def _write_like(src, dst, data):
    fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
    _copy_stat(src, dst)


def count_only(snap, plan):
    """Dry numbers without writing a copy (used by --plan-only)."""
    import tempfile
    d = tempfile.mkdtemp(prefix="identity-plan.")
    try:
        return remap_tree(snap, os.path.join(d, "x"), plan)
    finally:
        shutil.rmtree(d, ignore_errors=True)


# ------------------------------------------------------------------- output
def fmt_id(i):
    uid = "" if i.get("uid") in (None, "") else " uid %s" % i["uid"]
    return "%s@%s  home %s%s" % (i.get("user") or "?", i.get("host") or "?", i.get("home") or "?", uid)


def print_report(src, dst, plan, rep, verbose=False, out=None):
    w = (out or sys.stdout).write
    w("identity   source  %s   [%s]\n" % (fmt_id(src), src.get("origin", "")))
    w("           target  %s\n" % fmt_id(dst))
    if src.get("host") and dst.get("host") and src["host"] != dst["host"]:
        w("           host %s -> %s is NOT remapped (system/hostname is never restored; use --map to force a string)\n"
          % (src["host"], dst["host"]))
    if plan.empty:
        w("remap      nothing to do (source and target match)\n")
        return
    w("remap      %s\n" % ("\n           ".join(plan.describe())))
    if rep is None:
        return
    w("           %d text file(s) change (%d replacement(s)) of %d scanned; %d symlink(s) re-pointed of %d\n"
      % (len(rep["changed"]), rep["replacements"], rep["files"], rep["links_changed"], rep["links"]))
    shown = rep["changed"] if verbose else sorted(rep["changed"], key=lambda x: -x[1])[:12]
    for rel, n in shown:
        w("             %-5d %s\n" % (n, rel))
    if not verbose and len(rep["changed"]) > len(shown):
        w("             ... %d more (--verbose lists all)\n" % (len(rep["changed"]) - len(shown)))
    if rep["binary_with_old_home"]:
        w("           %d binary file(s) mention the old home and are left untouched (never remapped blindly):\n"
          % len(rep["binary_with_old_home"]))
        for rel in rep["binary_with_old_home"][:10]:
            w("             %s\n" % rel)
    if rep["too_large"]:
        w("           %d file(s) over 8 MiB copied verbatim, not scanned\n" % len(rep["too_large"]))


# ---------------------------------------------------------------------- CLI
def cmd_detect(a):
    i = detect_current(a.user, a.home)
    if a.shell:
        for k in ("user", "uid", "home", "host"):
            print("ID_%s=%s" % (k.upper(), shlex.quote(str(i[k]))))
    else:
        print(json.dumps(i, indent=2, sort_keys=True))
    return 0


def cmd_source(a):
    i = source_identity(a.snapdir)
    print(json.dumps(i, indent=2, sort_keys=True) if a.json else "%s   [%s]" % (fmt_id(i), i["origin"]))
    return 0


def cmd_write_source(a):
    i = detect_current()
    d = {"schema": SOURCE_SCHEMA, "user": i["user"], "uid": i["uid"], "gid": i["gid"],
         "home": i["home"], "host": i["host"], "os": i["os"]}
    tmp = a.file + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:        # no timestamp: keeps capture idempotent
        json.dump(d, fh, indent=2, sort_keys=True)
        fh.write("\n")
    os.replace(tmp, a.file)
    return 0


def cmd_image_meta(a):
    import datetime
    i = detect_current()
    total = n = 0
    for part in SNAPSHOT_PARTS + ("lib",):
        for dp, _dn, fns in os.walk(os.path.join(a.root, part)):
            for fn in fns:
                try:
                    total += os.lstat(os.path.join(dp, fn)).st_size
                    n += 1
                except OSError:
                    pass
    d = {"schema": META_SCHEMA, "created_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
         "host": i["host"], "user": i["user"], "uid": i["uid"], "gid": i["gid"], "home": i["home"],
         "os": i["os"], "compression": a.compression, "secrets": a.secrets, "desktop": a.desktop,
         "files": n, "uncompressed_bytes": total, "name": a.name or ""}
    json.dump(d, sys.stdout, indent=2, sort_keys=True)
    sys.stdout.write("\n")
    return 0


def cmd_remap(a):
    snap = a.snapdir
    if not os.path.isdir(snap):
        raise IdentityError("not a directory: %s" % snap)
    src = source_identity(snap)
    dst = detect_current(a.user, a.home)
    plan = Plan(src, dst, a.map or [])
    if plan.empty:
        if not a.quiet:
            print_report(src, dst, plan, None)
        return EXIT_NOTHING
    if a.plan_only:
        rep = count_only(snap, plan)
    else:
        if os.path.exists(a.dest) and os.listdir(a.dest):
            raise IdentityError("--dest %s already exists and is not empty" % a.dest)
        rep = remap_tree(snap, a.dest, plan)
    if not a.quiet:
        print_report(src, dst, plan, rep, a.verbose)
    if dst["user"] == "root" and not a.user:
        sys.stderr.write("warning: restoring as root, so the target user is `root` (home %s). "
                         "Run as the new user, or pass --user NAME.\n" % dst["home"])
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(prog="identity.py", description=__doc__.split("\n\n")[0])
    sp = ap.add_subparsers(dest="cmd", required=True)
    p = sp.add_parser("detect")
    p.add_argument("--user")
    p.add_argument("--home")
    g = p.add_mutually_exclusive_group()
    g.add_argument("--json", action="store_true")
    g.add_argument("--shell", action="store_true")
    p.set_defaults(fn=cmd_detect)
    p = sp.add_parser("source")
    p.add_argument("snapdir")
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=cmd_source)
    p = sp.add_parser("write-source")
    p.add_argument("file")
    p.set_defaults(fn=cmd_write_source)
    p = sp.add_parser("image-meta")
    p.add_argument("--compression", required=True)
    p.add_argument("--secrets", default="no")
    p.add_argument("--desktop", default="no")
    p.add_argument("--root", required=True)
    p.add_argument("--name")
    p.set_defaults(fn=cmd_image_meta)
    p = sp.add_parser("remap")
    p.add_argument("snapdir")
    p.add_argument("--dest", default="")
    p.add_argument("--user")
    p.add_argument("--home")
    p.add_argument("--map", action="append")
    p.add_argument("--plan-only", action="store_true")
    p.add_argument("--quiet", action="store_true")
    p.add_argument("--verbose", action="store_true")
    p.set_defaults(fn=cmd_remap)
    a = ap.parse_args(argv)
    if a.cmd == "remap" and not a.plan_only and not a.dest:
        ap.error("remap needs --dest DIR (or --plan-only)")
    try:
        return a.fn(a)
    except IdentityError as exc:
        sys.stderr.write("identity: %s\n" % exc)
        return 2


if __name__ == "__main__":
    sys.exit(main())

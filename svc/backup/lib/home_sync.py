#!/usr/bin/env python3
"""home_sync.py - the file side of `lab-backup sync`: keep chosen home folders in step across every host with sync on.

  home_sync.py pack  HOME OPTIONS OUT.tar STATE      tar this host's sync set; prints {"files", "bytes", "digest"}
  home_sync.py check TAR OPTIONS                     refuse an archive with anything but plain files and folders inside
                                                     the configured folders (absolute, "..", links, devices, too big)
  home_sync.py merge HOME TAR PEER OPTIONS STATE     merge one peer's verified set into HOME; prints the counts

Never destructive:
  - nothing is ever deleted: a file removed on one host stays on the others (and is not brought back where it was
    removed, unless the other host changes it again);
  - a file is only replaced when this host has not changed it since the last run; the replaced copy goes to
    STATE/sync-previous/<time>/ first;
  - when both sides changed the same file, the newer one keeps the name and the other is kept beside it as
    NAME.sync-conflict-<host>-<time>.EXT (that copy syncs too, so every host sees the conflict);
  - never writes through a symlink or outside HOME.
Whether a side "changed" is judged three-way: this host's content at the end of its last run (STATE/sync-base.json)
and what each peer had the last time it was merged (STATE/sync-seen/<peer>.json). stdlib only, Python 3.8+.
"""
import fnmatch, hashlib, io, json, os, re, stat, sys, tarfile, time

DENY = (".ssh", ".gnupg", ".password-store", ".aws", ".azure", ".kube", ".docker", ".netrc", ".pki", ".local/share/keyrings",
        ".config/gh", ".config/rclone", ".claude", ".codex", ".mozilla", ".config/google-chrome", ".config/chromium")
PATH_RE = re.compile(r"[A-Za-z0-9 ._+@,()&'-]+(/[A-Za-z0-9 ._+@,()&'-]+)*")
MAX_FILES = 200000
CONFLICT = ".sync-conflict-"


def safe_rel(p):
    """A sync folder as configured: relative to HOME, no '.', '..' or empty parts, never a credential store."""
    p = str(p).strip().strip("/")
    if not p or len(p) > 200 or not PATH_RE.fullmatch(p) or any(x in ("", ".", "..") for x in p.split("/")):
        return None
    if any(p == d or p.startswith(d + "/") or d.startswith(p + "/") for d in DENY):
        return None
    return p


def load_options(path):
    try:
        with open(path, encoding="utf-8") as fh:
            o = json.load(fh)
    except (OSError, ValueError):
        o = {}
    o = o if isinstance(o, dict) else {}
    paths = [q for q in (safe_rel(p) for p in (o.get("paths") or [])[:64]) if q]
    excl = [str(x)[:200] for x in (o.get("exclude") or [])[:64] if isinstance(x, str) and x.strip() and "\n" not in x]
    try:
        cap = max(1, min(102400, int(o.get("max_mb", 2048)))) * 1048576
    except (TypeError, ValueError):
        cap = 2048 * 1048576
    return sorted(set(paths)), excl, cap


def excluded(rel, excl):
    parts = rel.split("/")
    for pat in excl:
        if "/" in pat:
            if fnmatch.fnmatchcase(rel, pat.strip("/")) or fnmatch.fnmatchcase(rel, pat.strip("/") + "/*"):
                return True
        elif any(fnmatch.fnmatchcase(x, pat) for x in parts):
            return True
    return False


def inside(rel, paths):
    return any(rel == p or rel.startswith(p + "/") for p in paths)


def sha_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for b in iter(lambda: fh.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


class Hashes:
    """sha256 of local files, cached by (size, mtime_ns, inode): a steady set is not re-read every run."""
    def __init__(self, state):
        self.path = os.path.join(state, "sync-hashcache.json")
        try:
            with open(self.path, encoding="utf-8") as fh:
                self.old = json.load(fh)
        except (OSError, ValueError):
            self.old = {}
        self.new = {}

    def of(self, rel, full, st):
        key = f"{st.st_size}:{st.st_mtime_ns}:{st.st_ino}"
        c = self.old.get(rel)
        if isinstance(c, list) and len(c) == 2 and c[0] == key:
            self.new[rel] = c
            return c[1]
        h = sha_file(full)
        self.new[rel] = [key, h]
        return h

    def save(self, keep_old=False):
        d = dict(self.old, **self.new) if keep_old else self.new
        write_json(self.path, d)


def write_json(path, doc):
    tmp = f"{path}.{os.getpid()}.tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, separators=(",", ":"))
    os.replace(tmp, path)


def read_json(path):
    try:
        with open(path, encoding="utf-8") as fh:
            d = json.load(fh)
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def walk(home, paths, excl):
    """(rel, full, stat) of every plain file in the sync set; symlinks, sockets and devices are left out."""
    for top in paths:
        root = os.path.join(home, top)
        try:
            st = os.lstat(root)
        except OSError:
            continue
        if stat.S_ISREG(st.st_mode):
            if not excluded(top, excl):
                yield top, root, st
            continue
        if not stat.S_ISDIR(st.st_mode):
            continue
        for d, dirs, files in os.walk(root, followlinks=False):
            rd = os.path.relpath(d, home)
            dirs[:] = sorted(x for x in dirs if not os.path.islink(os.path.join(d, x)) and not excluded(f"{rd}/{x}", excl))
            for f in sorted(files):
                rel = f"{rd}/{f}"
                if excluded(rel, excl):
                    continue
                full = os.path.join(d, f)
                try:
                    st = os.lstat(full)
                except OSError:
                    continue
                if stat.S_ISREG(st.st_mode):
                    yield rel, full, st


def local_state(home, paths, excl, state, hashes=None):
    """{rel: [sha256, mtime, size]} of this host's sync set now."""
    hashes = hashes or Hashes(state)
    out = {}
    for rel, full, st in walk(home, paths, excl):
        try:
            out[rel] = [hashes.of(rel, full, st), int(st.st_mtime), st.st_size]
        except OSError:
            continue
        if len(out) >= MAX_FILES:
            break
    return out, hashes


# ---------------------------------------------------------------------------------------------------------------- pack
def pack(home, options, out, state):
    paths, excl, cap = load_options(options)
    if not paths:
        print(json.dumps({"error": "no sync folders configured"}))
        return 2
    cur, hashes = local_state(home, paths, excl, state)
    total = sum(v[2] for v in cur.values())
    if total > cap:
        print(json.dumps({"error": f"the sync set is {total // 1048576} MB, over the {cap // 1048576} MB cap: exclude more or raise it"}))
        return 1
    digest = hashlib.sha256(json.dumps(sorted((k, v[0]) for k, v in cur.items())).encode()).hexdigest()
    with tarfile.open(out, "w", format=tarfile.PAX_FORMAT) as t:
        for rel in sorted(cur):
            full = os.path.join(home, rel)
            try:
                st = os.lstat(full)
                if not stat.S_ISREG(st.st_mode):
                    continue
                ti = tarfile.TarInfo(rel)
                ti.size, ti.mtime, ti.mode = st.st_size, int(st.st_mtime), (0o755 if st.st_mode & 0o100 else 0o644)
                ti.uid = ti.gid = 0
                ti.uname = ti.gname = ""
                with open(full, "rb") as fh:
                    t.addfile(ti, fh)
            except (OSError, tarfile.TarError):
                continue          # changed or vanished while packing: it goes next run
    hashes.save()
    print(json.dumps({"files": len(cur), "bytes": total, "digest": digest}))
    return 0


# ---------------------------------------------------------------------------------------------------------------- check
def check(tar, options):
    paths, _, cap = load_options(options)
    n = size = 0
    try:
        with tarfile.open(tar) as t:
            for m in t:
                n += 1
                name = m.name
                if name.startswith("/") or any(x in ("", ".", "..") for x in name.split("/")) or not m.isfile():
                    sys.stderr.write(f"unsafe entry: {name[:120]!r}\n")
                    return 1
                if not inside(name, paths):
                    sys.stderr.write(f"entry outside the sync folders: {name[:120]!r}\n")
                    return 1
                size += m.size
                if n > MAX_FILES or size > cap:
                    sys.stderr.write("the set is larger than the cap\n")
                    return 1
    except (OSError, tarfile.TarError) as e:
        sys.stderr.write(f"unreadable archive: {e}\n")
        return 1
    return 0


# ---------------------------------------------------------------------------------------------------------------- merge
def conflict_name(rel, host, when):
    d, f = os.path.split(rel)
    stem, ext = os.path.splitext(f)
    if stem.startswith(".") and not ext:
        stem, ext = f, ""
    t = time.strftime("%Y%m%d-%H%M%S", time.localtime(when))
    return os.path.join(d, f"{stem}{CONFLICT}{host}-{t}{ext}")


def safe_dest(home, rel):
    """HOME/rel if writing there cannot leave HOME or follow a link; else None."""
    real_home = os.path.realpath(home)
    dst = os.path.join(home, rel)
    parent = os.path.dirname(dst)
    p = parent
    while len(p) > len(home):              # every existing folder on the way must be a real folder, not a link
        if os.path.islink(p):
            return None
        p = os.path.dirname(p)
    rp = os.path.realpath(parent)
    if rp != real_home and not rp.startswith(real_home + os.sep):
        return None
    if os.path.islink(dst) or (os.path.exists(dst) and not os.path.isfile(dst)):
        return None
    return dst


def write_member(t, m, dst):
    os.makedirs(os.path.dirname(dst), exist_ok=True)
    tmp = dst + ".lab-sync-new"
    src = t.extractfile(m)
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o755 if m.mode & 0o100 else 0o644)
    with os.fdopen(fd, "wb") as fh:
        for b in iter(lambda: src.read(1 << 20), b""):
            fh.write(b)
    os.utime(tmp, (m.mtime, m.mtime))
    os.replace(tmp, dst)


def save_previous(home, rel, prev):
    src = os.path.join(home, rel)
    if not os.path.isfile(src):
        return
    dst = os.path.join(prev, rel)
    os.makedirs(os.path.dirname(dst), exist_ok=True)
    with open(src, "rb") as a, open(dst, "wb") as b:
        for chunk in iter(lambda: a.read(1 << 20), b""):
            b.write(chunk)
    st = os.stat(src)
    os.utime(dst, (st.st_atime, st.st_mtime))


def merge(home, tar, peer, options, state):
    paths, excl, _ = load_options(options)
    me = os.environ.get("LAB_BACKUP_HOST") or os.uname().nodename.split(".")[0].lower()
    base = read_json(os.path.join(state, "sync-base.json"))            # {rel: sha} here at the end of the last run
    seen_dir = os.path.join(state, "sync-seen")
    os.makedirs(seen_dir, exist_ok=True)
    seen_path = os.path.join(seen_dir, re.sub(r"[^a-z0-9_.-]", "_", peer) + ".json")
    seen = read_json(seen_path)                                        # {rel: sha} the peer had when last merged
    first = not seen
    hashes = Hashes(state)
    prev = os.path.join(state, "sync-previous", time.strftime("%Y%m%d-%H%M%S"))
    counts = {"taken": 0, "updated": 0, "conflicts": 0, "kept": 0, "skipped": 0, "same": 0}
    now_seen = {}
    with tarfile.open(tar) as t:
        for m in t:
            rel = m.name
            if not m.isfile() or not inside(rel, paths) or excluded(rel, excl):
                continue
            h = hashlib.sha256()
            src = t.extractfile(m)
            for b in iter(lambda: src.read(1 << 20), b""):
                h.update(b)
            theirs = h.hexdigest()
            now_seen[rel] = theirs
            peer_changed = first or seen.get(rel) != theirs
            dst = safe_dest(home, rel)
            if dst is None:
                counts["skipped"] += 1
                continue
            try:
                st = os.lstat(dst)
                mine = hashes.of(rel, dst, st)
            except FileNotFoundError:
                st, mine = None, None
            if mine == theirs:
                counts["same"] += 1
                continue
            if not peer_changed:
                continue                                  # the peer has what it had: whatever is here wins
            if mine is None:
                # new there, or removed here but changed there since (never lose an edit): it comes (back)
                write_member(t, m, dst)
                counts["taken"] += 1
                continue
            mine_changed = base.get(rel) != mine
            if not mine_changed:
                save_previous(home, rel, prev)
                write_member(t, m, dst)
                counts["updated"] += 1
                continue
            # both sides changed it: the newer keeps the name, the other is kept beside it
            if m.mtime > int(st.st_mtime):
                cname = conflict_name(rel, me, st.st_mtime)
                cdst = safe_dest(home, cname)
                if cdst is None or os.path.exists(cdst):
                    counts["skipped"] += 1
                    continue
                os.replace(dst, cdst)
                write_member(t, m, dst)
            else:
                cname = conflict_name(rel, peer, m.mtime)
                cdst = safe_dest(home, cname)
                if cdst is None or os.path.exists(cdst):
                    counts["kept"] += 1
                    continue
                write_member(t, m, cdst)
            counts["conflicts"] += 1
    write_json(seen_path, now_seen)
    hashes.save(keep_old=True)
    if os.path.isdir(prev):
        counts["previous"] = os.path.basename(prev)
    print(json.dumps(counts))
    return 0


def finish(home, options, state):
    """After the run: this host's content now is the base the next run compares with."""
    paths, excl, _ = load_options(options)
    cur, hashes = local_state(home, paths, excl, state)
    write_json(os.path.join(state, "sync-base.json"), {k: v[0] for k, v in cur.items()})
    hashes.save()
    return 0


def main(argv):
    if len(argv) >= 5 and argv[1] == "pack":
        return pack(argv[2], argv[3], argv[4], argv[5] if len(argv) > 5 else os.path.dirname(argv[4]))
    if len(argv) == 4 and argv[1] == "check":
        return check(argv[2], argv[3])
    if len(argv) == 7 and argv[1] == "merge":
        if not re.fullmatch(r"[a-z0-9][a-z0-9_.-]{0,62}", argv[4]):
            sys.stderr.write("bad peer name\n")
            return 2
        return merge(argv[2], argv[3], argv[4], argv[5], argv[6])
    if len(argv) == 5 and argv[1] == "finish":
        return finish(argv[2], argv[3], argv[4])
    sys.stderr.write(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))

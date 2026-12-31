#!/usr/bin/env python3
"""backup_images.py — inspect, verify, list and safely extract backup images.

An image is `backup-<host>-<user>-<UTC timestamp>.tar.{zst,xz,gz}` plus a sidecar
`<image>.sha256` (sha256sum format). Inside, one top directory holds the snapshot and a
BACKUP-META.json that is the FIRST archive member, so reading the metadata never decompresses
the whole image.

    backup_images.py kind FILE                    zstd | xz | gzip (by magic bytes, then extension)
    backup_images.py verify FILE [--allow-missing]  check the sha256 sidecar; exit 1 on mismatch
    backup_images.py meta FILE                    print BACKUP-META.json
    backup_images.py info FILE                    metadata + what the archive holds
    backup_images.py extract FILE --dest DIR      safe extraction; prints the snapshot directory
    backup_images.py list [--json] [DIR|SNAPSHOT_ROOT]...   images in DIRs, snapshots under */snapshots

gzip and xz use Python's own modules. zstd needs the `zstd` program (or Python 3.14+); when it
is missing the error says so instead of guessing.

Extraction refuses absolute paths, `..`, device nodes, hard links, and any member that would be
written through a symlink; it drops setuid/setgid bits and never restores archive ownership.
Stdlib only, Python 3.8+.
"""
import argparse
import contextlib
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile

MAGIC = ((b"\x28\xb5\x2f\xfd", "zstd"), (b"\xfd7zXZ\x00", "xz"), (b"\x1f\x8b", "gzip"))
EXT = {".zst": "zstd", ".zstd": "zstd", ".xz": "xz", ".gz": "gzip", ".tgz": "gzip"}
IMAGE_RE = re.compile(r"^backup-(?P<host>.+?)-(?P<user>[^-]+?)-(?P<ts>\d{8}T\d{6}Z)\.tar\.(zst|xz|gz)$")
META_NAME = "BACKUP-META.json"
MAX_META = 1 << 20


class ImageError(Exception):
    pass


# ---------------------------------------------------------------- detection
def detect_kind(path):
    try:
        with open(path, "rb") as fh:
            head = fh.read(8)
    except OSError as exc:
        raise ImageError("cannot read %s: %s" % (path, exc))
    for magic, kind in MAGIC:
        if head.startswith(magic):
            return kind
    ext = os.path.splitext(path)[1].lower()
    if ext in EXT:
        raise ImageError("%s: extension says %s but the content is not a %s stream (corrupt or renamed?)"
                         % (path, EXT[ext], EXT[ext]))
    raise ImageError("%s: not a zstd, xz or gzip file" % path)


# ----------------------------------------------------------------- checksum
def sidecar(path):
    return path + ".sha256"


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def read_sidecar(path):
    """-> expected hex digest, or None when there is no (usable) sidecar."""
    try:
        with open(sidecar(path), encoding="utf-8", errors="replace") as fh:
            line = fh.readline().strip()
    except OSError:
        return None
    m = re.match(r"^([0-9a-fA-F]{64})(?:\s+\*?(.+))?$", line)
    return m.group(1).lower() if m else None


def verify(path, allow_missing=False):
    """-> (status, message); status in ok | missing | mismatch."""
    if not os.path.isfile(path):
        raise ImageError("no such image: %s" % path)
    want = read_sidecar(path)
    if want is None:
        msg = "no usable %s next to the image" % os.path.basename(sidecar(path))
        return ("missing", msg)
    got = sha256_file(path)
    if got != want:
        return ("mismatch", "sha256 mismatch: expected %s, got %s — the image is corrupt or was modified" % (want, got))
    return ("ok", "sha256 ok  %s" % got)


# ---------------------------------------------------------------- streaming
@contextlib.contextmanager
def open_tar(path):
    kind = detect_kind(path)
    proc = None
    raw = None
    try:
        if kind == "gzip":
            import gzip
            raw = gzip.open(path, "rb")
        elif kind == "xz":
            import lzma
            raw = lzma.open(path, "rb")
        else:
            try:
                from compression import zstd as _z          # Python 3.14+
                raw = _z.open(path, "rb")
            except ImportError:
                exe = shutil.which("zstd")
                if not exe:
                    raise ImageError("this image is zstd-compressed and the `zstd` program is not installed "
                                     "(pacman -S zstd / apt install zstd)")
                proc = subprocess.Popen([exe, "-dc", "--", path], stdout=subprocess.PIPE,
                                        stderr=subprocess.PIPE, stdin=subprocess.DEVNULL)
                raw = proc.stdout
        try:
            tf = tarfile.open(fileobj=raw, mode="r|")
        except (tarfile.TarError, OSError, EOFError) as exc:
            raise ImageError("%s: not a readable tar stream (%s)" % (path, exc))
        try:
            yield tf
        except (tarfile.TarError, OSError, EOFError) as exc:
            err = ""
            if proc is not None:
                if proc.poll() is None:
                    proc.kill()
                err = proc.stderr.read().decode("utf-8", "replace").strip()
            raise ImageError("%s: cannot read archive (%s)%s" % (path, exc, (" — zstd said: " + err) if err else ""))
        tf.close()
    finally:
        if proc is not None:
            if proc.poll() is None:
                proc.kill()
            proc.wait()
            for fh in (proc.stdout, proc.stderr):
                if fh:
                    fh.close()
        elif raw is not None:
            raw.close()


def _wrap(fn, path):
    try:
        return fn()
    except (tarfile.TarError, OSError, EOFError, ValueError) as exc:
        raise ImageError("%s: cannot read archive (%s)" % (path, exc))
    except Exception as exc:                          # lzma.LZMAError, zlib.error, ...
        raise ImageError("%s: cannot read archive (%s)" % (path, exc))


def read_meta(path):
    """The embedded BACKUP-META.json as a dict. Stops after the member it wants."""
    def go():
        with open_tar(path) as tf:
            for m in tf:
                parts = m.name.strip("/").split("/")
                if m.isfile() and parts[-1] == META_NAME and len(parts) <= 2:
                    if m.size > MAX_META:
                        raise ImageError("%s: %s is implausibly large" % (path, META_NAME))
                    d = json.loads(tf.extractfile(m).read().decode("utf-8"))
                    if not isinstance(d, dict):
                        raise ImageError("%s: %s is not an object" % (path, META_NAME))
                    return d
                if len(parts) > 2:                    # metadata is written first; do not scan on
                    break
        raise ImageError("%s: no %s inside (not an image made by capture.sh?)" % (path, META_NAME))
    return _wrap(go, path)


def inventory(path):
    """(top_dir, {part: (files, bytes)}) — a full pass over the archive."""
    def go():
        tops = {}
        counts = {}
        with open_tar(path) as tf:
            for m in tf:
                parts = m.name.strip("/").split("/")
                tops[parts[0]] = True
                if m.isfile() and len(parts) > 2:
                    f, b = counts.get(parts[1], (0, 0))
                    counts[parts[1]] = (f + 1, b + m.size)
        return (next(iter(tops), ""), counts)
    return _wrap(go, path)


# --------------------------------------------------------------- extraction
def _inside(base, p):
    return p == base or p.startswith(base + os.sep)


def safe_extract(path, dest):
    """Extract to `dest` (created, mode 0700). Returns the single top-level directory path."""
    def go():
        os.makedirs(dest, mode=0o700, exist_ok=True)
        base = os.path.realpath(dest)
        top = None
        kw = {"filter": "fully_trusted"} if hasattr(tarfile, "fully_trusted_filter") else {}   # every check is above
        with open_tar(path) as tf:
            for m in tf:
                name = m.name
                parts = [p for p in name.split("/") if p not in ("", ".")]
                if name.startswith("/") or ".." in parts or not parts:
                    raise ImageError("unsafe path in archive: %r" % name)
                if m.isdev() or m.isfifo() or m.islnk():
                    raise ImageError("refusing %s in archive: %r (devices, fifos and hard links are not part of a snapshot)"
                                     % ("a special file", name))
                top = top or parts[0]
                if parts[0] != top:
                    raise ImageError("archive has more than one top-level entry (%r and %r)" % (top, parts[0]))
                target = os.path.join(base, *parts)
                parent = os.path.realpath(os.path.dirname(target))
                if not _inside(base, parent):
                    raise ImageError("member would be written outside the destination: %r" % name)
                m.mode = (m.mode & 0o777) | (0o700 if m.isdir() else 0)   # no setuid/setgid/sticky
                m.uid = m.gid = 0
                m.uname = m.gname = ""
                tf.extract(m, base, **kw)
        if top is None:
            raise ImageError("%s: archive is empty" % path)
        return os.path.join(base, top)
    return _wrap(go, path)


# ------------------------------------------------------------------ listing
def _human(n):
    for unit in ("B", "K", "M", "G", "T"):
        if n < 1024 or unit == "T":
            return "%d%s" % (n, unit) if unit == "B" else "%.1f%s" % (n, unit)
        n /= 1024.0


def image_record(path):
    st = os.stat(path)
    name = os.path.basename(path)
    rec = {"kind": "image", "path": os.path.abspath(path), "name": name, "size": st.st_size,
           "mtime": st.st_mtime, "host": "", "user": "", "home": "", "created": "", "compression": "",
           "secrets": "", "checksum": "present" if read_sidecar(path) else "missing",
           "meta": "none", "note": ""}
    try:
        rec["compression"] = detect_kind(path)
    except ImageError as exc:
        rec["note"] = str(exc)
    m = IMAGE_RE.match(name)
    if m:
        rec.update(host=m.group("host"), user=m.group("user"), created=m.group("ts"), meta="filename")
    if not rec["note"]:
        try:
            d = read_meta(path)
            rec.update(host=d.get("host", rec["host"]), user=d.get("user", rec["user"]),
                       home=d.get("home", ""), created=d.get("created_utc", rec["created"]),
                       secrets=str(d.get("secrets", "")), meta="embedded")
        except ImageError as exc:
            rec["note"] = str(exc)
    return rec


def snapshot_record(path, label=None):
    sz = 0
    for part in SNAP_PARTS:
        for dp, _dn, fns in os.walk(os.path.join(path, part)):
            for fn in fns:
                try:
                    sz += os.lstat(os.path.join(dp, fn)).st_size
                except OSError:
                    pass
    import identity                                    # same lib/ directory
    src = identity.source_identity(path)
    mt = 0
    for f in ("MANIFEST.txt", "SOURCE.json"):
        with contextlib.suppress(OSError):
            mt = max(mt, os.stat(os.path.join(path, f)).st_mtime)
    return {"kind": "snapshot", "path": os.path.abspath(path), "name": label or os.path.basename(path.rstrip("/")),
            "size": sz, "mtime": mt, "host": src.get("host", ""), "user": src.get("user", ""),
            "home": src.get("home", ""), "created": "", "compression": "", "secrets": "yes" if os.path.isdir(os.path.join(path, "secrets")) else "no",
            "checksum": "n/a", "meta": src.get("origin", "")[:40], "note": ""}


SNAP_PARTS = ("home", "system", "packages", "config")


def is_snapshot(path):
    return os.path.isfile(os.path.join(path, "config", "items.conf")) and (
        os.path.isdir(os.path.join(path, "home")) or os.path.isdir(os.path.join(path, "system")))


def _newest_first(rec):
    """Sort key: the backup's own date (embedded metadata, else the file name), else its mtime."""
    c = re.sub(r"[^0-9]", "", rec.get("created") or "")
    if len(c) >= 14:
        import calendar
        import time
        try:
            return -calendar.timegm(time.strptime(c[:14], "%Y%m%d%H%M%S"))
        except ValueError:
            pass
    return -(rec.get("mtime") or 0)


def discover(image_dirs=(), snapshot_roots=(), checkout=None):
    """Images in each dir of `image_dirs`; snapshots = the checkout itself (if it is one) plus every
    snapshot directory directly under <root>/snapshots for each root in `snapshot_roots`."""
    recs, seen = [], set()
    for d in image_dirs:
        if not os.path.isdir(d):
            continue
        for fn in sorted(os.listdir(d)):
            p = os.path.join(d, fn)
            real = os.path.realpath(p)
            if real in seen or not os.path.isfile(p) or not re.search(r"\.tar\.(zst|xz|gz)$", fn):
                continue
            seen.add(real)
            recs.append(image_record(p))
    cands = []
    if checkout and is_snapshot(checkout):
        cands.append((checkout, "this checkout"))
    for r in snapshot_roots:
        sd = os.path.join(r, "snapshots")
        if os.path.isdir(sd):
            for fn in sorted(os.listdir(sd)):
                p = os.path.join(sd, fn)
                if os.path.isdir(p) and is_snapshot(p):
                    cands.append((p, None))
    for p, label in cands:
        real = os.path.realpath(p)
        if real not in seen:
            seen.add(real)
            recs.append(snapshot_record(p, label))
    recs.sort(key=lambda r: (r["kind"] != "image", _newest_first(r)))
    return recs


# ---------------------------------------------------------------------- CLI
def _cmd_kind(a):
    print(detect_kind(a.file))
    return 0


def _cmd_verify(a):
    status, msg = verify(a.file, a.allow_missing)
    if status == "ok":
        print(msg)
        return 0
    if status == "missing" and a.allow_missing:
        sys.stderr.write("warning: %s — integrity NOT checked\n" % msg)
        return 0
    sys.stderr.write("error: %s\n" % msg)
    return 1


def _cmd_meta(a):
    print(json.dumps(read_meta(a.file), indent=2, sort_keys=True))
    return 0


def _cmd_info(a):
    meta = read_meta(a.file)
    st = os.stat(a.file)
    print("image       %s" % os.path.abspath(a.file))
    print("size        %s on disk (%s, %s)" % (_human(st.st_size), detect_kind(a.file),
                                               "sha256 sidecar present" if read_sidecar(a.file) else "NO sha256 sidecar"))
    for k in ("host", "user", "home", "uid", "os", "created_utc", "secrets", "desktop", "files", "uncompressed_bytes", "schema"):
        if k in meta:
            print("%-11s %s" % (k, meta[k]))
    _top, counts = inventory(a.file)
    for part in sorted(counts):
        f, b = counts[part]
        print("  %-9s %5d file(s)  %s" % (part, f, _human(b)))
    return 0


def _cmd_extract(a):
    print(safe_extract(a.file, a.dest))
    return 0


def _cmd_list(a):
    dirs = a.dirs or ["backups"]
    recs = discover(dirs, ["."], None)
    if a.json:
        print(json.dumps(recs, indent=2))
        return 0
    if not recs:
        print("no backups found in: %s" % ", ".join(dirs))
        return 0
    print("%-8s %-16s %-10s %-20s %9s  %s" % ("KIND", "HOST", "USER", "CREATED", "SIZE", "PATH"))
    for r in recs:
        print("%-8s %-16s %-10s %-20s %9s  %s%s" % (r["kind"], r["host"] or "?", r["user"] or "?", r["created"] or "-",
                                                    _human(r["size"]), r["path"],
                                                    ("   [%s]" % r["note"]) if r["note"] else ""))
    return 0


def main(argv=None):
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    ap = argparse.ArgumentParser(prog="backup_images.py")
    sp = ap.add_subparsers(dest="cmd", required=True)
    for name, fn in (("kind", _cmd_kind), ("meta", _cmd_meta), ("info", _cmd_info)):
        p = sp.add_parser(name)
        p.add_argument("file")
        p.set_defaults(fn=fn)
    p = sp.add_parser("verify")
    p.add_argument("file")
    p.add_argument("--allow-missing", action="store_true")
    p.set_defaults(fn=_cmd_verify)
    p = sp.add_parser("extract")
    p.add_argument("file")
    p.add_argument("--dest", required=True)
    p.set_defaults(fn=_cmd_extract)
    p = sp.add_parser("list")
    p.add_argument("--json", action="store_true")
    p.add_argument("dirs", nargs="*")
    p.set_defaults(fn=_cmd_list)
    a = ap.parse_args(argv)
    try:
        return a.fn(a)
    except ImageError as exc:
        sys.stderr.write("error: %s\n" % exc)
        return 1


if __name__ == "__main__":
    sys.exit(main())

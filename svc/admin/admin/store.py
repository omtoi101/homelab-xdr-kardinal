"""The panel's state on disk: the override files the services read, every version of them, and the audit log.

  <overrides_dir>/<target file>     what labxdr / the dashboard merge over their config (0644: they read it as
                                    another uid; it never holds a secret)
  <state_dir>/versions/<target>/    every saved version (restore = save it again), the newest 200 kept
  <state_dir>/audit.jsonl           one hash-chained line per admin action (who, from where, what, result)

Writes are atomic (temp file + rename) and serialised by an flock, so two browser tabs (or two admins) cannot
interleave a save; a save names the version it was based on and is refused if someone saved in between.
"""
import datetime as dt
import hashlib
import json
import os
import re
import threading
import time

try:
    import fcntl
except ImportError:                     # pragma: no cover
    fcntl = None

from . import schema

ZERO = "0" * 64
VERSION_RE = re.compile(r"^[0-9]{8}T[0-9]{6}\.[0-9]{6}Z-[0-9a-f]{8}$")      # sorts in save order, to the microsecond
KEEP_VERSIONS = 200


def utc(ts=None):
    return dt.datetime.fromtimestamp(ts if ts is not None else time.time(), dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _write_atomic(path, data, mode):
    tmp = f"{path}.{os.getpid()}.{threading.get_ident()}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    try:
        os.write(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.chmod(tmp, mode)                 # umask must not narrow it: the services read it as another uid
    os.replace(tmp, path)


def _read_json(path):
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return None


class Conflict(Exception):
    pass


class Store:
    def __init__(self, cfg):
        self.cfg = cfg
        self.state = cfg["state_dir"]
        self.over = cfg["overrides_dir"]
        self.lock = threading.RLock()
        for d in (self.state, os.path.join(self.state, "versions")):
            os.makedirs(d, mode=0o700, exist_ok=True)
        self.counters = {"config_changes": 0, "actions": 0, "audit_errors": 0}

    # ------------------------------------------------------------ locking
    def _flock(self, name):
        fd = os.open(os.path.join(self.state, name), os.O_RDWR | os.O_CREAT, 0o600)
        if fcntl:
            fcntl.flock(fd, fcntl.LOCK_EX)
        return fd

    # ------------------------------------------------------------ overrides
    def target(self, name):
        t = self.cfg["targets"].get(name)
        if not t or name not in schema.SETTINGS:
            raise KeyError(name)
        return t

    def override_path(self, name):
        return os.path.join(self.over, os.path.basename(self.target(name)["file"]))

    def read_override(self, name):
        doc = _read_json(self.override_path(name))
        return doc if isinstance(doc, dict) else {}

    def base(self, name):
        doc = _read_json(self.cfg["base_configs"].get(name) or "")
        return doc if isinstance(doc, dict) else {}

    def writable(self):
        """('' or why the overrides dir cannot be written) -- shown on the page instead of failing at save time."""
        if not os.path.isdir(self.over):
            return f"{self.over} does not exist"
        if not os.access(self.over, os.W_OK):
            return f"{self.over} is not writable by uid {os.getuid()}"
        return ""

    def view(self, name):
        doc = self.read_override(name)
        flat = schema.flatten(name, doc)
        return {
            "target": name,
            "service": self.target(name)["service"],
            "version": doc.get("_version"),
            "saved_by": doc.get("_by"),
            "saved_at": doc.get("_at"),
            "note": doc.get("_note"),
            "settings": schema.SETTINGS[name],
            "locked": [{"keys": k, "why": w} for k, w in schema.LOCKED.get(name, [])],
            "override": flat,
            "effective": schema.effective(name, self.base(name), flat),
            "writable": self.writable(),
        }

    def save(self, name, changes, who, note="", expect=None, restore_of=None):
        """Apply `changes` ({key: value|None}, already validated) to the override. `expect` is the version the
        caller started from: if someone saved since, raise Conflict. Returns (version, changed keys)."""
        with self.lock:
            fd = self._flock(".overrides.lock")
            try:
                cur = self.read_override(name)
                if expect is not None and (cur.get("_version") or "") != (expect or ""):
                    raise Conflict(f"saved by {cur.get('_by') or 'someone'} at {cur.get('_at') or '?'} since you loaded it: reload and try again")
                flat = schema.flatten(name, cur)
                before = dict(flat)
                for k, v in changes.items():
                    if v is None:
                        flat.pop(k, None)
                    else:
                        flat[k] = v
                changed = sorted(k for k in set(before) | set(flat) if before.get(k) != flat.get(k))
                if not changed:                 # a save or a restore that changes nothing writes nothing
                    return cur.get("_version"), []
                now = time.time()
                vdir = os.path.join(self.state, "versions", name)
                version = self._new_version(vdir, now, flat)
                doc = dict(schema.nest(flat), _version=version, _by=who[:80], _at=utc(now), _note=str(note or "")[:200])
                if restore_of:
                    doc["_restored_from"] = restore_of
                data = (json.dumps(doc, indent=1, sort_keys=True) + "\n").encode()
                os.makedirs(vdir, mode=0o700, exist_ok=True)
                _write_atomic(os.path.join(vdir, version + ".json"), data, 0o600)
                _write_atomic(self.override_path(name), data, 0o644)
                self._prune(vdir)
                self.counters["config_changes"] += 1
                return version, changed
            finally:
                os.close(fd)

    @staticmethod
    def _new_version(vdir, now, flat):
        """A version id that sorts after every existing one, even within one second or if the clock stepped back."""
        try:
            newest = max((f[:-5] for f in os.listdir(vdir) if VERSION_RE.match(f[:-5])), default="")
        except OSError:
            newest = ""
        us = int(now * 1_000_000)
        if newest:
            try:
                last = dt.datetime.strptime(newest.split("-", 1)[0], "%Y%m%dT%H%M%S.%fZ").replace(tzinfo=dt.timezone.utc)
                us = max(us, int(last.timestamp()) * 1_000_000 + last.microsecond + 1)
            except ValueError:
                pass
        stamp = dt.datetime.fromtimestamp(us // 1_000_000, dt.timezone.utc).strftime("%Y%m%dT%H%M%S") + f".{us % 1_000_000:06d}Z"
        return stamp + "-" + hashlib.sha256(json.dumps([flat, us, os.urandom(8).hex()], sort_keys=True, default=str).encode()).hexdigest()[:8]

    def _prune(self, vdir):
        files = sorted(f for f in os.listdir(vdir) if f.endswith(".json"))
        for f in files[:-KEEP_VERSIONS]:
            try:
                os.remove(os.path.join(vdir, f))
            except OSError:
                pass

    def history(self, name, limit=50):
        self.target(name)
        vdir = os.path.join(self.state, "versions", name)
        try:
            files = sorted((f for f in os.listdir(vdir) if VERSION_RE.match(f[:-5]) and f.endswith(".json")), reverse=True)
        except OSError:
            return []
        out = []
        docs = [(f[:-5], _read_json(os.path.join(vdir, f)) or {}) for f in files[:limit + 1]]
        for i, (ver, doc) in enumerate(docs[:limit]):
            older = docs[i + 1][1] if i + 1 < len(docs) else {}
            a, b = schema.flatten(name, older), schema.flatten(name, doc)
            out.append({"version": ver, "by": doc.get("_by"), "at": doc.get("_at"), "note": doc.get("_note"),
                        "restored_from": doc.get("_restored_from"),
                        "changed": sorted(k for k in set(a) | set(b) if a.get(k) != b.get(k)), "settings": b})
        return out

    def version(self, name, version):
        self.target(name)
        if not VERSION_RE.match(str(version)):
            raise KeyError(version)
        doc = _read_json(os.path.join(self.state, "versions", name, version + ".json"))
        if not isinstance(doc, dict):
            raise KeyError(version)
        return schema.flatten(name, doc)

    # ------------------------------------------------------------ audit log (hash-chained)
    def _audit_path(self):
        return os.path.join(self.state, "audit.jsonl")

    @staticmethod
    def _tail_hash(path):
        try:
            with open(path, "rb") as fh:
                fh.seek(0, 2)
                size = fh.tell()
                fh.seek(max(0, size - 65536))
                lines = fh.read().splitlines()
        except OSError:
            return ZERO
        for line in reversed(lines):
            try:
                return json.loads(line)["hash"]
            except (ValueError, KeyError, TypeError):
                continue
        return ZERO

    def audit(self, who, action, ok=True, ip="", role="", **detail):
        rec = {"ts": utc(), "who": str(who)[:80], "role": role, "ip": str(ip)[:64], "action": action, "ok": bool(ok)}
        for k, v in detail.items():
            if v is None or v == "" or v == []:
                continue                    # an empty field says nothing; keep the log readable
            rec[k] = v if isinstance(v, (int, float, bool)) or v is None else (v if isinstance(v, (list, dict)) else str(v)[:300])
        with self.lock:
            fd = self._flock(".audit.lock")
            try:
                prev = self._tail_hash(self._audit_path())
                rec["prev"] = prev
                rec["hash"] = hashlib.sha256((prev + json.dumps(rec, sort_keys=True)).encode()).hexdigest()
                afd = os.open(self._audit_path(), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
                try:
                    os.write(afd, (json.dumps(rec, sort_keys=True) + "\n").encode())
                finally:
                    os.close(afd)
                if action not in ("login", "logout", "login.failed"):
                    self.counters["actions"] += 1
            except OSError:
                self.counters["audit_errors"] += 1
                raise
            finally:
                os.close(fd)
        return rec

    def audit_tail(self, n=200):
        try:
            with open(self._audit_path(), encoding="utf-8") as fh:
                lines = fh.readlines()[-max(1, min(5000, int(n))):]
        except OSError:
            return []
        out = []
        for line in reversed(lines):
            try:
                out.append(json.loads(line))
            except ValueError:
                continue
        return out

    def verify_audit(self):
        """(ok, records, first bad line)."""
        prev, n = ZERO, 0
        try:
            fh = open(self._audit_path(), encoding="utf-8")
        except OSError:
            return True, 0, None
        with fh:
            for i, line in enumerate(fh, 1):
                try:
                    rec = json.loads(line)
                except ValueError:
                    return False, n, i
                h = rec.pop("hash", "")
                if rec.get("prev") != prev or hashlib.sha256((prev + json.dumps(rec, sort_keys=True)).encode()).hexdigest() != h:
                    return False, n, i
                prev, n = h, n + 1
        return True, n, None

"""State, reports, ledger and spool for labxdr. Files only (JSON, atomic replace), one service process, one lock.

Other processes (the `lab-xdr` CLI: enroll, approve, cycle...) share the data dir with the running service. Two rules
keep them consistent: the ledger chain is extended under an flock with the head re-read from the file, so appends from
any process chain correctly; and the service holds serve.lock, so the CLI hands state-changing work (cycle, ingest) to
it as a queued command instead of writing state.json behind its back.

data_dir/
  agents.json            enrolled hosts and their secrets (mode 600)
  state.json             action records, host status, cycle bookkeeping
  reports/<host>/<key>.json, <key>.prev.json   latest and previous lab.audit/1 per (host, audited home)
  ledger.jsonl           append-only, hash-chained record of every decision (who approved what, what ran)
  serve.lock             flock held by `lab-xdr serve` while it runs
"""
import copy, datetime as dt, hashlib, json, os, re, secrets, threading, time
from pathlib import Path

try:
    import fcntl                     # the controller runs on Linux (systemd / container)
except ImportError:                  # pragma: no cover - keeps the module importable where flock does not exist
    fcntl = None

ZERO = "0" * 64


def _tail_hash(fd, end=None):
    """Hash of the last valid record of an open ledger file that ends at or before byte `end` (default: the end of the
    file), reading backwards (records are short, so one 64 KB read is nearly always enough). Corrupt trailing lines are
    skipped, exactly as a full scan would skip them."""
    pos = os.fstat(fd).st_size if end is None else end
    buf = b""
    while pos > 0:
        step = min(65536, pos)
        pos -= step
        os.lseek(fd, pos, os.SEEK_SET)
        buf = os.read(fd, step) + buf
        lines = buf.split(b"\n")
        for line in reversed(lines if pos == 0 else lines[1:]):      # lines[0] may be cut at the chunk boundary
            if line.strip():
                try:
                    return json.loads(line)["hash"]
                except (ValueError, KeyError, TypeError):
                    continue
    return ZERO

def _extends(fd, size, mark):
    """True when the open ledger (now `size` bytes) still holds the record `mark` = (end offset, hash) ended at."""
    end, h = mark
    return size >= end and _tail_hash(fd, end) == h


KEY_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,40}$")
HOST_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,62}$")

# internal record state -> lab.action/1 status
STATUS = {"new": "proposed", "manual": "proposed", "awaiting": "proposed", "expired": "proposed", "approved": "approved", "dispatched": "approved",
          "executed": "executed", "failed": "failed", "refused": "failed", "rejected": "rejected", "obsolete": "rejected", "rolled_back": "rolled_back"}
OPEN_STATES = {"new", "manual", "awaiting", "expired", "approved", "dispatched"}


def utc(ts=None):
    return dt.datetime.fromtimestamp(ts if ts is not None else time.time(), dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def write_json(path, obj, mode=0o600):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + f".{os.getpid()}.{threading.get_ident()}.tmp")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(obj, fh, sort_keys=True, indent=1)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(str(tmp), str(path))


def read_json(path, default=None):
    try:
        with open(path, encoding="utf-8-sig") as fh:
            return json.load(fh)
    except (OSError, json.JSONDecodeError):
        return copy.deepcopy(default)


class Store:
    def __init__(self, data_dir, spool):
        self.dir = Path(data_dir)
        self.spool = Path(spool) if spool else None
        self.lock = threading.RLock()
        self.dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(str(self.dir), 0o700)
        except OSError:
            pass
        (self.dir / "reports").mkdir(exist_ok=True)
        self.agents = read_json(self.dir / "agents.json", {})
        self.state = read_json(self.dir / "state.json", {})
        for k, v in (("actions", {}), ("hosts", {}), ("cycle", {}), ("alerts", {}), ("counters", {})):
            self.state.setdefault(k, v)
        self._ledger_mark = self._observe_ledger()
        self.on_spool_error = None          # set by the Controller: report a failed spool write once
        self.on_ledger_tamper = None        # set by the Controller: the ledger changed behind this process
        self.ledger_problem = None          # set by verify_ledger: what is wrong, in words
        self._spool_errors_seen = set()

    def reload(self):
        """Re-read everything from disk. `serve` calls this once it holds serve.lock, and the CLI before offline work:
        a predecessor (a restart, another CLI) may have saved after this Store was built."""
        with self.lock:
            self.agents = read_json(self.dir / "agents.json", {})
            self.state = read_json(self.dir / "state.json", {})
            for k, v in (("actions", {}), ("hosts", {}), ("cycle", {}), ("alerts", {}), ("counters", {})):
                self.state.setdefault(k, v)
            self._ledger_mark = self._observe_ledger()
            self.dirty = False

    # ------------------------------------------------------------ persistence
    def save(self):
        with self.lock:
            write_json(self.dir / "state.json", self.state)
            self.dirty = False

    def touch(self):
        """Volatile change (last poll, stats): written by the next flush(), not on every poll."""
        self.dirty = True

    def flush(self):
        if getattr(self, "dirty", False):
            self.save()

    def save_agents(self):
        with self.lock:
            write_json(self.dir / "agents.json", self.agents)

    def _agents_txn(self, change):
        """Read-modify-write agents.json under an flock, re-reading it first: two `lab-xdr enroll` at once (or enroll
        beside revoke) must not each write back their own stale copy and drop the other's host."""
        with self.lock:
            fd = os.open(str(self.dir / "agents.lock"), os.O_RDWR | os.O_CREAT, 0o600)
            try:
                if fcntl:
                    fcntl.flock(fd, fcntl.LOCK_EX)
                self.agents = read_json(self.dir / "agents.json", {})
                result = change(self.agents)
                if result is not False:
                    self.save_agents()
                return result
            finally:
                os.close(fd)

    def enroll(self, host, rotate=False):
        """This host's secret. One already enrolled keeps it unless `rotate`: its running agent and its backup
        repository's password (derived from it) both depend on it."""
        host = host.lower()
        if not HOST_RE.match(host):
            raise ValueError(f"bad host name {host!r}")
        new = {"secret": secrets.token_hex(32), "enrolled": utc()}

        def change(agents):
            if host in agents and not rotate:
                return False
            agents[host] = new
        kept = self._agents_txn(change) is False
        self.ledger("agent.reissued" if kept else "agent.enrolled", host=host)
        return self.agents[host]["secret"]

    # one-time install tokens (labxdr/client.py): {id: {key, host, expires, by}}, beside agents.json and as secret
    def tokens(self):
        return read_json(self.dir / "install-tokens.json", {})

    def tokens_txn(self, change):
        with self.lock:
            fd = os.open(str(self.dir / "install-tokens.lock"), os.O_RDWR | os.O_CREAT, 0o600)
            try:
                if fcntl:
                    fcntl.flock(fd, fcntl.LOCK_EX)
                tokens = self.tokens()
                change(tokens)
                write_json(self.dir / "install-tokens.json", tokens)
            finally:
                os.close(fd)

    def revoke(self, host):
        host = host.lower()
        if not self._agents_txn(lambda agents: agents.pop(host, None) is not None):
            return False
        self.ledger("agent.revoked", host=host)
        return True

    def secret_of(self, host):
        a = self.agents.get(str(host).lower())
        return bytes.fromhex(a["secret"]) if a else None

    def bump(self, name, n=1):
        with self.lock:
            self.state["counters"][name] = self.state["counters"].get(name, 0) + n

    # ------------------------------------------------------------ reports
    def report_paths(self, host, key):
        d = self.dir / "reports" / host
        return d / f"{key}.json", d / f"{key}.prev.json"

    def put_report(self, host, key, doc):
        """Store a new lab.audit/1 doc; the old latest becomes .prev. Returns True when its findings changed."""
        if not (HOST_RE.match(host) and KEY_RE.match(key)):
            raise ValueError("bad host or report key")
        latest, prev = self.report_paths(host, key)
        with self.lock:
            old = read_json(latest)
            if old is not None:
                # copy, never move: a cycle listing reports must never see `latest` missing
                write_json(prev, old)
            write_json(latest, doc)
            h = self.state["hosts"].setdefault(host, {})
            h["last_audit"] = time.time()
            h.setdefault("reports", {})[key] = doc.get("collected_at", utc())
            self.state["cycle"]["dirty"] = True
        fid = lambda d: sorted(f.get("id") for f in (d or {}).get("findings", []))
        return fid(old) != fid(doc)

    def drop_reports_except(self, host, keys):
        """Forget this host's audit reports of homes its agent does not audit (any more)."""
        with self.lock:
            for p in (self.dir / "reports" / host).glob("*.json"):
                key = p.name[:-5]
                key = key[:-5] if key.endswith(".prev") else key
                if not key.startswith("_") and key not in keys:
                    p.unlink()
                    (self.state["hosts"].get(host, {}).get("reports") or {}).pop(key, None)

    def latest_reports(self):
        return sorted(p for p in (self.dir / "reports").glob("*/*.json") if not p.name.endswith(".prev.json") and not p.name.startswith("_"))

    # ------------------------------------------------------------ ledger (tamper-evident)
    def _last_ledger_hash(self):
        p = self.dir / "ledger.jsonl"
        if not p.exists():
            return "0" * 64
        last = "0" * 64
        with open(p, "rb") as fh:
            for line in fh:
                try:
                    last = json.loads(line)["hash"]
                except (ValueError, KeyError):
                    continue
        return last

    def _observe_ledger(self):
        """(end offset, hash of the record ending there) of the ledger as this process sees it now. Under a shared
        flock, so no append is half-written, and the hash is taken at exactly the size read: hashing "the tail" after
        another process appended would pair an old offset with a newer hash, and the next append here would call
        that tampering (found by CI: 12 processes starting at once under Python 3.14's forkserver)."""
        try:
            fd = os.open(str(self.dir / "ledger.jsonl"), os.O_RDONLY)
        except OSError:
            return (0, ZERO)
        try:
            if fcntl:
                fcntl.flock(fd, fcntl.LOCK_SH)
            size = os.fstat(fd).st_size
            return (size, _tail_hash(fd, size) if size else ZERO)
        finally:
            os.close(fd)                        # also releases the flock

    def _ledger_head(self):
        """The (end offset, hash) of the last record any process appended, from ledger.head; None if absent/invalid."""
        try:
            h = read_json(self.dir / "ledger.head")
        except ValueError:                  # undecodable bytes: ignore the head, never fail an append or a verify
            h = None
        if isinstance(h, dict) and isinstance(h.get("end"), int) and h["end"] > 0 and isinstance(h.get("hash"), str):
            return (h["end"], h["hash"])
        return None

    def ledger(self, event, **fields):
        """Append one record, under an exclusive flock (the CLI appends while the service runs).

        Marks are points the history is known to have passed through, as (end offset, hash of the record ending
        there): this process's own (the last record it wrote or saw) and ledger.head (the last record any process
        appended; it is rewritten under the same flock). Another process's append only makes the file grow past a
        mark, so the new record chains to the file's real last record. If instead the record ending at a mark is gone
        or different (the ledger was truncated or rewritten), the new record chains to that mark's hash, so
        `ledger-verify` reports the chain broken exactly where the history diverged, and on_ledger_tamper raises it.
        Both properties at once: CLI appends beside the service keep one valid chain, and an edit -- behind the running
        service, or between two CLI runs -- still shows."""
        tampered = False
        with self.lock:
            fd = os.open(str(self.dir / "ledger.jsonl"), os.O_RDWR | os.O_CREAT | os.O_APPEND, 0o600)
            try:
                if fcntl:
                    fcntl.flock(fd, fcntl.LOCK_EX)
                size = os.fstat(fd).st_size
                marks = [m for m in (self._ledger_mark, self._ledger_head()) if m and m[0]]
                broken = [m for m in marks if not _extends(fd, size, m)]
                if broken:
                    tampered, head = True, max(broken)[1]          # the latest point of the history we knew
                else:
                    head = _tail_hash(fd) if size else ZERO
                rec = dict(fields, ts=utc(), event=event, prev=head)
                rec["hash"] = hashlib.sha256((head + json.dumps(rec, sort_keys=True)).encode()).hexdigest()
                os.write(fd, (json.dumps(rec, sort_keys=True) + "\n").encode())      # O_APPEND: always at the end
                self._ledger_mark = (os.fstat(fd).st_size, rec["hash"])
                try:                                                # still under the flock
                    write_json(self.dir / "ledger.head", {"end": self._ledger_mark[0], "hash": rec["hash"]})
                except OSError:
                    pass            # the record is written; a stale head only weakens the next check, never fails it
            finally:
                os.close(fd)                    # also releases the flock
            if tampered:
                self.state["counters"]["ledger_tamper"] = self.state["counters"].get("ledger_tamper", 0) + 1
        if tampered and self.on_ledger_tamper:
            self.on_ledger_tamper()

    # ------------------------------------------------------------ one writer of state.json at a time (serve.lock)
    # The holder writes its role into the file: `serve` for the running controller, `cli` for an offline CLI cycle or
    # ingest. A CLI that finds the service there hands it the work; one that finds another CLI waits its turn.
    def _holder(self):
        try:
            with open(self.dir / "serve.lock", encoding="utf-8", errors="replace") as fh:
                return fh.read(64).split(" ", 1)[0].strip()
        except OSError:
            return ""

    def claim_lock(self, role, wait):
        """Take serve.lock for `role` ('serve' or 'cli'). Returns the fd (close it to release), or None when a CLI finds
        the service holding it (the caller then queues the work for the service). `serve` waits up to `wait` seconds
        for a predecessor (a restart) and then refuses: two controllers on one data dir would race on state.json."""
        fd = os.open(str(self.dir / "serve.lock"), os.O_RDWR | os.O_CREAT, 0o600)
        if not fcntl:
            return fd
        deadline = time.time() + wait
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                os.ftruncate(fd, 0)
                os.lseek(fd, 0, os.SEEK_SET)
                os.write(fd, f"{role} {os.getpid()}\n".encode())
                return fd
            except OSError:
                if role == "cli" and self._holder() == "serve":
                    os.close(fd)
                    return None
                if time.time() >= deadline:
                    os.close(fd)
                    raise RuntimeError(f"{self.dir / 'serve.lock'} is held by `{self._holder() or '?'}`: "
                                       "one controller (or offline CLI run) per data dir at a time")
                time.sleep(0.1)

    def acquire_serve_lock(self, wait=15.0):
        return self.claim_lock("serve", wait)

    def service_running(self):
        """True while a `lab-xdr serve` holds serve.lock on this data dir (in this process or another). A shared-lock
        probe: two probes at once never mistake each other for the service."""
        if not fcntl:
            return False
        try:
            fd = os.open(str(self.dir / "serve.lock"), os.O_RDWR | os.O_CREAT, 0o600)
        except OSError:
            return False
        try:
            fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
            fcntl.flock(fd, fcntl.LOCK_UN)
            return False
        except OSError:
            return self._holder() == "serve"
        finally:
            os.close(fd)

    def verify_ledger(self):
        """(ok, n, first bad line). Every record's hash covers its content and the previous hash, and the file still
        holds the last record any process appended (ledger.head): a truncated tail has an intact chain, but not that.
        `self.ledger_problem` says what is wrong, for the CLI."""
        p, prev, n = self.dir / "ledger.jsonl", "0" * 64, 0
        self.ledger_problem = None
        head = self._ledger_head()
        if not p.exists():
            if head:
                self.ledger_problem = "ledger.jsonl is missing, but ledger.head says records were written"
                return False, 0, 1
            return True, 0, None
        with open(p, encoding="utf-8") as fh:
            for i, line in enumerate(fh, 1):
                try:
                    rec = json.loads(line)
                except ValueError:
                    self.ledger_problem = "a line is not a JSON record"
                    return False, n, i
                h = rec.pop("hash", "")
                if rec.get("prev") != prev or hashlib.sha256((prev + json.dumps(rec, sort_keys=True)).encode()).hexdigest() != h:
                    self.ledger_problem = "this record does not chain to the one before it (edited, removed or inserted)"
                    return False, n, i
                prev, n = h, n + 1
        if head:
            fd = os.open(str(p), os.O_RDONLY)
            try:
                if not _extends(fd, os.fstat(fd).st_size, head):
                    self.ledger_problem = ("the file no longer holds the last record written (ledger.head): records "
                                           "were removed from its end or rewritten")
                    return False, n, n + 1
            finally:
                os.close(fd)
        return True, n, None

    # ------------------------------------------------------------ spool (lab.event/1)
    def emit(self, typ, source="control", severity=None, host=None, subject=None, data=None):
        if not self.spool:
            return None
        ev = {"schema": "lab.event/1", "id": hashlib.sha256(f"{time.time_ns()}|{secrets.token_hex(8)}|{typ}".encode()).hexdigest()[:16],
              "ts": utc(), "source": source, "type": typ}
        for k, v in (("severity", severity), ("host", host), ("subject", subject), ("data", data)):
            if v is not None:
                ev[k] = v
        return self.emit_raw(ev)

    def emit_raw(self, ev):
        """Append one event. The spool is opt-in output, so a write that fails (a full disk, a day file another writer
        created without group write) is counted and reported once, never raised: it must not stop a cycle, an approval
        or a job result."""
        if not self.spool:
            return None
        line = (json.dumps(ev, sort_keys=True) + "\n").encode()
        day = dt.datetime.now(dt.timezone.utc)
        try:
            self.spool.mkdir(parents=True, exist_ok=True)
            fd = os.open(str(self.spool / f"events-{day:%Y%m%d}.jsonl"), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o640)
            try:
                os.write(fd, line)      # one write of one short line on O_APPEND: concurrent producers cannot interleave
            finally:
                os.close(fd)
        except OSError as e:
            self.bump("spool_errors")
            key = (f"{day:%Y%m%d}", getattr(e, "errno", None))
            if key not in self._spool_errors_seen:
                self._spool_errors_seen.add(key)
                if self.on_spool_error:
                    self.on_spool_error(f"{type(e).__name__}: {e}")
            return None
        return ev

    # ------------------------------------------------------------ action records
    def action_doc(self, rec):
        """The record's lab.action/1 document with its current status."""
        d = copy.deepcopy(rec["action"])
        d["status"] = STATUS.get(rec["state"], "proposed")
        return d

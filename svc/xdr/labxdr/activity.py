"""The lab's activity log: one readable line per thing that happened, for debugging after the fact.

Every entry goes to data_dir/activity.jsonl (append-only, rotated by size), an in-memory ring for the API/CLI, and,
if `loki.url` is set, Grafana Loki through its push API, so Grafana shows it as a log panel and as annotations on the
timelines. Loki being down never blocks or loses the local log: the push queue is bounded and retried with backoff.

Kinds: agent (online/offline/reboot), audit, finding, detection, container, unit, oom, alert, approval, action, system.
"""
import collections, datetime as dt, json, os, threading, time, urllib.error, urllib.request
from pathlib import Path

SEVS = ("HIGH", "MED", "LOW", "INFO")


def _now():
    return dt.datetime.now(dt.timezone.utc)


def fmt(rec):
    extra = " ".join(f"{k}={v}" for k, v in sorted(rec.items()) if k not in ("ts", "host", "kind", "severity", "msg", "ns") and v not in (None, ""))
    return f"{rec['ts'][:19]}Z {rec['host']:<14} {rec['severity']:<4} {rec['kind']:<9} {rec['msg']}" + (f"  [{extra}]" if extra else "")


class Activity:
    def __init__(self, data_dir, cfg):
        a = cfg.get("activity") or {}
        self.path = Path(data_dir) / "activity.jsonl"
        self.max_bytes = int(float(a.get("max_mb", 20)) * 1048576)
        self.keep = int(a.get("keep", 5))
        self.lock = threading.Lock()
        self.ring = collections.deque(maxlen=int(a.get("ring", 5000)))
        self.counts = collections.Counter()
        lk = cfg.get("loki") or {}
        self.loki_url = (lk.get("url") or "").rstrip("/")
        self.loki_labels = dict(lk.get("labels") or {"job": "labxdr"})
        self.loki_user = os.environ.get(lk.get("user_env") or "", "")
        self.loki_pass = os.environ.get(lk.get("password_env") or "", "")
        self.queue = collections.deque(maxlen=int(lk.get("queue", 20000)))
        self.stats = {"pushed": 0, "dropped": 0, "errors": 0, "last_error": ""}
        self._load_tail()

    def _load_tail(self):
        try:
            with open(self.path, "rb") as fh:
                fh.seek(max(0, os.path.getsize(self.path) - 2 * 1048576))
                lines = fh.read().decode("utf-8", "replace").splitlines()[1:]
        except OSError:
            return
        for line in lines[-self.ring.maxlen:]:
            try:
                self.ring.append(json.loads(line))
            except ValueError:
                pass

    def add(self, kind, msg, host="lab", severity="INFO", **data):
        now = _now()
        rec = {"ts": now.strftime("%Y-%m-%dT%H:%M:%S.%f"), "ns": str(int(now.timestamp() * 1e9)), "host": str(host)[:63], "kind": kind,
               "severity": severity if severity in SEVS else "INFO", "msg": " ".join(str(msg).split())[:600]}
        rec.update({k: (v if isinstance(v, (int, float)) or v is None else str(v)[:120]) for k, v in data.items()})
        line = (json.dumps(rec, sort_keys=True) + "\n").encode()
        with self.lock:
            self._rotate(len(line))
            fd = os.open(str(self.path), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            try:
                os.write(fd, line)
            finally:
                os.close(fd)
            self.ring.append(rec)
            self.counts[kind] += 1
            if self.loki_url:
                if len(self.queue) == self.queue.maxlen:
                    self.stats["dropped"] += 1
                self.queue.append(rec)
        return rec

    def _rotate(self, incoming):
        try:
            if self.path.stat().st_size + incoming <= self.max_bytes:
                return
        except OSError:
            return
        for i in range(self.keep - 1, 0, -1):
            src = self.path.with_name(f"{self.path.name}.{i}")
            if src.exists():
                os.replace(str(src), str(self.path.with_name(f"{self.path.name}.{i + 1}")))
        os.replace(str(self.path), str(self.path.with_name(self.path.name + ".1")))
        last = self.path.with_name(f"{self.path.name}.{self.keep + 1}")
        if last.exists():
            last.unlink()

    def tail(self, n=100, host=None, kind=None, since=None, min_severity=None):
        rank = {s: i for i, s in enumerate(SEVS)}
        with self.lock:
            rows = list(self.ring)
        out = [r for r in rows if (not host or r["host"] == host) and (not kind or r["kind"] == kind) and (not since or r["ts"] >= since)
               and (not min_severity or rank.get(r["severity"], 3) <= rank.get(min_severity, 3))]
        return out[-n:]

    # ------------------------------------------------------------ Loki
    def push_once(self, batch=1000, timeout=10):
        if not self.loki_url:
            return 0
        with self.lock:
            items = [self.queue.popleft() for _ in range(min(batch, len(self.queue)))]
        if not items:
            return 0
        streams = {}
        for r in items:
            labels = dict(self.loki_labels, host=r["host"], kind=r["kind"], severity=r["severity"])
            streams.setdefault(tuple(sorted(labels.items())), []).append([r["ns"], f"[{r['severity']}] {r['kind']}: {r['msg']}"])
        body = json.dumps({"streams": [{"stream": dict(k), "values": sorted(v)} for k, v in streams.items()]}).encode()
        req = urllib.request.Request(self.loki_url + "/loki/api/v1/push", data=body, method="POST", headers={"Content-Type": "application/json"})
        if self.loki_user:
            import base64
            req.add_header("Authorization", "Basic " + base64.b64encode(f"{self.loki_user}:{self.loki_pass}".encode()).decode())
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                if r.status >= 300:
                    raise urllib.error.HTTPError(req.full_url, r.status, "push failed", r.headers, None)
        except (urllib.error.URLError, OSError, ValueError) as e:
            if isinstance(e, urllib.error.HTTPError) and e.fp is not None:
                e.close()                               # it holds Loki's response open; only its code is needed
            with self.lock:
                for r in reversed(items):               # back to the front, oldest first; the deque bound drops the oldest if full
                    if len(self.queue) == self.queue.maxlen:
                        self.stats["dropped"] += 1
                        break
                    self.queue.appendleft(r)
                self.stats["errors"] += 1
                self.stats["last_error"] = f"{type(e).__name__}: {getattr(e, 'code', '') or getattr(e, 'reason', e)}"[:200]
            raise
        with self.lock:
            self.stats["pushed"] += len(items)
        return len(items)

    def run_pusher(self, stop, period=5.0):
        backoff = period
        while not stop.is_set():
            try:
                while self.push_once():
                    pass
                backoff = period
            except Exception:
                backoff = min(backoff * 2, 120)
            stop.wait(backoff)
        try:
            self.push_once()
        except Exception:
            pass

"""A small Docker Engine API client for the stack's own containers, through the socket proxy.

The proxy (svc/admin/deploy/haproxy.cfg) passes exactly: GET _ping, version, containers/json, containers/ID/stats,
containers/ID/logs and events; POST containers/ID/start|stop|restart. Everything else -- inspect (which returns
every container's environment, i.e. the stack's secrets), exec, create, images, volumes -- is refused there, so a bug
or a compromise here cannot reach it either. This client only ever touches containers carrying the compose label of
its own project.
"""
import json
import re
import socket
import struct
import urllib.error
import urllib.parse
import urllib.request

ID_RE = re.compile(r"^[0-9a-f]{12,64}$")
VERBS = ("start", "stop", "restart")

# What log lines may carry that must not reach a browser: bearer tokens, key=value secrets, webhook URLs, long hex.
_REDACT = [
    (re.compile(r"(?i)(authorization:\s*(?:bearer|basic)\s+)\S+"), r"\1[redacted]"),
    (re.compile(r"(?i)\b(bearer\s+)[A-Za-z0-9._~+/=-]{8,}"), r"\1[redacted]"),
    (re.compile(r"(?i)\b([A-Z0-9_]*(?:token|secret|password|passwd|api_?key|hash)[A-Z0-9_]*\s*[=:]\s*)(\"[^\"]*\"|'[^']*'|\S+)"), r"\1[redacted]"),
    (re.compile(r"https://(?:discord(?:app)?\.com/api/webhooks|hooks\.slack\.com)/\S+"), "[webhook redacted]"),
    (re.compile(r"\b(?:sk|ghp|gho|xox[baprs])[-_][A-Za-z0-9_-]{10,}"), "[redacted]"),
    (re.compile(r"\b[0-9a-f]{40,}\b"), "[hex redacted]"),
]


def redact(line):
    for rx, repl in _REDACT:
        line = rx.sub(repl, line)
    return line


class DockerError(Exception):
    pass


def health_of(status):
    s = str(status or "").lower()
    if "(unhealthy)" in s:
        return "unhealthy"
    if "(healthy)" in s:
        return "healthy"
    if "health: starting" in s:
        return "starting"
    return None


def demux(raw):
    """Docker's log stream: 8-byte frames (stream, 0, 0, 0, size) unless the container has a TTY."""
    if len(raw) >= 8 and raw[0] in (0, 1, 2) and raw[1:4] == b"\x00\x00\x00":
        out, i = [], 0
        while i + 8 <= len(raw):
            size = struct.unpack(">I", raw[i + 4:i + 8])[0]
            out.append(raw[i + 8:i + 8 + size])
            i += 8 + size
        raw = b"".join(out)
    return raw.decode("utf-8", "replace")


class Docker:
    def __init__(self, base, timeout=10, project=None):
        self.base = base.rstrip("/")
        self.timeout = timeout
        self.project = project or None

    def _req(self, method, path, query=None, timeout=None, limit=8 << 20):
        url = self.base + path + ("?" + urllib.parse.urlencode(query) if query else "")
        req = urllib.request.Request(url, method=method, data=b"" if method == "POST" else None)
        try:
            with urllib.request.urlopen(req, timeout=timeout or self.timeout) as r:      # noqa: S310 (config URL)
                return r.status, r.read(limit)
        except urllib.error.HTTPError as e:
            with e:
                return e.code, e.read(65536)
        except (urllib.error.URLError, OSError, ValueError) as e:
            raise DockerError(f"cannot reach the Docker socket proxy at {self.base}: {getattr(e, 'reason', e)}")

    def _json(self, path, query=None, timeout=None):
        code, body = self._req("GET", path, query, timeout)
        if code != 200:
            raise DockerError(f"GET {path}: HTTP {code} {body[:160].decode('utf-8', 'replace').strip()}")
        try:
            return json.loads(body)
        except ValueError:
            raise DockerError(f"GET {path}: not JSON")

    def discover(self):
        """The compose project this admin belongs to, from its own container's label (the hostname is the short
        container id). Configured `docker.project` wins."""
        if self.project:
            return self.project
        host = socket.gethostname()
        rows = self._json("/containers/json", {"all": "1", "filters": json.dumps({"id": [host]})})
        for r in rows if isinstance(rows, list) else []:
            p = (r.get("Labels") or {}).get("com.docker.compose.project")
            if p:
                self.project = p
                return p
        raise DockerError("cannot tell which compose project this admin belongs to: set docker.project in its config")

    def containers(self):
        project = self.discover()
        rows = self._json("/containers/json", {"all": "1", "filters": json.dumps({"label": [f"com.docker.compose.project={project}"]})})
        out = []
        for r in rows if isinstance(rows, list) else []:
            if not isinstance(r, dict):
                continue
            labels = r.get("Labels") or {}
            if labels.get("com.docker.compose.project") != project or str(labels.get("com.docker.compose.oneoff", "")).lower() == "true":
                continue
            cid = str(r.get("Id", ""))
            if not ID_RE.match(cid):
                continue
            names = r.get("Names") or []
            out.append({
                "id": cid, "name": str(names[0]).lstrip("/") if names else cid[:12],
                "service": str(labels.get("com.docker.compose.service", "")),
                "state": str(r.get("State", "")), "status": str(r.get("Status", ""))[:120],
                "health": health_of(r.get("Status")), "image": str(r.get("Image", ""))[:160],
                "created": r.get("Created") if isinstance(r.get("Created"), int) else None,
            })
        return out

    def stats(self, cid):
        if not ID_RE.match(cid):
            raise DockerError("bad container id")
        s = self._json(f"/containers/{cid}/stats", {"stream": "false", "one-shot": "true"}, timeout=self.timeout)
        cpu = (s.get("cpu_stats") or {}) if isinstance(s, dict) else {}
        mem = (s.get("memory_stats") or {}) if isinstance(s, dict) else {}
        usage = mem.get("usage") if isinstance(mem.get("usage"), int) else None
        cache = (mem.get("stats") or {}).get("inactive_file") or (mem.get("stats") or {}).get("cache") or 0
        return {
            "cpu_total": (cpu.get("cpu_usage") or {}).get("total_usage"),
            "system": cpu.get("system_cpu_usage"),
            "online_cpus": cpu.get("online_cpus") or len((cpu.get("cpu_usage") or {}).get("percpu_usage") or []) or None,
            "mem": max(0, usage - cache) if usage is not None and isinstance(cache, int) else usage,
            "mem_limit": mem.get("limit") if isinstance(mem.get("limit"), int) else None,
        }

    def logs(self, cid, tail=200):
        if not ID_RE.match(cid):
            raise DockerError("bad container id")
        code, body = self._req("GET", f"/containers/{cid}/logs", {"stdout": "1", "stderr": "1", "tail": str(int(tail)), "timestamps": "1"})
        if code != 200:
            raise DockerError(f"logs: HTTP {code}")
        return [redact(line)[:2000] for line in demux(body).splitlines()][-int(tail):]

    def act(self, cid, verb, wait=30):
        if verb not in VERBS or not ID_RE.match(cid):
            raise DockerError("refused")
        q = {"t": str(int(wait))} if verb in ("stop", "restart") else None
        code, body = self._req("POST", f"/containers/{cid}/{verb}", q, timeout=wait + 30)
        if code in (204, 200):
            return "done"
        if code == 304:
            return "already " + ("running" if verb == "start" else "stopped")
        raise DockerError(f"{verb}: HTTP {code} {body[:160].decode('utf-8', 'replace').strip()}")

    def events(self, since, until):
        """Container start/kill/die/restart/oom/health events of this project between two unix times (a finite list:
        `until` makes Docker close the stream). `kill` is how a deliberate stop shows (compose, the panel, docker stop)."""
        project = self.discover()
        flt = {"type": ["container"], "label": [f"com.docker.compose.project={project}"],
               "event": ["start", "kill", "die", "restart", "oom", "health_status"]}
        code, body = self._req("GET", "/events", {"since": str(int(since)), "until": str(int(until)), "filters": json.dumps(flt)})
        if code != 200:
            raise DockerError(f"events: HTTP {code}")
        out = []
        for line in body.decode("utf-8", "replace").splitlines():
            try:
                e = json.loads(line)
            except ValueError:
                continue
            if not isinstance(e, dict):
                continue
            attrs = ((e.get("Actor") or {}).get("Attributes") or {})
            out.append({"service": str(attrs.get("com.docker.compose.service", "")), "action": str(e.get("Action") or e.get("status") or ""),
                        "time": e.get("time") if isinstance(e.get("time"), int) else None, "exit": attrs.get("exitCode"),
                        "id": str((e.get("Actor") or {}).get("ID") or e.get("id") or "")[:64]})
        return out

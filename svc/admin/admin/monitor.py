"""Monitoring: one overview of every service of the stack -- container state and health, CPU and memory, restarts
and OOM kills since the panel started (from Docker events), an HTTP health check, Prometheus' scrape targets and
firing alerts. Everything read is untrusted (a service, Docker or Prometheus can answer anything), and every
source degrades on its own: Docker unreachable still shows the HTTP checks, and the other way round.

The overview is computed at most once per `cache_seconds` however many browsers and scrapes ask (single flight).
"""
import json
import threading
import time
import urllib.error
import urllib.request

from .config import STACK
from .docker import DockerError


def why(e):
    r = getattr(e, "reason", e)
    t = str(r)
    if isinstance(r, OSError) and getattr(r, "errno", None) in (-2, -3, -5) or "Name or service not known" in t:
        return "not running (name does not resolve)"
    if "refused" in t.lower():
        return "not answering (connection refused)"
    if "timed out" in t.lower() or isinstance(r, TimeoutError):
        return "timed out"
    return type(r).__name__


def health_check(url, timeout=5):
    """A bounded GET; never raises. 401/403 count as up: the service answers and enforces auth."""
    t0 = time.time()
    ms = lambda: int((time.time() - t0) * 1000)        # noqa: E731
    try:
        with urllib.request.urlopen(urllib.request.Request(url, method="GET"), timeout=timeout) as r:   # noqa: S310
            r.read(65536)
            return {"up": 200 <= r.status < 400, "status": r.status, "ms": ms(), "error": ""}
    except urllib.error.HTTPError as e:
        with e:
            up = e.code in (401, 403)
            return {"up": up, "status": e.code, "ms": ms(), "error": "" if up else f"HTTP {e.code}"}
    except Exception as e:                               # noqa: BLE001
        return {"up": False, "status": None, "ms": ms(), "error": why(e)}


def get_json(url, timeout=5, headers=None):
    try:
        req = urllib.request.Request(url, headers=headers or {})
        with urllib.request.urlopen(req, timeout=timeout) as r:      # noqa: S310
            return True, json.loads(r.read(8 << 20))
    except urllib.error.HTTPError as e:
        with e:
            try:                             # the lab services answer errors as {"error": "..."}: say what it was
                msg = json.loads(e.read(4096)).get("error")
            except Exception:                # noqa: BLE001
                msg = None
            return False, f"HTTP {e.code}" + (f": {str(msg)[:200]}" if isinstance(msg, str) and msg else "")
    except Exception as e:                               # noqa: BLE001
        return False, why(e)


def _s(v, n=200):
    return v[:n] if isinstance(v, str) else ""


def prometheus_view(base, timeout=5):
    out = {"available": False, "targets": [], "alerts": [], "error": ""}
    if not base:
        out["error"] = "not configured"
        return out
    ok, t = get_json(base.rstrip("/") + "/api/v1/targets?state=active", timeout)
    if not ok or not isinstance(t, dict):
        out["error"] = t if isinstance(t, str) else "bad answer"
        return out
    out["available"] = True
    for x in ((t.get("data") or {}).get("activeTargets") or [])[:200] if isinstance(t.get("data"), dict) else []:
        if isinstance(x, dict):
            lab = x.get("labels") if isinstance(x.get("labels"), dict) else {}
            out["targets"].append({"job": _s(lab.get("job"), 80), "instance": _s(lab.get("instance"), 120),
                                   "health": _s(x.get("health"), 20), "error": _s(x.get("lastError"), 200),
                                   "last": _s(x.get("lastScrape"), 40)})
    ok, a = get_json(base.rstrip("/") + "/api/v1/alerts", timeout)
    if ok and isinstance(a, dict) and isinstance(a.get("data"), dict):
        for x in (a["data"].get("alerts") or [])[:200]:
            if isinstance(x, dict):
                lab = x.get("labels") if isinstance(x.get("labels"), dict) else {}
                ann = x.get("annotations") if isinstance(x.get("annotations"), dict) else {}
                out["alerts"].append({"name": _s(lab.get("alertname"), 80), "severity": _s(lab.get("severity"), 20),
                                      "state": _s(x.get("state"), 20), "since": _s(x.get("activeAt"), 40),
                                      "summary": _s(ann.get("summary") or ann.get("description"), 300),
                                      "host": _s(lab.get("host") or lab.get("instance"), 80)})
    return out


ZERO_EVENTS = {"die": 0, "crash": 0, "restart": 0, "oom": 0, "start": 0}


class Monitor:
    def __init__(self, cfg, docker):
        self.cfg = cfg
        self.docker = docker
        self.lock = threading.Lock()
        self._cache = (0.0, None)
        self._cpu = {}                       # container id -> (cpu_total, system) of the previous sample
        self._since = int(time.time())       # events are counted from the panel's start
        self.counts = {}                     # service -> {"die", "crash", "restart", "oom", "start"}
        self.last_event = {}
        self._killed = {}                    # container id -> time of its last `kill` event (a deliberate stop)

    def _events(self):
        now = int(time.time())
        if now <= self._since:
            return
        # a kill is only correlated with a die within 30 s (below); keep a little slack and drop the rest so the dict
        # never grows, whatever the mix of events this pass carries.
        self._killed = {k: t for k, t in self._killed.items() if now - t <= 300}
        for e in self.docker.events(self._since, now):
            svc = e["service"] or "?"
            act = e["action"].split(":", 1)[0]
            if act == "kill":
                self._killed[e.get("id") or svc] = e.get("time") or now
                continue
            if act in ("die", "restart", "oom", "start"):
                c = self.counts.setdefault(svc, dict(ZERO_EVENTS))
                c[act] += 1
                # A stop or restart -- the panel's own included -- exits 0 (or 143 on SIGTERM), or follows a `kill` event
                # (Docker's stop signal: squid, for one, segfaults on its way out after "Exiting normally": 139).
                # Anything else is a crash: that is what the crash-loop alert and the page count.
                stopped = e.get("time") is not None and (e.get("time") or 0) - self._killed.get(e.get("id") or svc, -1e9) <= 30
                if act == "die" and str(e.get("exit")) not in ("0", "143", "None") and not stopped:
                    c["crash"] += 1
                    act = f"crash (exit {e.get('exit')})"
                self.last_event[svc] = {"action": act, "time": e["time"], "exit": e.get("exit")}
        self._since = now

    def _stats(self, containers, deadline):
        res = {}

        def one(c):
            try:
                res[c["id"]] = self.docker.stats(c["id"])
            except DockerError:
                pass
        threads = [threading.Thread(target=one, args=(c,), daemon=True) for c in containers if c["state"] == "running"]
        for t in threads:
            t.start()
        for t in threads:
            t.join(max(0.0, deadline - time.time()))
        out = {}
        for cid, s in list(res.items()):
            cpu = None
            prev = self._cpu.get(cid)
            if s.get("cpu_total") is not None and s.get("system") is not None:
                if prev and s["system"] > prev[1] and s["cpu_total"] >= prev[0]:
                    cpu = round((s["cpu_total"] - prev[0]) / (s["system"] - prev[1]) * (s.get("online_cpus") or 1), 4)
                self._cpu[cid] = (s["cpu_total"], s["system"])
            out[cid] = {"cpu_cores": cpu, "mem_bytes": s.get("mem"), "mem_limit": s.get("mem_limit")}
        return out

    def _health(self, deadline):
        res = {}
        urls = self.cfg.get("health") or {}

        def one(svc, url):
            res[svc] = health_check(url, int(self.cfg["upstream_timeout"]))
        threads = [threading.Thread(target=one, args=(s, u), daemon=True) for s, u in urls.items() if u]
        for t in threads:
            t.start()
        for t in threads:
            t.join(max(0.0, deadline - time.time()))
        return {s: dict(res.get(s) or {"up": False, "status": None, "ms": None, "error": "timed out"}) for s, u in urls.items() if u}

    def compute(self):
        deadline = time.time() + float(self.cfg["upstream_timeout"]) + 2
        docker = {"ok": True, "error": "", "project": None}
        containers = []
        try:
            containers = self.docker.containers()
            docker["project"] = self.docker.project
            try:
                self._events()
            except DockerError as e:
                docker["events_error"] = str(e)[:200]
        except DockerError as e:
            docker = {"ok": False, "error": str(e)[:300], "project": self.docker.project}
        stats = self._stats(containers, deadline) if containers else {}
        health = self._health(deadline)
        prom = prometheus_view(self.cfg.get("prometheus"), int(self.cfg["upstream_timeout"]))
        ctl = self.cfg["controls"]
        by_svc = {}
        for c in containers:
            by_svc.setdefault(c["service"], []).append(c)
        names = list(STACK) + sorted(s for s in by_svc if s not in STACK)
        services = []
        for svc in names:
            cs = by_svc.get(svc) or []
            if not cs and svc not in (self.cfg.get("health") or {}):
                continue
            c = cs[0] if cs else None
            st = stats.get(c["id"]) if c else None
            entry = {
                "service": svc, "deployed": bool(c), "container": c["name"] if c else None, "id": c["id"][:12] if c else None,
                "state": c["state"] if c else ("unknown" if not docker["ok"] else "not deployed"),
                "status": c["status"] if c else "", "health": c["health"] if c else None, "image": c["image"] if c else None,
                "replicas": len(cs), "cpu_cores": (st or {}).get("cpu_cores"), "mem_bytes": (st or {}).get("mem_bytes"),
                "mem_limit": (st or {}).get("mem_limit"), "http": health.get(svc),
                "events": dict(self.counts.get(svc) or ZERO_EVENTS),
                "last_event": self.last_event.get(svc),
                "controls": {v: bool(c) and svc in ctl.get(v, []) and svc not in self.cfg["protected"] for v in ("restart", "stop", "start")},
                "protected": svc in self.cfg["protected"],
                "optional": svc in (self.cfg.get("optional") or []),
            }
            if c and c["state"] != "running":
                entry["verdict"] = "off" if entry["optional"] else "stopped"      # optional: stopped on purpose
            elif c and c["health"] == "unhealthy":
                entry["verdict"] = "unhealthy"
            elif entry["http"] is not None and not entry["http"]["up"] and c:
                entry["verdict"] = "failing health check"
            elif c:
                entry["verdict"] = "ok" if c["health"] != "starting" else "starting"
            else:
                entry["verdict"] = "not deployed" if docker["ok"] else ("ok" if (entry["http"] or {}).get("up") else "unknown")
            services.append(entry)
        firing = [a for a in prom["alerts"] if a["state"] == "firing"]
        return {
            "generated": int(time.time()), "docker": docker, "services": services, "prometheus": prom,
            "summary": {
                "deployed": sum(1 for s in services if s["deployed"]),
                "off": sum(1 for s in services if s["verdict"] == "off"),
                "ok": sum(1 for s in services if s["verdict"] == "ok"),
                "problems": sum(1 for s in services if s["verdict"] in ("stopped", "unhealthy", "failing health check")),
                "targets_down": sum(1 for t in prom["targets"] if t["health"] != "up"),
                "alerts_firing": len(firing),
            },
        }

    def overview(self, fresh=False):
        with self.lock:                                   # single flight: one computation for every asker
            ts, val = self._cache
            if val is not None and not fresh and time.time() - ts < float(self.cfg["cache_seconds"]):
                return val
            val = self.compute()
            self._cache = (time.time(), val)
            return val

    def invalidate(self):
        with self.lock:
            self._cache = (0.0, None)


BACKUP_METRICS = ("lab_backup_enabled", "lab_backup_scheduled", "lab_backup_last_ok", "lab_backup_last_run_timestamp_seconds",
                  "lab_backup_last_success_timestamp_seconds", "lab_backup_last_bytes")


def backups_view(prom_base, server_url, timeout=5):
    """The Backups tab: every host labxdr knows (labxdr_host_info) and each backup mode's state, read from Prometheus
    (labxdr exports it). Read-only, and nothing the panel could not already see on its Overview."""
    import urllib.parse
    out = {"hosts": [], "status": {}, "prometheus": {"ok": False, "error": ""}, "server": None}
    if server_url:
        out["server"] = health_check(server_url, timeout)
    if not prom_base:
        out["prometheus"]["error"] = "no Prometheus configured"
        return out
    q = '{__name__=~"labxdr_host_info|' + "|".join(BACKUP_METRICS) + '"}'
    ok, d = get_json(prom_base.rstrip("/") + "/api/v1/query?query=" + urllib.parse.quote(q), timeout)
    if not ok or not isinstance(d, dict) or d.get("status") != "success":
        out["prometheus"]["error"] = d if isinstance(d, str) else "unexpected answer"
        return out
    out["prometheus"]["ok"] = True
    hosts = set()
    for r in (d.get("data") or {}).get("result") or []:
        m = r.get("metric") or {}
        host, name = _s(m.get("host"), 63), m.get("__name__")
        if not host:
            continue
        hosts.add(host)
        if name == "labxdr_host_info" or m.get("mode") not in ("claude", "full", "desktop", "sync"):
            continue
        try:
            val = float((r.get("value") or [0, "0"])[1])
        except (TypeError, ValueError):
            continue
        key = name[len("lab_backup_"):].replace("_timestamp_seconds", "")
        out["status"].setdefault(host, {}).setdefault(m["mode"], {})[key] = val
    out["hosts"] = sorted(hosts)
    return out


NOW_METRICS = ("lab_host_up", "lab_host_cpu_ratio", "lab_host_memory_total_bytes", "lab_host_memory_available_bytes",
               "lab_host_disk_size_bytes", "lab_host_disk_free_bytes", "lab_host_temperature_celsius", "lab_gpu_temperature_celsius",
               "lab_gpu_utilization_ratio", "lab_host_uptime_seconds", "lab_host_failed_units", "lab_host_containers")


def hosts_now(prom_base, timeout=5):
    """Every host's current temperature / usage / status, from one Prometheus query (labxdr relays what the agents
    measure). {"ok", "error", "hosts": {host: {up, cpu, mem, disk, temp, gpu_temp, gpu_util, uptime, failed_units, containers}}}"""
    import urllib.parse
    out = {"ok": False, "error": "", "hosts": {}}
    if not prom_base:
        out["error"] = "no Prometheus configured"
        return out
    q = '{__name__=~"' + "|".join(NOW_METRICS) + '"}'
    ok, d = get_json(prom_base.rstrip("/") + "/api/v1/query?query=" + urllib.parse.quote(q), timeout)
    if not ok or not isinstance(d, dict) or d.get("status") != "success":
        out["error"] = d if isinstance(d, str) else "unexpected answer"
        return out
    raw = {}
    for r in (d.get("data") or {}).get("result") or []:
        m = r.get("metric") or {}
        host = _s(m.get("host"), 63)
        try:
            v = float((r.get("value") or [0, "nan"])[1])
        except (TypeError, ValueError):
            continue
        if not host or v != v:
            continue
        h = raw.setdefault(host, {})
        name = m.get("__name__")
        if name in ("lab_host_disk_size_bytes", "lab_host_disk_free_bytes"):
            h.setdefault("disks", {}).setdefault(_s(m.get("mount"), 120), {})[name] = v
        elif name in ("lab_host_temperature_celsius", "lab_gpu_temperature_celsius", "lab_gpu_utilization_ratio"):
            h[name] = max(h.get(name, v), v)
        else:
            h[name] = v
    for host, h in raw.items():
        disk = [1 - x["lab_host_disk_free_bytes"] / x["lab_host_disk_size_bytes"] for x in (h.get("disks") or {}).values()
                if x.get("lab_host_disk_size_bytes") and "lab_host_disk_free_bytes" in x]
        tot, av = h.get("lab_host_memory_total_bytes"), h.get("lab_host_memory_available_bytes")
        out["hosts"][host] = {
            "up": h.get("lab_host_up") == 1, "cpu": h.get("lab_host_cpu_ratio"),
            "mem": (1 - av / tot) if tot and av is not None else None, "mem_total": tot,
            "disk": max(disk) if disk else None, "temp": h.get("lab_host_temperature_celsius"),
            "gpu_temp": h.get("lab_gpu_temperature_celsius"), "gpu_util": h.get("lab_gpu_utilization_ratio"),
            "uptime": h.get("lab_host_uptime_seconds"), "failed_units": h.get("lab_host_failed_units"), "containers": h.get("lab_host_containers")}
    out["ok"] = True
    return out


def lab_get(base, path, token="", timeout=5):
    """GET the internal lab data source (svc/dashboard's read API). (ok, data or error text)"""
    if not base:
        return False, "no lab data source configured"
    return get_json(base.rstrip("/") + path, timeout, {"Authorization": "Bearer " + token} if token else None)


def _t(v, n):
    return v[:n] if isinstance(v, str) else ""


def t3code_view(d, link="", links=None):
    """T3 Code's status page, kept to known fields, types and lengths. Its coding agents run in the same container as
    the page, so its answer is treated as untrusted: nothing passes through as-is, and the link to open T3 Code is the
    console's own (config `links`), never one from the answer."""
    om = d.get("omniroute") if isinstance(d.get("omniroute"), dict) else {}
    dflt = d.get("default") if isinstance(d.get("default"), dict) else {}
    rows = []
    for x in (d.get("instances") if isinstance(d.get("instances"), list) else [])[:64]:
        if not isinstance(x, dict):
            continue
        models = [_t(m, 80) for m in (x.get("models") if isinstance(x.get("models"), list) else [])[:12] if isinstance(m, str)]
        more = x.get("more_models")
        rows.append({"id": _t(x.get("id"), 64), "name": _t(x.get("name"), 80), "agent": _t(x.get("agent"), 40),
                     "lab": x.get("lab") is True, "enabled": x.get("enabled") is not False, "sandboxed": x.get("sandboxed") is True,
                     "models": models, "more_models": more if isinstance(more, int) and 0 <= more < 100000 else 0,
                     "state": _t(x.get("state"), 24), "auth": _t(x.get("auth"), 40), "message": _t(x.get("message"), 160),
                     "version": _t(x.get("version"), 24), "checked": _t(x.get("checked"), 32)})
    offered = om.get("models_offered")
    hermes = []
    for h in (d.get("hermes") if isinstance(d.get("hermes"), list) else [])[:8]:
        if isinstance(h, dict) and h.get("agent") in ("code", "omni"):
            profs = [_t(p, 64) for p in (h.get("profiles") if isinstance(h.get("profiles"), list) else [])[:32] if isinstance(p, str)]
            hermes.append({"agent": h["agent"], "reachable": h.get("reachable") is True, "profiles": profs})
    fg = d.get("forgejo") if isinstance(d.get("forgejo"), dict) else {}
    return {"available": True, "version": _t(d.get("version"), 24), "started": _t(d.get("started"), 32),
            "link": link if isinstance(link, str) and link.startswith(("http://", "https://")) else "",
            "sandbox": d.get("sandbox") is True,
            "omniroute": {"url": _t(om.get("url"), 120), "key": om.get("key") is True,
                          "models_offered": offered if isinstance(offered, int) and 0 <= offered < 100000 else 0},
            "default": {"instance": _t(dflt.get("instance"), 64), "model": _t(dflt.get("model"), 80)},
            "instances": rows, "pair": "docker compose exec t3code lab-t3code pair",
            "hermes": hermes, "forgejo": {"state": _t(fg.get("state"), 60), "link": _link(links, "Forgejo")},
            "hermes_link": _link(links, "Hermes (T3)")}


def _link(links, name):
    """A browser link from the console's own config, never from a service's answer."""
    v = (links or {}).get(name) if isinstance(links, dict) else ""
    return v if isinstance(v, str) and v.startswith(("http://", "https://")) else ""

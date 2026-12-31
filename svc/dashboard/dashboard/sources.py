"""Where the dashboard gets its data. Every function degrades on its own: one source being down never blanks the
page, it just marks that section unavailable.

  spool  -> read events-YYYYMMDD.jsonl directly (the documented consumer pattern, ARCHITECTURE.md #8). Events are
            already redacted at the producer; we never touch actions-*.jsonl, which keeps full paths.
  XDR    -> GET /api/v1/summary|activity with the read bearer (hosts, findings, open actions, activity log)
  cve    -> GET /api/vulnerabilities (optional, read bearer)
  health -> a bounded GET of each service's health URL -> up / down / latency

Everything read here is untrusted input -- a spool line from any producer, a read API that changes shape, a port
that does not speak HTTP -- and is normalised into exactly the shape the page uses, or dropped.
"""
import collections
import datetime as dt
import http.client
import json
import os
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

# One place to cap everything the dashboard reads, so a huge spool or a chatty API can never exhaust memory or time.
MAX_SCAN_BYTES = 64 << 20      # read at most this much of the spool per call, NEWEST bytes first
MAX_LINE_BYTES = 1 << 20       # skip any single spool line longer than this
MAX_KEYS = 1000                # distinct source|type pairs / hosts tracked in the stats
SEV_RANK = {"HIGH": 0, "MED": 1, "LOW": 2, "INFO": 3}
TS_RE = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d")


def _loads(text):
    """json.loads that turns NaN / Infinity into null: Python accepts them, a browser's JSON.parse does not."""
    return json.loads(text, parse_constant=lambda _c: None)


def _text(v, n=200):
    return None if v is None or isinstance(v, (dict, list, bool)) else str(v)[:n]


def _sev(v):
    return v if isinstance(v, str) and v in SEV_RANK else None


def _count(v):
    """A finding/match count: a finite non-negative number, else 0."""
    if isinstance(v, bool) or not isinstance(v, (int, float)) or v != v or v in (float("inf"), float("-inf")):
        return 0
    return max(0, min(int(v), 10**9))


# ---------------------------------------------------------------- the spool
def spool_dirs(spool):
    """`spool` is one directory or a list of them: one per writer (the XDR's, the host producers'), because a day file
    is created by whoever writes first, with that writer's owner and mode, so two writers must not share a directory."""
    dirs = spool if isinstance(spool, (list, tuple)) else [spool]
    out = []
    for d in dirs:
        d = str(d or "").strip()
        if d and d not in out:
            out.append(d)
    return out


def _day_files(spool, days):
    """Newest-first list of (day index, path) for the existing events-YYYYMMDD.jsonl of the last `days` days, across
    every spool dir (one day can have a file in each)."""
    out = []
    today = dt.datetime.now(dt.timezone.utc).date()
    for i in range(max(1, int(days))):
        d = today - dt.timedelta(days=i)
        for base in spool_dirs(spool):
            p = os.path.join(base, f"events-{d:%Y%m%d}.jsonl")
            if os.path.exists(p):
                out.append((i, p))
    return out


def clean_event(ev):
    """A spool line, parsed, as the event the page and the API return -- or None if it is not a usable lab.event/1.
    A producer bug (a null ts, a list host, a dict severity) costs that one line, never the request."""
    if not isinstance(ev, dict) or ev.get("schema") != "lab.event/1":
        return None
    ts, src, typ = ev.get("ts"), ev.get("source"), ev.get("type")
    if not (isinstance(ts, str) and TS_RE.match(ts) and isinstance(src, str) and isinstance(typ, str)):
        return None
    out = {"schema": "lab.event/1", "id": _text(ev.get("id"), 40) or "", "ts": ts[:40], "source": src[:40], "type": typ[:60]}
    host = ev.get("host")
    if isinstance(host, str):
        out["host"] = host[:64]
    sev = _sev(ev.get("severity"))
    if sev:
        out["severity"] = sev
    subject = _text(ev.get("subject"), 200)
    if subject is not None:
        out["subject"] = subject
    if isinstance(ev.get("data"), dict):
        out["data"] = ev["data"]
    return out


def _tail_lines(path, budget):
    """(lines, bytes read): the complete lines of the last `budget` bytes of a file, oldest first."""
    size = os.path.getsize(path)
    start = max(0, size - budget)
    with open(path, "rb") as fh:
        fh.seek(start)
        if start:
            fh.readline()                       # the first line is cut at the budget boundary
        return fh.readlines(), size - start


def read_events(spool, days=3, limit=300, filters=None):
    """Recent spool events, newest first, after optional filtering.

    Returns {"events": [...], "stats": {...}, "available": bool}. Corrupt or type-confused lines are skipped, never
    fatal. Memory is bounded by `limit` (0 = stats only), not by the size of the spool; when the spool is larger than
    MAX_SCAN_BYTES, the newest bytes are the ones read. Reads only events-*.jsonl. `filters` is a dict of
    source/type/host/severity/since (all optional, exact match except since>=).
    """
    filters = filters or {}
    files = _day_files(spool, days)
    limit = max(0, int(limit))
    want = {k: filters.get(k) for k in ("source", "type", "host") if filters.get(k)}
    want_sev = (filters.get("severity") or "").upper() or None
    since = filters.get("since") or None
    kept, scanned, budget, truncated, unreadable = [], 0, MAX_SCAN_BYTES, False, 0
    by_source_type, by_severity, newest_host = {}, {}, {}
    day_of_kept, room_today = None, limit
    for day, path in files:                     # newest day first
        if budget <= 0:
            truncated = True
            break
        if day != day_of_kept:
            # Older days only fill what newer days left. Files of the SAME day (one per spool dir) each get the room
            # left at the start of that day, since either may hold its newest events; the day is cut after its sort.
            kept.sort(key=lambda e: e["ts"], reverse=True)
            del kept[limit:]
            day_of_kept, room_today = day, limit - len(kept)
        try:
            lines, used = _tail_lines(path, budget)
            size = os.path.getsize(path)
        except OSError:
            unreadable += 1                     # e.g. a producer's umask made it 0600: `lab-dashboard check` names it
            continue
        if used < size:
            truncated = True
        budget -= used
        room = room_today
        newest = collections.deque(maxlen=room) if room > 0 else None     # this file's newest matching events
        for raw in lines:
            scanned += 1
            if len(raw) > MAX_LINE_BYTES or not raw.lstrip().startswith(b"{"):
                continue
            try:
                ev = clean_event(_loads(raw.decode("utf-8", "replace")))
            except ValueError:
                continue
            if ev is None:
                continue
            key = f"{ev['source']}|{ev['type']}"
            if key in by_source_type or len(by_source_type) < MAX_KEYS:
                by_source_type[key] = by_source_type.get(key, 0) + 1
            sev = ev.get("severity")
            if sev:
                by_severity[sev] = by_severity.get(sev, 0) + 1
            host = ev.get("host", "-")
            if ev["ts"] >= newest_host.get(host, ("",))[0] and (host in newest_host or len(newest_host) < MAX_KEYS):
                newest_host[host] = (ev["ts"], ev["type"], ev["source"])       # producer ts: lexical == chronological
            if newest is None or any(ev.get(k, "-" if k == "host" else None) != v for k, v in want.items()):
                continue
            if (want_sev and sev != want_sev) or (since and ev["ts"] < since):
                continue
            newest.append(ev)
        if newest:
            kept.extend(reversed(newest))       # newest first, so a stable sort keeps same-second events in write order
    kept.sort(key=lambda e: e["ts"], reverse=True)
    stats = {
        "total_scanned": scanned,
        "by_source_type": by_source_type,
        "by_severity": by_severity,
        "newest_per_host": {h: {"ts": v[0], "type": v[1], "source": v[2]} for h, v in sorted(newest_host.items())},
        "days": len({d for d, _ in files}),
        "truncated": truncated,
        "unreadable": unreadable,
    }
    return {"events": kept[:limit], "stats": stats, "available": bool(files)}


# ---------------------------------------------------------------- HTTP
def why(e):
    """A socket/URL error as a person would say it (the raw errno text stays out of the page)."""
    r = getattr(e, "reason", e)
    t = str(r)
    if isinstance(r, OSError) and getattr(r, "errno", None) in (-2, -3, -5, 11001) or "Name or service not known" in t or "nodename nor servname" in t:
        return "not running (name does not resolve)"
    if "refused" in t.lower():
        return "not answering (connection refused)"
    if "timed out" in t.lower() or isinstance(r, TimeoutError):
        return "timed out"
    return t[:120]


def _failure(e):
    """Any exception of a request, as a short phrase. Covers what urllib does not wrap: a port that does not speak
    HTTP raises http.client.HTTPException (BadStatusLine, LineTooLong), a malformed URL raises ValueError."""
    if isinstance(e, urllib.error.HTTPError):
        return f"HTTP {e.code}"
    if isinstance(e, (urllib.error.URLError, OSError)):
        return why(e)
    if isinstance(e, http.client.HTTPException):
        return f"not an HTTP answer ({type(e).__name__})"
    if isinstance(e, ValueError):
        return "bad URL in the config"
    return f"failed ({type(e).__name__})"


def http_get_json(url, token=None, timeout=5, params=None):
    """GET a URL and parse JSON. Returns (ok, value): value is the parsed body on success, else a short error string.
    The URL comes only from config -- never from a request -- so there is no SSRF surface here. Never raises."""
    if params:
        q = urllib.parse.urlencode({k: v for k, v in params.items() if v is not None})
        url = url + (("&" if "?" in url else "?") + q if q else "")
    try:
        req = urllib.request.Request(url, method="GET")
        if token:
            req.add_header("Authorization", "Bearer " + token)
        with urllib.request.urlopen(req, timeout=timeout) as resp:     # noqa: S310 (fixed scheme, config URL)
            raw = resp.read(8 * 1024 * 1024)
    except Exception as e:                       # noqa: BLE001 -- an upstream must never 500 the dashboard
        if isinstance(e, urllib.error.HTTPError):
            _close(e)                            # an HTTPError holds the response open
        return False, _failure(e)
    try:
        return True, _loads(raw.decode("utf-8", "replace"))
    except ValueError:
        return False, "bad JSON"


def _close(resp):
    try:
        resp.close()
    except Exception:                            # noqa: BLE001 -- an HTTPError built without a response has none
        pass


def health_check(url, timeout=5):
    """A bounded GET of a service health URL. Returns {"up": bool, "status": int|None, "ms": int, "error": str}.
    Never raises."""
    t0 = time.time()
    ms = lambda: int((time.time() - t0) * 1000)                     # noqa: E731
    try:
        req = urllib.request.Request(url, method="GET")
        with urllib.request.urlopen(req, timeout=timeout) as resp:     # noqa: S310 (fixed scheme, config URL)
            resp.read(65536)
            code = resp.getcode()
        return {"up": 200 <= code < 400, "status": code, "ms": ms(), "error": ""}
    except urllib.error.HTTPError as e:
        # A service that answers 401/403 is up (it is enforcing auth), which is what we want to show.
        up = e.code in (401, 403)
        _close(e)                                # it holds the response open; this runs every refresh, forever
        return {"up": up, "status": e.code, "ms": ms(), "error": "" if up else f"HTTP {e.code}"}
    except Exception as e:                       # noqa: BLE001
        return {"up": False, "status": None, "ms": ms(), "error": _failure(e)}


def service_health(services, timeout=5):
    """Health of every configured service tile, checked in parallel against ONE deadline. Every configured service
    gets a tile: a check that has not answered by the deadline (slow DNS, a server dripping bytes) reads
    'timed out' and down -- it never silently drops out of the list or the up/total count."""
    out = [None] * len(services)

    def one(i, svc):
        try:
            h = health_check(svc["health"], timeout) if svc.get("health") else {"up": None, "status": None, "ms": 0, "error": "no health url"}
        except Exception as e:                   # noqa: BLE001 -- belt and braces: the tile must exist
            h = {"up": False, "status": None, "ms": 0, "error": _failure(e)}
        out[i] = h

    threads = [threading.Thread(target=one, args=(i, s), daemon=True) for i, s in enumerate(services)]
    deadline = time.time() + timeout + 1
    for t in threads:
        t.start()
    for t in threads:
        t.join(max(0.0, deadline - time.time()))
    tiles = []
    for i, svc in enumerate(services):
        h = out[i] or {"up": False, "status": None, "ms": int((timeout + 1) * 1000), "error": "timed out"}
        tiles.append({"name": str(svc.get("name", svc.get("kind", "?"))), "kind": str(svc.get("kind", "")), "url": svc.get("url"),
                      "up": h["up"], "status": h["status"], "ms": h["ms"], "error": h["error"]})
    return tiles


# ---------------------------------------------------------------- the XDR and cve-intel read APIs
def _age(last_seen, given):
    """Seconds since an agent's last poll: the XDR's own figure if it sent one, else from its timestamp."""
    if isinstance(given, (int, float)) and not isinstance(given, bool) and given == given and given >= 0:
        return int(min(given, 10**9))
    if isinstance(last_seen, str):
        try:
            t = dt.datetime.strptime(last_seen[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=dt.timezone.utc)
            return max(0, int((dt.datetime.now(dt.timezone.utc) - t).total_seconds()))
        except ValueError:
            return None
    return None


def _clean_backup(b):
    """A host's per-mode backup state from the XDR summary (switched on, scheduled, last result). None if it has none."""
    if not isinstance(b, dict) or not isinstance(b.get("modes"), dict):
        return None
    out = {"ready": b.get("ready") is True, "why": _text(b.get("why"), 160), "modes": {}}
    for m in ("claude", "full", "desktop", "sync"):
        r = b["modes"].get(m)
        if not isinstance(r, dict) or not (r.get("on") is True or r.get("scheduled") is True):
            continue
        out["modes"][m] = {"on": r.get("on") is True, "scheduled": r.get("scheduled") is True,
                           "last_ok": r.get("last_ok") if isinstance(r.get("last_ok"), bool) else None,
                           "age": _count(r.get("age")) if r.get("age") is not None else None, "note": _text(r.get("note"), 160)}
    return out if out["modes"] else None


def _clean_wazuh(w):
    """A host's Wazuh agent from the XDR summary: its identity (id, name, the manager it reports to) and state. Never
    anything else (labxdr never sends the agent's key either). None when the host reported none."""
    if not isinstance(w, dict):
        return None
    tri = lambda v: v if isinstance(v, bool) else None
    out = {"id": _text(w.get("id"), 8), "name": _text(w.get("name"), 63), "manager": _text(w.get("manager"), 253),
           "installed": w.get("installed") is not False, "running": tri(w.get("running")), "connected": tri(w.get("connected")),
           "version": _text(w.get("version"), 20)}
    return out if (out["id"] or out["name"] or out["installed"]) else None


def clean_summary(val, silent_after=900):
    """The XDR /api/v1/summary document, normalised. Returns None if it is not an object at all.
    An agent is `silent` when the XDR itself marks it offline, has never heard from it, or its last poll is older
    than `silent_after` seconds (the XDR's own threshold is 15 min / 5 polls)."""
    if not isinstance(val, dict):
        return None
    hosts = {}
    raw_hosts = val.get("hosts")
    for name, hs in (raw_hosts.items() if isinstance(raw_hosts, dict) else []):
        if not isinstance(hs, dict):
            continue
        f = hs.get("findings") if isinstance(hs.get("findings"), dict) else {}
        has_agent = hs.get("has_agent") is True
        last_seen = _text(hs.get("last_seen"), 40)
        age = _age(last_seen, hs.get("last_seen_age"))
        silent = has_agent and (hs.get("offline") is True or last_seen is None or (age is not None and age > silent_after))
        hosts[str(name)[:64]] = {
            "has_agent": has_agent, "silent": silent, "last_seen": last_seen, "last_seen_age": age,
            "last_audit": _text(hs.get("last_audit"), 40), "os": _text(hs.get("os"), 120),
            "findings": {sev: _count(f.get(sev)) for sev in SEV_RANK if _count(f.get(sev))},
            "backup": _clean_backup(hs.get("backup")),
            "wazuh": _clean_wazuh(hs.get("wazuh")),
        }
    acts = []
    raw_acts = val.get("open_actions")
    for a in (raw_acts if isinstance(raw_acts, list) else [])[:500]:
        if not isinstance(a, dict):
            continue
        acts.append({"id": _text(a.get("id"), 40) or "?", "host": _text(a.get("host"), 64) or "?", "verb": _text(a.get("verb"), 60) or "?",
                     "tier": _count(a.get("tier")), "state": _text(a.get("state"), 30) or "?", "severity": _sev(a.get("severity")),
                     "finding": _text(a.get("finding"), 200) or "", "verify": _text(a.get("verify"), 30),
                     "lane": "lab" if a.get("lane") == "lab" else "security"})      # which decision page of the console shows it
    return {"hosts": hosts, "open_actions": acts}


def xdr_summary(cfg, timeout=5):
    xc = cfg.get("xdr") or {}
    base = (xc.get("base") or "").rstrip("/")
    if not base:
        return {"available": False, "error": "no xdr.base configured"}
    tok = os.environ.get(xc.get("read_token_env") or "", "")
    ok, val = http_get_json(base + "/api/v1/summary", tok, timeout)
    if not ok:
        return {"available": False, "error": val}
    doc = clean_summary(val, int(cfg.get("agent_silent_minutes", 15)) * 60)
    if doc is None:
        return {"available": False, "error": "unexpected answer from the XDR read API"}
    doc["available"] = True
    return doc


def xdr_activity(cfg, filters=None, timeout=5):
    xc = cfg.get("xdr") or {}
    base = (xc.get("base") or "").rstrip("/")
    if not base:
        return {"available": False, "error": "no xdr.base configured", "rows": []}
    tok = os.environ.get(xc.get("read_token_env") or "", "")
    # Only a bounded, whitelisted set of query params is forwarded (never the raw query string).
    f = filters or {}
    params = {"n": _bounded_int(f.get("n"), 100, 1, 1000), "host": _short(f.get("host")),
              "kind": _short(f.get("kind")), "severity": _short(f.get("severity")), "since": _short(f.get("since"))}
    ok, val = http_get_json(base + "/api/v1/activity", tok, timeout, params)
    if not ok:
        return {"available": False, "error": val, "rows": []}
    if not isinstance(val, list):
        return {"available": False, "error": "unexpected answer from the XDR read API", "rows": []}
    rows = [{"ts": _text(r.get("ts"), 40) or "", "host": _text(r.get("host"), 64) or "", "kind": _text(r.get("kind"), 30) or "",
             "severity": _sev(r.get("severity")) or "INFO", "msg": _text(r.get("msg"), 600) or ""}
            for r in val[:5000] if isinstance(r, dict)]
    return {"available": True, "rows": rows}


def cve_summary(cfg, timeout=5):
    """A small read of cve-intel: counts of watched vulnerabilities by priority tier. Optional."""
    cc = cfg.get("cve") or {}
    if not cc.get("enabled"):
        return {"available": False, "enabled": False}
    base = (cc.get("base") or "").rstrip("/")
    tok = os.environ.get(cc.get("token_env") or "", "")
    ok, val = http_get_json(base + "/api/vulnerabilities", tok, timeout, {"watched": "true", "limit": 100})
    if not ok:
        return {"available": False, "enabled": True, "error": val}
    if not isinstance(val, dict):
        return {"available": False, "enabled": True, "error": "unexpected answer from cve-intel"}
    items = [it for it in (val.get("items") if isinstance(val.get("items"), list) else []) if isinstance(it, dict)]
    by_tier = {}
    for it in items:
        t = _text(it.get("tier") or it.get("priority_tier"), 12) or "untiered"
        by_tier[t] = by_tier.get(t, 0) + 1
    total = _count(val.get("total")) if "total" in val else len(items)
    return {"available": True, "enabled": True, "watched_total": max(total, len(items)), "by_tier": by_tier, "shown": len(items)}


# ---------------------------------------------------------------- the page payload
def build_overview(cfg):
    """Everything the landing page needs, assembled from every source. Each section carries its own `available`
    flag so the page renders whatever is up. The independent reads run concurrently against one deadline, and the
    result is a fresh dict: a straggling thread can never change an overview after it was returned (and cached)."""
    timeout = int(cfg.get("upstream_timeout", 5))
    box = {}

    def grab(key, fn):
        try:
            box[key] = fn()
        except Exception as e:                   # noqa: BLE001 -- a source must never crash the overview
            box[key] = {"available": False, "error": f"{type(e).__name__}: {e}"}

    jobs = {
        "services": lambda: {"available": True, "items": service_health(cfg.get("services") or [], timeout)},
        "xdr": lambda: xdr_summary(cfg, timeout),
        # stats only: the page reads its feed from /api/events, so no event list is built (or held) here
        "events": lambda: read_events(cfg.get("spool"), cfg.get("event_window_days", 3), 0),
        "cve": lambda: cve_summary(cfg, timeout),
    }
    threads = [threading.Thread(target=grab, args=(k, fn), daemon=True) for k, fn in jobs.items()]
    deadline = time.time() + timeout + 3                              # service_health itself gives up at timeout + 1
    for t in threads:
        t.start()
    for t in threads:
        t.join(max(0.0, deadline - time.time()))
    result = {k: box.get(k) or {"available": False, "error": "timed out"} for k in jobs}
    if "items" not in result["services"]:
        result["services"] = {"available": False, "error": result["services"].get("error", "timed out"), "items": []}

    # Derive the finding/approval headline numbers that Stage 6 wants on one screen.
    xdr = result["xdr"]
    findings_total = {"HIGH": 0, "MED": 0, "LOW": 0, "INFO": 0}
    hosts_total, agents_silent, open_actions, awaiting = 0, 0, [], []
    if xdr.get("available"):
        now_hosts = xdr.get("hosts") or {}
        hosts_total = len(now_hosts)
        for hs in now_hosts.values():
            for sev, n in (hs.get("findings") or {}).items():
                if sev in findings_total:
                    findings_total[sev] += int(n)
            agents_silent += 1 if hs.get("silent") else 0
        open_actions = xdr.get("open_actions") or []
        awaiting = [a for a in open_actions if a.get("state") in ("awaiting", "expired", "new")]
    items = result["services"]["items"]
    result["headline"] = {
        "findings": findings_total,
        "hosts_total": hosts_total,
        "agents_silent": agents_silent,
        "open_actions": len(open_actions),
        "awaiting_approval": len(awaiting),
        "awaiting_lab": sum(1 for a in awaiting if a.get("lane") == "lab"),      # of those, on the console's Lab changes page
        "services_up": sum(1 for s in items if s.get("up")),
        "services_total": len(items),
    }
    result["generated_at"] = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    result["refresh_seconds"] = int(cfg.get("refresh_seconds", 20))
    return result


def _bounded_int(v, default, lo, hi):
    try:
        return max(lo, min(hi, int(v)))
    except (TypeError, ValueError):
        return default


def _short(v):
    if v is None:
        return None
    return str(v)[:64]

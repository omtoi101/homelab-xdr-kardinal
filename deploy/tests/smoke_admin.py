#!/usr/bin/env python3
"""The admin panel, for real, inside smoke.sh's isolated copy of the stack. Signs in like a browser (cookie + CSRF)
and proves the whole loop: monitoring sees every service of THIS project; a dashboard setting saved in the panel
reaches the dashboard after the panel restarts it; a labxdr setting reaches labxdr (its activity log says so); the
XDR ops route queues a cycle; a restart through the socket proxy works; the audit chain holds.

  smoke_admin.py ADMIN_URL ADMIN_TOKEN DASHBOARD_URL XDR_URL XDR_READ_TOKEN PROJECT [full]
Prints ok/FAIL lines like smoke.sh; exit 1 on any failure."""
import http.cookiejar
import json
import sys
import time
import urllib.error
import urllib.request

admin, token, dash, xdr, read_tok, project = sys.argv[1:7]
full = len(sys.argv) > 7 and sys.argv[7] == "1"
fails = 0
jar = http.cookiejar.CookieJar()
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
csrf = None


def say(ok, msg):
    global fails
    print(("ok   " if ok else "FAIL ") + msg, flush=True)
    fails += 0 if ok else 1
    return ok


def call(url, body=None, headers=None, timeout=60):
    h = dict(headers or {})
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        h["Content-Type"] = "application/json"
        if csrf:
            h["X-CSRF-Token"] = csrf
    req = urllib.request.Request(url, data=data, headers=h, method="POST" if data is not None else "GET")
    try:
        with opener.open(req, timeout=timeout) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        with e:
            try:
                return e.code, json.loads(e.read() or b"{}")
            except ValueError:
                return e.code, {}
    except (urllib.error.URLError, OSError, ValueError) as e:
        return 0, {"error": str(e)}


def until(fn, seconds=90, step=2):
    end = time.time() + seconds
    while time.time() < end:
        try:
            v = fn()
            if v:
                return v
        except Exception:                                  # noqa: BLE001 -- a smoke probe retries anything
            pass
        time.sleep(step)
    return None


def xdr_activity(text):
    code, d = call(xdr + "/api/v1/activity?n=200", headers={"Authorization": "Bearer " + read_tok})
    return code == 200 and any(text in e.get("msg", "") for e in d)


say(until(lambda: call(admin + "/healthz")[0] == 200, 90), "admin /healthz")
code, d = call(admin + "/api/login", {"token": token, "name": "smoke"})
say(code == 200 and d.get("role") == "admin", "admin sign-in with LAB_ADMIN_TOKEN (cookie session)")
csrf = d.get("csrf")
say(call(admin + "/api/login", {"token": "wrong-token"})[0] == 401, "a wrong token is refused")
real_csrf, csrf = csrf, "not-the-session-token"
say(call(admin + "/api/xdr/ops", {"op": "cycle"})[0] == 403, "a change without the session's CSRF token is refused")
csrf = real_csrf


def overview_ok():
    code, o = call(admin + "/api/overview?fresh=1")
    if code != 200 or not o["docker"]["ok"] or o["docker"]["project"] != project:
        return None
    s = {x["service"]: x for x in o["services"]}
    core = ("dashboard", "labxdr", "prometheus", "grafana", "loki", "admin", "docker-proxy")
    if full:
        core += ("cve-intel", "alertmanager", "omniroute", "redis", "backup-server")
    return o if all(s.get(n, {}).get("verdict") == "ok" for n in core) else None


o = until(overview_ok, 120, 3)
say(bool(o), f"admin overview: Docker through the proxy, project {project}, every {'' if full else 'core '}service ok")
if o:
    s = {x["service"]: x for x in o["services"]}
    say(s["admin"]["protected"] and not any(s["admin"]["controls"].values()), "the admin and its proxy are protected from control")
    say(s["labxdr"]["http"] and s["labxdr"]["http"]["up"], "admin health check of labxdr")

# a dashboard setting, saved and applied from the panel
code, cfg = call(admin + "/api/config")
ver = {t["target"]: t["version"] or "" for t in cfg.get("targets", [])}
code, d = call(admin + "/api/config/dashboard", {"settings": {"refresh_seconds": 25}, "expect": ver.get("dashboard", ""), "apply": True, "note": "smoke"})
say(code == 200 and d.get("applied"), f"save + apply dashboard refresh_seconds=25 ({d.get('apply_detail') or d.get('error')})")
say(until(lambda: call(admin + "/api/lab")[1].get("refresh_seconds") == 25, 90), "the dashboard runs with the panel's value after its restart (read through the console)")

# a labxdr setting, saved and applied: labxdr announces what it loaded in its own activity log
code, d = call(admin + "/api/config/labxdr", {"settings": {"cycle_minutes": 45}, "expect": ver.get("labxdr", ""), "apply": True})
say(code == 200 and d.get("applied"), "save + apply labxdr cycle_minutes=45")
say(until(lambda: xdr_activity("in effect: cycle_minutes"), 90), "labxdr's activity log shows the override in effect")
code, d = call(admin + "/api/config/labxdr/validate", {"settings": {"approval.require_from_tier": 2}})
say(code == 400, "the approval gate cannot be changed from the panel")

# XDR ops through labxdr's ops route
code, d = call(admin + "/api/xdr/ops", {"op": "cycle"})
say(code == 202, f"queue an XDR cycle through /api/v1/ops ({d})")
say(until(lambda: xdr_activity("analysis cycle requested by admin:"), 90), "labxdr ran the queued cycle")

# control through the proxy
code, d = call(admin + "/api/services/grafana/restart", {}, timeout=90)
say(code == 200 and d.get("ok"), f"restart grafana through the socket proxy ({d.get('detail')})")
code, d = call(admin + "/api/services/admin/stop", {})
say(code == 403, "the panel refuses to stop itself")
if full:
    # T3 Code (profile t3code): the Coding page reads its status; the privileged sandbox daemon is never controlled here
    t3 = {}
    def t3_ok():
        t3.update(call(admin + "/api/t3code")[1])
        return t3.get("available") is True
    say(until(t3_ok, 120) and t3.get("version") and "pair" in t3, f"the Coding page reads T3 Code ({t3.get('error') or t3.get('version')})")
    code, d = call(admin + "/api/services/t3-sandbox/start", {})
    say(code == 403, f"the panel refuses to start the privileged t3-sandbox ({code})")

code, a = call(admin + "/api/audit")
acts = [e["action"] for e in a.get("entries", [])]
say(a.get("chain", {}).get("ok") and {"login", "config.save", "config.apply", "xdr.cycle", "service.restart"} <= set(acts),
    f"audit log: chain intact, every action recorded ({len(acts)} entries)")
sys.exit(1 if fails else 0)

"""Stress + fuzz for lab-admin over real HTTP: many browsers at once (overview, saves racing on one setting, logins),
then a few hundred malformed requests. Never a 5xx or a traceback, the server keeps serving, the override file stays
valid JSON, and the audit chain stays intact."""
import json
import os
import random
import sys
import threading
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(HERE))
from test_admin import ADMIN, Lab, jload  # noqa: E402

fails = []


def check(cond, msg):
    if not cond:
        fails.append(msg)
        print("FAIL", msg, flush=True)


def main():
    t0 = time.time()
    lab = Lab()
    try:
        codes, lock = {}, threading.Lock()

        def hit(path, body=None, **kw):
            c = lab.req(path, body, **kw)[0]
            with lock:
                codes[c] = codes.get(c, 0) + 1
            return c

        def browser(i):
            sid, csrf = lab.login(name=f"tab{i}")
            for n in range(15):
                hit("/api/overview", cookie=sid)
                v = lab.req("/api/config", cookie=sid)[1]["targets"][0]["version"] or ""
                hit("/api/config/labxdr", {"settings": {"cycle_minutes": 5 + (i * 15 + n) % 60}, "expect": v}, cookie=sid, csrf=csrf)
        ts = [threading.Thread(target=browser, args=(i,)) for i in range(16)]
        [x.start() for x in ts]
        [x.join() for x in ts]
        check(not any(c >= 500 for c in codes), f"5xx under load: {codes}")
        check(codes.get(200, 0) > 0 and codes.get(409, 0) > 0, f"racing saves are serialised: some win, the rest get 409 ({codes})")
        doc = jload(os.path.join(lab.cfg["overrides_dir"], "labxdr.json"))
        check(isinstance(doc.get("cycle_minutes"), int), "override still valid after the race")
        ok, n, bad = lab.ctl.store.verify_audit()
        check(ok, f"audit chain broken at line {bad} after {n} concurrent appends")
        print(f"load: 16 browsers x 15 rounds in {time.time() - t0:.1f}s, {codes}, audit {n} records intact={ok}")

        rnd = random.Random(7)
        paths = ["/", "/api/config", "/api/config/labxdr", "/api/config/labxdr/validate", "/api/config/x/restore", "/api/services/dashboard/restart",
                 "/api/services/%2e%2e/stop", "/api/xdr/ops", "/api/login", "/api/audit?n=-5", "/api/audit?n=abc", "/metrics", "/api/overview?fresh=1",
                 "/api/services/dashboard/logs?tail=999999", "/api/config/labxdr/history", "//api//config", "/api/" + "a" * 3000,
                 "/api/chat", "/api/chat?id=%2e%2e", "/api/chat/send", "/api/chat/confirm", "/api/chat/dismiss", "/api/chat/stop", "/api/chat/delete"]
        bodies = [b"", b"{}", b"[]", b"null", b"\\xff\\xfe", b'{"settings": 5}', b'{"settings": {"cycle_minutes": 1e999}}', b'{"settings": {"x": [' * 50,
                  json.dumps({"settings": {"chat.backend": {"$gt": ""}}}).encode(), json.dumps({"token": "x" * 10000}).encode(),
                  json.dumps({"op": "audit", "host": "a" * 500}).encode(), json.dumps({"version": {"a": 1}}).encode(),
                  json.dumps({"chat": ["x"], "card": {"a": 1}, "digest": 5, "text": ["x"], "tier": {}}).encode(), json.dumps({"chat": "a" * 12, "card": "b" * 12, "text": "x" * 9000}).encode()]
        fuzz = {}
        for i in range(400):
            path, body = rnd.choice(paths), rnd.choice(bodies)
            method = rnd.choice(["GET", "POST", "POST", "HEAD", "PUT"])
            h = {"Content-Type": rnd.choice(["application/json", "text/plain", ""]), "Authorization": rnd.choice(["Bearer " + ADMIN, "Bearer x", "", "Basic Og=="])}
            if rnd.random() < 0.2:
                h["Origin"] = rnd.choice(["http://evil", "null", ""])
            req = urllib.request.Request(lab.url + path, data=body if method in ("POST", "PUT") else None, method=method, headers={k: v for k, v in h.items() if v})
            try:
                with urllib.request.urlopen(req, timeout=20) as r:
                    c = r.status
                    r.read()
            except urllib.error.HTTPError as e:
                c = e.code
                e.close()
            except OSError as e:
                c = f"conn:{type(e).__name__}"
            fuzz[c] = fuzz.get(c, 0) + 1
        bad5 = {k: v for k, v in fuzz.items() if isinstance(k, int) and k >= 500 or not isinstance(k, int)}
        check(not bad5, f"fuzz: 5xx or dropped connections {bad5}")
        check(lab.ctl.counters["http_errors"] == 0, f"fuzz: {lab.ctl.counters['http_errors']} internal errors")
        check(lab.req("/healthz")[0] == 200, "server still up after fuzz")
        print(f"fuzz: 400 random requests -> {dict(sorted(fuzz.items(), key=str))}")
    finally:
        lab.close()
    print(f"stress {'PASSED' if not fails else 'FAILED (%d)' % len(fails)} in {time.time() - t0:.1f}s")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())

"""lab-dashboard stress + fuzz. Run: python3 tests/stress_dashboard.py   (LAB_STRESS=N scales the load; default 1)

1. a big spool (60 000 events x N over three days, corrupt / binary / oversized lines) read through the API, with counts
2. concurrent load: 24 clients x 40 mixed requests: every answer 200, bounded latency
3. a slow upstream (XDR that hangs past the timeout): the overview degrades in bounded time, /healthz stays fast
4. malformed upstream JSON (lists for objects, nulls, strings for numbers...): never a 5xx, the section degrades
5. fuzzed requests (paths, queries, methods, headers): never a 5xx, never a traceback on the wire
6. memory stays bounded across all of it
"""
import datetime as dt
import http.client
import json
import os
import random
import resource
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from dashboard import config, server  # noqa: E402
from mock_upstream import XDR_SUMMARY, MockUpstream  # noqa: E402

SCALE = max(1, int(os.environ.get("LAB_STRESS", "1")))
FAIL = []


def check(ok, what):
    print(("ok   " if ok else "FAIL ") + what, flush=True)
    if not ok:
        FAIL.append(what)


class Dash:
    def __init__(self, over):
        cfg = config.merge(config.DEFAULTS, dict({"listen": "127.0.0.1:0", "services": []}, **over))
        self.srv = server.make_server(cfg)
        self.port = self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()

    def get(self, path, method="GET", headers=None, timeout=30):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=timeout)
        try:
            c.request(method, path, headers=headers or {})
            r = c.getresponse()
            return r.status, r.read()
        finally:
            c.close()

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()


def make_spool(root, per_day):
    spool = os.path.join(root, "spool")
    os.makedirs(spool)
    rnd = random.Random(7)
    today = dt.datetime.now(dt.timezone.utc).date()
    good = 0
    for back in range(3):
        day = today - dt.timedelta(days=back)
        with open(os.path.join(spool, f"events-{day:%Y%m%d}.jsonl"), "w", encoding="utf-8") as fh:
            for i in range(per_day):
                r = rnd.random()
                if r < 0.01:
                    fh.write("{not json at all\n")
                elif r < 0.015:
                    fh.write("\x00\x01\xff garbage �\n")
                elif r < 0.016:
                    fh.write('{"schema":"lab.event/1","pad":"' + "A" * 1_100_000 + '"}\n')
                elif r < 0.020:                   # valid JSON, wrong types: must cost one line, never the request
                    fh.write(json.dumps({"schema": "lab.event/1", "id": "t", "ts": rnd.choice([None, 5, [], "x"]),
                                         "source": "x", "type": "y", "host": ["h"], "severity": {"a": 1}}) + "\n")
                else:
                    good += 1
                    fh.write(json.dumps({"schema": "lab.event/1", "id": "%016x" % (back * 10**7 + i),
                                         "ts": f"{day}T{i % 24:02d}:{i % 60:02d}:{(i * 7) % 60:02d}Z",
                                         "source": rnd.choice(["backup", "control", "securehome", "bug-bounty"]),
                                         "type": rnd.choice(["backup.completed", "alert.raised", "action.proposed"]),
                                         "severity": rnd.choice(["HIGH", "MED", "LOW", "INFO"]),
                                         "host": rnd.choice(["homeserver", "gpu1", "pve", "désktop"])}) + "\n")
    return spool, good


def big_spool(tmp):
    per_day = 20000 * SCALE
    spool, good = make_spool(tmp, per_day)
    d = Dash({"spool": spool, "xdr": {"base": ""}})
    try:
        t0 = time.time()
        code, body = d.get("/api/events?n=5000")
        took = time.time() - t0
        doc = json.loads(body)
        check(code == 200 and len(doc["events"]) == 5000, f"big spool: {3 * per_day} lines read, 5000 newest returned (HTTP {code})")
        seen = sum(doc["stats"]["by_source_type"].values())
        if doc["stats"].get("truncated"):       # LAB_STRESS > 1: the spool outgrows MAX_SCAN_BYTES, the newest part is read
            check(0 < seen < good, f"big spool past the scan cap: the newest {seen} of {good} valid events counted, marked truncated")
        else:
            check(seen == good, f"big spool: every valid event counted, every corrupt/binary/oversized line skipped ({seen} == {good})")
        ts = [e["ts"] for e in doc["events"]]
        check(ts == sorted(ts, reverse=True), "big spool: newest first")
        check(took < 8 * SCALE, f"big spool: answered in {took:.2f}s")
        code, body = d.get("/api/events?source=backup&severity=HIGH&host=d%C3%A9sktop&n=50")
        doc = json.loads(body)
        check(code == 200 and all(e["source"] == "backup" and e["severity"] == "HIGH" and e["host"] == "désktop" for e in doc["events"]),
              "big spool: combined filters (incl. a percent-encoded unicode host)")
    finally:
        d.close()


def concurrency(tmp):
    spool, _ = make_spool(os.path.join(tmp, "c"), 3000)
    with MockUpstream({"/api/v1/summary": XDR_SUMMARY, "/api/v1/activity": [], "/healthz": {"ok": True}}, token="rt") as m:
        os.environ["STRESS_RT"] = "rt"
        d = Dash({"spool": spool, "xdr": {"base": m.base, "read_token_env": "STRESS_RT"},
                  "services": [{"name": "x", "kind": "labxdr", "health": m.base + "/healthz", "url": None}]})
        paths = ["/", "/healthz", "/api/overview", "/api/events?n=200", "/api/activity?n=50", "/api/health", "/metrics"]
        codes, lat, errors = [], [], []
        lock = threading.Lock()

        def client(k):
            rnd = random.Random(k)
            for _ in range(40):
                p = rnd.choice(paths)
                t0 = time.time()
                try:
                    c, _ = d.get(p)
                except Exception as e:                       # a reset or a timeout is a failure here
                    with lock:
                        errors.append(f"{p}: {type(e).__name__}")
                    continue
                with lock:
                    codes.append(c)
                    lat.append(time.time() - t0)
        ts = [threading.Thread(target=client, args=(k,)) for k in range(24 * SCALE)]
        t0 = time.time()
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        took = time.time() - t0
        d.close()
    lat.sort()
    p95 = lat[int(len(lat) * 0.95)] if lat else 0
    check(not errors, f"concurrency: {len(codes)} requests from {24 * SCALE} clients, no reset/timeout ({errors[:3]})")
    check(set(codes) == {200}, f"concurrency: every answer 200 ({sorted(set(codes))})")
    check(p95 < 5.0, f"concurrency: p95 latency {p95 * 1000:.0f} ms, all done in {took:.1f}s")


def slow_upstream(tmp):
    with MockUpstream({"/api/v1/summary": XDR_SUMMARY, "/healthz": {"ok": True}}, sleep=4.0) as m:
        d = Dash({"spool": os.path.join(tmp, "none"), "upstream_timeout": 1, "xdr": {"base": m.base},
                  "services": [{"name": "slow", "kind": "x", "health": m.base + "/healthz", "url": None}]})
        try:
            results = []

            def slow():
                t0 = time.time()
                c, b = d.get("/api/overview")
                results.append((c, time.time() - t0, json.loads(b)))
            hold = [threading.Thread(target=slow) for _ in range(8)]
            for t in hold:
                t.start()
            time.sleep(0.2)
            t0 = time.time()
            c, _ = d.get("/healthz")
            fast = time.time() - t0
            for t in hold:
                t.join()
            check(c == 200 and fast < 0.5, f"slow upstream: /healthz answers in {fast * 1000:.0f} ms while 8 overviews wait on a hung XDR")
            worst = max(r[1] for r in results)
            check(all(r[0] == 200 for r in results) and worst < 5.0, f"slow upstream: every overview returned 200 within {worst:.1f}s (timeout 1s)")
            check(all(not r[2]["xdr"]["available"] for r in results), "slow upstream: the XDR section says unavailable instead of blocking")
            check(all(r[2]["services"]["items"][0]["up"] is False for r in results), "slow upstream: the hung service tile reads down")
        finally:
            d.close()


MALFORMED = [
    [],                                                        # a list where an object belongs
    {"hosts": None, "open_actions": None},
    {"hosts": [], "open_actions": "nope"},
    {"hosts": {"a": None, "b": "x", "c": {"findings": None}}, "open_actions": [None, 1, "x"]},
    {"hosts": {"a": {"findings": {"HIGH": "lots", "MED": None, "LOW": 1e308, "WEIRD": 3}}}},
    {"hosts": {"a": {"findings": ["HIGH"], "has_agent": "yes", "last_seen": 5}}, "open_actions": [{"state": None}]},
    {"hosts": {"a": {"has_agent": True, "last_seen_age": "old", "offline": "yes"}}, "open_actions": [{"severity": ["HIGH"]}, {"severity": {"x": 1}}]},
    [{"severity": ["HIGH"], "ts": 5, "msg": {"x": 1}}],             # an activity row with unhashable / wrong-type fields
    "a string",
    12345,
    None,
]
MALFORMED_CVE = [[], None, "x", {"items": None, "total": "many"}, {"items": [None, 5, {"tier": None}]}]


def malformed_upstream(tmp):
    for i, body in enumerate(MALFORMED):
        cve = MALFORMED_CVE[i % len(MALFORMED_CVE)]
        with MockUpstream({"/api/v1/summary": body, "/api/v1/activity": body, "/api/vulnerabilities": cve, "/healthz": body}) as m:
            os.environ["STRESS_CT"] = "x"
            d = Dash({"spool": os.path.join(tmp, "none"), "xdr": {"base": m.base},
                      "cve": {"enabled": True, "base": m.base, "token_env": "STRESS_CT"},
                      "services": [{"name": "m", "kind": "x", "health": m.base + "/healthz", "url": None}]})
            try:
                bad = [(p, d.get(p)[0]) for p in ("/api/overview", "/api/activity", "/metrics", "/api/health")]
                bad = [(p, c) for p, c in bad if c != 200]
                check(not bad, f"malformed upstream #{i} ({json.dumps(body)[:60]}): every route still 200 ({bad})")
            finally:
                d.close()


def fuzz(tmp):
    spool, _ = make_spool(os.path.join(tmp, "f"), 500)
    d = Dash({"spool": spool, "xdr": {"base": "http://127.0.0.1:1"}})
    rnd = random.Random(99)
    alphabet = "abc/%?&=#.;:@!$'()*+,~-_\\\"<>{}|^`[] \té☃\U0001F600" + "".join(map(chr, range(0x20)))
    bad = []
    try:
        for i in range(400 * SCALE):
            path = "/" + "".join(rnd.choice(alphabet) for _ in range(rnd.randint(0, 60)))
            if rnd.random() < 0.5:
                path = rnd.choice(["/api/events", "/api/activity", "/api/overview", "/metrics", "/"]) + "?" + "&".join(
                    f"{rnd.choice(['n', 'source', 'host', 'since', 'severity', 'token', 'type', 'x' * 300])}={rnd.choice(['-1', '0', '1e9', 'NaN', '', '%00', '%ff', 'A' * 2000, '☃', '2026-13-45'])}"
                    for _ in range(rnd.randint(1, 6)))
            method = rnd.choice(["GET", "GET", "GET", "HEAD", "POST", "PUT", "DELETE", "OPTIONS", "PATCH", "TRACE", "BREW"])
            headers = rnd.choice([{}, {"X-Dashboard-Token": "x" * 5000}, {"Authorization": "Bearer ☃".encode("utf-8").decode("latin-1")},
                                  {"Content-Length": "-5"}, {"Host": ""}])
            safe = path.encode("utf-8", "surrogatepass").decode("latin-1")
            try:
                code, body = d.get(safe.replace("\n", "").replace("\r", ""), method, headers, timeout=10)
            except (http.client.HTTPException, ConnectionError, OSError, ValueError, UnicodeError):
                continue                                          # the client library refusing to send it is fine
            if code >= 500 or b"Traceback" in body:
                bad.append((method, path[:60], code))
        check(not bad, f"fuzz: {400 * SCALE} random requests, no 5xx and no traceback ({bad[:3]})")
    finally:
        d.close()


def main():
    rss0 = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    with tempfile.TemporaryDirectory() as tmp:
        big_spool(tmp)
        concurrency(tmp)
        slow_upstream(tmp)
        malformed_upstream(tmp)
        fuzz(tmp)
    grew = (resource.getrusage(resource.RUSAGE_SELF).ru_maxrss - rss0) / 1024
    check(grew < 150 * SCALE, f"memory: max RSS grew {grew:.0f} MB over the whole run (reads are bounded by limit, not by spool size)")
    print(f"\n{'FAILED: ' + str(len(FAIL)) if FAIL else 'stress: all passed'}")
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())

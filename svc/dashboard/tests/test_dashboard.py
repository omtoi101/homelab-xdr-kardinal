"""lab-dashboard tests: stdlib unittest. Spool reader, upstream clients against a mock HTTP server, the overview
assembler, and the HTTP server itself (routes, auth, read-only, degradation). Run: bash tests/run_tests.sh"""
import contextlib
import datetime as dt
import io
import json
import os
import shutil
import socket
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)

from dashboard import cli, config, metrics, server, sources  # noqa: E402
from mock_upstream import CVE_VULNS, XDR_ACTIVITY, XDR_SUMMARY, MockUpstream  # noqa: E402


class Clean(unittest.TestCase):
    """Every test runs in a restored environment: no ambient LAB_DASHBOARD_TOKEN (the container sets one), and the
    variables a test sets (TEST_RT, ...) are gone afterwards. Temp dirs are removed."""

    def setUp(self):
        env = mock.patch.dict(os.environ)
        env.start()
        self.addCleanup(env.stop)
        for k in ("LAB_DASHBOARD_TOKEN", "LAB_DASHBOARD_PUBLISHED_ON", "LAB_DASHBOARD_CONFIG", "LAB_SPOOL"):
            os.environ.pop(k, None)

    def tmp(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        return d


def today():
    return dt.datetime.now(dt.timezone.utc).strftime("%Y%m%d")


def day_ago(n):
    return (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=n)).strftime("%Y%m%d")


def ev(id_, source, type_, host=None, severity=None, subject=None, ts=None, day=None):
    d = day or today()
    o = {"schema": "lab.event/1", "id": id_, "ts": ts or f"{d[:4]}-{d[4:6]}-{d[6:]}T10:00:00Z", "source": source, "type": type_}
    for k, v in (("severity", severity), ("host", host), ("subject", subject)):
        if v is not None:
            o[k] = v
    return json.dumps(o)


def write_spool(spool, lines, day=None):
    os.makedirs(spool, exist_ok=True)
    with open(os.path.join(spool, f"events-{day or today()}.jsonl"), "a", encoding="utf-8") as fh:
        for ln in lines:
            fh.write(ln + "\n")


class SpoolReader(Clean):
    def setUp(self):
        super().setUp()
        self.d = self.tmp()
        self.spool = os.path.join(self.d, "spool")

    def test_empty_and_missing(self):
        r = sources.read_events(self.spool)
        self.assertFalse(r["available"])
        self.assertEqual(r["events"], [])
        self.assertEqual(r["stats"]["total_scanned"], 0)
        r2 = sources.read_events("/no/such/dir")
        self.assertEqual(r2["events"], [])

    def test_newest_first_and_corrupt_skipped(self):
        write_spool(self.spool, [
            ev("0000000000000001", "backup", "backup.completed", host="homeserver", ts="2026-11-28T10:00:00Z"),
            "not json at all",
            "{broken",
            '{"schema":"other/1","id":"x"}',                   # wrong schema -> skipped
            ev("0000000000000002", "control", "finding.opened", host="gpu1", severity="HIGH", ts="2026-11-28T11:00:00Z"),
        ], day=today())
        r = sources.read_events(self.spool)
        self.assertEqual([e["id"] for e in r["events"]], ["0000000000000002", "0000000000000001"])  # newest first
        self.assertEqual(r["stats"]["by_source_type"], {"backup|backup.completed": 1, "control|finding.opened": 1})
        self.assertEqual(r["stats"]["by_severity"], {"HIGH": 1})

    def test_multi_day_merge_and_window(self):
        write_spool(self.spool, [ev("0000000000000010", "backup", "backup.completed", host="a", ts="2026-11-26T10:00:00Z")], day=day_ago(2))
        write_spool(self.spool, [ev("0000000000000011", "backup", "backup.completed", host="b", ts="2026-11-28T10:00:00Z")], day=today())
        self.assertEqual(len(sources.read_events(self.spool, days=3)["events"]), 2)
        self.assertEqual(len(sources.read_events(self.spool, days=1)["events"]), 1)   # window excludes the 2-day-old file

    def test_filters(self):
        write_spool(self.spool, [
            ev("0000000000000021", "backup", "backup.completed", host="homeserver"),
            ev("0000000000000022", "securehome", "alert.raised", host="desktop", severity="MED"),
            ev("0000000000000023", "control", "finding.opened", host="gpu1", severity="HIGH"),
        ])
        self.assertEqual(len(sources.read_events(self.spool, filters={"source": "backup"})["events"]), 1)
        self.assertEqual(len(sources.read_events(self.spool, filters={"severity": "high"})["events"]), 1)  # case-insensitive
        self.assertEqual(len(sources.read_events(self.spool, filters={"host": "desktop"})["events"]), 1)
        self.assertEqual(len(sources.read_events(self.spool, filters={"type": "finding.opened"})["events"]), 1)
        self.assertEqual(len(sources.read_events(self.spool, filters={"since": "2026-11-28T10:00:00Z"})["events"]), 3)
        # stats are computed over everything, not just the filtered subset
        self.assertEqual(sources.read_events(self.spool, filters={"source": "backup"})["stats"]["total_scanned"], 3)

    def test_limit_bound(self):
        write_spool(self.spool, [ev("%016x" % i, "backup", "backup.completed", host="h", ts="2026-11-28T10:00:%02dZ" % (i % 60)) for i in range(50)])
        self.assertEqual(len(sources.read_events(self.spool, limit=10)["events"]), 10)

    def test_oversized_line_skipped(self):
        big = '{"schema":"lab.event/1","id":"%s","ts":"2026-11-28T10:00:00Z","source":"backup","type":"x","pad":"%s"}' % ("0" * 16, "A" * (sources.MAX_LINE_BYTES + 10))
        write_spool(self.spool, [big, ev("0000000000000031", "backup", "backup.completed")])
        r = sources.read_events(self.spool)
        self.assertEqual([e["id"] for e in r["events"]], ["0000000000000031"])

    def test_unicode(self):
        write_spool(self.spool, [ev("0000000000000041", "securehome", "alert.raised", host="désktöp", subject="façade café")])
        r = sources.read_events(self.spool)
        self.assertEqual(r["events"][0]["subject"], "façade café")

    def test_never_reads_actions_file(self):
        """Invariant 2: actions-*.jsonl keeps full paths; the dashboard must read only events-*.jsonl."""
        os.makedirs(self.spool, exist_ok=True)
        with open(os.path.join(self.spool, f"actions-{today()}.jsonl"), "w") as fh:
            fh.write('{"schema":"lab.action/1","id":"zzz","args":{"path":"/home/admin/.env"}}\n')
        write_spool(self.spool, [ev("0000000000000051", "backup", "backup.completed")])
        r = sources.read_events(self.spool)
        blob = json.dumps(r)
        self.assertNotIn("/home/admin/.env", blob)
        self.assertNotIn("zzz", blob)


class UpstreamClients(Clean):
    def test_http_get_json_ok_and_token(self):
        with MockUpstream({"/api/v1/summary": XDR_SUMMARY}, token="tok") as m:
            ok, val = sources.http_get_json(m.base + "/api/v1/summary", "tok", 5)
            self.assertTrue(ok)
            self.assertIn("hosts", val)
            ok2, val2 = sources.http_get_json(m.base + "/api/v1/summary", "wrong", 5)
            self.assertFalse(ok2)
            self.assertIn("HTTP 401", val2)

    def test_http_get_json_badjson_and_404(self):
        with MockUpstream({"/bad": "__badjson__"}) as m:
            ok, val = sources.http_get_json(m.base + "/bad", None, 5)
            self.assertFalse(ok)
            self.assertEqual(val, "bad JSON")
            ok2, val2 = sources.http_get_json(m.base + "/missing", None, 5)
            self.assertFalse(ok2)
            self.assertIn("HTTP 404", val2)

    def test_http_get_unreachable(self):
        ok, val = sources.http_get_json("http://127.0.0.1:1/x", None, 1)
        self.assertFalse(ok)
        self.assertIn("connection refused", val)            # a person-readable reason, not the errno text

    def test_errors_read_like_a_person_wrote_them(self):
        import socket
        self.assertEqual(sources.why(urllib.error.URLError(socket.gaierror(-2, "Name or service not known"))), "not running (name does not resolve)")
        self.assertEqual(sources.why(urllib.error.URLError(ConnectionRefusedError(111, "Connection refused"))), "not answering (connection refused)")
        self.assertEqual(sources.why(socket.timeout("timed out")), "timed out")
        h = sources.health_check("http://no-such-host.invalid:1/x", 2)
        self.assertFalse(h["up"])
        self.assertNotIn("Errno", h["error"])

    def test_params_encoded(self):
        with MockUpstream({"/api/v1/activity": XDR_ACTIVITY}) as m:
            ok, val = sources.http_get_json(m.base + "/api/v1/activity", None, 5, {"n": 5, "host": "gpu1", "skip": None})
            self.assertTrue(ok)

    def test_health_check_up_down_and_auth_is_up(self):
        with MockUpstream({"/healthz": {"ok": True}}, token="tok") as m:
            # health does not send a token; a 401 means the service is up and enforcing auth
            h = sources.health_check(m.base + "/healthz", 5)
            self.assertTrue(h["up"])
            self.assertEqual(h["status"], 401)
        with MockUpstream({"/healthz": {"ok": True}}) as m:
            self.assertTrue(sources.health_check(m.base + "/healthz", 5)["up"])
            self.assertFalse(sources.health_check(m.base + "/boom", 5)["up"])          # 500 -> down
            self.assertFalse(sources.health_check(m.base + "/missing", 5)["up"])        # 404 -> down
        self.assertFalse(sources.health_check("http://127.0.0.1:1/x", 1)["up"])        # unreachable

    def test_xdr_summary_and_activity(self):
        with MockUpstream({"/api/v1/summary": XDR_SUMMARY, "/api/v1/activity": XDR_ACTIVITY}, token="rt") as m:
            os.environ["TEST_RT"] = "rt"
            cfg = {"xdr": {"base": m.base, "read_token_env": "TEST_RT"}}
            s = sources.xdr_summary(cfg, 5)
            self.assertTrue(s["available"])
            self.assertEqual(len(s["hosts"]), 4)
            a = sources.xdr_activity(cfg, {"n": "500", "host": "gpu1"}, 5)
            self.assertTrue(a["available"])
            self.assertEqual(len(a["rows"]), 2)

    def test_xdr_degrades_when_down(self):
        cfg = {"xdr": {"base": "http://127.0.0.1:1", "read_token_env": "TEST_RT"}}
        s = sources.xdr_summary(cfg, 1)
        self.assertFalse(s["available"])
        self.assertIn("error", s)
        a = sources.xdr_activity(cfg, {}, 1)
        self.assertFalse(a["available"])
        self.assertEqual(a["rows"], [])

    def test_cve_summary(self):
        with MockUpstream({"/api/vulnerabilities": CVE_VULNS}, token="ct") as m:
            os.environ["TEST_CT"] = "ct"
            cfg = {"cve": {"enabled": True, "base": m.base, "token_env": "TEST_CT"}}
            c = sources.cve_summary(cfg, 5)
            self.assertTrue(c["available"])
            self.assertEqual(c["watched_total"], 4)
            self.assertEqual(c["by_tier"], {"P1": 2, "P2": 1, "P3": 1})
        self.assertFalse(sources.cve_summary({"cve": {"enabled": False}}, 5)["enabled"])


class Overview(Clean):
    def setUp(self):
        super().setUp()
        self.d = self.tmp()
        self.spool = os.path.join(self.d, "spool")
        write_spool(self.spool, [ev("0000000000000061", "control", "finding.opened", host="gpu1", severity="HIGH")])

    def test_full_overview(self):
        with MockUpstream({"/api/v1/summary": XDR_SUMMARY, "/healthz": {"ok": True}}, token="rt") as m:
            os.environ["TEST_RT"] = "rt"
            cfg = config.merge(config.DEFAULTS, {
                "spool": self.spool, "xdr": {"base": m.base, "read_token_env": "TEST_RT"},
                "services": [{"name": "XDR", "kind": "labxdr", "health": m.base + "/healthz", "url": None}],
            })
            o = sources.build_overview(cfg)
            self.assertEqual(o["headline"]["findings"], {"HIGH": 2, "MED": 1, "LOW": 3, "INFO": 0})
            self.assertEqual(o["headline"]["hosts_total"], 4)
            self.assertEqual(o["headline"]["open_actions"], 2)
            self.assertEqual(o["headline"]["awaiting_approval"], 1)      # only state=awaiting counts
            self.assertEqual(o["headline"]["awaiting_lab"], 0)
            lab = dict(XDR_SUMMARY, open_actions=XDR_SUMMARY["open_actions"] + [{"id": "0a1b2c", "host": "gpu1", "verb": "config.change", "tier": 1, "state": "awaiting", "severity": "LOW", "finding": "x", "lane": "lab"}])
            m.srv.cfg["routes"]["/api/v1/summary"] = lab
            h = sources.build_overview(cfg)["headline"]
            self.assertEqual((h["awaiting_approval"], h["awaiting_lab"]), (2, 1), "the console counts its two decision pages apart")
            self.assertEqual(o["headline"]["services_up"], 1)
            self.assertTrue(o["events"]["available"])
            self.assertTrue(o["generated_at"].endswith("Z"))

    def test_overview_degrades_without_xdr(self):
        cfg = config.merge(config.DEFAULTS, {"spool": self.spool, "xdr": {"base": "http://127.0.0.1:1"}, "services": []})
        o = sources.build_overview(cfg)
        self.assertFalse(o["xdr"]["available"])
        self.assertEqual(o["headline"]["findings"], {"HIGH": 0, "MED": 0, "LOW": 0, "INFO": 0})
        self.assertTrue(o["events"]["available"])        # events still work with XDR down


class HttpServer(Clean):
    """Drive the real server over a loopback socket (listen 127.0.0.1:0)."""

    def _start(self, over):
        self.d = self.tmp()
        self.spool = os.path.join(self.d, "spool")
        write_spool(self.spool, [ev("0000000000000071", "backup", "backup.completed", host="homeserver")])
        cfg = config.merge(config.DEFAULTS, dict({"listen": "127.0.0.1:0", "spool": self.spool, "services": []}, **over))
        self.srv = server.make_server(cfg)
        self.port = self.srv.server_address[1]
        self.t = threading.Thread(target=self.srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        self.t.start()
        self.addCleanup(self._stop)
        return cfg

    def _stop(self):
        self.srv.shutdown()
        self.srv.server_close()

    def _get(self, path, token=None, header=None, method="GET"):
        req = urllib.request.Request(f"http://127.0.0.1:{self.port}{path}", method=method)
        if header:
            req.add_header(*header)
        try:
            with urllib.request.urlopen(req, timeout=5) as r:
                return r.getcode(), r.read().decode("utf-8", "replace"), r.headers
        except urllib.error.HTTPError as e:
            with e:
                return e.code, e.read().decode("utf-8", "replace"), e.headers

    def test_open_routes(self):
        self._start({})
        code, body, hdrs = self._get("/healthz")
        self.assertEqual(code, 200)
        self.assertIn("lab-dashboard", body)
        self.assertEqual(self._get("/")[0], 200)
        self.assertIn("<title>lab dashboard</title>", self._get("/")[1])
        self.assertEqual(self._get("/favicon.ico")[0], 204)
        self.assertEqual(self._get("/nope")[0], 404)

    def test_api_without_token_is_open(self):
        self._start({})
        code, body, _ = self._get("/api/events")
        self.assertEqual(code, 200)
        self.assertIn("backup.completed", body)
        self.assertEqual(self._get("/api/overview")[0], 200)
        self.assertEqual(self._get("/api/health")[0], 200)
        self.assertEqual(self._get("/metrics")[0], 200)

    def test_read_only_methods(self):
        self._start({})
        for m in ("POST", "PUT", "DELETE", "PATCH", "OPTIONS", "TRACE", "CONNECT", "BREW"):
            code, body, _ = self._get("/api/overview", method=m)
            self.assertEqual(code, 405, m)
            self.assertIn("read-only", body)

    def test_token_required(self):
        os.environ["DASH_TEST_TOK"] = "s3cret"
        self._start({"token_env": "DASH_TEST_TOK"})
        self.assertEqual(self._get("/healthz")[0], 200)                 # health always open
        self.assertEqual(self._get("/")[0], 200)                        # page always open (it then sends the token)
        self.assertEqual(self._get("/api/overview")[0], 401)            # api needs the token
        self.assertEqual(self._get("/metrics")[0], 401)
        self.assertEqual(self._get("/api/overview", header=("X-Dashboard-Token", "s3cret"))[0], 200)
        self.assertEqual(self._get("/api/overview", header=("Authorization", "Bearer s3cret"))[0], 200)
        self.assertEqual(self._get("/api/overview?token=s3cret")[0], 200)
        self.assertEqual(self._get("/api/overview?token=nope")[0], 401)

    def test_events_query_bounds(self):
        self._start({})
        self.assertEqual(self._get("/api/events?n=notanumber")[0], 200)   # garbage n -> default, no crash
        self.assertEqual(self._get("/api/events?n=999999")[0], 200)       # clamped, no crash
        self.assertEqual(self._get("/api/events?source=backup")[0], 200)

    def test_security_headers(self):
        self._start({})
        _, _, hdrs = self._get("/api/overview")
        self.assertEqual(hdrs.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(hdrs.get("Cache-Control"), "no-store")

    def test_overview_is_shared_between_tabs(self):
        calls = []
        real = sources.build_overview
        sources.build_overview = lambda cfg: calls.append(1) or real(cfg)
        try:
            self._start({"refresh_seconds": 20})                           # ttl = 5 s
            threads = [threading.Thread(target=self._get, args=("/api/overview",)) for _ in range(8)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
            self.assertEqual(len(calls), 1, "8 concurrent tabs cost one sweep of the services")
        finally:
            sources.build_overview = real

    def test_metrics_exposition(self):
        self._start({})
        _, body, _ = self._get("/metrics")
        self.assertIn("dashboard_up 1", body)
        self.assertIn("dashboard_events_today", body)


class Untrusted(Clean):
    """Upstream JSON is input: whatever shape it has, the page gets the shape it expects or a clean 'unavailable'."""

    def test_backup_state_is_bounded_and_typed(self):
        hs = {"has_agent": True, "last_seen_age": 5, "backup": {"ready": "yes", "why": "x" * 500, "modes": {
            "claude": {"on": True, "scheduled": True, "last_ok": True, "age": 3600, "note": "<img src=x onerror=alert(1)>"},
            "full": {"on": False, "scheduled": False}, "desktop": {"on": True, "scheduled": False, "last_ok": "no", "age": "big"},
            "sync": {"on": True, "scheduled": True, "last_ok": True, "age": 60}, "evil": {"on": True}}}}
        b = sources.clean_summary({"hosts": {"gpu1": hs}})["hosts"]["gpu1"]["backup"]
        self.assertEqual(set(b["modes"]), {"claude", "desktop", "sync"}, "only switched-on or scheduled modes, only known ones (home sync too)")
        self.assertIs(b["ready"], False); self.assertEqual(len(b["why"]), 160)
        self.assertEqual(b["modes"]["desktop"]["last_ok"], None); self.assertEqual(b["modes"]["desktop"]["age"], 0)
        self.assertIsNone(sources.clean_summary({"hosts": {"x": {"backup": ["nope"]}}})["hosts"]["x"]["backup"])

    def test_wazuh_agent_identity_and_state_pass_through_bounded(self):
        hs = {"has_agent": True, "wazuh": {"id": "007", "name": "laptop-old-name", "manager": "192.168.1.20", "installed": True, "running": True,
                                           "connected": True, "version": "4.14.1", "key": "SECRET", "extra": ["x"]}}
        w = sources.clean_summary({"hosts": {"laptop1": hs}})["hosts"]["laptop1"]["wazuh"]
        self.assertEqual(w, {"id": "007", "name": "laptop-old-name", "manager": "192.168.1.20", "installed": True, "running": True,
                             "connected": True, "version": "4.14.1"})
        w = sources.clean_summary({"hosts": {"h": {"wazuh": {"name": "x" * 500, "running": "yes", "connected": 1}}}})["hosts"]["h"]["wazuh"]
        self.assertEqual(len(w["name"]), 63); self.assertIsNone(w["running"]); self.assertIsNone(w["connected"])
        self.assertIsNone(sources.clean_summary({"hosts": {"h": {"wazuh": None}}})["hosts"]["h"]["wazuh"])
        self.assertIsNone(sources.clean_summary({"hosts": {"h": {"wazuh": "nope"}}})["hosts"]["h"]["wazuh"])

    def test_clean_summary(self):
        self.assertIsNone(sources.clean_summary([]))
        self.assertIsNone(sources.clean_summary("x"))
        doc = sources.clean_summary({"hosts": {"a": None, "b": {"findings": {"HIGH": "lots", "MED": 2.9, "LOW": -4, "WEIRD": 9, "INFO": True},
                                                                "has_agent": "yes", "os": {"x": 1}}},
                                     "open_actions": [None, 3, {"id": 5, "tier": "2", "severity": "BAD", "state": None}]})
        self.assertEqual(list(doc["hosts"]), ["b"])
        self.assertEqual(doc["hosts"]["b"]["findings"], {"MED": 2})             # junk counts dropped, never a crash
        self.assertFalse(doc["hosts"]["b"]["has_agent"])                         # only a real true counts
        self.assertIsNone(doc["hosts"]["b"]["os"])
        self.assertEqual(doc["open_actions"], [{"id": "5", "host": "?", "verb": "?", "tier": 0, "state": "?", "severity": None, "finding": "", "verify": None, "lane": "security"}])

    def test_non_object_answers_degrade(self):
        for body in ([], "x", 5, None):
            with MockUpstream({"/api/v1/summary": body, "/api/v1/activity": body, "/api/vulnerabilities": body}) as m:
                cfg = {"xdr": {"base": m.base}, "cve": {"enabled": True, "base": m.base, "token_env": "NOPE"}}
                self.assertFalse(sources.xdr_summary(cfg, 5)["available"])
                a = sources.xdr_activity(cfg, {}, 5)
                self.assertEqual(a["rows"], [])
                self.assertFalse(sources.cve_summary(cfg, 5)["available"])


class ReviewFixes(Clean):
    """Regression tests for the 2026-11-28 review of the dashboard/compose PR (each failed before its fix)."""

    def test_type_confused_spool_lines_cost_one_line_not_the_page(self):
        spool = os.path.join(self.tmp(), "spool")
        d = today()
        bad = [{"schema": "lab.event/1", "id": "x", "ts": None, "source": "a", "type": "b"},
               {"schema": "lab.event/1", "id": "x", "ts": 5, "source": "a", "type": "b"},
               {"schema": "lab.event/1", "id": "x", "ts": f"{d[:4]}-{d[4:6]}-{d[6:]}T01:00:00Z", "source": "a", "type": "b", "host": ["x"], "severity": {"a": 1}},
               {"schema": "lab.event/1", "id": "x", "ts": "not a time", "source": "a", "type": "b"},
               {"schema": "lab.event/1", "id": "x", "ts": f"{d[:4]}-{d[4:6]}-{d[6:]}T02:00:00Z"}]
        write_spool(spool, [json.dumps(b) for b in bad] +
                    ['{"schema":"lab.event/1","id":"n","ts":"%s-%s-%sT03:00:00Z","source":"backup","type":"backup.completed","data":{"x":NaN}}' % (d[:4], d[4:6], d[6:]),
                     ev("0000000000000099", "control", "alert.raised", host="gpu1", severity="HIGH")])
        r = sources.read_events(spool)
        self.assertEqual(sorted(e["id"] for e in r["events"]), ["0000000000000099", "n", "x"])   # the typed-wrong host/severity line keeps its valid fields
        third = next(e for e in r["events"] if e["id"] == "x")
        self.assertNotIn("host", third); self.assertNotIn("severity", third)
        self.assertIsNone(next(e for e in r["events"] if e["id"] == "n")["data"]["x"], "NaN never reaches the browser")
        cfg = config.merge(config.DEFAULTS, {"listen": "127.0.0.1:0", "spool": spool, "services": [], "xdr": {"base": ""}})
        srv = server.make_server(cfg)
        threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
        try:
            for path in ("/api/events", "/metrics", "/api/overview"):
                with urllib.request.urlopen(f"http://127.0.0.1:{srv.server_address[1]}{path}", timeout=10) as resp:
                    body = resp.read().decode()
                    self.assertEqual(resp.getcode(), 200, path)
                    self.assertNotIn("NaN", body)
        finally:
            srv.shutdown(); srv.server_close()

    def test_newest_events_survive_the_scan_budget(self):
        spool = os.path.join(self.tmp(), "spool")
        d = today()
        write_spool(spool, [ev("%016x" % i, "backup", "backup.completed", host="h", ts=f"{d[:4]}-{d[4:6]}-{d[6:]}T{i // 60:02d}:{i % 60:02d}:00Z") for i in range(600)])
        with mock.patch.object(sources, "MAX_SCAN_BYTES", 4000):
            r = sources.read_events(spool, limit=5)
        self.assertTrue(r["stats"]["truncated"])
        self.assertEqual([e["id"] for e in r["events"]], ["%016x" % i for i in (599, 598, 597, 596, 595)], "the cap keeps the newest, not the oldest")
        self.assertEqual(sources.read_events(spool, limit=0)["events"], [], "limit 0 = stats only")

    def _raw_server(self, handler):
        lst = socket.socket(); lst.bind(("127.0.0.1", 0)); lst.listen(8)
        def loop():
            while True:
                try:
                    c, _ = lst.accept()
                except OSError:
                    return
                threading.Thread(target=handler, args=(c,), daemon=True).start()
        threading.Thread(target=loop, daemon=True).start()
        self.addCleanup(lst.close)
        return f"http://127.0.0.1:{lst.getsockname()[1]}"

    def test_non_http_and_slow_services_still_get_a_tile(self):
        def ssh(c):
            c.sendall(b"SSH-2.0-OpenSSH_9.6\r\n"); time.sleep(0.2); c.close()
        def drip(c):
            try:
                for ch in b"HTTP/1.1 200 OK\r\nX-A: " + b"a" * 100:
                    c.sendall(bytes([ch])); time.sleep(0.4)
            except OSError:
                pass
            finally:
                c.close()
        ssh_url, drip_url = self._raw_server(ssh), self._raw_server(drip)
        ok, why = sources.http_get_json(ssh_url + "/api/v1/summary", None, 2)
        self.assertFalse(ok); self.assertIn("not an HTTP answer", why)
        tiles = sources.service_health([{"name": "gateway", "kind": "gateway", "health": ssh_url + "/healthz"},
                                        {"name": "slow", "kind": "x", "health": drip_url + "/"},
                                        {"name": "bad url", "kind": "x", "health": "no-scheme-here"}], timeout=1)
        self.assertEqual([t["name"] for t in tiles], ["gateway", "slow", "bad url"], "every configured service keeps its tile")
        self.assertTrue(all(t["up"] is False for t in tiles))
        self.assertIn("not an HTTP answer", tiles[0]["error"])
        self.assertEqual(tiles[1]["error"], "timed out")
        cfg = config.merge(config.DEFAULTS, {"spool": os.path.join(self.tmp(), "s"), "upstream_timeout": 1, "xdr": {"base": ssh_url},
                                             "services": [{"name": "slow1", "kind": "x", "health": drip_url}, {"name": "slow2", "kind": "x", "health": drip_url}]})
        t0 = time.time()
        o = sources.build_overview(cfg)
        self.assertLess(time.time() - t0, 5)
        self.assertEqual(o["headline"]["services_total"], 2, "slow tiles are counted, never 0/0")
        self.assertFalse(o["xdr"]["available"])
        self.assertIn("dashboard_service_up", metrics.render(cfg), "a non-HTTP xdr.base never 500s /metrics")

    def test_silent_agents(self):
        old = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
        now = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        doc = sources.clean_summary({"hosts": {
            "fresh": {"has_agent": True, "last_seen": now, "last_seen_age": 30},
            "offline": {"has_agent": True, "last_seen": now, "offline": True},
            "stale": {"has_agent": True, "last_seen": old},                     # an older XDR without last_seen_age
            "never": {"has_agent": True, "last_seen": None},
            "report-only": {"has_agent": False, "last_seen": None}}}, silent_after=900)
        self.assertEqual({h: v["silent"] for h, v in doc["hosts"].items()},
                         {"fresh": False, "offline": True, "stale": True, "never": True, "report-only": False})
        self.assertGreaterEqual(doc["hosts"]["stale"]["last_seen_age"], 7000)

    def test_two_servers_in_one_process_keep_their_own_settings(self):
        os.environ["DASH_A_TOK"] = "a-secret"
        spool = os.path.join(self.tmp(), "s")
        a = server.make_server(config.merge(config.DEFAULTS, {"listen": "127.0.0.1:0", "spool": spool, "services": [], "token_env": "DASH_A_TOK"}))
        b = server.make_server(config.merge(config.DEFAULTS, {"listen": "127.0.0.1:0", "spool": spool, "services": [], "token_env": ""}))
        for srv in (a, b):
            threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
        try:
            def code(srv):
                try:
                    with urllib.request.urlopen(f"http://127.0.0.1:{srv.server_address[1]}/api/health", timeout=5) as r:
                        return r.getcode()
                except urllib.error.HTTPError as e:
                    e.close()
                    return e.code
            self.assertEqual(code(a), 401, "server a still requires its token after server b was made")
            self.assertEqual(code(b), 200)
        finally:
            for srv in (a, b):
                srv.shutdown(); srv.server_close()

    def test_idle_connections_are_dropped(self):
        srv = server.make_server(config.merge(config.DEFAULTS, {"listen": "127.0.0.1:0", "spool": os.path.join(self.tmp(), "s"), "services": []}))
        srv.RequestHandlerClass.timeout = 1
        threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
        try:
            c = socket.create_connection(srv.server_address, timeout=5)
            try:
                c.settimeout(5)
                t0 = time.time()
                self.assertEqual(c.recv(1), b"", "the server closed the silent connection")
                self.assertLess(time.time() - t0, 4)
            finally:
                c.close()
        finally:
            srv.shutdown(); srv.server_close()

    def test_numbers_are_bounded(self):
        for bad in (0, -5, "abc", None, 1e12, float("nan")):
            cfg = config._numbers({"refresh_seconds": bad, "upstream_timeout": bad, "event_limit": bad})
            self.assertGreaterEqual(cfg["refresh_seconds"], 5, bad)
            self.assertTrue(1 <= cfg["upstream_timeout"] <= 30, bad)
            self.assertTrue(1 <= cfg["event_limit"] <= 5000, bad)
        srv = server.make_server(config.merge(config.DEFAULTS, {"listen": "127.0.0.1:0", "refresh_seconds": 0, "services": []}))
        try:
            self.assertGreaterEqual(srv.ctl["overview"].ttl, 1.0, "a 0 refresh never turns the shared overview into a serial queue")
        finally:
            srv.server_close()

    def test_one_spool_per_writer_read_together(self):
        # The XDR and the host producers each write their own spool dir (a shared dir locks the second writer out:
        # whoever creates the day file first owns it). The dashboard reads both; the newest events win across them,
        # even when the first dir's file of the same day already holds `limit` older events.
        base = self.tmp()
        xdr, host = os.path.join(base, "xdr"), os.path.join(base, "host")
        d = today()
        stamp = lambda h: f"{d[:4]}-{d[4:6]}-{d[6:]}T{h:02d}:00:00Z"            # noqa: E731
        write_spool(xdr, [ev(f"x{i:015d}", "control", "alert.raised", ts=stamp(1)) for i in range(5)])
        write_spool(host, [ev("h000000000000001", "backup", "backup.completed", ts=stamp(9)),
                           ev("h000000000000002", "securehome", "alert.raised", ts=stamp(8))])
        write_spool(xdr, [ev("old0000000000001", "control", "action.proposed", day=day_ago(1))], day=day_ago(1))
        r = sources.read_events([xdr, host, xdr, ""], 3, 3)
        self.assertEqual([e["id"] for e in r["events"]], ["h000000000000001", "h000000000000002", "x000000000000004"])
        self.assertEqual(r["stats"]["total_scanned"], 8, "each dir read once, both days")
        self.assertEqual(r["stats"]["days"], 2)
        self.assertEqual(r["stats"]["by_source_type"].get("backup|backup.completed"), 1)
        self.assertEqual(sources.read_events([xdr, host], 3, 50)["events"][-1]["id"], "old0000000000001")
        # a file the dashboard cannot read is counted (and named by `check`), never fatal
        if os.geteuid() != 0:
            bad = os.path.join(host, f"events-{d}.jsonl")
            os.chmod(bad, 0)
            try:
                r = sources.read_events([xdr, host], 3, 10)
                self.assertEqual(r["stats"]["unreadable"], 1)
                self.assertEqual(len(r["events"]), 6)
                cfg = config.merge(config.DEFAULTS, {"listen": "127.0.0.1:8089", "spool": [xdr, host], "services": [], "xdr": {"base": ""}})
                out = io.StringIO()
                with contextlib.redirect_stdout(out):
                    rc = cli.check(cfg)
                self.assertEqual(rc, 1)
                self.assertIn(f"not: events-{d}.jsonl", out.getvalue())
            finally:
                os.chmod(bad, 0o644)
        cfg = config.merge(config.DEFAULTS, {"listen": "127.0.0.1:8089", "spool": [xdr, host], "services": [], "xdr": {"base": ""}})
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(cli.check(cfg), 0)


class Links(Clean):
    """The tiles' browser links: built from each UI's address (LAB_URL_*), which may end in a slash."""

    def test_public_url_with_or_without_a_trailing_slash(self):
        p = os.path.join(self.tmp(), "c.json")
        with open(p, "w") as fh:
            json.dump({"services": [{"name": "Alerts", "url": "${LAB_URL_GRAFANA}/alerting/list"}, {"name": "X", "url": "${LAB_NOT_SET}"}]}, fh)
        for url in ("https://grafana-gpu1.home.lan/", "https://grafana-gpu1.home.lan"):
            with mock.patch.dict(os.environ, {"LAB_URL_GRAFANA": url}):
                self.assertEqual([t["url"] for t in config.load(p)["services"]],
                                 ["https://grafana-gpu1.home.lan/alerting/list", "${LAB_NOT_SET}"])


class AdminOverride(Clean):
    """$LAB_DASHBOARD_CONFIG_OVERRIDE, written by the admin panel: display settings and tiles only, never expanded."""

    def test_only_allowed_keys_and_no_env_expansion(self):
        d = self.tmp()
        ov = os.path.join(d, "dashboard.json")
        with open(ov, "w") as fh:
            json.dump({"_version": "v3", "refresh_seconds": 45, "listen": "0.0.0.0:80", "spool": "/", "token_env": "PATH",
                       "xdr": {"base": "http://evil", "read_token_env": "HOME"}, "cve": {"enabled": False, "base": "http://evil"},
                       "services": [{"name": "Mine", "kind": "web", "health": "http://web:80/h", "url": "http://10.0.0.9/"}]}, fh)
        with mock.patch.dict(os.environ, {"LAB_DASHBOARD_CONFIG_OVERRIDE": ov, "LAB_BIND": "10.0.0.1"}):
            c = config.load(os.path.join(d, "absent.json"))
        self.assertEqual((c["refresh_seconds"], c["cve"]["enabled"]), (45, False))
        self.assertEqual(c["services"], [{"name": "Mine", "kind": "web", "health": "http://web:80/h", "url": "http://10.0.0.9/"}])
        self.assertEqual((c["listen"], c["spool"], c["token_env"]), (config.DEFAULTS["listen"], config.DEFAULTS["spool"], "LAB_DASHBOARD_TOKEN"))
        self.assertEqual((c["xdr"]["base"], c["xdr"]["read_token_env"], c["cve"]["base"]), ("http://127.0.0.1:8787", "LABXDR_READ_TOKEN", "http://127.0.0.1:8080"))
        self.assertEqual(c["_override"]["version"], "v3")
        with open(ov, "w") as fh:
            json.dump({"services": [{"name": "X", "url": "http://${LABXDR_READ_TOKEN}/"}], "refresh_seconds": 2}, fh)
        with mock.patch.dict(os.environ, {"LAB_DASHBOARD_CONFIG_OVERRIDE": ov, "LABXDR_READ_TOKEN": "s3cret"}):
            c = config.load(os.path.join(d, "absent.json"))
        self.assertNotIn("s3cret", json.dumps(c["services"]), "an override can never pull a token into a link")
        self.assertEqual(c["refresh_seconds"], 5, "still clamped")
        with open(ov, "w") as fh:
            fh.write("[1, 2")
        with mock.patch.dict(os.environ, {"LAB_DASHBOARD_CONFIG_OVERRIDE": ov}):
            c = config.load(os.path.join(d, "absent.json"))
        self.assertFalse(c["_override"]["ok"], "a broken override never stops the dashboard")


class ConfigAndMetrics(Clean):
    def test_default_listen_is_loopback_not_wildcard(self):
        self.assertNotIn(config.DEFAULTS["listen"].split(":")[0], ("0.0.0.0", "::", ""))

    def test_config_merge_is_deep(self):
        cfg = config.merge(config.DEFAULTS, {"xdr": {"base": "http://x:1"}})
        self.assertEqual(cfg["xdr"]["base"], "http://x:1")
        self.assertEqual(cfg["xdr"]["read_token_env"], "LABXDR_READ_TOKEN")   # sibling key preserved

    def test_env_expansion_in_load(self):
        os.environ["TEST_BIND"] = "192.168.9.9"
        d = self.tmp()
        p = os.path.join(d, "config.json")
        with open(p, "w") as fh:
            json.dump({"listen": "${TEST_BIND}:8089", "services": [{"name": "G", "kind": "grafana",
                       "health": "http://grafana:3000/x", "url": "http://${TEST_BIND}:3000"}],
                       "xdr": {"base": "http://${UNKNOWN_VAR_XYZ}:8787"}}, fh)
        cfg = config.load(p)
        self.assertEqual(cfg["listen"], "192.168.9.9:8089")
        self.assertEqual(cfg["services"][0]["url"], "http://192.168.9.9:3000")
        self.assertEqual(cfg["services"][0]["health"], "http://grafana:3000/x")   # untouched
        self.assertEqual(cfg["xdr"]["base"], "http://${UNKNOWN_VAR_XYZ}:8787")     # unknown var left literal

    def test_check_listen_rules(self):
        """check refuses a wildcard listen unless it runs in a container published on one specific address."""
        import subprocess
        d = self.tmp()
        os.makedirs(os.path.join(d, "spool"))
        p = os.path.join(d, "c.json")
        cli = [sys.executable, "-I", os.path.join(ROOT, "lab-dashboard"), "--config", p, "check"]
        base = {k: v for k, v in os.environ.items() if k != "LAB_DASHBOARD_PUBLISHED_ON"}

        def run(listen, env=None):
            with open(p, "w") as fh:
                json.dump({"listen": listen, "spool": os.path.join(d, "spool"), "services": [], "xdr": {"base": ""}}, fh)
            return subprocess.run(cli, capture_output=True, text=True, env=dict(base, **(env or {})))
        self.assertEqual(run("127.0.0.1:8089").returncode, 0)
        self.assertNotEqual(run("0.0.0.0:8089").returncode, 0)
        r = run("0.0.0.0:8089", {"LAB_DASHBOARD_PUBLISHED_ON": "192.168.1.10"})
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn("published on 192.168.1.10", r.stdout)
        self.assertNotEqual(run("0.0.0.0:8089", {"LAB_DASHBOARD_PUBLISHED_ON": "0.0.0.0"}).returncode, 0)
        self.assertNotEqual(run("0.0.0.0:8089", {"LAB_DASHBOARD_PUBLISHED_ON": "[::]"}).returncode, 0)

    def test_bad_config_is_a_clean_error(self):
        import subprocess
        d = self.tmp()
        for body in ("{not json", "[1,2,3]"):
            p = os.path.join(d, "c.json")
            with open(p, "w") as fh:
                fh.write(body)
            r = subprocess.run([sys.executable, "-I", os.path.join(ROOT, "lab-dashboard"), "--config", p, "overview"], capture_output=True, text=True)
            self.assertEqual(r.returncode, 2, body)
            self.assertIn("cannot load config", r.stderr)
            self.assertNotIn("Traceback", r.stderr)

    def test_metrics_render_no_upstream(self):
        d = self.tmp()
        txt = metrics.render(config.merge(config.DEFAULTS, {"spool": os.path.join(d, "spool"), "services": [], "xdr": {"base": "http://127.0.0.1:1"}}))
        self.assertIn("dashboard_up 1", txt)
        self.assertIn("dashboard_build_info", txt)


if __name__ == "__main__":
    unittest.main(verbosity=2)

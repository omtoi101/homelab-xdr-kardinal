"""lab-admin: authentication, CSRF, roles, the settings schema, versioned saves, control through the socket proxy,
monitoring, XDR ops, metrics, the audit chain -- over real HTTP against fakes of Docker, Prometheus and labxdr.
Run: python3 svc/admin/tests/test_admin.py"""
import json
import os
import re
import shutil
import stat
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
from pathlib import Path
import urllib.request
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from admin import auth, config, docker as dockermod, metrics, schema, server  # noqa: E402
from admin.store import Store  # noqa: E402
from mock_upstream import Upstream, frame  # noqa: E402

ADMIN = "admin-token-0123456789abcdef0123"
VIEW = "view-token-0123456789abcdef01234"
MTOK = "metrics-token-0123456789abcdef"


def jload(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


class Lab:
    def __init__(self, view=True, **over):
        self.t = tempfile.mkdtemp(prefix="lab-admin-")
        self.up = Upstream()
        d = self.up.docker
        self.ids = {s: d.add(i, s, status="Up 3 hours (healthy)" if s == "labxdr" else "Up 3 hours")
                    for i, s in enumerate(["dashboard", "labxdr", "prometheus", "grafana", "loki"], 1)}
        self.ids["redis"] = d.add(9, "redis", state="exited", status="Exited (1) 2 minutes ago")
        self.ids["hermes-omni"] = d.add(10, "hermes-omni", state="exited", status="Exited (0) 1 hour ago")     # optional: off
        self.ids["hermes-omni-egress"] = d.add(11, "hermes-omni-egress")
        self.ids["hermes-omni-relay"] = d.add(12, "hermes-omni-relay")
        self.ids["other"] = d.add(20, "dashboard", project="someone-else")          # same service name, another project
        self.ids["oneoff"] = d.add(21, "labxdr", oneoff=True)
        d.containers[self.ids["dashboard"]]["_logs"] = frame(1, "2026 started\n") + frame(2, "LABXDR_READ_TOKEN=abcdef0123456789 Authorization: Bearer sekrit.token.value\n")
        base = os.path.join(self.t, "base")
        os.makedirs(base)
        with open(os.path.join(base, "labxdr.json"), "w") as fh:
            json.dump({"cycle_minutes": 45, "chat": {"backend": "discord"}}, fh)
        with open(os.path.join(base, "dashboard.json"), "w") as fh:
            json.dump({"refresh_seconds": 20}, fh)
        os.makedirs(os.path.join(self.t, "overrides"))
        self.env = mock.patch.dict(os.environ, {"LAB_ADMIN_TOKEN": ADMIN, "LAB_ADMIN_VIEW_TOKEN": VIEW if view else "",
                                                "LAB_ADMIN_METRICS_TOKEN": MTOK, "LABXDR_OPS_TOKEN": self.up.ops_token})
        self.env.start()
        u = self.up.url
        cfg = config.merge(config.DEFAULTS, {
            "listen": "127.0.0.1:0", "state_dir": os.path.join(self.t, "state"), "overrides_dir": os.path.join(self.t, "overrides"),
            "base_configs": {"labxdr": os.path.join(base, "labxdr.json"), "dashboard": os.path.join(base, "dashboard.json")},
            "docker": {"base": u, "project": "lab", "timeout": 5}, "prometheus": u, "xdr": {"base": u},
            "health": {"labxdr": u + "/health/labxdr", "dashboard": u + "/health/dashboard", "grafana": u + "/health/grafana"},
            "links": {"Grafana": "http://10.0.0.1:3000"}, "cache_seconds": 2, "upstream_timeout": 2,
            "lab": {"base": u + "/lab", "token_env": "LAB_DASHBOARD_TOKEN"}, "grafana": "http://10.0.0.1:3000",
            "cve": {"base": u + "/cve", "token_env": "CVE_INTEL_TOKEN"}})
        cfg = config.merge(cfg, over)
        cfg = config._numbers(cfg)
        for v in ("restart", "stop", "start"):
            cfg["controls"][v] = [s for s in cfg["controls"][v] if s not in cfg["protected"]]
        self.cfg = cfg
        self.srv = server.make_server(cfg)
        self.ctl = self.srv.ctl
        threading.Thread(target=self.srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.srv.server_address[1]}"
        self.host = f"127.0.0.1:{self.srv.server_address[1]}"

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()
        self.up.close()
        self.env.stop()
        shutil.rmtree(self.t, ignore_errors=True)

    def req(self, path, body=None, cookie=None, csrf=None, bearer=None, origin=None, method=None, ctype="application/json", raw=None):
        h = {}
        if cookie:
            h["Cookie"] = f"{auth.COOKIE}={cookie}"
        if csrf:
            h["X-CSRF-Token"] = csrf
        if bearer:
            h["Authorization"] = "Bearer " + bearer
        if origin:
            h["Origin"] = origin
        data = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
        if data is not None and ctype:
            h["Content-Type"] = ctype
        r = urllib.request.Request(self.url + path, data=data, headers=h, method=method or ("POST" if data is not None else "GET"))
        try:
            with urllib.request.urlopen(r, timeout=20) as resp:
                raw_b = resp.read()
                return resp.status, (json.loads(raw_b) if raw_b[:1] in (b"{", b"[") else raw_b.decode()), dict(resp.headers)
        except urllib.error.HTTPError as e:
            with e:
                raw_b = e.read()
                try:
                    return e.code, json.loads(raw_b), dict(e.headers)
                except ValueError:
                    return e.code, raw_b.decode(), dict(e.headers)

    def login(self, token=ADMIN, name="admin"):
        code, d, h = self.req("/api/login", {"token": token, "name": name})
        assert code == 200, (code, d)
        sid = re.search(auth.COOKIE + r"=([^;]+)", h["Set-Cookie"]).group(1)
        return sid, d["csrf"]


class Base(unittest.TestCase):
    def setUp(self):
        self.lab = Lab()
        self.addCleanup(self.lab.close)


# ====================================================================== 1. who may do what
class AuthAndCsrf(Base):
    def test_refuses_to_start_without_a_strong_token(self):
        for bad in ("", "short"):
            with mock.patch.dict(os.environ, {"LAB_ADMIN_TOKEN": bad}):
                with self.assertRaises(ValueError):
                    server.Controller(self.lab.cfg)
        with mock.patch.dict(os.environ, {"LAB_ADMIN_VIEW_TOKEN": ADMIN}):
            with self.assertRaises(ValueError, msg="viewer token equal to the admin token"):
                server.Controller(self.lab.cfg)

    def test_every_api_route_needs_auth(self):
        L = self.lab
        for p in ("/api/session", "/api/overview", "/api/config", "/api/config/labxdr/history", "/api/audit", "/api/links",
                  "/api/services/dashboard/logs", "/api/backups", "/api/lab", "/api/now", "/api/activity"):
            self.assertEqual(L.req(p)[0], 401, p)
        for p in ("/api/services/dashboard/restart", "/api/config/labxdr", "/api/config/labxdr/apply", "/api/xdr/ops", "/api/logout"):
            self.assertEqual(L.req(p, {})[0], 401, p)
        self.assertEqual(L.req("/metrics")[0], 401)
        self.assertEqual(L.req("/metrics", bearer=ADMIN)[0], 401, "the admin token is not the metrics token")
        self.assertEqual(L.req("/healthz")[0], 200)
        self.assertEqual([c for c in L.up.docker.calls if c[0] == "POST"], [], "nothing was touched")

    def test_page_has_a_strict_csp_and_no_inline_handlers(self):
        code, html, h = self.lab.req("/")
        self.assertEqual(code, 200)
        csp = h["Content-Security-Policy"]
        nonce = re.search(r"'nonce-([^']+)'", csp).group(1)
        self.assertIn(f'<script nonce="{nonce}">', html)
        self.assertNotIn("unsafe-inline", csp)
        self.assertIn("frame-ancestors 'none'", csp)
        self.assertEqual(h["X-Frame-Options"], "DENY")
        self.assertIsNone(re.search(r"\son[a-z]+=", html), "no inline event handlers (CSP would block them)")
        self.assertNotIn(ADMIN, html)
        self.assertNotEqual(nonce, re.search(r"'nonce-([^']+)'", self.lab.req("/")[2]["Content-Security-Policy"]).group(1), "fresh nonce per page")

    def test_login_cookie_csrf_origin(self):
        L = self.lab
        code, d, h = L.req("/api/login", {"token": ADMIN, "name": "admin <script>"})
        self.assertEqual(code, 200)
        ck = h["Set-Cookie"]
        for flag in ("HttpOnly", "SameSite=Strict", "Path=/"):
            self.assertIn(flag, ck)
        sid = re.search(auth.COOKIE + r"=([^;]+)", ck).group(1)
        code, s, _ = L.req("/api/session", cookie=sid)
        self.assertEqual((code, s["role"]), (200, "admin"))
        self.assertNotIn("<", s["who"], "the audit name is sanitised")
        # a state change without the CSRF header is refused, with it allowed
        self.assertEqual(L.req("/api/xdr/ops", {"op": "cycle"}, cookie=sid)[0], 403)
        self.assertEqual(L.req("/api/xdr/ops", {"op": "cycle"}, cookie=sid, csrf="wrong")[0], 403)
        self.assertEqual(L.req("/api/xdr/ops", {"op": "cycle"}, cookie=sid, csrf=d["csrf"])[0], 202)
        # cross-origin and non-JSON posts are refused before anything else
        self.assertEqual(L.req("/api/xdr/ops", {"op": "cycle"}, cookie=sid, csrf=d["csrf"], origin="http://evil.example")[0], 403)
        self.assertEqual(L.req("/api/xdr/ops", {"op": "cycle"}, cookie=sid, csrf=d["csrf"], origin="null")[0], 403)
        self.assertEqual(L.req("/api/xdr/ops", {"op": "cycle"}, cookie=sid, csrf=d["csrf"], origin="http://" + L.host)[0], 202)
        self.assertEqual(L.req("/api/xdr/ops", None, cookie=sid, csrf=d["csrf"], raw=b"op=cycle", ctype="application/x-www-form-urlencoded")[0], 400)
        # a script with the bearer needs no cookie and no CSRF
        self.assertEqual(L.req("/api/xdr/ops", {"op": "cycle"}, bearer=ADMIN)[0], 202)
        # sign-out ends the session
        self.assertEqual(L.req("/api/logout", {}, cookie=sid, csrf=d["csrf"])[0], 200)
        self.assertEqual(L.req("/api/session", cookie=sid)[0], 401)
        self.assertEqual(L.req("/api/session", cookie="forged-session-id")[0], 401)

    def test_failed_logins_lock_the_address_out(self):
        L = self.lab
        with mock.patch.object(server.time, "sleep"):
            for _ in range(5):                                      # five free tries...
                self.assertEqual(L.req("/api/login", {"token": "guess"})[0], 401)
            self.assertEqual(L.req("/api/login", {"token": "guess"})[0], 429)      # ...then the address waits
            code, d, _ = L.req("/api/login", {"token": ADMIN})
        self.assertEqual(code, 429, "locked out even with the right token")
        self.assertIn("try again", d["error"])
        with L.ctl.auth.lock:
            L.ctl.auth.fails.clear()
        self.assertEqual(L.req("/api/login", {"token": ADMIN})[0], 200)
        fails = [e for e in L.ctl.store.audit_tail(50) if e["action"] == "login.failed"]
        self.assertEqual(len(fails), 7)
        self.assertNotIn("guess", json.dumps(fails), "a guessed token is never logged")

    def test_viewer_sees_everything_changes_nothing(self):
        L = self.lab
        sid, csrf = L.login(VIEW)
        for p in ("/api/overview", "/api/config", "/api/audit", "/api/config/dashboard/history"):
            self.assertEqual(L.req(p, cookie=sid)[0], 200, p)
        self.assertEqual(L.req("/api/services/dashboard/logs", cookie=sid)[0], 403, "logs are admin only")
        for p, b in (("/api/services/dashboard/restart", {}), ("/api/config/dashboard", {"settings": {"refresh_seconds": 30}}),
                     ("/api/config/dashboard/apply", {}), ("/api/xdr/ops", {"op": "cycle"})):
            self.assertEqual(L.req(p, b, cookie=sid, csrf=csrf)[0], 403, p)
        self.assertEqual(L.req("/api/xdr/ops", {"op": "cycle"}, bearer=VIEW)[0], 403)
        self.assertEqual([c for c in L.up.docker.calls if c[0] == "POST"], [])
        self.assertEqual(L.up.ops, [])
        self.assertFalse(os.listdir(L.cfg["overrides_dir"]))
        self.assertTrue(any(e["action"] == "denied" for e in L.ctl.store.audit_tail(50)))

    def test_methods_and_bodies(self):
        L = self.lab
        for m in ("PUT", "DELETE", "PATCH", "OPTIONS"):
            self.assertEqual(L.req("/api/config", {}, method=m, bearer=ADMIN)[0], 405, m)
        self.assertEqual(L.req("/api/xdr/ops", None, bearer=ADMIN, raw=b"x" * (300 * 1024))[0], 400)
        self.assertEqual(L.req("/api/xdr/ops", None, bearer=ADMIN, raw=b"[1,2]")[0], 400)
        self.assertEqual(L.req("/api/xdr/ops", None, bearer=ADMIN, raw=b"{not json")[0], 400)
        self.assertEqual(L.req("/api/nope", bearer=ADMIN)[0], 404)


# ====================================================================== 2. settings
class Settings(Base):
    def test_view_shows_effective_values_and_where_they_come_from(self):
        code, d, _ = self.lab.req("/api/config", bearer=ADMIN)
        x = {t["target"]: t for t in d["targets"]}
        self.assertEqual(x["labxdr"]["effective"]["cycle_minutes"], {"value": 45, "source": "config file"})
        self.assertEqual(x["labxdr"]["effective"]["audit_minutes"], {"value": 180, "source": "default"})
        self.assertEqual(x["labxdr"]["effective"]["chat.backend"]["value"], "discord")
        self.assertTrue(any("approvers" in l["keys"] for l in x["labxdr"]["locked"]))
        self.assertEqual(x["labxdr"]["writable"], "")

    def test_validation_refuses_the_gate_endpoints_and_bad_values(self):
        L = self.lab
        bad = {"approval.require_from_tier": 2, "chat.discord.approvers": ["1"], "bridge": "/tmp/x.py", "triage.base": "http://evil",
               "cycle_minutes": 0, "audit_minutes": "abc", "poll_seconds": 1.5, "triage.enabled": "yes", "chat.backend": "irc",
               "chat.slack.channel": "x;rm -rf", "disabled_verbs": ["DROP TABLE"], "telemetry.disk_free_ratio": 5}
        code, d, _ = L.req("/api/config/labxdr/validate", {"settings": bad}, bearer=ADMIN)
        self.assertEqual(code, 400)
        self.assertEqual(set(d["errors"]), set(bad))
        tiles = [{"name": "X", "url": "http://${LABXDR_READ_TOKEN}/"}]
        code, d, _ = L.req("/api/config/dashboard/validate", {"settings": {"services": tiles}}, bearer=ADMIN)
        self.assertEqual(code, 400, "a tile must not pull an environment value into a link")
        code, d, _ = L.req("/api/config/dashboard/validate", {"settings": {"services": [{"name": "X", "url": "javascript:alert(1)"}]}}, bearer=ADMIN)
        self.assertEqual(code, 400)
        code, d, _ = L.req("/api/config/labxdr/validate", {"settings": {"cycle_minutes": 30, "triage.enabled": True}}, bearer=ADMIN)
        self.assertEqual(code, 200)
        self.assertEqual({c["key"]: (c["from"], c["to"]) for c in d["changes"]}, {"cycle_minutes": (45, 30), "triage.enabled": (False, True)})
        self.assertEqual(d["restart"], "labxdr")
        self.assertFalse(os.listdir(L.cfg["overrides_dir"]), "validate never writes")
        for t in ("../etc", "labxdr/../x", "nope"):
            self.assertEqual(L.req(f"/api/config/{t}/validate", {"settings": {}}, bearer=ADMIN)[0], 404, t)

    def test_ai_provider_order_is_a_closed_list(self):
        """The console reorders and picks providers; it can never add one (an endpoint) or a key name."""
        L = self.lab
        ok = L.req("/api/config/labxdr/validate", {"settings": {"triage.use": ["brain", "claude", "-gpu1", "gpu-box"], "triage.claude_model": "claude-haiku-5-5"}}, bearer=ADMIN)
        self.assertEqual(ok[0], 200, ok[1])
        for bad in (["brain", "-brain"], ["Evil Name"], ["http://evil.example/v1"], "brain", [{"base": "http://x"}], ["a"] * 21):
            code, d, _ = L.req("/api/config/labxdr/validate", {"settings": {"triage.use": bad}}, bearer=ADMIN)
            self.assertEqual(code, 400, bad)
        for key in ("triage.providers", "triage.providers.brain.base", "triage.base", "triage.key_env"):
            code, d, _ = L.req("/api/config/labxdr/validate", {"settings": {key: "http://evil.example/v1"}}, bearer=ADMIN)
            self.assertEqual(code, 400, key)
        self.assertEqual(L.req("/api/config/labxdr/validate", {"settings": {"triage.claude_model": "claude-3-opus"}}, bearer=ADMIN)[0], 400)

    def test_save_versions_history_conflict_reset_restore(self):
        L = self.lab
        code, d, _ = L.req("/api/config/labxdr", {"settings": {"cycle_minutes": 30, "cve.enabled": True}, "note": "faster", "expect": ""}, bearer=ADMIN)
        self.assertEqual(code, 200, d)
        v1 = d["version"]
        self.assertEqual(d["changed"], ["cve.enabled", "cycle_minutes"])
        path = os.path.join(L.cfg["overrides_dir"], "labxdr.json")
        doc = jload((path))
        self.assertEqual((doc["cycle_minutes"], doc["cve"]["enabled"], doc["_version"], doc["_note"]), (30, True, v1, "faster"))
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o644, "the services read it as another uid")
        # a second tab that started from the old version is refused, not silently merged
        code, d, _ = L.req("/api/config/labxdr", {"settings": {"cycle_minutes": 90}, "expect": ""}, bearer=ADMIN)
        self.assertEqual(code, 409)
        code, d, _ = L.req("/api/config/labxdr", {"settings": {"cycle_minutes": None, "audit_minutes": 60}, "expect": v1}, bearer=ADMIN)
        self.assertEqual(code, 200, d)
        v2 = d["version"]
        doc = jload((path))
        self.assertNotIn("cycle_minutes", doc, "reset removes the key: back to the config file")
        self.assertEqual(doc["audit_minutes"], 60)
        # unchanged save writes nothing new
        code, d, _ = L.req("/api/config/labxdr", {"settings": {"audit_minutes": 60}, "expect": v2}, bearer=ADMIN)
        self.assertEqual((code, d["changed"], d["version"]), (200, [], v2))
        code, h, _ = L.req("/api/config/labxdr/history", bearer=ADMIN)
        self.assertEqual([x["version"] for x in h["history"]], [v2, v1])
        self.assertEqual(h["history"][0]["changed"], ["audit_minutes", "cycle_minutes"])
        code, d, _ = L.req("/api/config/labxdr/restore", {"version": v1, "expect": v2}, bearer=ADMIN)
        self.assertEqual(code, 200, d)
        doc = jload((path))
        self.assertEqual((doc["cycle_minutes"], doc.get("audit_minutes"), doc["_restored_from"]), (30, None, v1))
        for bad in ("../../etc/passwd", "20261129T000000.000000Z-zzzzzzzz", "20261129T000000Z-0a0b0c0d", ""):
            self.assertEqual(L.req("/api/config/labxdr/restore", {"version": bad}, bearer=ADMIN)[0], 404, bad)
        acts = [e["action"] for e in L.ctl.store.audit_tail(50)]
        self.assertEqual(acts.count("config.save"), 3)
        self.assertIn("config.restore", acts)
        self.assertTrue(L.ctl.store.verify_audit()[0])

    def test_save_and_apply_restarts_only_that_service(self):
        L = self.lab
        sid, csrf = L.login()
        code, d, _ = L.req("/api/config/dashboard", {"settings": {"refresh_seconds": 30}, "expect": "", "apply": True}, cookie=sid, csrf=csrf)
        self.assertEqual(code, 200, d)
        self.assertTrue(d["applied"], d)
        posts = [c for c in L.up.docker.calls if c[0] == "POST"]
        self.assertEqual(posts, [("POST", f"/containers/{L.ids['dashboard']}/restart")], "the other project's dashboard is never touched")

    def test_unwritable_overrides_dir_is_reported_not_crashed(self):
        L = self.lab
        os.chmod(L.cfg["overrides_dir"], 0o500)
        self.addCleanup(os.chmod, L.cfg["overrides_dir"], 0o755)
        if os.access(L.cfg["overrides_dir"], os.W_OK):
            self.skipTest("root ignores directory modes")
        code, d, _ = L.req("/api/config/labxdr", {"settings": {"cycle_minutes": 30}}, bearer=ADMIN)
        self.assertEqual(code, 503)
        self.assertIn("not writable", d["error"])


# ====================================================================== 3. control
class Control(Base):
    def test_restart_stop_start_through_the_proxy(self):
        L = self.lab
        sid, csrf = L.login()
        code, d, _ = L.req("/api/services/grafana/restart", {}, cookie=sid, csrf=csrf)
        self.assertEqual((code, d["ok"]), (200, True), d)
        self.assertEqual(L.req("/api/services/grafana/stop", {}, cookie=sid, csrf=csrf)[1]["ok"], True)
        self.assertIn("already stopped", L.req("/api/services/grafana/stop", {}, cookie=sid, csrf=csrf)[1]["detail"])
        self.assertEqual(L.req("/api/services/grafana/start", {}, cookie=sid, csrf=csrf)[1]["ok"], True)
        g = L.ids["grafana"]
        self.assertEqual([c for c in L.up.docker.calls if c[0] == "POST"],
                         [("POST", f"/containers/{g}/restart"), ("POST", f"/containers/{g}/stop"), ("POST", f"/containers/{g}/stop"), ("POST", f"/containers/{g}/start")])
        acts = [(e["action"], e["service"], e["ok"]) for e in L.ctl.store.audit_tail(20) if e["action"].startswith("service.")]
        self.assertEqual(len(acts), 4)

    def test_optional_service_turns_on_and_off_with_its_companions(self):
        L = self.lab
        sid, csrf = L.login()
        h, e, r = L.ids["hermes-omni"], L.ids["hermes-omni-egress"], L.ids["hermes-omni-relay"]
        code, d, _ = L.req("/api/services/hermes-omni/start", {}, cookie=sid, csrf=csrf)
        self.assertEqual((code, d["ok"]), (200, True), d)
        self.assertEqual([c[1] for c in L.up.docker.calls if c[0] == "POST"],
                         [f"/containers/{e}/start", f"/containers/{r}/start", f"/containers/{h}/start"], "companions first")
        L.up.docker.calls.clear()
        L.req("/api/services/hermes-omni/stop", {}, cookie=sid, csrf=csrf)
        self.assertEqual([c[1] for c in L.up.docker.calls if c[0] == "POST"],
                         [f"/containers/{h}/stop", f"/containers/{e}/stop", f"/containers/{r}/stop"], "companions after")
        L.up.docker.calls.clear()
        for svc in ("hermes-omni", "hermes-omni-relay"):                 # off stays off: a restart would start it alone
            code, d, _ = L.req(f"/api/services/{svc}/restart", {}, cookie=sid, csrf=csrf)
            self.assertEqual((code, d["ok"]), (502, False)); self.assertIn("turn it on instead", d["detail"])
        self.assertEqual([c for c in L.up.docker.calls if c[0] == "POST"], [], "nothing started")
        L.req("/api/services/hermes-omni/start", {}, cookie=sid, csrf=csrf)
        L.up.docker.calls.clear()
        L.req("/api/services/hermes-omni/restart", {}, cookie=sid, csrf=csrf)
        self.assertEqual([c[1] for c in L.up.docker.calls if c[0] == "POST"], [f"/containers/{h}/restart"], "restart while on: only itself")
        # a companion the verb does not allow is left alone; a protected one can never be a companion
        lab = Lab(controls={"restart": [], "stop": ["hermes-omni"], "start": ["hermes-omni", "hermes-omni-relay"]},
                  companions={"hermes-omni": ["hermes-omni-egress", "hermes-omni-relay", "docker-proxy"]})
        self.addCleanup(lab.close)
        lab.cfg.update(config._groups(lab.cfg))
        self.assertEqual(config.companions(lab.cfg, "hermes-omni", "start"), ["hermes-omni-relay"])
        self.assertEqual(config.companions(lab.cfg, "hermes-omni", "stop"), [])
        self.assertNotIn("docker-proxy", lab.cfg["companions"]["hermes-omni"])
        lab.req("/api/services/hermes-omni/start", {}, bearer=ADMIN)
        self.assertEqual([c[1] for c in lab.up.docker.calls if c[0] == "POST"],
                         [f"/containers/{lab.ids['hermes-omni-relay']}/start", f"/containers/{lab.ids['hermes-omni']}/start"])

    def test_protected_unlisted_unknown_and_foreign_services(self):
        lab = Lab(controls={"restart": ["dashboard", "admin"], "stop": [], "start": []})
        self.addCleanup(lab.close)
        for svc, verb, code in (("admin", "restart", 403), ("docker-proxy", "restart", 403), ("labxdr", "restart", 403),
                                ("dashboard", "stop", 403), ("ghost", "restart", 403), ("../x", "restart", 404), ("UPPER", "restart", 400)):
            got = lab.req(f"/api/services/{svc}/{verb}", {}, bearer=ADMIN)[0]
            self.assertEqual(got, code, (svc, verb))
        self.assertEqual(lab.req("/api/services/dashboard/kill", {}, bearer=ADMIN)[0], 404)
        self.assertEqual([c for c in lab.up.docker.calls if c[0] == "POST"], [])
        self.assertNotIn("admin", lab.cfg["controls"]["restart"], "protected services are dropped from the controls at load")

    def test_docker_down_degrades(self):
        L = self.lab
        L.up.docker.down = True
        code, o, _ = L.req("/api/overview?fresh=1", bearer=ADMIN)
        self.assertEqual(code, 200)
        self.assertFalse(o["docker"]["ok"])
        self.assertTrue(any(s["http"] for s in o["services"]), "health checks still shown")
        code, d, _ = L.req("/api/services/grafana/restart", {}, bearer=ADMIN)
        self.assertEqual((code, d["ok"]), (502, False))
        self.assertIn("HTTP 503", d["detail"])


# ====================================================================== 4. monitoring
class Monitoring(Base):
    def test_overview_verdicts_stats_events_prometheus(self):
        L = self.lab
        now = int(time.time())
        L.up.docker.events = [{"Action": "oom", "time": now, "Actor": {"Attributes": {"com.docker.compose.service": "redis"}}},
                              {"Action": "die", "time": now, "Actor": {"Attributes": {"com.docker.compose.service": "redis", "exitCode": "1"}}},
                              {"Action": "die", "time": now, "Actor": {"Attributes": {"com.docker.compose.service": "grafana", "exitCode": "0"}}},
                              {"Action": "die", "time": now, "Actor": {"Attributes": {"com.docker.compose.service": "loki", "exitCode": "143"}}},
                              # squid segfaults on its way out of a deliberate stop (exit 139): the kill before it makes it a stop
                              {"Action": "kill", "time": now - 2, "Actor": {"ID": "egressid", "Attributes": {"com.docker.compose.service": "hermes-omni-egress", "signal": "15"}}},
                              {"Action": "die", "time": now, "Actor": {"ID": "egressid", "Attributes": {"com.docker.compose.service": "hermes-omni-egress", "exitCode": "139"}}},
                              {"Action": "die", "time": now, "Actor": {"ID": "otherid", "Attributes": {"com.docker.compose.service": "cve-intel", "exitCode": "139"}}},
                              {"Action": "health_status: unhealthy", "time": now, "Actor": {"Attributes": {"com.docker.compose.service": "loki"}}}]
        L.up.health["dashboard"] = 500
        L.ctl.monitor._since = now - 60
        L.req("/api/overview?fresh=1", bearer=ADMIN)
        time.sleep(1.1)
        L.up.docker.events = []
        code, o, _ = L.req("/api/overview?fresh=1", bearer=ADMIN)
        s = {x["service"]: x for x in o["services"]}
        self.assertEqual(s["labxdr"]["verdict"], "ok")
        self.assertEqual(s["labxdr"]["health"], "healthy")
        self.assertEqual(s["redis"]["verdict"], "stopped")
        self.assertEqual((s["hermes-omni"]["verdict"], s["hermes-omni"]["optional"]), ("off", True), "optional + stopped = off")
        self.assertEqual(s["hermes-omni-relay"]["verdict"], "ok")
        self.assertEqual(o["summary"]["off"], 1)
        self.assertEqual(o["summary"]["problems"], sum(1 for x in o["services"] if x["verdict"] in ("stopped", "unhealthy", "failing health check")))
        self.assertNotIn("hermes-omni", [x["service"] for x in o["services"] if x["verdict"] == "stopped"])
        self.assertEqual(s["dashboard"]["verdict"], "failing health check")
        self.assertEqual(s["alertmanager"]["verdict"], "not deployed")
        self.assertEqual(s["redis"]["events"]["die"], 1)
        self.assertEqual(s["redis"]["events"]["crash"], 1, "exit 1 is a crash")
        self.assertEqual((s["grafana"]["events"]["die"], s["grafana"]["events"]["crash"]), (1, 0), "a clean stop is not a crash")
        self.assertEqual(s["loki"]["events"]["crash"], 0, "nor is SIGTERM (143)")
        self.assertEqual(s["hermes-omni-egress"]["events"]["crash"], 0, "a die right after a kill is a stop, whatever the exit code")
        self.assertEqual(s["cve-intel"]["events"]["crash"], 1, "the same exit with no kill before it is a crash")
        self.assertTrue(s["redis"]["last_event"]["action"].startswith("crash (exit 1)"))
        self.assertEqual(s["redis"]["events"]["oom"], 1)
        self.assertEqual(s["dashboard"]["replicas"], 1, "the other project's and the one-off containers are not counted")
        self.assertIsNotNone(s["grafana"]["cpu_cores"], "CPU from two samples")
        self.assertAlmostEqual(s["grafana"]["mem_bytes"], 200 << 20)
        self.assertEqual(o["summary"]["alerts_firing"], 1)
        self.assertEqual(o["summary"]["targets_down"], 1)
        self.assertFalse(s["admin"]["controls"]["restart"] if "admin" in s else False)

    def test_untrusted_shapes_never_break_the_overview(self):
        L = self.lab
        for raw in (b"[]", b"null", b'{"data": "x"}', b'{"data": {"activeTargets": [1, null, {"labels": 5}]}}', b"\xff\xfe", b"{" * 5):
            L.up.prom_raw = raw
            code, o, _ = L.req("/api/overview?fresh=1", bearer=ADMIN)
            self.assertEqual(code, 200, raw)
        L.up.prom_raw = None
        L.up.docker.containers[L.ids["loki"]]["Status"] = {"weird": 1}
        L.up.docker.containers[L.ids["loki"]]["Created"] = "yesterday"
        self.assertEqual(L.req("/api/overview?fresh=1", bearer=ADMIN)[0], 200)

    def test_overview_is_computed_once_for_many_askers(self):
        L = self.lab
        calls = []
        real = L.ctl.monitor.compute

        def counted():
            calls.append(1)
            time.sleep(0.3)
            return real()
        L.ctl.monitor.compute = counted
        L.ctl.monitor.invalidate()
        ts = [threading.Thread(target=L.req, args=("/api/overview",), kwargs={"bearer": ADMIN}) for _ in range(12)]
        [t.start() for t in ts]
        [t.join() for t in ts]
        self.assertEqual(len(calls), 1)

    def test_logs_are_redacted(self):
        L = self.lab
        code, d, _ = L.req("/api/services/dashboard/logs?tail=50", bearer=ADMIN)
        self.assertEqual(code, 200, d)
        text = "\n".join(d["lines"])
        self.assertIn("started", text)
        self.assertNotIn("abcdef0123456789", text)
        self.assertNotIn("sekrit.token.value", text)
        self.assertEqual(L.req("/api/services/alertmanager/logs", bearer=ADMIN)[0], 404)
        for line, gone in (("password: hunter2hunter2", "hunter2"), ("https://discord.com/api/webhooks/1/abc", "abc"),
                           ("key " + "ab" * 32, "ab" * 32), ("ghp_" + "x" * 20, "x" * 20)):
            self.assertNotIn(gone, dockermod.redact(line), line)


# ====================================================================== 5. XDR ops, metrics, audit
class OpsMetricsAudit(Base):
    def test_xdr_ops(self):
        L = self.lab
        self.assertEqual(L.req("/api/xdr/ops", {"op": "cycle"}, bearer=ADMIN)[0], 202)
        self.assertEqual(L.req("/api/xdr/ops", {"op": "audit", "host": "gpu1"}, bearer=ADMIN)[0], 202)
        self.assertEqual(L.req("/api/xdr/ops", {"op": "audit", "host": "ghost"}, bearer=ADMIN)[0], 404)
        for bad in ({"op": "approve", "id": "x"}, {"op": "rollback"}, {"op": "audit", "host": "../x"}, {"op": "audit"}):
            self.assertEqual(L.req("/api/xdr/ops", bad, bearer=ADMIN)[0], 400, bad)
        self.assertEqual([o["op"] for o in L.up.ops], ["cycle", "audit", "audit"])
        # backup_run: a valid host+mode is forwarded; a missing/unknown mode or a bad host is refused here, before labxdr
        self.assertEqual(L.req("/api/xdr/ops", {"op": "backup_run", "host": "gpu1", "mode": "desktop"}, bearer=ADMIN)[0], 202)
        last = L.up.ops[-1]
        self.assertEqual((last["op"], last["host"], last["mode"]), ("backup_run", "gpu1", "desktop"))
        for bad in ({"op": "backup_run", "host": "gpu1"}, {"op": "backup_run", "host": "gpu1", "mode": "bogus"}, {"op": "backup_run", "host": "../x", "mode": "desktop"}):
            self.assertEqual(L.req("/api/xdr/ops", bad, bearer=ADMIN)[0], 400, bad)
        with mock.patch.dict(os.environ, {"LABXDR_OPS_TOKEN": ""}):
            self.assertEqual(L.req("/api/xdr/ops", {"op": "cycle"}, bearer=ADMIN)[0], 503)
        with mock.patch.dict(os.environ, {"LABXDR_OPS_TOKEN": "wrong-token-for-the-controller"}):
            self.assertEqual(L.req("/api/xdr/ops", {"op": "cycle"}, bearer=ADMIN)[0], 401)

    def test_metrics_and_their_consumers(self):
        L = self.lab
        L.req("/api/overview?fresh=1", bearer=ADMIN)           # CPU needs two samples
        time.sleep(0.2)
        L.req("/api/overview?fresh=1", bearer=ADMIN)
        code, body, _ = L.req("/metrics", bearer=MTOK)
        self.assertEqual(code, 200)
        self.assertIn('lab_stack_container_running{service="redis"} 0', body)
        self.assertIn('lab_stack_container_optional{service="hermes-omni"} 1', body)
        self.assertNotIn('lab_stack_container_optional{service="redis"}', body)
        self.assertIn('lab_stack_container_healthy{service="labxdr"} 1', body)
        self.assertIn("lab_admin_audit_chain_ok 1", body)
        names = set(re.findall(r"^([a-z_]+)(?:\{| )", body, re.M))
        tel = os.path.join(os.path.dirname(HERE), "telemetry")
        used = set()
        for root, _, files in os.walk(tel):
            for f in files:
                if f.endswith((".yml", ".json")):
                    with open(os.path.join(root, f)) as fh:
                        used |= set(re.findall(r"\b(lab_(?:stack|admin)_[a-z_]+)", fh.read()))
        self.assertTrue(used, "the dashboard and rules use the panel's metrics")
        self.assertEqual(used - names, set(), "every metric the dashboard / rules use is exported")

    def test_audit_chain_detects_tampering(self):
        L = self.lab
        L.req("/api/xdr/ops", {"op": "cycle"}, bearer=ADMIN)
        L.req("/api/xdr/ops", {"op": "cycle"}, bearer=ADMIN)
        code, d, _ = L.req("/api/audit", bearer=ADMIN)
        self.assertTrue(d["chain"]["ok"])
        p = os.path.join(L.cfg["state_dir"], "audit.jsonl")
        with open(p) as fh:
            lines = fh.read().splitlines(True)
        with open(p, "w") as fh:
            fh.write("".join(lines[:1] + [lines[1].replace('"ok": true', '"ok": false')] + lines[2:]))
        code, d, _ = L.req("/api/audit", bearer=ADMIN)
        self.assertFalse(d["chain"]["ok"])
        self.assertEqual(d["chain"]["bad_line"], 2)
        self.assertIn("lab_admin_audit_chain_ok 0", L.req("/metrics", bearer=MTOK)[1])


# ====================================================================== 6. the store on its own
class Backups(Base):
    """The Backups tab: host x mode switches saved as labxdr's backup.hosts (versioned, audited, applied by restarting
    labxdr), status read from Prometheus. The switches only make proposals: nothing reaches a host without approval."""

    def test_view_lists_hosts_and_status_from_prometheus(self):
        L = self.lab
        L.cfg["health"]["backup-server"] = L.up.url + "/health/backup"
        L.up.health["backup"] = 401                          # rest-server without a login: up
        sid, _ = L.login()
        code, d, _ = L.req("/api/backups", cookie=sid)
        self.assertEqual(code, 200, d)
        self.assertEqual(d["hosts"], ["gpu1", "pve"], "an empty host label is dropped")
        self.assertEqual(d["status"]["gpu1"]["claude"], {"enabled": 1.0, "scheduled": 1.0, "last_ok": 0.0, "last_success": 1796000000.0})
        self.assertNotIn("rm -rf", d["status"]["gpu1"], "only the three modes")
        self.assertTrue(d["server"]["up"])
        self.assertEqual(d["setting"]["backup.hosts"], {})
        self.assertEqual(d["setting"]["backup.desktop_source"], "")
        self.assertTrue(all("lab_backup_" in q for q in L.up.prom_queries))
        L.up.prom_raw = b"not json"
        code, d, _ = L.req("/api/backups", cookie=sid)
        self.assertEqual((code, d["prometheus"]["ok"], d["hosts"]), (200, False, []), "Prometheus down degrades, never 500s")

    def test_save_switches_applies_to_labxdr_and_refuses_bad_shapes(self):
        L = self.lab
        sid, csrf = L.login()
        want = {"gpu1": {"claude": True, "desktop": True}, "laptop1": {"desktop": True}}
        code, d, _ = L.req("/api/config/labxdr", {"settings": {"backup.hosts": want}, "expect": "", "apply": True}, cookie=sid, csrf=csrf)
        self.assertEqual(code, 200, d)
        self.assertTrue(d["applied"])
        self.assertEqual([c for c in L.up.docker.calls if c[0] == "POST"], [("POST", f"/containers/{L.ids['labxdr']}/restart")])
        doc = json.loads(Path(L.ctl.store.override_path("labxdr")).read_text())
        self.assertEqual(doc["backup"]["hosts"], want)
        _, v, _ = L.req("/api/backups", cookie=sid)
        self.assertEqual(v["setting"]["backup.hosts"], want)
        self.assertEqual(v["version"], d["version"])
        for bad in ({"../etc": {"full": True}}, {"gpu1": {"full": "yes"}}, {"gpu1": {"shell": True}}, ["gpu1"],
                    {f"h{i}": {"full": True} for i in range(70)}):
            code, e, _ = L.req("/api/config/labxdr", {"settings": {"backup.hosts": bad}, "expect": d["version"]}, cookie=sid, csrf=csrf)
            self.assertEqual(code, 400, bad)
        for key in ("backup.url", "backup.htpasswd", "backup.url_env"):
            code, e, _ = L.req("/api/config/labxdr", {"settings": {key: "http://evil:1"}, "expect": d["version"]}, cookie=sid, csrf=csrf)
            self.assertEqual(code, 400, key)
        self.assertTrue(any(e.get("action") == "config.save" for e in L.ctl.store.audit_tail(20)), "audited")

    def test_view_carries_the_xdr_detail_sizes_and_every_backup_setting(self):
        L = self.lab
        env = mock.patch.dict(os.environ, {"LABXDR_READ_TOKEN": L.up.read_token}); env.start(); self.addCleanup(env.stop)
        sid, _ = L.login()
        code, d, _ = L.req("/api/backups", cookie=sid)
        self.assertEqual(code, 200, d)
        self.assertEqual(d["xdr"]["hosts"]["gpu1"]["usage"]["top"][0], ["Videos/", 8 << 30])
        self.assertEqual(d["xdr"]["storage"]["total"], 5 << 30)
        for k in ("backup.sync_paths", "backup.sync_exclude", "backup.full_exclude", "backup.retention.daily", "backup.schedule.sync", "backup.sync_max_mb"):
            self.assertIn(k, d["setting"])
        self.assertEqual(d["setting"]["backup.sync_paths"], ["Documents"])
        self.assertIn(("/api/v1/backups", "read"), L.up.lab_requests, "with the read bearer, never the ops one")

    def test_save_folders_excludes_retention_and_per_host_schedules(self):
        L = self.lab
        sid, csrf = L.login()
        settings = {"backup.hosts": {"laptop1": {"sync": True, "full": "weekly"}, "gpu1": {"sync": "hourly"}},
                    "backup.sync_paths": ["Documents", "Projects/notes"], "backup.sync_exclude": ["*.iso", "node_modules"],
                    "backup.full_exclude": ["/Videos", "*.vdi"], "backup.retention.daily": 7, "backup.schedule.sync": "hourly", "backup.sync_max_mb": 500}
        code, d, _ = L.req("/api/config/labxdr", {"settings": settings, "expect": "", "apply": True}, cookie=sid, csrf=csrf)
        self.assertEqual(code, 200, d)
        doc = json.loads(Path(L.ctl.store.override_path("labxdr")).read_text())
        self.assertEqual(doc["backup"]["sync_paths"], ["Documents", "Projects/notes"])
        self.assertEqual(doc["backup"]["retention"]["daily"], 7)
        self.assertEqual(doc["backup"]["hosts"]["gpu1"], {"sync": "hourly"})
        for bad in ({"backup.sync_paths": [".ssh"]}, {"backup.sync_paths": ["../etc"]}, {"backup.sync_paths": []}, {"backup.sync_paths": [".config/gh"]},
                    {"backup.full_exclude": ["$(id)"]}, {"backup.full_exclude": ["a\nb"]}, {"backup.retention.daily": -1},
                    {"backup.hosts": {"gpu1": {"sync": "every minute"}}}, {"backup.sync_max_mb": 0}):
            code, e, _ = L.req("/api/config/labxdr", {"settings": bad, "expect": d["version"]}, cookie=sid, csrf=csrf)
            self.assertEqual(code, 400, (bad, e))

    def test_browsing_is_admin_only_proxied_with_the_ops_bearer_and_audited(self):
        L = self.lab
        sid, _ = L.login(token=VIEW)
        self.assertEqual(L.req("/api/backups/repos", cookie=sid)[0], 403, "file names inside backups: admin only")
        sid, _ = L.login()
        code, d, _ = L.req("/api/backups/repos", cookie=sid)
        self.assertEqual((code, d["repos"]), (200, ["gpu1", "shared"]))
        code, d, _ = L.req("/api/backups/snapshots?repo=gpu1", cookie=sid)
        self.assertEqual(d["snapshots"][0]["kind"], "full")
        code, d, _ = L.req("/api/backups/ls?repo=gpu1&snapshot=" + "ab" * 32 + "&path=/home/sam", cookie=sid)
        self.assertEqual((code, d["path"], d["entries"][0]["name"]), (200, "/home/sam", "<img src=x>"), "passed through as data: the page escapes it")
        self.assertIn(("/api/v1/backup/ls?repo=gpu1&snapshot=" + "ab" * 32 + "&path=%2Fhome%2Fsam", "ops"), L.up.lab_requests)
        code, d, _ = L.req("/api/backups/snapshots?repo=gone", cookie=sid)
        self.assertEqual((code, d["available"]), (200, False))
        self.assertIn("no backups in this repository yet", d["error"], "labxdr's reason reaches the page")
        for q in ("repo=../x", "repo=gpu1&snapshot=zz", "repo=gpu1&snapshot=" + "ab" * 4 + "&path=" + "a" * 2000):
            self.assertEqual(L.req("/api/backups/ls?" + q, cookie=sid)[0], 400, q)
        looks = [e for e in L.ctl.store.audit_tail(50) if e.get("action") == "backups.browse"]
        self.assertTrue(any(e.get("path") == "/home/sam" and e.get("repo") == "gpu1" for e in looks), looks)

    def test_viewer_cannot_switch_backups(self):
        L = self.lab
        sid, csrf = L.login(token=VIEW)
        self.assertEqual(L.req("/api/backups", cookie=sid)[0], 200)
        code, _, _ = L.req("/api/config/labxdr", {"settings": {"backup.hosts": {"gpu1": {"full": True}}}, "expect": ""}, cookie=sid, csrf=csrf)
        self.assertEqual(code, 403)


class Console(Base):
    """The one web UI: a login page (user + password, or a token), the lab's data from the internal dashboard, every
    host's current temperature / usage from Prometheus. Graphs stay in Grafana."""

    def test_page_is_the_console_with_a_login_page(self):
        code, html, _ = self.lab.req("/")
        self.assertEqual(code, 200)
        self.assertIn("<title>lab console</title>", html)
        self.assertIn('id="usr"', html); self.assertIn('id="pwd"', html); self.assertIn('type="password"', html)
        self.assertIsNone(re.search(r"\sstyle=", html), "no inline style attributes: the CSP allows only the nonce'd stylesheet")
        for page in ("overview", "hosts", "actions", "changes", "activity", "security", "backups", "services", "settings", "audit"):
            self.assertIn(f'["{page}",', html, page)

    def test_the_page_has_what_a_keyboard_or_a_screen_reader_needs(self):
        """The cheap part, on every run; tests/browser.mjs checks every page in a real browser."""
        html = self.lab.req("/")[1]
        for need in ('<html lang="en">', '<main id="main"', '<nav id="nav" aria-label=', 'data-act="skip"', 'id="say" class="sr" role="status"', 'id="lerr" role="alert"',
                     ":focus-visible{outline", "prefers-reduced-motion", 'aria-current="page"'):
            self.assertIn(need, html)
        self.assertNotIn('aria-label="your password" ${dis}>\n', html)

    def test_your_own_changes_and_security_fixes_share_one_decide_route(self):
        html = self.lab.req("/")[1]
        self.assertIn("function changesPage(", html)
        self.assertEqual(set(re.findall(r'api\("(/api/xdr/[a-z]*decide[a-z]*)"', html)), {"/api/xdr/decide"}, "two views, one gate")

    def test_lab_data_comes_from_the_internal_dashboard(self):
        L = self.lab
        sid, _ = L.login()
        with mock.patch.dict(os.environ, {"LAB_DASHBOARD_TOKEN": "dash-token-0123456789"}):
            code, d, _ = L.req("/api/lab", cookie=sid)
        self.assertEqual((code, d["headline"]["awaiting_approval"]), (200, 2))
        self.assertEqual(L.up.lab_requests[-1], ("/lab/api/overview", "Bearer dash-token-0123456789"))
        code, d, _ = L.req("/api/activity?host=gpu1&kind=audit&token=x&base=http://evil", cookie=sid)
        self.assertEqual(code, 200); self.assertEqual(d["rows"][0]["host"], "gpu1")
        path = L.up.lab_requests[-1][0]
        self.assertIn("host=gpu1", path); self.assertNotIn("token", path); self.assertNotIn("evil", path)
        L.up.health["lab"] = 503
        code, d, _ = L.req("/api/lab", cookie=sid)
        self.assertEqual((code, d["available"]), (200, False), "the dashboard down degrades, never 500s")

    def test_current_values_per_host(self):
        L = self.lab
        sid, _ = L.login(token=VIEW)
        code, d, _ = L.req("/api/now", cookie=sid)
        self.assertEqual(code, 200)
        n = d["hosts"]["gpu1"]
        self.assertEqual((n["up"], n["cpu"], n["mem"], n["disk"], n["temp"], n["gpu_temp"]), (True, 0.25, 0.75, 0.9, 63.5, 55.0))
        self.assertFalse(d["hosts"]["pve"]["up"]); self.assertIsNone(d["hosts"]["pve"]["cpu"], "NaN is no value")
        self.assertNotIn("", d["hosts"])
        self.assertEqual(L.req("/api/session", cookie=sid)[1]["grafana"], "http://10.0.0.1:3000")


class CveView(Base):
    """The Security page's CVE view reads cve-intel's read API with the token on the server side only: the browser never
    sees it, only whitelisted query parameters go on, only projected fields come back, links are http(s) only."""

    def test_cve_view_reads_cve_intel_with_its_token_server_side(self):
        L = self.lab
        for p in ("/api/cve", "/api/cve/list", "/api/cve/item?id=7"):
            self.assertEqual(L.req(p)[0], 401, "sign in first: " + p)
        sid, _ = L.login(token=VIEW)                                     # read-only users may look at CVEs
        code, d, _ = L.req("/api/cve", cookie=sid)
        self.assertEqual((code, d["available"]), (200, False))
        self.assertIn("CVE_INTEL_TOKEN", d["error"], "without the token: a clear reason, no request")
        self.assertEqual(L.up.cve_requests, [])
        with mock.patch.dict(os.environ, {"CVE_INTEL_TOKEN": L.up.cve_token}):
            code, d, _ = L.req("/api/cve", cookie=sid)
            self.assertEqual((code, d["available"], d["tiers"]["P0"], d["watched_tiers"]["P0"], d["watched_tiers"]["P1"]), (200, True, 1, 1, 0))
            self.assertEqual((d["health"]["misconfigured"], d["sources"][0]["why"]), (1, "cvelist requires GITHUB_TOKEN"))
            self.assertNotIn("cursor", json.dumps(d))
            code, d, _ = L.req("/api/cve/list?search=openssh&tier=P0&watched=true&sort=cvss&desc=0&limit=9999&base=http://evil&token=x&tier=P9", cookie=sid)
            self.assertEqual((code, d["total"], d["items"][0]["cve"], d["limit"]), (200, 1, "CVE-2026-0001", 100))
            self.assertNotIn("secret_field", d["items"][0])
            sent = L.up.cve_requests[-1]
            for want in ("search=openssh", "watched=true", "sort=cvss", "descending=false", "limit=100"):
                self.assertIn(want, sent)
            for bad in ("evil", "token", "P9"):
                self.assertNotIn(bad, sent)
            L.req("/api/cve/list?sort=../../x&tier=P0%26kev%3Dtrue", cookie=sid)
            self.assertIn("sort=priority", L.up.cve_requests[-1]); self.assertNotIn("kev", L.up.cve_requests[-1])
            code, d, _ = L.req("/api/cve/item?id=7", cookie=sid)
            self.assertEqual((code, d["available"], d["fixed"], d["affected"][0]["version_end_excluding"]), (200, True, ["9.9p1"], "9.9p1"))
            self.assertEqual([s["url"] for s in d["sources"]], ["https://nvd.nist.gov/vuln/detail/CVE-2026-0001", None], "javascript: links dropped")
            self.assertIsNone(d["exploits"][0]["url"], "data: links dropped")
            self.assertEqual(L.req("/api/cve/item?cve=CVE-2026-0001", cookie=sid)[1]["id"], 7, "found by its CVE id")
            self.assertTrue(L.req("/api/cve/item?cve=CVE-2026-9999", cookie=sid)[1]["missing"])
            self.assertFalse(L.req("/api/cve/item?cve=../../etc", cookie=sid)[1]["available"])
            self.assertFalse(L.req("/api/cve/item?id=../7", cookie=sid)[1]["available"])
            self.assertTrue(all("/vulnerabilities/../" not in r for r in L.up.cve_requests))
            self.assertNotIn(L.up.cve_token, L.req("/", cookie=sid)[1], "the token never reaches the browser")
            self.assertNotIn(L.up.cve_token, json.dumps(L.req("/api/session", cookie=sid)[1]))
        self.assertEqual([c for c in L.up.docker.calls if c[0] == "POST"], [], "reads only")


class Decisions(unittest.TestCase):
    """The console is where fixes are decided: review in full, then approve / reject / roll back after the admin
    password again (a session alone is not enough). labxdr still refuses unless its own config allows it."""
    PW = "correct horse battery 42"

    def setUp(self):
        self.env = mock.patch.dict(os.environ, {"LAB_ADMIN_PASSWORD_HASH": auth.hash_password(self.PW, 1000)})
        self.env.start()
        self.lab = Lab()
        os.environ["LABXDR_READ_TOKEN"] = self.lab.up.read_token
        self.addCleanup(self.lab.close); self.addCleanup(self.env.stop)

    def test_review_then_decide_with_the_password_again(self):
        L = self.lab
        sid, csrf = L.login()                                  # signed in with the token: still needs the password
        code, d, _ = L.req("/api/xdr/review", cookie=sid)
        self.assertEqual((code, d["actions"][0]["finding"]), (200, "shadow readable"))
        self.assertEqual(L.req("/api/xdr/findings?host=gpu1", cookie=sid)[1]["gpu1"][0]["fix"], "chmod 640")
        self.assertIn("host=gpu1", L.up.lab_requests[-1][0])
        L.req("/api/xdr/findings?host=../x", cookie=sid)
        self.assertNotIn("..", L.up.lab_requests[-1][0], "a bad host name is not passed on")
        code, d, _ = L.req("/api/xdr/resources", cookie=sid)              # the Resources page: labxdr's view, read token
        self.assertEqual((code, d["hosts"][0]["recommendations"][0]["how"]), (200, "pip cache purge"))
        self.assertEqual(L.up.lab_requests[-1], ("/api/v1/resources", "read"))
        code, d, _ = L.req("/api/xdr/attack", cookie=sid)                 # the ATT&CK page: labxdr's technique table, read token
        self.assertEqual((code, d["techniques"][0]["technique"], d["techniques"][0]["sources"]), (200, "T1110", ["wazuh", "xdr"]))
        self.assertEqual(L.up.lab_requests[-1], ("/api/v1/attack", "read"))
        page = L.req("/", cookie=sid)[1]
        self.assertIn('["resources","Resources","db"]', page); self.assertIn("function resourcesPage(", page)
        self.assertIn('["attack","ATT&CK","security"]', page); self.assertIn("function attackPage(", page)
        body = {"id": "a" * 12, "decision": "approve"}
        self.assertEqual(L.req("/api/xdr/decide", dict(body, password=self.PW), cookie=sid)[0], 403, "no CSRF token: refused")
        code, d, _ = L.req("/api/xdr/decide", dict(body, password="wrong"), cookie=sid, csrf=csrf)
        self.assertEqual((code, d["error"]), (403, "wrong password"))
        self.assertEqual(L.up.ops, [], "nothing reached labxdr")
        code, d, _ = L.req("/api/xdr/decide", dict(body, password=self.PW), cookie=sid, csrf=csrf)
        self.assertEqual((code, d["ok"]), (200, True), d)
        self.assertEqual(L.up.ops[-1]["op"], "approve"); self.assertEqual(L.up.ops[-1]["id"], "a" * 12); self.assertNotIn("password", L.up.ops[-1])
        self.assertIs(L.up.ops[-1]["stepped_up"], True, "labxdr is told the password was checked")
        self.assertEqual(L.req("/api/xdr/decide", {"id": "x", "decision": "approve", "password": self.PW}, cookie=sid, csrf=csrf)[0], 400)
        self.assertEqual(L.req("/api/xdr/decide", {"id": "a" * 12, "decision": "execute", "password": self.PW}, cookie=sid, csrf=csrf)[0], 400)
        L.up.console_decisions = False
        code, d, _ = L.req("/api/xdr/decide", dict(body, password=self.PW), cookie=sid, csrf=csrf)
        self.assertEqual(code, 403, "labxdr's own config still decides whether the console may")
        acts = [e for e in L.ctl.store.audit_tail(30) if e.get("action") == "xdr.approve"]
        self.assertEqual([e["ok"] for e in reversed(acts)], [False, True, False], "every attempt is in the audit log")
        vsid, vcsrf = L.login(token=VIEW)
        self.assertEqual(L.req("/api/xdr/decide", dict(body, password=self.PW), cookie=vsid, csrf=vcsrf)[0], 403, "the viewer cannot decide")

    def test_add_client_needs_the_password_and_never_logs_the_line(self):
        L = self.lab
        sid, csrf = L.login()
        self.assertEqual(L.req("/api/xdr/clients")[0], 401)
        self.assertEqual(L.req("/api/xdr/clients", cookie=sid)[1]["hosts"][0]["state"], "current")
        ask = lambda body, **kw: L.req("/api/xdr/enroll", body, **dict({"cookie": sid, "csrf": csrf}, **kw))
        self.assertEqual(ask({"host": "lap", "password": self.PW}, csrf=None)[0], 403)
        self.assertEqual(ask({"host": "lap"})[0], 403, "a session alone is not enough")
        self.assertEqual(ask({"host": "lap", "password": "wrong"})[0], 403)
        self.assertEqual(ask({"host": "../x", "password": self.PW})[0], 400)
        vsid, vcsrf = L.login(token=VIEW)
        self.assertEqual(ask({"host": "lap", "password": self.PW}, cookie=vsid, csrf=vcsrf)[0], 403)
        self.assertEqual(L.up.ops, [], "nothing reached labxdr")
        code, d, _ = ask({"host": " Lap ", "password": self.PW})
        self.assertEqual((code, d["host"]), (200, "lap")); self.assertIn("--token", d["command"]); self.assertIn("-Token", d["windows_command"])
        self.assertEqual((L.up.ops[-1]["op"], L.up.ops[-1]["stepped_up"]), ("enroll_token", True)); self.assertNotIn("password", L.up.ops[-1])
        log = L.ctl.store.audit_tail(30)
        self.assertEqual([e["ok"] for e in reversed(log) if e.get("action") == "xdr.enroll"], [False, False, True])
        self.assertNotIn("SECRET-TOKEN", json.dumps(log)); self.assertNotIn(self.PW, json.dumps(log))
        page = L.req("/", cookie=sid)[1]
        self.assertIn('["addclient","Add client","plus"]', page); self.assertIn("function addClientPage(", page)

    def test_password_guesses_on_decisions_lock_out(self):
        L = self.lab
        sid, csrf = L.login()
        for _ in range(6):
            L.req("/api/xdr/decide", {"id": "a" * 12, "decision": "approve", "password": "guess"}, cookie=sid, csrf=csrf)
        self.assertEqual(L.req("/api/xdr/decide", {"id": "a" * 12, "decision": "approve", "password": self.PW}, cookie=sid, csrf=csrf)[0], 429)

    def test_password_only_where_labxdr_asks_for_it_and_one_click_reverse(self):
        L = self.lab
        sid, csrf = L.login()
        L.up.password_from_tier, L.up.tiers = 2, {"1" * 12: 1, "2" * 12: 2}
        code, d, _ = L.req("/api/xdr/decide", {"id": "1" * 12, "decision": "approve"}, cookie=sid, csrf=csrf)
        self.assertEqual((code, d["ok"], L.up.ops[-1]["stepped_up"]), (200, True, False), "tier 1 below the bar: no password")
        code, d, _ = L.req("/api/xdr/decide", {"id": "2" * 12, "decision": "approve"}, cookie=sid, csrf=csrf)
        self.assertEqual((code, d.get("password")), (403, True), "tier 2: labxdr refuses without the password")
        code, d, _ = L.req("/api/xdr/decide", {"id": "2" * 12, "decision": "reverse", "password": self.PW}, cookie=sid, csrf=csrf)
        self.assertEqual((code, d["ok"], d["rollback_id"]), (200, True, "b" * 12), d)
        self.assertEqual([(o["op"], o["id"], o["stepped_up"]) for o in L.up.ops[-2:]], [("rollback", "2" * 12, True), ("approve", "b" * 12, True)],
                         "reverse = request the roll-back and approve it, one decision")
        self.assertIn("reverse approved", d["detail"])
        L.up.password_from_tier = 0
        self.assertEqual(L.req("/api/xdr/decide", {"id": "1" * 12, "decision": "reject"}, cookie=sid, csrf=csrf)[0], 403, "labxdr's default: always")

    def test_the_coding_page_shows_t3_code_and_trusts_none_of_its_answer(self):
        L = self.lab
        sid, _ = L.login()
        L.cfg["t3code"] = {"base": "http://127.0.0.1:9"}
        code, d, _ = L.req("/api/t3code", cookie=sid)
        self.assertEqual((code, d["available"]), (200, False), "off: the page says so")
        L.cfg["t3code"] = {"base": L.up.url + "/t3"}
        L.cfg["links"]["T3 Code"] = "http://10.0.0.1:8097"
        L.cfg["links"]["Forgejo"] = "http://10.0.0.1:3001"
        L.cfg["links"]["Hermes (T3)"] = "javascript:alert(1)"
        code, d, _ = L.req("/api/t3code", cookie=sid)
        self.assertEqual(code, 200)
        blob = json.dumps(d)
        for bad in ("sk-leak", "evil", "environment", "ANTHROPIC_AUTH_TOKEN"):
            self.assertNotIn(bad, blob, bad)
        self.assertEqual(d["link"], "http://10.0.0.1:8097", "the console's own link, never one from the answer")
        self.assertEqual(d["pair"], "docker compose exec t3code lab-t3code pair", "a fixed command, never one from the answer")
        self.assertIs(d["sandbox"], False, "only a real true")
        self.assertEqual(len(d["instances"]), 2, "a row that is not an object is dropped")
        self.assertEqual(len(d["instances"][0]["message"]), 160)
        cx = d["instances"][1]
        self.assertEqual((cx["lab"], cx["models"], cx["more_models"]), (False, [], 0), "wrong types become harmless values")
        self.assertEqual(L.up.t3_calls[-1], None, "no console secret is sent to T3 Code")
        self.assertEqual([h["agent"] for h in d["hermes"]], ["code", "omni"], "only the known Hermes agents")
        self.assertEqual(d["hermes"][0]["profiles"][:2], ["default", "research"])
        self.assertEqual(len(d["hermes"][0]["profiles"][-1]), 64, "long names are cut")
        self.assertNotIn(7, d["hermes"][0]["profiles"])
        self.assertEqual((d["hermes"][1]["reachable"], d["hermes"][1]["profiles"]), (False, []), "wrong types become harmless")
        self.assertEqual(d["forgejo"], {"state": "signed in", "link": "http://10.0.0.1:3001"}, "the console's own Forgejo link")
        self.assertEqual(d["hermes_link"], "", "a link that is not http(s) is dropped")
        vsid, _ = L.login(token=VIEW)
        self.assertEqual(L.req("/api/t3code", cookie=vsid)[0], 200, "read-only: the viewer sees it too")
        self.assertEqual(L.req("/api/t3code")[0], 401, "but not without a login")
        page = L.req("/", cookie=sid)[1]
        self.assertIn('["coding","Coding (T3)","code"]', page); self.assertIn("function codingPage(", page)
        self.assertIn("function hermesCard(", page); self.assertIn("function forgejoCard(", page)

    def test_the_privileged_sandbox_is_never_controlled_from_the_panel(self):
        self.assertNotIn("t3-sandbox", config.DEFAULTS["controls"]["start"])
        self.assertIn("t3code", config.DEFAULTS["controls"]["start"])
        t = tempfile.mkdtemp()
        p = os.path.join(t, "c.json")
        with open(p, "w") as fh:
            json.dump({"controls": {"start": ["t3code", "t3-sandbox"], "restart": ["t3-sandbox"], "stop": []}}, fh)
        c = config.load(p)
        self.assertEqual(c["controls"]["start"], ["t3code"])
        self.assertEqual(c["controls"]["restart"], [])

    def test_the_ai_fixer_page_reads_and_never_decides(self):
        L = self.lab
        sid, csrf = L.login()
        code, d, _ = L.req("/api/cardinal/tasks", cookie=sid)
        self.assertEqual((code, d["available"]), (200, False), "not configured: the page says so")
        L.cfg["cardinal"] = {"base": L.up.url + "/card", "read_token_env": "CARDINAL_READ_TOKEN", "ops_token_env": "CARDINAL_OPS_TOKEN"}
        with mock.patch.dict(os.environ, {"CARDINAL_READ_TOKEN": L.up.card_read, "CARDINAL_OPS_TOKEN": L.up.card_ops}):
            code, d, _ = L.req("/api/cardinal/tasks", cookie=sid)
            self.assertEqual((code, d["tasks"][0]["state"]), (200, "waiting"))
            self.assertNotIn(L.up.card_read, L.req("/", cookie=sid)[1])
            code, d, _ = L.req("/api/cardinal/task", {"id": "c" * 12, "op": "dismiss"}, cookie=sid, csrf=csrf)
            self.assertEqual((code, L.up.card_calls[-1][0]), (200, "/card/api/v1/tasks/" + "c" * 12 + "/dismiss"))
            for bad in ({"id": "c" * 12, "op": "approve"}, {"id": "../x", "op": "dismiss"}):
                self.assertEqual(L.req("/api/cardinal/task", bad, cookie=sid, csrf=csrf)[0], 400)
            self.assertEqual(L.req("/api/cardinal/pass", {}, cookie=sid, csrf=csrf)[0], 202)
            vsid, vcsrf = L.login(token=VIEW)
            self.assertEqual(L.req("/api/cardinal/task", {"id": "c" * 12, "op": "dismiss"}, cookie=vsid, csrf=vcsrf)[0], 403, "the viewer cannot act")
        self.assertTrue(any(e.get("action") == "cardinal.dismiss" for e in L.ctl.store.audit_tail(20)))
        page = L.req("/", cookie=sid)[1]
        self.assertIn('["fixes","Fixes (AI)","fix"]', page); self.assertIn("function fixesPage(", page)

    def test_no_password_set_means_no_decisions(self):
        with mock.patch.dict(os.environ, {"LAB_ADMIN_PASSWORD_HASH": ""}):
            L = Lab()
            try:
                sid, csrf = L.login()
                code, d, _ = L.req("/api/xdr/decide", {"id": "a" * 12, "decision": "approve", "password": ""}, cookie=sid, csrf=csrf)
                self.assertEqual(code, 403); self.assertIn("set a console password", d["error"])
            finally:
                L.close()


class PasswordLogin(unittest.TestCase):
    PW, VPW = "correct horse battery 42", "viewer staple 77 battery"

    def setUp(self):
        self.env = mock.patch.dict(os.environ, {"LAB_ADMIN_PASSWORD_HASH": auth.hash_password(self.PW, 1000),
                                                "LAB_VIEW_PASSWORD_HASH": auth.hash_password(self.VPW, 1000)})
        self.env.start()
        self.lab = Lab()
        self.addCleanup(self.lab.close); self.addCleanup(self.env.stop)

    def test_users_passwords_roles_and_lockout(self):
        L = self.lab
        code, d, h = L.req("/api/login", {"username": "admin", "password": self.PW})
        self.assertEqual((code, d["role"]), (200, "admin")); self.assertIn("HttpOnly", h["Set-Cookie"])
        self.assertEqual(L.req("/api/login", {"username": "Viewer", "password": self.VPW})[1]["role"], "viewer")
        code, d, _ = L.req("/api/login", {"username": "admin", "password": self.VPW})
        self.assertEqual((code, d["error"]), (401, "wrong username or password"))
        self.assertEqual(L.req("/api/login", {"username": "root", "password": self.PW})[0], 401, "only admin and viewer exist")
        self.assertEqual(L.req("/api/login", {"token": ADMIN})[0], 200, "the token still works")
        for _ in range(6):
            L.req("/api/login", {"username": "admin", "password": "guess"})
        self.assertEqual(L.req("/api/login", {"username": "admin", "password": self.PW})[0], 429, "password guesses lock out like token guesses")
        self.assertTrue(any(e.get("action") == "login.failed" for e in L.ctl.store.audit_tail(50)))

    def test_hashes(self):
        h = auth.hash_password("s3cret-password!", 1000)
        self.assertNotIn("$", h, "compose would expand a $ in .env")
        self.assertTrue(auth.check_password("s3cret-password!", h)); self.assertFalse(auth.check_password("s3cret-password", h))
        self.assertFalse(auth.check_password("", "")); self.assertFalse(auth.check_password("x", "pbkdf2-sha256:1000:zz:yy"))
        with self.assertRaises(ValueError):
            auth.Auth(ADMIN, admin_password_hash="plaintext")
        out = __import__("subprocess").run([sys.executable, "-m", "admin", "hash-password"], input="a-long-enough-pw\n", capture_output=True, text=True,
                                           cwd=os.path.dirname(HERE))
        self.assertTrue(auth.check_password("a-long-enough-pw", out.stdout.strip()), out.stderr)


class StoreUnit(unittest.TestCase):
    def test_concurrent_saves_never_interleave(self):
        t = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, t, True)
        cfg = config.merge(config.DEFAULTS, {"state_dir": os.path.join(t, "s"), "overrides_dir": t})
        st = Store(cfg)
        errs = []

        def worker(i):
            try:
                st.save("labxdr", {"cycle_minutes": 5 + i}, f"w{i}")
            except Exception as e:      # noqa: BLE001
                errs.append(e)
        ts = [threading.Thread(target=worker, args=(i,)) for i in range(20)]
        [x.start() for x in ts]
        [x.join() for x in ts]
        self.assertEqual(errs, [])
        doc = jload((os.path.join(t, "labxdr.json")))
        self.assertIn(doc["cycle_minutes"], range(5, 25))
        h = st.history("labxdr", 100)
        self.assertEqual(len(h), 20)
        self.assertEqual([x["version"] for x in h], sorted((x["version"] for x in h), reverse=True))
        self.assertEqual(h[0]["settings"]["cycle_minutes"], doc["cycle_minutes"], "the newest version is what the file holds")
        self.assertFalse([f for f in os.listdir(t) if f.endswith(".tmp")])

    def test_schema_round_trip(self):
        flat = {"cycle_minutes": 30, "approval.ttl_hours": 12, "chat.discord.channel_id": "123"}
        self.assertEqual(schema.flatten("labxdr", schema.nest(flat)), flat)
        self.assertEqual(schema.validate("labxdr", {"cycle_minutes": 30.0})[0], {"cycle_minutes": 30})


class Links(unittest.TestCase):
    """The browser links: built from each UI's address (LAB_URL_*), which may be a public URL that ends in a slash."""

    def test_public_url_with_or_without_a_trailing_slash(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "c.json")
            with open(p, "w") as fh:
                json.dump({"grafana": "${LAB_URL_GRAFANA}", "links": {"hosts": "${LAB_URL_GRAFANA}/d/lab-hosts", "T3 Code": "${LAB_URL_T3CODE:-http://t3:8097}"}}, fh)
            for url in ("https://grafana-gpu1.home.lan/", "https://grafana-gpu1.home.lan"):
                with mock.patch.dict(os.environ, {"LAB_URL_GRAFANA": url, "LAB_URL_T3CODE": ""}):
                    c = config.load(p)
                self.assertEqual(c["grafana"], "https://grafana-gpu1.home.lan")
                self.assertEqual(c["links"], {"hosts": "https://grafana-gpu1.home.lan/d/lab-hosts", "T3 Code": "http://t3:8097"})


class TrustedProxy(unittest.TestCase):
    """Behind Caddy (profile https) the console sees Caddy's address: it believes X-Forwarded-For only from Caddy."""

    def ip(self, peer, xff=None):
        h = server.Handler.__new__(server.Handler)
        h.client_address = (peer, 50000)
        h.headers = {"X-Forwarded-For": xff} if xff is not None else {}
        return server.Handler._ip(h)

    def setUp(self):
        server._PROXY.update(at=0.0, ips=frozenset())

    def test_forwarded_only_from_the_proxy(self):
        with mock.patch.dict(os.environ, {"LAB_ADMIN_TRUSTED_PROXY": "caddy"}), \
             mock.patch.object(server.socket, "getaddrinfo", return_value=[(2, 1, 6, "", ("172.20.0.9", 0))]):
            self.assertEqual(self.ip("172.20.0.9", "192.168.1.50"), "192.168.1.50")
            self.assertEqual(self.ip("172.20.0.9", "6.6.6.6, 192.168.1.50"), "192.168.1.50")   # Caddy's own entry is last
            self.assertEqual(self.ip("192.168.1.66", "10.0.0.1"), "192.168.1.66")              # anyone else: their address
            self.assertEqual(self.ip("172.20.0.9", "not-an-ip"), "172.20.0.9")
            self.assertEqual(self.ip("172.20.0.9"), "172.20.0.9")

    def test_off_without_the_setting_or_the_proxy(self):
        with mock.patch.dict(os.environ, {"LAB_ADMIN_TRUSTED_PROXY": ""}):
            self.assertEqual(self.ip("172.20.0.9", "192.168.1.50"), "172.20.0.9")
        server._PROXY.update(at=0.0, ips=frozenset())
        with mock.patch.dict(os.environ, {"LAB_ADMIN_TRUSTED_PROXY": "caddy"}), \
             mock.patch.object(server.socket, "getaddrinfo", side_effect=OSError("no such host")):
            self.assertEqual(self.ip("172.20.0.9", "192.168.1.50"), "172.20.0.9")

if __name__ == "__main__":
    unittest.main(verbosity=2)

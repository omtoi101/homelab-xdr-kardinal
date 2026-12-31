"""lab-t3code and t3-sandbox, with fake `t3`, `claude` and `docker` binaries and a mock OmniRoute /v1/models.
Nothing here starts T3 Code, a container or a model."""
import importlib.machinery
import importlib.util
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from unittest import mock
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HERE = Path(__file__).resolve().parent
SVC = HERE.parent
TOOL = SVC / "lab-t3code"
SANDBOX = SVC / "t3-sandbox"
KEY = "sk-omni-T3-SECRET-KEY-0123456789"
SLUG = re.compile(r"^[a-zA-Z][a-zA-Z0-9_-]*$")             # T3's ProviderInstanceId pattern


def load():
    loader = importlib.machinery.SourceFileLoader("lab_t3code", str(TOOL))
    spec = importlib.util.spec_from_loader("lab_t3code", loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


L = load()


class Models:
    """A mock OmniRoute that lists models only for the right key."""
    def __init__(self, ids):
        self.ids, self.seen = ids, []
        o = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                o.seen.append((self.path, self.headers.get("Authorization")))
                ok = self.path == "/v1/models" and self.headers.get("Authorization") == "Bearer " + KEY
                b = json.dumps({"data": [{"id": i} for i in o.ids]} if ok else {"error": "no"}).encode()
                self.send_response(200 if ok else 401)
                self.send_header("Content-Length", str(len(b)))
                self.end_headers()
                self.wfile.write(b)

            def do_POST(self):                              # a model call: must never happen
                o.seen.append(("POST " + self.path, None))
                self.send_response(500)
                self.end_headers()

        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=self.srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.srv.server_address[1]}"


def cfg(**kw):
    c = {"base": "http://omniroute:20128", "key": KEY, "tiers": [], "sandbox": False,
         "sandbox_base": "http://192.168.1.20:20128", "sandbox_image": "lab-t3-sandbox:local", "agents": []}
    c.update(kw)
    return c


def env_of(inst):
    return {e["name"]: e for e in inst["environment"]}


class Instances(unittest.TestCase):
    MODELS = ["t0-fast", "t1-long", "t2-brain", "t3-haiku", "t3-sonnet", "coding-heavy", "agent-brain", "brain/brain-model"]

    def test_one_instance_per_tier_plus_every_model(self):
        inst = L.build_instances(cfg(), self.MODELS)
        self.assertEqual(sorted(inst), ["omni-all", "omni-t0-fast", "omni-t1-long", "omni-t2-brain", "omni-t3-haiku", "omni-t3-sonnet"])
        for iid, v in inst.items():
            self.assertTrue(SLUG.match(iid), iid)
            self.assertEqual(v["driver"], "claudeAgent")
            e = env_of(v)
            self.assertEqual(e["ANTHROPIC_BASE_URL"]["value"], "http://omniroute:20128")
            self.assertEqual(e["ANTHROPIC_AUTH_TOKEN"], {"name": "ANTHROPIC_AUTH_TOKEN", "value": KEY, "sensitive": True})
            self.assertEqual(e["ANTHROPIC_API_KEY"]["value"], "", "never a direct Anthropic key")
            self.assertEqual(v["config"]["homePath"], "/var/lib/t3code/claude/omni", "one config dir: a thread can switch tiers")
            self.assertNotIn("binaryPath", v["config"])
            self.assertEqual(e["API_FORCE_IDLE_TIMEOUT"]["value"], "0")
            for n in ("API_TIMEOUT_MS", "CLAUDE_STREAM_FIRST_BYTE_TIMEOUT_MS", "CLAUDE_STREAM_IDLE_TIMEOUT_MS"):
                self.assertGreater(int(e[n]["value"]), 900000, n + ": longer than OmniRoute's own limit (OMNIROUTE_REQUEST_MS)")
        brain = env_of(inst["omni-t2-brain"])
        for slot in ("ANTHROPIC_MODEL", "ANTHROPIC_DEFAULT_OPUS_MODEL", "ANTHROPIC_DEFAULT_SONNET_MODEL", "ANTHROPIC_DEFAULT_HAIKU_MODEL", "ANTHROPIC_SMALL_FAST_MODEL"):
            self.assertEqual(brain[slot]["value"], "t2-brain", slot)
        self.assertEqual(brain["CLAUDE_CODE_MAX_CONTEXT_TOKENS"]["value"], "60000")
        self.assertEqual(env_of(inst["omni-t0-fast"])["CLAUDE_CODE_MAX_CONTEXT_TOKENS"]["value"], "14000")
        allm = [m["slug"] for m in inst["omni-all"]["config"]["customModels"]]
        self.assertEqual(allm, ["t0-fast", "t1-long", "t2-brain", "t3-haiku", "t3-sonnet", "coding-heavy", "agent-brain"],
                         "combos and tiers, not raw provider/model ids")
        self.assertNotIn("ANTHROPIC_MODEL", env_of(inst["omni-all"]), "the picker chooses")

    def test_a_tier_the_key_may_not_use_gets_no_instance(self):
        inst = L.build_instances(cfg(), ["t0-fast", "t2-brain"])
        self.assertEqual(sorted(inst), ["omni-all", "omni-t0-fast", "omni-t2-brain"])

    def test_no_listing_means_every_tier(self):
        inst = L.build_instances(cfg(), [])
        self.assertEqual(len([i for i in inst if i != "omni-all"]), 5)
        self.assertEqual(len(inst["omni-all"]["config"]["customModels"]), 5)

    def test_tiers_setting_limits_them(self):
        inst = L.build_instances(cfg(tiers=["t3-haiku", "t2-brain"]), self.MODELS)
        self.assertEqual(sorted(inst), ["omni-all", "omni-t2-brain", "omni-t3-haiku"])

    def test_sandbox_twins_use_the_wrapper_and_the_published_gateway(self):
        inst = L.build_instances(cfg(sandbox=True), self.MODELS)
        sbx = {k: v for k, v in inst.items() if k.startswith("sbx-")}
        self.assertEqual(len(sbx), 6)
        for v in sbx.values():
            self.assertEqual(v["config"]["binaryPath"], "/usr/local/bin/t3-sandbox")
            self.assertEqual(v["config"]["homePath"], "/var/lib/t3code/claude/sandbox")
            self.assertEqual(env_of(v)["ANTHROPIC_BASE_URL"]["value"], "http://192.168.1.20:20128")
            self.assertTrue(v["displayName"].endswith("sandboxed"))
        self.assertEqual(env_of(inst["omni-t0-fast"])["ANTHROPIC_BASE_URL"]["value"], "http://omniroute:20128")


class Settings(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.mkdtemp()
        L.SETTINGS = os.path.join(self.t, "userdata", "settings.json")

    def test_merge_keeps_yours_and_replaces_the_labs(self):
        mine = {"driver": "claudeAgent", "displayName": "My Claude"}
        s = {"theme": "dark", "providerInstances": {"claude-personal": mine, "omni-t9-gone": {"driver": "claudeAgent"},
                                                     "sbx-old": {"driver": "claudeAgent"}, "codex": {"driver": "codex"}}}
        out = L.merge(s, {"omni-t0-fast": {"driver": "claudeAgent"}})
        self.assertEqual(sorted(out["providerInstances"]), ["claude-personal", "claudeAgent", "codex", "omni-t0-fast"])
        self.assertEqual(out["providerInstances"]["codex"], {"driver": "codex"}, "yours, untouched")
        self.assertIs(out["providerInstances"]["claude-personal"], mine)
        self.assertEqual(out["theme"], "dark")
        self.assertEqual(L.merge({"providerInstances": "junk"}, {})["providerInstances"], {})

    def test_written_private_and_atomic(self):
        L.write_settings({"providerInstances": {}})
        self.assertEqual(stat.S_IMODE(os.stat(L.SETTINGS).st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(os.stat(os.path.dirname(L.SETTINGS)).st_mode), 0o700)
        self.assertEqual(L.read_settings(), {"providerInstances": {}})
        self.assertFalse(os.path.exists(L.SETTINGS + ".lab-tmp"))

    def test_broken_settings_are_left_alone(self):
        os.makedirs(os.path.dirname(L.SETTINGS))
        Path(L.SETTINGS).write_text("{not json")
        with self.assertRaises(SystemExit):
            L.read_settings()
        self.assertEqual(Path(L.SETTINGS).read_text(), "{not json")


class Preferences(unittest.TestCase):
    def setUp(self):
        self.inst = L.build_instances(cfg(), ["t0-fast", "t2-brain", "coding-heavy"])

    def test_builtins_hidden_tier_first_default_brain(self):
        s = L.preferences({}, self.inst, ["claude-opus-5-5", "claude-haiku-5-5"])
        p = s["providerModelPreferences"]["omni-t2-brain"]
        self.assertEqual(p, {"hiddenModels": ["claude-opus-5-5", "claude-haiku-5-5"], "modelOrder": ["t2-brain"]})
        self.assertEqual(s["providerModelPreferences"]["omni-all"]["modelOrder"], ["t0-fast", "t2-brain", "coding-heavy"])
        self.assertEqual(s["defaultModelSelection"], {"instanceId": "omni-t2-brain", "model": "t2-brain"})

    def test_your_default_and_preferences_are_kept(self):
        mine = {"instanceId": "claude-personal", "model": "claude-sonnet-5-5"}
        s = L.preferences({"defaultModelSelection": mine, "providerModelPreferences": {"claude-personal": {"hiddenModels": ["x"]},
                                                                                         "omni-gone": {}}}, self.inst, [])
        self.assertIs(s["defaultModelSelection"], mine)
        self.assertIn("claude-personal", s["providerModelPreferences"])
        self.assertNotIn("omni-gone", s["providerModelPreferences"])

    def test_a_default_on_a_vanished_lab_instance_is_replaced(self):
        s = L.preferences({"defaultModelSelection": {"instanceId": "omni-t1-long", "model": "t1-long"}}, self.inst, [])
        self.assertEqual(s["defaultModelSelection"]["instanceId"], "omni-t2-brain")
        s = L.preferences({"defaultModelSelection": {"instanceId": "omni-t0-fast", "model": "t0-fast"}}, self.inst, [])
        self.assertEqual(s["defaultModelSelection"]["instanceId"], "omni-t0-fast", "a lab default that still exists stays")

    def test_builtins_come_from_the_probe_caches(self):
        t = tempfile.mkdtemp()
        old = L.HOME
        try:
            L.HOME = t
            os.makedirs(os.path.join(t, "caches"))
            Path(t, "caches", "omni-t0-fast.json").write_text(json.dumps({"models": [{"slug": "claude-opus-9", "isCustom": False},
                                                                                     {"slug": "t0-fast", "isCustom": True}]}))
            Path(t, "caches", "broken.json").write_text("{")
            Path(t, "caches", "omni-codex.json").write_text(json.dumps({"driver": "codex", "models": [{"slug": "gpt-6-sol"},
                                                                                                     {"slug": "t2-brain", "isCustom": True}]}))
            b = L.builtin_models()
            self.assertIn("claude-opus-9", b["claudeAgent"])
            self.assertIn("claude-opus-5-5", b["claudeAgent"])
            self.assertNotIn("t0-fast", b["claudeAgent"])
            self.assertEqual(b["codex"], ["gpt-6-sol"], "each agent's own catalog, by driver")
        finally:
            L.HOME = old


class Agents(unittest.TestCase):
    MODELS = ["t0-fast", "t2-brain", "t3-haiku", "coding-heavy", "brain/brain-model"]

    def test_codex_and_opencode_on_omniroute(self):
        inst = L.build_instances(cfg(agents=["codex", "opencode"]), self.MODELS)
        cx, oc = inst["omni-codex"], inst["omni-opencode"]
        self.assertEqual((cx["driver"], oc["driver"]), ("codex", "opencode"))
        for v in (cx, oc):
            self.assertTrue(SLUG.match([k for k, x in inst.items() if x is v][0]))
            self.assertEqual(env_of(v)["OMNIROUTE_API_KEY"], {"name": "OMNIROUTE_API_KEY", "value": KEY, "sensitive": True})
        self.assertEqual(cx["config"]["homePath"], "/var/lib/t3code/codex/omni")
        self.assertEqual(env_of(cx)["CODEX_HOME"]["value"], "/var/lib/t3code/codex/omni")
        self.assertEqual([m["slug"] for m in cx["config"]["customModels"]], ["t2-brain", "t0-fast", "t3-haiku", "coding-heavy"],
                         "tiers first (brain the default), then combos; never a raw provider id")
        conf = json.loads(env_of(oc)["OPENCODE_CONFIG_CONTENT"]["value"])
        self.assertFalse(env_of(oc)["OPENCODE_CONFIG_CONTENT"]["sensitive"])
        self.assertNotIn(KEY, env_of(oc)["OPENCODE_CONFIG_CONTENT"]["value"], "the key by name only")
        self.assertEqual(conf["enabled_providers"], ["omniroute"], "OpenCode's own free models would go around the fence")
        self.assertEqual(conf["provider"]["omniroute"]["options"], {"baseURL": "http://omniroute:20128/v1", "apiKey": "{env:OMNIROUTE_API_KEY}"})
        self.assertEqual(conf["model"], "omniroute/t2-brain")
        self.assertEqual((conf["autoupdate"], conf["share"]), (False, "disabled"))
        self.assertEqual(oc["config"]["customModels"][0]["slug"], "omniroute/t2-brain")

    def test_agents_setting(self):
        self.assertNotIn("omni-codex", L.build_instances(cfg(agents=["opencode"]), self.MODELS))
        self.assertFalse([i for i in L.build_instances(cfg(agents=[]), self.MODELS) if i in ("omni-codex", "omni-opencode")])

    def test_codex_config_names_omniroute_only(self):
        text = L.codex_config("http://omniroute:20128", "t2-brain")
        try:
            import tomllib
        except ImportError:                                   # Python < 3.11: check the lines
            tomllib = None
        if tomllib:
            c = tomllib.loads(text)
            self.assertEqual(c["model"], "t2-brain")
            self.assertEqual(c["model_provider"], "omniroute")
            self.assertEqual(c["web_search"], "disabled")
            self.assertEqual(c["model_providers"]["omniroute"], {"name": "OmniRoute", "base_url": "http://omniroute:20128/v1",
                             "env_key": "OMNIROUTE_API_KEY", "wire_api": "responses", "requires_openai_auth": False})
            self.assertFalse(c["analytics"]["enabled"])
        for line in ('model_provider = "omniroute"', 'web_search = "disabled"', 'wire_api = "responses"', 'env_key = "OMNIROUTE_API_KEY"'):
            self.assertIn(line, text)

    def test_subscription_builtins_off_once_yours_kept(self):
        out = L.merge({}, {"omni-t0-fast": {"driver": "claudeAgent"}})
        self.assertEqual(out["providerInstances"]["claudeAgent"], {"driver": "claudeAgent", "enabled": False})
        self.assertEqual(out["providerInstances"]["codex"], {"driver": "codex", "enabled": False})
        mine = {"driver": "claudeAgent", "enabled": True, "displayName": "turned back on"}
        out = L.merge({"providerInstances": {"claudeAgent": mine}}, {"omni-t0-fast": {"driver": "claudeAgent"}})
        self.assertIs(out["providerInstances"]["claudeAgent"], mine, "your later choice stays")
        self.assertEqual(L.merge({}, {})["providerInstances"], {}, "no lab agents (no key): T3's own are left alone")

    def test_each_agent_hides_its_own_catalog(self):
        inst = L.build_instances(cfg(agents=["codex"]), self.MODELS)
        s = L.preferences({}, inst, {"claudeAgent": ["claude-opus-5-5"], "codex": ["gpt-6-sol", "t2-brain"]})
        p = s["providerModelPreferences"]
        self.assertEqual(p["omni-codex"]["hiddenModels"], ["gpt-6-sol"], "a model it was given is never hidden")
        self.assertEqual(p["omni-t0-fast"]["hiddenModels"], ["claude-opus-5-5"])


class Appearance(unittest.TestCase):
    def test_dark_by_default_yours_kept(self):
        s = L.appearance({})
        self.assertEqual(s["defaultAppearance"], "dark")
        self.assertTrue(s["defaultAppearanceSetAt"])
        mine = {"defaultAppearance": "light", "defaultAppearanceSetAt": "2026-01-01T00:00:00.000Z"}
        self.assertEqual(L.appearance(dict(mine)), mine, "a later choice in T3 stays")


class RehideAndRuntime(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.mkdtemp()
        self.old = (L.HOME, L.SETTINGS)
        L.HOME, L.SETTINGS = self.t, os.path.join(self.t, "userdata", "settings.json")
        os.makedirs(os.path.join(self.t, "caches"))

    def tearDown(self):
        L.HOME, L.SETTINGS = self.old

    def test_codex_catalog_hidden_after_t3s_first_check(self):
        inst = L.build_instances(cfg(agents=["codex"]), ["t0-fast", "t2-brain"])
        before = L.builtin_models()
        L.write_settings(L.preferences(L.merge({"theme": "dark"}, inst), inst, before))
        L.STATE["started"] = "2026-01-01T00:00:00Z"
        for i in inst:
            models = [{"slug": "gpt-6-sol"}] if i == "omni-codex" else []
            Path(self.t, "caches", i + ".json").write_text(json.dumps({"driver": inst[i]["driver"], "models": models,
                                                                        "checkedAt": "2026-01-01T00:00:05Z"}))
        self.assertTrue(L.rehide_after_probe(inst, before, wait=5, step=0.05))
        s = json.loads(Path(L.SETTINGS).read_text())
        self.assertEqual(s["providerModelPreferences"]["omni-codex"]["hiddenModels"], ["gpt-6-sol"])
        self.assertEqual(s["theme"], "dark", "the rest of the file as it was")
        self.assertFalse(L.rehide_after_probe(inst, L.builtin_models(), wait=5, step=0.05), "nothing new: no write")

    def test_runtime_links_to_the_image_copy(self):
        rt = os.path.join(self.t, "opt-runtime")
        os.makedirs(rt)
        Path(rt, "t3").write_text("bin")
        dl = os.path.join(self.t, "runtime", "versions", "0.1.17")
        os.makedirs(dl)
        Path(dl, "t3").write_text("downloaded")
        with mock.patch.dict(os.environ, {"T3_RUNTIME": rt, "T3_VERSION": "0.1.17"}):
            L.link_runtime()
            self.assertEqual(os.readlink(dl), rt, "a runtime the launcher downloaded is replaced by the pinned one")
            L.link_runtime()
            self.assertEqual(os.readlink(dl), rt)
        with mock.patch.dict(os.environ, {"T3_RUNTIME": "", "T3_VERSION": "0.1.17"}):
            L.link_runtime()                                  # outside the image: nothing to do
        self.assertEqual(os.readlink(dl), rt)


class Status(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.mkdtemp()
        self.old = (L.HOME, L.SETTINGS)
        L.HOME, L.SETTINGS = self.t, os.path.join(self.t, "userdata", "settings.json")
        os.makedirs(os.path.join(self.t, "caches"))
        inst = L.build_instances(cfg(agents=["codex", "opencode"]), ["t0-fast", "t2-brain"])
        L.write_settings(L.preferences(L.merge({}, inst), inst, L.builtin_models()))
        Path(self.t, "caches", "omni-t0-fast.json").write_text(json.dumps({
            "status": "error", "auth": {"type": "customEndpoint"}, "version": "2.1.353",
            "message": "refused key " + KEY + " at http://x/pair#token=SECRETPAIR and Bearer abcdefgh"}))
        L.STATE.update(started="2026-12-20T00:00:00Z", sandbox=False, offered=2, base="http://omniroute:20128", key=True)

    def tearDown(self):
        L.HOME, L.SETTINGS = self.old

    def test_status_has_no_secret(self):
        with mock.patch.dict(os.environ, {"GH_TOKEN": "github_pat_SECRETGH"}):
            d = L.status()
        blob = json.dumps(d)
        for bad in (KEY, "SECRETPAIR", "abcdefgh", "OMNIROUTE_API_KEY", "ANTHROPIC_AUTH_TOKEN", "environment", "SECRETGH"):
            self.assertNotIn(bad, blob, bad)
        ids = [x["id"] for x in d["instances"]]
        self.assertEqual(ids[:2], ["omni-all", "omni-codex"], "the lab's first")
        self.assertIn("claudeAgent", ids)
        row = next(x for x in d["instances"] if x["id"] == "omni-t0-fast")
        self.assertEqual((row["agent"], row["state"], row["auth"]), ("Claude Code", "error", "customEndpoint"))
        self.assertEqual(d["omniroute"], {"url": "http://omniroute:20128", "key": True, "models_offered": 2})
        self.assertEqual(d["default"], {"instance": "omni-t2-brain", "model": "t2-brain"})
        self.assertFalse(next(x for x in d["instances"] if x["id"] == "claudeAgent")["enabled"])

    def test_status_page_is_read_only(self):
        srv = L.serve_status(0, host="127.0.0.1")
        try:
            url = f"http://127.0.0.1:{srv.server_address[1]}"
            with urllib.request.urlopen(url + "/status", timeout=5) as r:
                self.assertEqual(r.headers["Content-Type"], "application/json")
                self.assertNotIn(KEY, r.read().decode())
            with urllib.request.urlopen(url + "/healthz", timeout=5) as r:
                self.assertEqual(json.loads(r.read()), {"ok": True})
            for method, path, code in (("POST", "/status", 405), ("DELETE", "/status", 405), ("GET", "/../userdata/settings.json", 404),
                                       ("GET", "/settings", 404)):
                with self.assertRaises(urllib.error.HTTPError) as e:
                    urllib.request.urlopen(urllib.request.Request(url + path, method=method, data=b"{}" if method == "POST" else None), timeout=5)
                self.assertEqual(e.exception.code, code, (method, path))
        finally:
            srv.shutdown()


class PairLink(unittest.TestCase):
    def test_links_point_at_the_published_address(self):
        t = ("Pairing with x (http://127.0.0.1:8097).\nPairing URL: http://172.17.0.4:8097/pair#token=ABCDEF\n"
             "App link: t3code://pair?pairingUrl=http%3A%2F%2F172.17.0.4%3A8097%2Fpair%23token%3DABCDEF\n")
        out = L.public_link(t, "http://192.168.1.20:8097/")
        self.assertIn("Pairing URL: http://192.168.1.20:8097/pair#token=ABCDEF", out)
        self.assertIn("pairingUrl=http%3A%2F%2F192.168.1.20%3A8097%2Fpair%23token%3DABCDEF", out)
        self.assertNotIn("172.17.0.4", out)
        self.assertIn("(http://127.0.0.1:8097)", out, "only pairing links change")


class Redaction(unittest.TestCase):
    def pump(self, text):
        r, w = os.pipe()
        os.write(w, text.encode())
        os.close(w)
        out = subprocess.run([sys.executable, "-c", "import sys, importlib.machinery as m, importlib.util as u;"
                              f"l=m.SourceFileLoader('x', {str(TOOL)!r}); s=u.spec_from_loader('x', l); x=u.module_from_spec(s); l.exec_module(x);"
                              "x.pump(sys.stdin.buffer)"], stdin=r, capture_output=True, text=True, timeout=20)
        os.close(r)
        return out.stdout

    def test_pairing_details_never_reach_the_log(self):
        out = self.pump("[09:46:16] INFO Listening on http://0.0.0.0:8097\nT3 Code server is ready.\n"
                        "Connection string: http://0.0.0.0:8097\nToken: DXUCFXHBS6UC\n"
                        "Pairing URL: http://0.0.0.0:8097/pair#token=abcdefabcdefabcdef\n"
                        "App link: t3code://pair?pairingUrl=http%3A%2F%2Fx%2Fpair%23token%3Dabcdef\n"
                        "  █▀▀▀▀▀█ ██ █▄▀\n  ▀▀▀▀▀▀▀\n"
                        "[09:46:17] INFO V2 orchestration recovery completed\n")
        for secret in ("DXUCFXHBS6UC", "abcdefabcdef", "pairingUrl", "█"):
            self.assertNotIn(secret, out, secret)
        self.assertIn("Listening on http://0.0.0.0:8097", out)
        self.assertIn("orchestration recovery completed", out)
        self.assertEqual(out.count("pairing details hidden"), 1)


def fake_bin(d, name, body):
    p = Path(d, name)
    p.write_text("#!/bin/sh\n" + body)
    p.chmod(0o755)


class Serve(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.mkdtemp()
        self.bin = os.path.join(self.t, "bin")
        os.makedirs(self.bin)
        self.home = os.path.join(self.t, "t3home")
        # a fake `t3`: prints what a real one prints at start, its argv and whether the key reached its environment
        fake_bin(self.bin, "t3", 'echo "ARGV $*"; echo "Token: ABCDEF123456"; echo "Pairing URL: http://x/pair#token=zzzzzzzzzzzz";'
                                 'env | grep -q T3CODE_OMNIROUTE_KEY && echo KEY-IN-SERVER-ENV; env | grep -q "' + KEY + '" && echo KEY-VALUE-IN-ENV; exit 0\n')
        self.m = Models(["t0-fast", "t2-brain", "coding-heavy"])

    def tearDown(self):
        self.m.srv.shutdown()

    def run_tool(self, *args, **extra):
        e = {"PATH": self.bin + ":/usr/bin:/bin", "T3CODE_HOME": self.home, "HOME": os.path.join(self.home, "home"),
             "T3CODE_OMNIROUTE_URL": self.m.url, "T3CODE_OMNIROUTE_KEY": KEY, "T3CODE_WORKDIR": os.path.join(self.t, "work"),
             "T3CODE_STATUS_PORT": "0", "T3CODE_SSH_LISTEN": "0", "T3CODE_WORKTREES": os.path.join(self.t, "work", ".t3-worktrees")}
        e.update(extra)
        return subprocess.run([sys.executable, "-I", str(TOOL), *args], capture_output=True, text=True, env=e, timeout=60)

    def test_serve_writes_instances_and_hides_the_pairing_secret(self):
        r = self.run_tool("serve")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        out = r.stdout + r.stderr
        self.assertIn("ARGV serve --host 0.0.0.0 --port 8097 --base-dir " + self.home + " --no-browser --lan", out)
        for bad in ("ABCDEF123456", "zzzzzzzz", "KEY-IN-SERVER-ENV", "KEY-VALUE-IN-ENV", KEY):
            self.assertNotIn(bad, out, bad)
        self.assertIn("sandbox off", out)
        s = json.loads(Path(self.home, "userdata", "settings.json").read_text())
        self.assertEqual(sorted(s["providerInstances"]), ["claudeAgent", "codex", "omni-all", "omni-codex", "omni-opencode",
                                                          "omni-t0-fast", "omni-t2-brain"])
        self.assertEqual(s["providerInstances"]["claudeAgent"], {"driver": "claudeAgent", "enabled": False}, "no subscription sign-in")
        self.assertTrue(Path(self.home, "claude", "omni").is_dir())
        toml = Path(self.home, "codex", "omni", "config.toml").read_text()
        self.assertIn('model = "t2-brain"', toml)
        self.assertNotIn(KEY, toml, "Codex reads the key from its environment by name")
        self.assertEqual(self.m.seen, [("/v1/models", "Bearer " + KEY)], "one listing, never a model call")

    def test_rea_goes_to_the_desktop_tier_only(self):
        read = lambda: json.loads(Path(self.home, "userdata", "settings.json").read_text())["providerInstances"]
        self.assertEqual(self.run_tool("serve").returncode, 0)
        self.assertNotIn("launchArgs", read()["omni-t2-brain"]["config"], "REA not installed: nothing to load")
        reg = Path(self.home, "home", ".claude.json")
        rea = Path(self.home, "rea")
        rea.write_text("")
        reg.write_text(json.dumps({"mcpServers": {"rea": {"command": sys.executable, "args": [str(rea), "mcp"], "env": {"JAVA_HOME": "/j"}}}}))
        self.assertEqual(self.run_tool("serve").returncode, 0)
        inst, mcp = read(), Path(self.home, "claude", "desktop.mcp.json")
        self.assertEqual([i for i, v in inst.items() if "launchArgs" in v.get("config", {})], ["omni-t2-brain"])
        self.assertEqual(inst["omni-t2-brain"]["config"]["launchArgs"], f"--mcp-config {mcp}")
        self.assertEqual(json.loads(mcp.read_text())["mcpServers"]["rea"]["env"],
                         {"JAVA_HOME": "/j", "REA_MCP_TOOL_CATALOG_PROFILE": "hot-cold"}, "the full catalog fits no local model")
        self.assertEqual(json.loads(env_of(inst["omni-opencode"])["OPENCODE_CONFIG_CONTENT"]["value"])["mcp"], {"rea": {"enabled": False}})
        for broken in ('{"mcpServers": []}', "{broken", json.dumps({"mcpServers": {"rea": {"command": "/no/such", "args": []}}})):
            reg.write_text(broken)
            self.assertEqual(self.run_tool("serve").returncode, 0)
            self.assertNotIn("launchArgs", read()["omni-t2-brain"]["config"], broken)

    def test_hexstrike_over_a_key_of_its_own_on_the_desktop_tier(self):
        self.assertEqual(self.run_tool("serve", T3CODE_HEXSTRIKE="192.168.1.50").returncode, 0)
        inst = json.loads(Path(self.home, "userdata", "settings.json").read_text())["providerInstances"]
        self.assertEqual([i for i, v in inst.items() if "launchArgs" in v.get("config", {})], ["omni-t2-brain"])
        servers = json.loads(Path(self.home, "claude", "desktop.mcp.json").read_text())["mcpServers"]
        self.assertEqual(list(servers), ["hexstrike"])
        argv, key = servers["hexstrike"]["args"], Path(self.home, "ssh", "hexstrike_ed25519")
        self.assertEqual((servers["hexstrike"]["command"], argv[-2:]), ("ssh", ["hexstrike@192.168.1.50", "mcp"]))
        for want in ("BatchMode=yes", "StrictHostKeyChecking=accept-new", "IdentitiesOnly=yes", str(key)):
            self.assertIn(want, argv)
        self.assertEqual(stat.S_IMODE(key.stat().st_mode), 0o600)
        first = key.read_text()
        r = self.run_tool("serve", T3CODE_HEXSTRIKE="-oProxyCommand=id")
        self.assertIn("HexStrike is off", r.stdout)
        self.assertNotIn("launchArgs", json.loads(Path(self.home, "userdata", "settings.json").read_text())["providerInstances"]["omni-t2-brain"]["config"])
        self.assertEqual(key.read_text(), first, "the key kali knows is kept")

    def test_hexstrike_paste(self):
        e = {"T3CODE_HEXSTRIKE": "192.168.1.50", "T3CODE_SSH_ADDR": "192.168.1.20"}
        self.assertNotEqual(self.run_tool("hexstrike").returncode, 0, "not set up: says so")
        load_ = "import importlib.machinery as m, sys; t = m.SourceFileLoader('t', sys.argv[1]).load_module(); t.KALI_SETUP = sys.argv[2]; t.main(['x', 'hexstrike'])"
        env_ = dict(os.environ, T3CODE_HOME=self.home, **e)
        r = subprocess.run([sys.executable, "-B", "-W", "ignore", "-c", load_, str(TOOL), str(SVC / "hexstrike" / "kali-setup.sh")],
                           capture_output=True, text=True, env=env_)
        self.assertEqual(r.returncode, 0, r.stderr)
        pub = Path(self.home, "ssh", "hexstrike_ed25519.pub").read_text().strip()
        self.assertTrue(r.stdout.startswith(f"sudo bash -s -- --key '{pub}' --from 192.168.1.20 <<'LAB_HEXSTRIKE'\n#!/usr/bin/env bash\n"))
        self.assertTrue(r.stdout.endswith("\nLAB_HEXSTRIKE\n"))
        self.assertNotIn("PRIVATE KEY", r.stdout)
        # what the shell reads from the paste is the script, byte for byte
        got = subprocess.run(["bash", "-c", r.stdout.replace("sudo bash", "f() { cat; }; f", 1)], capture_output=True, text=True,
                             stdin=subprocess.DEVNULL, timeout=20).stdout
        self.assertEqual(got.rstrip(), (SVC / "hexstrike" / "kali-setup.sh").read_text().rstrip())

    def test_kali_setup_stops_a_hexstrike_open_to_the_lan(self):
        """The real script with every system command faked: only the address `ss` reports differs."""
        script = (SVC / "hexstrike" / "kali-setup.sh").read_text()
        root = os.path.join(self.t, "kali")
        os.makedirs(os.path.join(root, "etc", "systemd", "system"))
        for d in ("/var/lib/hexstrike", "/usr/local/lib/lab-hexstrike", "/etc/systemd/system/lab-hexstrike.service"):
            script = script.replace("=" + d, "=" + root + d)
        for name, body in {"id": "echo 0", "dpkg": "exit 0", "usermod": "exit 0", "sshd": "exit 0", "ssh-keygen": "echo 256 SHA256:x h",
                           "install": 'for a; do :; done; mkdir -p "$a"', "systemctl": f'echo "$*" >> {root}/calls',
                           "curl": """echo '{"tools_status": {"nmap": true, "nikto": false}}'""",
                           "ss": f'case "$1" in -ltnpH) ;; *) echo "LISTEN 0 5 $SS_ADDR:8888 0.0.0.0:*" ;; esac'}.items():
            fake_bin(self.bin, name, body + "\n")
        run = lambda addr: subprocess.run(["bash", "-c", script, "x", "--key", "ssh-ed25519 " + "A" * 68, "--from", "192.168.1.20"],
                                          capture_output=True, text=True, env={"PATH": self.bin + ":/usr/bin:/bin", "SS_ADDR": addr}, timeout=30)
        r = run("127.0.0.1")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("1 of 2 tools installed; add with apt what you want of: nikto", r.stdout)
        keys = Path(root, "var/lib/hexstrike/.ssh/authorized_keys").read_text()
        self.assertTrue(keys.startswith('restrict,from="192.168.1.20",command="'), keys)
        self.assertNotIn("disable", Path(root, "calls").read_text())
        for addr in ("0.0.0.0", "*", "[::]", "192.168.1.50"):
            r = run(addr)
            self.assertNotEqual(r.returncode, 0, addr)
            self.assertIn("beyond loopback", r.stderr)
            self.assertIn("disable --now lab-hexstrike.service", Path(root, "calls").read_text())

    def test_images_are_denied_and_the_users_claude_settings_kept(self):
        omni, sbx = (Path(self.home, "claude", d, "settings.json") for d in ("omni", "sandbox"))
        omni.parent.mkdir(parents=True)
        omni.write_text(json.dumps({"modelSettings": {"lab-local": {"autoCompactWindow": 170000}}, "permissions": {"deny": ["Read(//x)"]}}))
        for _ in range(2):                                # a second start adds nothing
            self.assertEqual(self.run_tool("serve").returncode, 0)
        s = json.loads(omni.read_text())
        self.assertEqual(s["modelSettings"], {"lab-local": {"autoCompactWindow": 170000}})
        self.assertEqual(s["permissions"]["deny"], ["Read(//x)"] + L.IMAGE_DENY)
        self.assertEqual(json.loads(sbx.read_text())["permissions"]["deny"], L.IMAGE_DENY)
        omni.write_text("{broken")
        self.assertIn("left alone", self.run_tool("serve").stdout)
        self.assertEqual(omni.read_text(), "{broken")

    def test_without_a_key_it_still_serves(self):
        r = self.run_tool("serve", T3CODE_OMNIROUTE_KEY="")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("T3CODE_OMNIROUTE_KEY is empty", r.stdout)
        s = json.loads(Path(self.home, "userdata", "settings.json").read_text())
        self.assertEqual(s["providerInstances"], {})
        self.assertEqual(self.m.seen, [])

    def test_gateway_down_still_writes_the_tiers(self):
        r = self.run_tool("serve", T3CODE_OMNIROUTE_URL="http://127.0.0.1:9")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("did not list models", r.stdout)
        s = json.loads(Path(self.home, "userdata", "settings.json").read_text())
        self.assertEqual(len([i for i in s["providerInstances"] if i.startswith("omni-")]), 8, "5 tiers, every model, Codex, OpenCode")

    def test_sandbox_stays_off_without_its_certificate(self):
        r = self.run_tool("serve", DOCKER_HOST="tcp://t3-sandbox:2376", DOCKER_CERT_PATH=os.path.join(self.t, "nocerts"))
        self.assertIn("sandbox off", r.stdout)
        s = json.loads(Path(self.home, "userdata", "settings.json").read_text())
        self.assertFalse([i for i in s["providerInstances"] if i.startswith("sbx-")])

    def test_sandbox_on_when_its_daemon_answers(self):
        certs = os.path.join(self.t, "certs")
        os.makedirs(certs)
        Path(certs, "key.pem").write_text("x")
        fake_bin(self.bin, "docker", 'case "$1" in version) echo 28.0;; *) exit 0;; esac\n')
        fake_bin(self.bin, "claude", 'echo "2.1.353 (Claude Code)"\n')
        sb = os.path.join(self.t, "t3-sandbox")
        Path(sb).write_text(SANDBOX.read_text())
        os.chmod(sb, 0o755)
        src = TOOL.read_text().replace('SANDBOX_BIN = "/usr/local/bin/t3-sandbox"', f'SANDBOX_BIN = {sb!r}')
        tool = Path(self.t, "lab-t3code")
        tool.write_text(src)
        e = {"PATH": self.bin + ":/usr/bin:/bin", "T3CODE_HOME": self.home, "HOME": os.path.join(self.home, "home"),
             "T3CODE_OMNIROUTE_URL": self.m.url, "T3CODE_OMNIROUTE_KEY": KEY, "T3CODE_WORKDIR": os.path.join(self.t, "work"),
             "DOCKER_HOST": "tcp://t3-sandbox:2376", "DOCKER_CERT_PATH": certs}
        r = subprocess.run([sys.executable, "-I", str(tool), "serve"], capture_output=True, text=True, env=e, timeout=60)
        self.assertIn("sandbox on", r.stdout, r.stdout + r.stderr)
        s = json.loads(Path(self.home, "userdata", "settings.json").read_text())
        self.assertEqual(sorted(i for i in s["providerInstances"] if i.startswith("sbx-")), ["sbx-all", "sbx-t0-fast", "sbx-t2-brain"])

    def test_instances_command_masks_the_key(self):
        r = self.run_tool("instances")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertNotIn(KEY, r.stdout)
        self.assertIn("sk-o…(", r.stdout)
        self.assertFalse(Path(self.home, "userdata", "settings.json").exists(), "a dry listing writes nothing")


class Ssh(unittest.TestCase):
    def test_config_is_key_only_and_carries_no_secret(self):
        with mock.patch.dict(os.environ, {"T3CODE_OMNIROUTE_KEY": KEY, "GH_TOKEN": "ghp_x", "GIT_CONFIG_COUNT": "2", "TZ": 'a "b" c'}):
            c = L.sshd_config("22")
        for want in ("AuthenticationMethods publickey", "PasswordAuthentication no", "UsePAM no", "AllowAgentForwarding no", "PermitTunnel no",
                     "PermitOpen 127.0.0.1:* localhost:* [::1]:*", "AuthorizedKeysFile /run/lab-ssh/authorized_keys"):
            self.assertIn(want, c.splitlines())
        self.assertNotIn(KEY, c)
        self.assertNotIn("ghp_x", c)
        self.assertEqual(c.count("SetEnv"), 1, "sshd takes the first SetEnv line only")
        self.assertIn('"GIT_CONFIG_COUNT=2"', c)
        self.assertIn('"TZ=a \\"b\\" c"', c)

    def test_real_sshd_runs_only_while_there_is_a_key(self):
        """The real sshd as this user on a loopback port: off without a key, key only, no way through to other hosts."""
        if not os.path.exists("/usr/sbin/sshd") or os.geteuid() == 0:
            self.skipTest("needs sshd and a non-root user")
        t = tempfile.mkdtemp()
        keys, port = os.path.join(t, "authorized_keys"), "0"
        with ThreadingHTTPServer(("127.0.0.1", 0), BaseHTTPRequestHandler) as s:
            port = str(s.server_address[1])
        Path(keys).write_text("# none yet\n")
        me = L.keygen(os.path.join(t, "me"), "me")
        L.keygen(os.path.join(t, "other"), "other")
        with mock.patch.multiple(L, SSH_DIR=os.path.join(t, "ssh"), SSH_KEYS=keys), mock.patch.dict(os.environ, {"T3CODE_SSH_LISTEN": port, "TZ": "Lab/Test zone"}):
            L.keygen(os.path.join(t, "ssh", "host_ed25519"), "h")
            conf = Path(t, "ssh", "sshd_config")
            conf.write_text(L.sshd_config(port).replace(f"Port {port}", f"Port {port}\nListenAddress 127.0.0.1"))
            procs, real, stop = [], subprocess.Popen, threading.Event()

            def popen(*a, **k):
                procs.append(real(*a, **dict(k, stderr=subprocess.DEVNULL)))
                return procs[-1]

            def sleep(_):
                if stop.wait(0.1):
                    raise SystemExit
            ssh = lambda key, *cmd: subprocess.run(
                ["ssh", "-F", "/dev/null", "-i", os.path.join(t, key), "-p", port, "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes", "-o", "LogLevel=ERROR",
                 "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", *cmd], capture_output=True, text=True, timeout=20, stdin=subprocess.DEVNULL)

            def until(ok):
                for _ in range(100):
                    if ok():
                        return True
                    threading.Event().wait(0.1)
                return False
            with mock.patch.object(L.subprocess, "Popen", popen), mock.patch.object(L, "time", mock.Mock(sleep=sleep)), mock.patch("builtins.print"):
                th = threading.Thread(target=L.run_sshd, args=(port,), daemon=True)
                th.start()
                try:
                    threading.Event().wait(0.5)
                    self.assertEqual(procs, [], "no key: nothing listens")
                    Path(keys).write_text(me + "\n")
                    self.assertTrue(until(lambda: len(procs) == 1))
                    # ssh itself uses subprocess.run, so the checks run outside the patches
                    with mock.patch.object(L.subprocess, "Popen", real):
                        self.assertTrue(until(lambda: ssh("me", "127.0.0.1", "echo", "$TZ").stdout == "Lab/Test zone\n"))
                        self.assertNotEqual(ssh("other", "127.0.0.1", "id").returncode, 0, "another key is refused")
                        self.assertIn("Permission denied", ssh("me", "root@127.0.0.1", "id").stderr, "nobody but t3")
                        self.assertNotEqual(ssh("me", "-W", "127.0.0.2:" + port, "127.0.0.1").returncode, 0, "no forwarding beyond loopback")
                        self.assertIn("SSH-2.0", ssh("me", "-W", "127.0.0.1:" + port, "127.0.0.1").stdout, "VS Code's server on loopback")
                    Path(keys).write_text("# gone\n")
                    self.assertTrue(until(lambda: procs[0].returncode is not None), "last key removed: off")
                finally:
                    stop.set()
                    for p in procs:
                        p.poll() is None and p.terminate()
                    th.join(5)


class Sandbox(unittest.TestCase):
    def setUp(self):
        self.t = os.path.realpath(tempfile.mkdtemp())
        self.bin = os.path.join(self.t, "bin")
        os.makedirs(self.bin)
        self.log = os.path.join(self.t, "docker.log")
        fake_bin(self.bin, "docker", f'printf "%s\\n" "$@" > {self.log}.$1; [ "$1" = run ] && env > {self.log}.env; '
                                     'case "$1" in version) echo 28.0;; image) exit 0;; esac; exit 0\n')
        fake_bin(self.bin, "claude", 'echo "local claude $*"\n')
        self.work = os.path.join(self.t, "work")
        self.cfgdir = os.path.join(self.t, "t3", "claude", "sandbox")
        os.makedirs(os.path.join(self.work, "proj"))

    def run_sb(self, *args, cwd=None, **extra):
        e = {"PATH": self.bin + ":/usr/bin:/bin", "DOCKER_HOST": "tcp://t3-sandbox:2376", "T3CODE_HOME": os.path.join(self.t, "t3"),
             "T3_SANDBOX_ROOTS": f"{self.work}:{self.t}/t3/worktrees", "CLAUDE_CONFIG_DIR": self.cfgdir,
             "ANTHROPIC_BASE_URL": "http://192.168.1.20:20128", "ANTHROPIC_AUTH_TOKEN": KEY, "SECRET_OTHER": "nope-123", "HOME": self.t,
             "T3_SANDBOX_USER": "1000:1000"}                  # what t3code (uid 1000) runs with on a rootful daemon
        e.update(extra)
        return subprocess.run(["bash", str(SANDBOX), *args], cwd=cwd or os.path.join(self.work, "proj"),
                              capture_output=True, text=True, env=e, timeout=30)

    def argv(self):
        return Path(self.log + ".run").read_text().splitlines()

    def test_runs_claude_in_a_locked_down_container_with_only_the_project(self):
        r = self.run_sb("--output-format", "stream-json", "--verbose")
        self.assertEqual(r.returncode, 0, r.stderr)
        a = self.argv()
        proj = os.path.join(self.work, "proj")
        self.assertEqual(a[:4], ["run", "--rm", "-i", "--init"])
        self.assertIn(f"{proj}:{proj}", a)
        self.assertIn(f"{self.cfgdir}:{self.cfgdir}", a)
        self.assertEqual([x for x in a if ":" in x and x.startswith("/") and "tmpfs" not in x and not x.startswith("/home/agent")],
                         [f"{proj}:{proj}", f"{self.cfgdir}:{self.cfgdir}"], "nothing else is mounted")
        for flag in ("--cap-drop", "ALL", "no-new-privileges", "--pids-limit", "--memory", "--cpus", "lab.t3code.sandbox=1"):
            self.assertIn(flag, a, flag)
        self.assertNotIn("--privileged", a)
        self.assertNotIn("/var/run/docker.sock", " ".join(a))
        self.assertEqual(a[a.index("lab-t3-sandbox:local"):], ["lab-t3-sandbox:local", "claude", "--output-format", "stream-json", "--verbose"])
        self.assertIn("ANTHROPIC_AUTH_TOKEN", a, "passed by name")
        self.assertNotIn(KEY, " ".join(a), "never a value on argv")
        self.assertNotIn("SECRET_OTHER", a, "only Claude's own settings pass")
        self.assertEqual(a[a.index("-w") + 1], proj)

    def test_root_inside_only_on_a_rootless_daemon(self):
        fake_bin(self.bin, "docker", f'printf "%s\\n" "$@" > {self.log}.$1; case "$1" in info) echo "name=seccomp,profile=builtin name=cgroupns";; esac; exit 0\n')
        r = self.run_sb(T3_SANDBOX_USER="0:0")
        self.assertEqual(r.returncode, 2)
        self.assertIn("needs a rootless daemon", r.stderr)
        self.assertFalse(os.path.exists(self.log + ".run"))
        fake_bin(self.bin, "docker", f'printf "%s\\n" "$@" > {self.log}.$1; case "$1" in info) echo "name=seccomp,profile=builtin name=rootless name=cgroupns";; esac; exit 0\n')
        r = self.run_sb(T3_SANDBOX_USER="0:0")
        self.assertEqual(r.returncode, 0, r.stderr)
        a = self.argv()
        self.assertEqual(a[a.index("--user") + 1], "0:0")
        self.assertIn("/home/agent:uid=0,gid=0,mode=0700", a)
        self.assertIn("IS_SANDBOX=1", a)

    def test_default_user_is_the_callers_and_never_root_on_a_rootful_daemon(self):
        e = {"T3_SANDBOX_USER": ""}
        r = self.run_sb(**e)
        if os.getuid() == 0:                                # CI runs this suite as root too
            self.assertEqual(r.returncode, 2)
            self.assertIn("needs a rootless daemon", r.stderr)
        else:
            self.assertEqual(r.returncode, 0, r.stderr)
            a = self.argv()
            self.assertEqual(a[a.index("--user") + 1], f"{os.getuid()}:{os.getgid()}")

    def test_refuses_a_directory_outside_the_projects(self):
        r = self.run_sb(cwd="/")
        self.assertEqual(r.returncode, 2)
        self.assertIn("refusing", r.stderr)
        self.assertFalse(os.path.exists(self.log + ".run"))
        os.makedirs(os.path.join(self.t, "workx"))
        r = self.run_sb(cwd=os.path.join(self.t, "workx"))
        self.assertEqual(r.returncode, 2, "a sibling that only starts with the root's name")

    def test_refuses_a_foreign_claude_config_dir(self):
        r = self.run_sb(CLAUDE_CONFIG_DIR="/etc")
        self.assertEqual(r.returncode, 2)
        self.assertFalse(os.path.exists(self.log + ".run"))

    def test_a_config_dir_cannot_climb_out_of_the_claude_dirs(self):
        for bad in (os.path.join(self.t, "t3", "claude", "..", "userdata"), os.path.join(self.t, "t3", "claude"), self.t):
            r = self.run_sb(CLAUDE_CONFIG_DIR=bad)
            self.assertEqual(r.returncode, 2, bad)
            self.assertFalse(os.path.exists(self.log + ".run"), bad)
        r = self.run_sb(CLAUDE_CONFIG_DIR=os.path.join(self.t, "t3", "claude", "x", "..", "sandbox"))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn(f"{self.cfgdir}:{self.cfgdir}", self.argv(), "mounted by its resolved path")
        self.assertIn(f"CLAUDE_CONFIG_DIR={self.cfgdir}", Path(self.log + ".env").read_text().splitlines(), "and handed over resolved")

    def test_a_worktree_gets_its_main_repository_too(self):
        repo = os.path.join(self.work, "repo")
        wt = os.path.join(self.t, "t3", "worktrees", "repo-x")
        g = {"GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1", "HOME": self.t}
        subprocess.run(["git", "init", "-q", repo], check=True, env=dict(os.environ, **g))
        subprocess.run(["git", "-C", repo, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "--allow-empty", "-m", "x"], check=True, env=dict(os.environ, **g))
        os.makedirs(os.path.dirname(wt))
        subprocess.run(["git", "-C", repo, "worktree", "add", "-q", wt], check=True, env=dict(os.environ, **g))
        r = self.run_sb(cwd=wt)
        self.assertEqual(r.returncode, 0, r.stderr)
        a = self.argv()
        self.assertIn(f"{wt}:{wt}", a)
        self.assertIn(f"{repo}:{repo}", a)

    def test_version_probe_needs_no_container(self):
        r = self.run_sb("--version")
        self.assertEqual(r.stdout.strip(), "local claude --version")
        self.assertFalse(os.path.exists(self.log + ".run"))

    def test_off_without_its_daemon(self):
        r = self.run_sb(DOCKER_HOST="")
        self.assertEqual(r.returncode, 2)
        self.assertIn("sandbox is off", r.stderr)

    def test_prepare_removes_leftovers_and_builds_once(self):
        fake_bin(self.bin, "docker", f'echo "$*" >> {self.log}.all; case "$1 $2" in "version "*) echo 28;; "ps "*) echo abc123;; '
                                     '"image inspect") exit 1;; esac; exit 0\n')
        fake_bin(self.bin, "claude", 'echo "2.1.353 (Claude Code)"\n')
        r = self.run_sb("--prepare")
        self.assertEqual(r.returncode, 0, r.stderr)
        calls = Path(self.log + ".all").read_text()
        self.assertIn("rm -f abc123", calls)
        self.assertIn("build -q -t lab-t3-sandbox:local --label lab.t3code.sandbox=1 --build-arg CLAUDE_CODE_VERSION=2.1.353", calls)


class GhWrapper(unittest.TestCase):
    """lab-gh: like T3, the token saved in Settings > Source control wins over GH_TOKEN; nothing printed."""
    NAME = "source-control-Z2l0aHVi-dG9rZW5z-Z2l0aHViLmNvbQ.bin"

    def setUp(self):
        self.t = tempfile.mkdtemp()
        self.fake = os.path.join(self.t, "gh-real")
        Path(self.fake).write_text('#!/bin/sh\nprintf "token=%s args=%s\\n" "${GH_TOKEN:-}" "$*"\n')
        os.chmod(self.fake, 0o755)
        self.secrets = Path(self.t, "userdata", "secrets")
        self.secrets.mkdir(parents=True)

    def run_gh(self, **extra):
        env = {"PATH": os.environ["PATH"], "T3CODE_HOME": self.t, "LAB_GH_BIN": self.fake, **extra}
        return subprocess.run(["sh", str(SVC / "lab-gh"), "auth", "status"], env=env, capture_output=True, text=True, check=True).stdout

    def test_uses_t3s_saved_token(self):
        (self.secrets / self.NAME).write_text("github_pat_FROMGUI")
        self.assertEqual(self.run_gh(), "token=github_pat_FROMGUI args=auth status\n")

    def test_saved_token_wins_like_t3(self):
        (self.secrets / self.NAME).write_text("github_pat_FROMGUI")
        self.assertIn("token=github_pat_FROMGUI ", self.run_gh(GH_TOKEN="github_pat_FROMENV"))

    def test_env_token_without_a_saved_one(self):
        self.assertIn("token=github_pat_FROMENV ", self.run_gh(GH_TOKEN="github_pat_FROMENV"))

    def test_signed_out_without_a_token(self):
        self.assertIn("token= ", self.run_gh())
        (self.secrets / self.NAME).write_text("")
        self.assertIn("token= ", self.run_gh())

    def test_image_installs_it_as_gh(self):
        d = (SVC / "Dockerfile").read_text()
        self.assertIn("COPY lab-gh /usr/local/bin/gh", d)
        self.assertIn("/usr/local/lib/gh/gh", d)
        self.assertIn("'!/usr/local/bin/gh auth git-credential'", d)


class Image(unittest.TestCase):
    def test_dockerfile_pins_and_runs_unprivileged(self):
        d = (SVC / "Dockerfile").read_text()
        for pin in ("t3@${T3_VERSION}", "@anthropic-ai/claude-code@${CLAUDE_CODE_VERSION}", "USER t3", "T3CODE_TELEMETRY_ENABLED=false"):
            self.assertIn(pin, d)
        self.assertRegex(d, r"ARG T3_VERSION=\d+\.\d+\.\d+")
        # downloaded binaries are checked against pinned hashes; gh never gets a token from the image
        self.assertRegex(d, r"ARG T3_RUNTIME_SHA256=[0-9a-f]{64}")
        self.assertRegex(d, r"ARG GH_SHA256=[0-9a-f]{64}")
        self.assertIn('echo "${GH_SHA256}  /tmp/gh.tgz" | sha256sum -c -', d)
        self.assertNotRegex(d, r"(?m)^\s*(ENV|ARG)\b.*GH_TOKEN")
        self.assertIn("rm -f /etc/ssh/ssh_host_*", d, "no SSH host key baked into the image")
        sb = (SVC / "sandbox" / "Dockerfile").read_text()
        self.assertIn("USER node", sb)
        self.assertNotRegex(d + sb, r"(?i)(api[_-]?key|token)\s*=\s*\S{8,}")


if __name__ == "__main__":
    unittest.main(verbosity=1)

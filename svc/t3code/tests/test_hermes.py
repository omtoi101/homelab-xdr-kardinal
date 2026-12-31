"""Hermes in T3 Code: the ACP bridge (hermes/hermes-acp-bridge), T3's side of it (lab-hermes-acp), and lab-t3code's
Hermes instances and Forgejo login. A fake `hermes` (an echoing ACP agent) and a mock Forgejo: no model, no network."""
import importlib.machinery
import importlib.util
import io
import json
import os
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
SVC = HERE.parent
TOKEN = "T3-HERMES-BRIDGE-TOKEN-0123456789abcdefghij"


def load(path, name):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(name, loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


B = load(SVC / "hermes" / "hermes-acp-bridge", "hermes_acp_bridge")
C = load(SVC / "lab-hermes-acp", "lab_hermes_acp")
L = load(SVC / "lab-t3code", "lab_t3code_h")

# An ACP agent stand-in: answers each JSON-RPC request with its method, argv and cwd; session/list returns two chats.
FAKE_HERMES = r'''#!/usr/bin/env python3
import json, os, sys
for line in sys.stdin:
    msg = json.loads(line)
    if "id" not in msg:
        continue
    p = msg.get("params") or {}
    if msg["method"] == "session/list":
        res = {"sessions": [{"sessionId": "s1", "cwd": "/opt/data/workspace", "title": "combos"},
                            {"sessionId": "s2", "cwd": ".", "title": "keys"}], "seen_cwd": p.get("cwd")}
    else:
        res = {"method": msg["method"], "argv": sys.argv[1:], "cwd": p.get("cwd"), "home": os.getcwd()}
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": res}) + "\n")
    sys.stdout.flush()
'''


class BridgeServer:
    def __init__(self, home, binary, allow_git=False, max_sessions=8):
        self.git_file = os.path.join(home, "run", "lab-git", "credentials")
        self.bridge = B.Bridge(TOKEN, max_sessions=max_sessions, git_file=self.git_file, allow_git=allow_git,
                               binary=binary, home=home)
        ready = threading.Event()
        self.port = None

        def up(p):
            self.port = p
            ready.set()

        threading.Thread(target=B.serve, args=(self.bridge, "127.0.0.1", 0, up), daemon=True).start()
        ready.wait(5)

    def hello(self, **kw):
        s = socket.create_connection(("127.0.0.1", self.port), timeout=5)
        msg = {"v": 1, "token": TOKEN, "op": "acp", "profile": "default"}
        msg.update(kw)
        s.sendall((json.dumps(msg) + "\n").encode())
        f = s.makefile("rb")
        return s, f, json.loads(f.readline())


class Base(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.mkdtemp()
        self.home = os.path.join(self.t, "hermes")
        os.makedirs(os.path.join(self.home, "profiles", "research"))
        os.makedirs(os.path.join(self.home, "profiles", "Bad Name"))
        self.fake = os.path.join(self.t, "hermes-bin")
        Path(self.fake).write_text(FAKE_HERMES)
        os.chmod(self.fake, 0o755)


class Bridge(Base):
    def test_profiles_and_auth(self):
        srv = BridgeServer(self.home, self.fake)
        s, f, ans = srv.hello(op="profiles")
        self.assertEqual(ans, {"ok": True, "profiles": ["default", "research"]}, "a bad profile name is never offered")
        s.close()
        for bad in ("wrong", "", None, 5):
            s, f, ans = srv.hello(token=bad)
            self.assertEqual(ans, {"ok": False, "error": "unauthorised"}, bad)
            self.assertEqual(f.read(), b"", "nothing after a refusal")
            s.close()
        s, f, ans = srv.hello(v=2)
        self.assertFalse(ans["ok"])
        s, f, ans = srv.hello(profile="../etc")
        self.assertEqual(ans, {"ok": False, "error": "no such profile"})
        s, f, ans = srv.hello(op="exec")
        self.assertEqual(ans, {"ok": False, "error": "unknown op"})

    def test_garbage_and_oversize_handshakes(self):
        srv = BridgeServer(self.home, self.fake)
        s = socket.create_connection(("127.0.0.1", srv.port), timeout=5)
        s.sendall(b"not json\n")
        self.assertEqual(json.loads(s.makefile("rb").readline())["error"], "bad handshake")
        s = socket.create_connection(("127.0.0.1", srv.port), timeout=5)
        try:
            s.sendall(b"x" * (B.MAX_LINE + 10))
            self.assertEqual(s.recv(100), b"", "an endless first line is dropped")
        except OSError:
            pass

    def test_acp_relay_per_profile(self):
        srv = BridgeServer(self.home, self.fake)
        s, f, ans = srv.hello(profile="research")
        self.assertEqual(ans, {"ok": True, "profile": "research"})
        s.sendall(b'{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}\n')
        res = json.loads(f.readline())["result"]
        self.assertEqual(res["argv"], ["-p", "research", "acp"])
        self.assertEqual(res["home"], self.home, "Hermes starts in its own home, not the bridge's cwd")
        s.close()
        s, f, ans = srv.hello()
        s.sendall(b'{"jsonrpc":"2.0","id":2,"method":"session/new","params":{"cwd":"/work/p"}}\n')
        self.assertEqual(json.loads(f.readline())["result"]["argv"], ["-p", "default", "acp"],
                         "the default profile is pinned too: a sticky `hermes profile use` cannot redirect it")
        s.close()

    def test_sessions_are_capped(self):
        srv = BridgeServer(self.home, self.fake, max_sessions=1)
        s1, f1, a1 = srv.hello()
        self.assertTrue(a1["ok"])
        s2, f2, a2 = srv.hello()
        self.assertEqual(a2, {"ok": False, "error": "too many sessions"})
        s1.close()

    def test_git_logins_only_when_allowed_and_valid(self):
        logins = [{"url": "http://192.168.1.20:3001", "user": "t3code", "token": "abc123"},
                  {"url": "https://github.com", "user": "x-access-token", "token": "github_pat_ABC"},
                  {"url": "file:///etc", "user": "x", "token": "y"},
                  {"url": "https://evil@github.com", "user": "x", "token": "y"},
                  {"url": "https://github.com", "user": "x\nhost=evil", "token": "y"},
                  {"url": "https://github.com", "user": "x", "token": "y z\n"}]
        off = BridgeServer(self.home, self.fake, allow_git=False)
        s, f, _ = off.hello(git={"logins": logins})
        s.close()
        time.sleep(0.2)
        self.assertFalse(os.path.exists(off.git_file), "hermes-omni (LAB_ACP_GIT=0) never stores a forge login")
        on = BridgeServer(self.home, self.fake, allow_git=True)
        s, f, _ = on.hello(git={"logins": logins})
        s.close()
        time.sleep(0.2)
        self.assertEqual(Path(on.git_file).read_text().splitlines(),
                         ["http://t3code:abc123@192.168.1.20:3001", "https://x-access-token:github_pat_ABC@github.com"])
        self.assertEqual(stat.S_IMODE(os.stat(on.git_file).st_mode), 0o600)
        self.assertEqual(B.git_store_lines("nonsense"), [])
        self.assertEqual(B.git_store_lines({"logins": "x"}), [])

    def test_profile_env_gets_the_containers_key(self):
        envf = os.path.join(self.home, "profiles", "research", ".env")
        Path(envf).write_text("# keep me\nOTHER=1\nOPENAI_API_KEY=old\nOPENAI_API_KEY=dup\n")
        srv = BridgeServer(self.home, self.fake)
        srv.bridge.sync = ("OPENAI_API_KEY", "BAD name", "EMPTY")
        with mock.patch.dict(os.environ, {"OPENAI_API_KEY": "sk-new-0123", "EMPTY": ""}):
            s, f, ans = srv.hello(profile="research")
            self.assertTrue(ans["ok"])
            s.close()
        self.assertEqual(Path(envf).read_text(), "# keep me\nOTHER=1\nOPENAI_API_KEY=sk-new-0123\n")
        self.assertEqual(stat.S_IMODE(os.stat(envf).st_mode), 0o600)
        root = os.path.join(self.home, ".env")
        with mock.patch.dict(os.environ, {"OPENAI_API_KEY": "sk-new-0123"}):
            self.assertTrue(B.sync_env(root, ["OPENAI_API_KEY"]))
            self.assertFalse(B.sync_env(root, ["OPENAI_API_KEY"]), "unchanged: not rewritten")
        with mock.patch.dict(os.environ, {"OPENAI_API_KEY": "bad value\nINJECT=1"}):
            self.assertFalse(B.sync_env(root, ["OPENAI_API_KEY"]), "a value that could break the file is never written")
        self.assertNotIn("INJECT", Path(root).read_text())

    def test_off_without_switch_or_token(self):
        for envs in ({"LAB_ACP": "0"}, {"LAB_ACP": "1", "LAB_ACP_TOKEN_FILE": os.path.join(self.t, "missing")}):
            with mock.patch.dict(os.environ, envs), mock.patch.object(B, "idle") as idle, \
                    mock.patch.object(B, "serve") as serve:
                B.main()
            idle.assert_called_once()
            serve.assert_not_called()
        short = os.path.join(self.t, "short")
        Path(short).write_text("tooshort")
        self.assertEqual(B.read_token(short), "")


class Client(Base):
    def agents_file(self, port, **kw):
        tok = os.path.join(self.t, "tok")
        Path(tok).write_text(TOKEN + "\n")
        a = {"addr": "127.0.0.1:%d" % port, "token_file": tok, "workdir": None, "all_chats": False, "git": False}
        a.update(kw)
        p = os.path.join(self.t, "agents.json")
        Path(p).write_text(json.dumps({"agents": {"x": a}}))
        return p

    def drive(self, agent, lines):
        sock, f, ans = C.connect(agent, "acp")
        out = io.BytesIO()
        mapper = C.Mapper(agent.get("workdir"), agent.get("all_chats"))
        stdin = io.BytesIO(b"".join(lines))
        C.relay(sock, f, mapper, stdin=stdin, stdout=out)
        return [json.loads(x) for x in out.getvalue().splitlines()]

    def test_shared_work_passes_cwd_through(self):
        srv = BridgeServer(self.home, self.fake)
        agent = C.load_agent("x", self.agents_file(srv.port))
        got = self.drive(agent, [b'{"jsonrpc":"2.0","id":1,"method":"session/new","params":{"cwd":"/work/proj"}}\n'])
        self.assertEqual(got[0]["result"]["cwd"], "/work/proj")

    def test_own_box_maps_cwd_and_lists_every_chat(self):
        srv = BridgeServer(self.home, self.fake)
        agent = C.load_agent("x", self.agents_file(srv.port, workdir="/opt/data/workspace", all_chats=True))
        got = self.drive(agent, [
            b'{"jsonrpc":"2.0","id":1,"method":"session/new","params":{"cwd":"/work/proj","mcpServers":[]}}\n',
            b'{"jsonrpc":"2.0","id":"l","method":"session/list","params":{"cwd":"/work/proj"}}\n',
            b'{"jsonrpc":"2.0","id":3,"method":"session/load","params":{"cwd":"/work/proj","sessionId":"s2"}}\n',
            b'not json at all\n'])
        self.assertEqual(got[0]["result"]["cwd"], "/opt/data/workspace", "Hermes never sees T3's path")
        self.assertIsNone(got[1]["result"]["seen_cwd"], "all_chats: Hermes lists every chat")
        self.assertEqual([s["cwd"] for s in got[1]["result"]["sessions"]], ["/work/proj", "/work/proj"],
                         "the chats name T3's project back, so T3 imports them there")
        self.assertEqual(got[2]["result"]["cwd"], "/opt/data/workspace")

    def test_mapper_leaves_notifications_and_foreign_answers(self):
        m = C.Mapper("/w", True)
        note = b'{"jsonrpc":"2.0","method":"session/update","params":{"cwd":"/x"}}\n'
        self.assertEqual(json.loads(m.outbound(note))["params"]["cwd"], "/w")
        reply = b'{"jsonrpc":"2.0","id":99,"result":{"sessions":[{"cwd":"/a"}]}}\n'
        self.assertEqual(m.inbound(reply), reply, "an answer to nothing we mapped is untouched")
        self.assertEqual(C.Mapper(None).outbound(b"x\n"), b"x\n")

    def test_refusals_and_missing_agents(self):
        srv = BridgeServer(self.home, self.fake)
        p = self.agents_file(srv.port)
        Path(os.path.join(self.t, "tok")).write_text("Z" * 40)
        with self.assertRaises(SystemExit):
            C.connect(C.load_agent("x", p), "acp")
        with self.assertRaises(SystemExit):
            C.load_agent("nope", p)
        with self.assertRaises(SystemExit):
            C.load_agent("x", os.path.join(self.t, "none.json"))
        Path(os.path.join(self.t, "tok")).write_text("")
        with self.assertRaises(SystemExit):
            C.connect(C.load_agent("x", p), "acp")

    def test_cli_profiles_and_git_forwarding(self):
        srv = BridgeServer(self.home, self.fake, allow_git=True)
        p = self.agents_file(srv.port, git=True)
        home = os.path.join(self.t, "t3home")
        os.makedirs(os.path.join(home, "home", ".config", "lab"))
        Path(home, "home", ".config", "lab", "forgejo-token").write_text("fjtok\nwrite:repository\n")
        os.makedirs(os.path.join(home, "userdata", "secrets"))
        Path(home, "userdata", "secrets", os.path.basename(C.GH_SAVED)).write_text("github_pat_SAVED")
        os.symlink(p, os.path.join(home, "hermes-agents.json"))
        e = {"PATH": os.environ["PATH"], "T3CODE_HOME": home, "T3CODE_FORGEJO_URL": "http://192.168.1.20:3001/",
             "GH_TOKEN": "github_pat_ENV"}
        r = subprocess.run([sys.executable, "-I", str(SVC / "lab-hermes-acp"), "--profiles", "x"], env=e,
                           capture_output=True, text=True, timeout=20)
        self.assertEqual(json.loads(r.stdout), ["default", "research"], r.stderr)
        r = subprocess.run([sys.executable, "-I", str(SVC / "lab-hermes-acp"), "x"], env=e, capture_output=True,
                           input='{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}\n', text=True, timeout=20)
        self.assertEqual(json.loads(r.stdout)["result"]["method"], "initialize", r.stderr)
        self.assertEqual(Path(srv.git_file).read_text().splitlines(),
                         ["http://t3code:fjtok@192.168.1.20:3001",
                          "https://x-access-token:github_pat_SAVED@github.com"], "T3's saved GitHub token wins, as in T3")
        for secret in ("fjtok", "github_pat", TOKEN):
            self.assertNotIn(secret, r.stdout + r.stderr)


class Forgejo:
    """A mock Forgejo API: basic auth for the bot, tokens it hands out, /user for a token."""
    def __init__(self, password="botpw-0123456789"):
        self.tokens, self.calls, self.n = {}, [], 0
        o = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _send(self, code, body=None):
                b = json.dumps(body).encode() if body is not None else b""
                self.send_response(code)
                self.send_header("Content-Length", str(len(b)))
                self.end_headers()
                self.wfile.write(b)

            def _basic(self):
                import base64
                h = self.headers.get("Authorization", "")
                return h.startswith("Basic ") and base64.b64decode(h[6:]).decode() == "t3code:" + password

            def do_GET(self):
                o.calls.append(("GET", self.path))
                if self.path == "/api/v1/user":
                    tok = self.headers.get("Authorization", "")[6:]
                    return self._send(200, {"login": "t3code"}) if tok in o.tokens.values() else self._send(401)
                if self.path == "/api/v1/users/t3code/tokens":
                    return self._send(200, [{"id": i, "name": n} for n, i in o.ids()]) if self._basic() else self._send(401)
                self._send(404)

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                o.calls.append(("POST", self.path, body))
                if self.path == "/api/v1/users/t3code/tokens" and self._basic():
                    o.n += 1
                    o.tokens[body["name"]] = "sha1tok%d" % o.n
                    return self._send(201, {"id": o.n, "name": body["name"], "sha1": o.tokens[body["name"]]})
                self._send(401)

            def do_DELETE(self):
                o.calls.append(("DELETE", self.path))
                if self._basic():
                    tid = int(self.path.rsplit("/", 1)[1])
                    for n, i in list(o.ids()):
                        if i == tid:
                            o.tokens.pop(n)
                    return self._send(204)
                self._send(401)

        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=self.srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
        self.url = "http://127.0.0.1:%d" % self.srv.server_address[1]

    def ids(self):
        return [(n, int(t.replace("sha1tok", ""))) for n, t in self.tokens.items()]


class T3Side(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.mkdtemp()
        self.old = (L.HOME, L.SETTINGS, L.FORGEJO_TOKEN, L.FJ_KEYS, L.HERMES_FILE)
        L.HOME = self.t
        L.SETTINGS = os.path.join(self.t, "userdata", "settings.json")
        L.FORGEJO_TOKEN = os.path.join(self.t, "home", ".config", "lab", "forgejo-token")
        L.FJ_KEYS = os.path.join(self.t, "home", ".local", "share", "forgejo-cli", "keys.json")
        L.HERMES_FILE = os.path.join(self.t, "hermes-agents.json")

    def tearDown(self):
        L.HOME, L.SETTINGS, L.FORGEJO_TOKEN, L.FJ_KEYS, L.HERMES_FILE = self.old

    def cfg(self, **kw):
        c = {"base": "http://omniroute:20128", "key": "sk-x", "tiers": [], "sandbox": False, "sandbox_base": "",
             "sandbox_image": "", "agents": [], "hermes": ["code", "omni"], "forgejo": ""}
        c.update(kw)
        return c

    def test_one_instance_per_profile(self):
        inst = L.hermes_instances(self.cfg(), {"code": ["default", "research"], "omni": None})
        self.assertEqual(sorted(inst), ["hermes-code", "hermes-code-research", "hermes-omni"])
        v = inst["hermes-code-research"]
        self.assertEqual(v["driver"], "acpRegistry")
        self.assertEqual(v["config"]["source"], "local")
        self.assertEqual(v["config"]["commandPath"], "/usr/local/bin/lab-hermes-acp")
        self.assertEqual(v["config"]["commandArgs"], ["code", "research"])
        self.assertEqual(v["environment"], [], "no secret in T3's settings for Hermes: the token stays in its file")
        self.assertEqual(L.hermes_instances(self.cfg(hermes=[]), {}), {})

    def test_agents_file_has_paths_not_secrets(self):
        agents = L.hermes_agents(self.cfg())
        L.write_hermes_file(agents)
        d = json.loads(Path(L.HERMES_FILE).read_text())["agents"]
        self.assertEqual(d["code"]["addr"], "t3-hermes:9180")
        self.assertEqual(d["code"]["token_file"], "/run/secrets/t3_hermes_token")
        self.assertTrue(d["code"]["git"])
        self.assertEqual(d["omni"]["workdir"], "/opt/data/workspace")
        self.assertFalse(d["omni"]["git"], "hermes-omni never gets a forge login")
        with mock.patch.dict(os.environ, {"T3CODE_HERMES": "code, bogus omni code", "DOCKER_HOST": ""}):
            self.assertEqual(L.config()["hermes"], ["code", "omni"], "known agents only, each once")

    def test_preferences_leave_hermes_models_alone(self):
        omni = {"omni-t2-brain": {"driver": "claudeAgent", "config": {"customModels": [{"slug": "t2-brain"}]}}}
        herm = L.hermes_instances(self.cfg(), {})
        s = L.preferences(L.merge({}, dict(omni, **herm)), dict(omni, **herm), {"claudeAgent": ["claude-x"], "acpRegistry": ["m"]})
        self.assertNotIn("hermes-code", s["providerModelPreferences"], "Hermes' own models are never hidden")
        self.assertEqual(s["defaultModelSelection"]["instanceId"], "omni-t2-brain")
        s = L.preferences(L.merge({}, herm), herm, {})
        self.assertNotIn("defaultModelSelection", s, "only Hermes: T3 keeps its own default (no crash)")

    def test_merge_replaces_old_hermes_profiles_keeps_users(self):
        s = {"providerInstances": {"hermes-code-gone": {"driver": "acpRegistry"}, "mine": {"driver": "acpRegistry"}}}
        s = L.merge(s, L.hermes_instances(self.cfg(hermes=["code"]), {}))
        self.assertEqual(sorted(s["providerInstances"]), ["claudeAgent", "codex", "hermes-code", "mine"])

    def test_worktrees_default_and_kept(self):
        wt = os.path.join(self.t, "work", ".t3-worktrees")
        with mock.patch.dict(os.environ, {"T3CODE_WORKTREES": wt}):
            self.assertEqual(L.worktrees({})["worktreesDirectory"], wt)
            self.assertTrue(os.path.isdir(wt))
            self.assertEqual(L.worktrees({"worktreesDirectory": "/mine"})["worktreesDirectory"], "/mine")
        with mock.patch.dict(os.environ, {"T3CODE_WORKTREES": ""}):
            self.assertNotIn("worktreesDirectory", L.worktrees({}))

    def test_refresh_adds_profiles_found_later(self):
        L.write_settings({"providerInstances": {"hermes-code": {"driver": "acpRegistry"}}, "other": 1})
        L.STATE["hermes"] = {"code": None}
        seq = iter([["default"], ["default", "night"]])
        with mock.patch.object(L, "hermes_profiles", lambda n, timeout=12: next(seq)), mock.patch.object(L.time, "sleep"):
            L.refresh_hermes(self.cfg(hermes=["code"]), {}, delays=(0, 0))
        s = json.loads(Path(L.SETTINGS).read_text())
        self.assertIn("hermes-code-night", s["providerInstances"])
        self.assertEqual(s["other"], 1, "the rest of T3's settings untouched")
        self.assertEqual(L.STATE["hermes"]["code"], ["default", "night"])

    def test_forgejo_token_made_kept_and_replaced(self):
        fg = Forgejo()
        tok, state = L.forgejo_token(fg.url, "t3code", "botpw-0123456789")
        self.assertEqual((tok, state), ("sha1tok1", "signed in"))
        self.assertEqual(stat.S_IMODE(os.stat(L.FORGEJO_TOKEN).st_mode), 0o600)
        self.assertEqual(Path(L.FORGEJO_TOKEN).read_text(), "sha1tok1\n" + ",".join(L.FORGEJO_SCOPES) + "\n")
        post = [c for c in fg.calls if c[0] == "POST"][0][2]
        self.assertNotIn("all", post["scopes"])
        self.assertTrue(all(s.startswith(("read:", "write:")) for s in post["scopes"]))
        self.assertNotIn("write:admin", post["scopes"])
        n = len(fg.calls)
        self.assertEqual(L.forgejo_token(fg.url, "t3code", "botpw-0123456789"), ("sha1tok1", "signed in"))
        self.assertFalse([c for c in fg.calls[n:] if c[0] == "POST"], "a working token is kept")
        Path(L.FORGEJO_TOKEN).write_text("sha1tok1\nread:misc\n")
        tok, _ = L.forgejo_token(fg.url, "t3code", "botpw-0123456789")
        self.assertNotEqual(tok, "sha1tok1", "a token made with other scopes is replaced")
        fg.tokens.clear()
        fg.tokens["t3code-lab-old"] = "sha1tok7"
        tok, _ = L.forgejo_token(fg.url, "t3code", "botpw-0123456789")
        self.assertNotIn("t3code-lab-old", fg.tokens, "an older lab token is removed")
        self.assertEqual(list(fg.tokens.values()), [tok])
        Path(L.FORGEJO_TOKEN).unlink()
        self.assertEqual(L.forgejo_token(fg.url, "t3code", "wrong")[1], "refused (check secrets/forgejo_t3code_password)")
        self.assertEqual(L.forgejo_token("http://127.0.0.1:9", "t3code", "x")[1], "not reachable")

    def test_fj_login_keeps_other_hosts(self):
        os.makedirs(os.path.dirname(L.FJ_KEYS))
        Path(L.FJ_KEYS).write_text(json.dumps({"hosts": {"codeberg.org": {"type": "Application", "token": "c"}},
                                               "aliases": {"a": "b"}, "default_ssh": ["codeberg.org"]}))
        L.fj_login("http://192.168.1.20:3001/", "tok")
        k = json.loads(Path(L.FJ_KEYS).read_text())
        self.assertEqual(k["hosts"]["192.168.1.20:3001"], {"type": "Application", "token": "tok"})
        self.assertIn("codeberg.org", k["hosts"])
        self.assertEqual(k["aliases"], {"a": "b"})
        self.assertEqual(stat.S_IMODE(os.stat(L.FJ_KEYS).st_mode), 0o600)

    def test_git_credential_only_for_the_lab_forge(self):
        os.makedirs(os.path.dirname(L.FORGEJO_TOKEN))
        Path(L.FORGEJO_TOKEN).write_text("fjtok\nwrite:repository,read:misc\n")
        out = io.StringIO()
        with mock.patch.dict(os.environ, {"T3CODE_FORGEJO_URL": "http://192.168.1.20:3001"}), \
                mock.patch.object(sys, "stdout", out):
            with mock.patch.object(sys, "stdin", io.StringIO("protocol=http\nhost=192.168.1.20:3001\n")):
                L.cmd_git_credential(["get"])
            self.assertEqual(out.getvalue(), "username=t3code\npassword=fjtok\n")
            for other in ("protocol=https\nhost=github.com\n", "protocol=https\nhost=192.168.1.20:3001\n", ""):
                out.truncate(0)
                out.seek(0)
                with mock.patch.object(sys, "stdin", io.StringIO(other)):
                    L.cmd_git_credential(["get"])
                self.assertEqual(out.getvalue(), "", other)
            with mock.patch.object(sys, "stdin", io.StringIO("protocol=http\nhost=192.168.1.20:3001\n")):
                L.cmd_git_credential(["store"])
            self.assertEqual(out.getvalue(), "")

    def test_status_shows_hermes_and_forgejo_without_secrets(self):
        Path(os.path.dirname(L.SETTINGS)).mkdir(parents=True, exist_ok=True)
        L.write_settings(L.merge({}, L.hermes_instances(self.cfg(hermes=["code"]), {"code": ["default"]})))
        os.makedirs(os.path.dirname(L.FORGEJO_TOKEN))
        Path(L.FORGEJO_TOKEN).write_text("fjtok-SECRET\n")
        L.STATE.update(hermes={"code": ["default", "research"], "omni": None}, forgejo="signed in")
        with mock.patch.dict(os.environ, {"T3CODE_FORGEJO_URL": "http://192.168.1.20:3001"}):
            d = L.status()
        blob = json.dumps(d)
        self.assertNotIn("fjtok", blob)
        self.assertNotIn("/run/secrets", blob)
        self.assertEqual(d["forgejo"], {"url": "http://192.168.1.20:3001", "state": "signed in"})
        self.assertEqual(d["hermes"], [{"agent": "code", "reachable": True, "profiles": ["default", "research"]},
                                       {"agent": "omni", "reachable": False, "profiles": []}])
        row = [r for r in d["instances"] if r["id"] == "hermes-code"][0]
        self.assertEqual((row["agent"], row["lab"]), ("Hermes", True))


class Files(unittest.TestCase):
    def test_bridge_files_and_compose_wiring(self):
        run = (SVC / "hermes" / "services.d" / "t3-acp-bridge" / "run").read_text()
        self.assertIn("s6-setuidgid hermes", run, "the bridge never runs as root")
        self.assertTrue(os.access(SVC / "hermes" / "services.d" / "t3-acp-bridge" / "run", os.X_OK))
        self.assertTrue(os.access(SVC / "hermes" / "hermes-acp-bridge", os.X_OK))
        self.assertTrue(os.access(SVC / "lab-hermes-acp", os.X_OK))
        git = (SVC / "hermes" / "gitconfig").read_text()
        self.assertIn("helper = store --file /run/lab-git/credentials", git)
        d = (SVC / "Dockerfile").read_text()
        self.assertIn("lab-hermes-acp", d)
        self.assertIn('ARG FJ_SHA256=', d)
        compose = (SVC.parent.parent / "deploy" / "docker-compose.yml").read_text()
        omni = compose.split("\n  hermes-omni:\n", 1)[1].split("\n  hermes-omni-egress:", 1)[0]
        self.assertIn("LAB_ACP: ${HERMES_OMNI_T3:-0}", omni, "hermes-omni's bridge is opt-in")
        self.assertIn('LAB_ACP_GIT: "0"', omni, "hermes-omni is never handed forge logins")
        self.assertNotIn("ports:", omni, "hermes-omni publishes nothing")
        self.assertIn("networks: [hermes-omni, t3-hermes-omni]", omni)
        self.assertIn("LAB_ACP_SYNC_ENV: OPENAI_API_KEY OPENAI_BASE_URL OMNIROUTE_KEY", omni)
        self.assertRegex(compose, r"t3-hermes-omni:\n    internal: true")
        th = compose.split("\n  t3-hermes:\n", 1)[1].split("\n  forgejo:", 1)[0]
        self.assertIn("HERMES_WRITE_SAFE_ROOT: /work:/opt/data", th, "Hermes may write in T3's projects (the image allows /opt/data only)")
        self.assertIn("LAB_ACP_SYNC_ENV: OPENAI_API_KEY OPENAI_BASE_URL", th,
                      "named profiles read the key and its address from their own .env: the bridge copies them in")
        self.assertIn("profiles: [t3-hermes]", th, "the Hermes coding agent is opt-in, not in full")
        self.assertNotIn("docker.sock", th)
        self.assertIn('"${LAB_UI_BIND:-${LAB_BIND:-127.0.0.1}}:${LAB_PORT_T3_HERMES:-9119}:9119"', th, "only the dashboard is published")


if __name__ == "__main__":
    unittest.main(verbosity=1)

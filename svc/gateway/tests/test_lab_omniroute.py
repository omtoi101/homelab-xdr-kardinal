"""lab-omniroute.py against a mock OmniRoute that behaves like the real one seen on gpu1 (2026-12-01): the password is
set through /api/settings/require-login, which asks a port-forwarded client for the one-time bootstrap token; every
admin call needs the session cookie. Checks: first run, idempotent second run, the key file, nothing secret printed."""
import json, os, stat, subprocess, sys, tempfile, threading, unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

TOOL = Path(__file__).resolve().parents[1] / "lab-omniroute.py"
BOOT = "boot-123456789"


class Omni:
    def __init__(self):
        self.password, self.nodes, self.conns, self.combos, self.keys, self.posts, self.patches = None, [], [], [], [], [], []
        self.extra_models = []      # providers that are not llama-servers (free web ones), as /v1/models lists them
        self.rules, self.pmodels, self.puts = [], {}, []
        o = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def send(self, code, obj, cookie=None):
                b = json.dumps(obj).encode()
                self.send_response(code)
                if cookie:
                    self.send_header("Set-Cookie", cookie)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(b)))
                self.end_headers()
                self.wfile.write(b)

            def authed(self):
                return "sess=ok" in (self.headers.get("Cookie") or "")

            def do_GET(self):
                if self.path == "/healthz":
                    return self.send(200, {"ok": True})
                if self.path == "/api/auth/status":
                    return self.send(200, {"authenticated": self.authed()})
                if not self.authed():
                    return self.send(401, {"error": {"code": "AUTH_001"}})
                if self.path == "/api/provider-nodes":
                    return self.send(200, {"nodes": o.nodes})
                if self.path == "/api/providers":
                    return self.send(200, {"connections": o.conns})
                if self.path == "/api/combos":
                    return self.send(200, {"combos": o.combos})
                if self.path == "/api/keys":
                    return self.send(200, {"keys": [{"name": k, "id": f"id-{k}"} for k in o.keys]})
                if self.path == "/api/settings/reasoning-routing-rules":
                    return self.send(200, {"rules": o.rules})
                if self.path == "/api/pricing/unpriced-usage":
                    return self.send(200, {"policy": "fail_closed", "models": [{"provider": "openai-compatible-chat-lab-brain", "model": "brain"},
                                                                                {"provider": "anthropic-compatible-1234", "model": "claude-haiku-5-5"}]})
                if self.path == "/api/pricing":
                    return self.send(200, {"anthropic": {"claude-haiku-5-5": {"input": 0.1, "output": 0.5, "long_context": {}},
                                                         "claude-sonnet-5-5": {"input": 2, "output": 10}}})
                if self.path.startswith("/api/provider-models?provider="):
                    return self.send(200, {"models": [{"id": m} for m in o.pmodels.get(self.path.split("=", 1)[1], [])]})
                if self.path == "/v1/models":
                    return self.send(200, {"data": [{"id": f"{n['prefix']}/{n['prefix']}-model"} for n in o.nodes] + [{"id": m} for m in o.extra_models]})
                return self.send(404, {})

            def do_PUT(self):
                body = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")
                if not self.authed():
                    return self.send(401, {})
                o.puts.append((self.path, body))
                return self.send(200, {"ok": True})

            def do_PATCH(self):
                body = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")
                if not self.authed():
                    return self.send(401, {})
                o.patches.append((self.path, body))
                return self.send(200, {"ok": True})

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")
                o.posts.append(self.path)
                if self.path == "/api/auth/login":
                    if o.password is None:
                        return self.send(403, {"error": "Password setup required"})
                    return self.send(200, {"success": True}, "sess=ok; Path=/") if body.get("password") == o.password else self.send(401, {})
                if self.path == "/api/settings/require-login" and o.password is None:
                    if self.headers.get("x-omniroute-bootstrap-token") != BOOT:
                        return self.send(401, {"error": {"code": "AUTH_001"}})
                    o.password = body["password"]
                    return self.send(200, {"ok": True})
                if not self.authed():
                    return self.send(401, {"error": {"code": "AUTH_001"}})
                if self.path == "/api/provider-nodes":
                    n = dict(body, id=f"openai-compatible-chat-{body['providerIdSuffix']}")
                    o.nodes.append(n)
                    return self.send(201, {"node": n})
                if self.path == "/api/providers":
                    o.conns.append(dict(body, id=f"c{len(o.conns)}"))
                    return self.send(201, {"connection": {"id": "c1"}})
                if self.path == "/api/combos":
                    assert body.get("models") and body.get("strategy") in ("priority", "round-robin"), body
                    o.combos.append(body)
                    return self.send(201, {"combo": body})
                if self.path == "/api/settings/reasoning-routing-rules":
                    o.rules.append(dict(body))
                    return self.send(201, {"rule": body})
                if self.path == "/api/provider-models":
                    o.pmodels.setdefault(body["provider"], []).append(body["modelId"])
                    return self.send(200, {"model": {"id": body["modelId"]}})
                if self.path == "/api/keys":
                    o.keys.append(body["name"])
                    return self.send(201, {"key": "sk-omni-SECRET-KEY"})
                return self.send(404, {})

        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=self.srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.srv.server_address[1]}"


class LabOmniroute(unittest.TestCase):
    def setUp(self):
        self.o, self.t = Omni(), tempfile.mkdtemp()
        self.pw = os.path.join(self.t, "pw")
        Path(self.pw).write_text("hunter2-very-secret\n")

    def tearDown(self):
        self.o.srv.shutdown()

    def run_tool(self, *args, **env):
        e = {k: v for k, v in os.environ.items() if not k.startswith(("LAB_LLAMA", "LAB_AI", "ANTHROPIC", "OMNIROUTE"))}
        e.update(env)
        if "--layout" not in args:     # not the repo's real layout file
            args = ("--layout", os.path.join(self.t, "no-layout.json")) + args
        return subprocess.run([sys.executable, "-I", str(TOOL), "--url", self.o.url, "--password-file", self.pw, "--env-file", self.env, *args],
                              capture_output=True, text=True, env=e, timeout=60)

    def test_first_run_needs_the_bootstrap_token_then_sets_everything_up(self):
        self.env = os.path.join(self.t, "env")
        Path(self.env).write_text("LAB_BIND=127.0.0.1\n"
                                  "LAB_AI_ENDPOINTS=omniroute=http://omniroute:20128/v1|t2-brain,brain=http://192.168.1.40:8080/v1,"
                                  "pve=http://192.168.1.30:8080/v1,gpu1=http://192.168.1.20:8080/v1,gpu-box=http://10.0.0.7:11434/v1,claude\n"
                                  "LAB_AI_KEYS=gpu1=llama-key-xyz\n")
        os.chmod(self.env, 0o600)
        r = self.run_tool()
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("bootstrap token", r.stdout + r.stderr)
        self.assertIsNone(self.o.password)

        r = self.run_tool("--key-out", self.env, OMNIROUTE_BOOTSTRAP_TOKEN=BOOT)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.o.password, "hunter2-very-secret")
        self.assertEqual(sorted(n["prefix"] for n in self.o.nodes), ["brain", "gpu-box", "gpu1", "pve"], "every endpoint but OmniRoute and Claude")
        self.assertEqual(next(n for n in self.o.nodes if n["prefix"] == "gpu-box")["baseUrl"], "http://10.0.0.7:11434/v1")
        self.assertEqual(sorted(c["name"] for c in self.o.combos), ["lab-local", "t0-fast", "t1-long", "t2-brain"], "no Claude tiers without a key")
        self.assertEqual(next(c for c in self.o.combos if c["name"] == "t2-brain")["models"], ["brain/brain-model", "pve/pve-model"])
        self.assertEqual(next(c for c in self.o.combos if c["name"] == "lab-local")["models"][-1], "gpu-box/gpu-box-model")
        self.assertEqual(next(c for c in self.o.conns if "gpu1" in c["provider"])["apiKey"], "llama-key-xyz")
        env = Path(self.env).read_text()
        self.assertIn("LAB_AI_KEYS=omniroute=sk-omni-SECRET-KEY,gpu1=llama-key-xyz\n", env, "labxdr's key joins LAB_AI_KEYS, the others stay")
        self.assertIn("LAB_BIND=127.0.0.1\n", env)
        self.assertEqual(stat.S_IMODE(os.stat(self.env).st_mode), 0o600)
        for secret in ("hunter2", "llama-key-xyz", "sk-omni-SECRET", BOOT):
            self.assertNotIn(secret, r.stdout + r.stderr, secret)

        before = list(self.o.posts)
        r = self.run_tool("--key-out", self.env, ANTHROPIC_API_KEY="sk-ant-x", LAB_AI_KEYS="omniroute=sk-omni-SECRET-KEY,gpu1=llama-key-xyz,brain=brain-key")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        new = self.o.posts[len(before):]
        self.assertEqual(sorted(set(new)), ["/api/auth/login", "/api/combos", "/api/providers", "/api/settings/reasoning-routing-rules"],
                         "a second run adds only Claude (and its effort ceiling)")
        self.assertEqual(sorted(c["name"] for c in self.o.combos)[-2:], ["t3-haiku", "t3-sonnet"], "never Opus")
        self.assertEqual(next(c for c in self.o.combos if c["name"] == "t3-sonnet")["models"], ["anthropic/claude-sonnet-5-5"])
        self.assertIn(("brain-key", True), [(b.get("apiKey"), b.get("isActive")) for _, b in self.o.patches],
                      "a key added later is set on the existing provider, and the connection switched back on")
        self.assertEqual(Path(self.env).read_text().count("omniroute="), 2, "the key is issued once (plus the endpoint line)")

    def test_client_key_issues_one_fenced_key_and_changes_no_provider(self):
        self.env = os.path.join(self.t, "env")
        Path(self.env).write_text("LAB_BIND=127.0.0.1\nT3CODE_OMNIROUTE_KEY=\n")
        os.chmod(self.env, 0o600)
        self.o.password = "hunter2-very-secret"
        self.o.nodes = [{"prefix": "brain", "id": "openai-compatible-chat-lab-brain"}, {"prefix": "gpu1", "id": "openai-compatible-chat-lab-gpu1"}]
        self.o.keys = ["labxdr"]
        r = self.run_tool("--client-key", "t3code", "--key-env", "T3CODE_OMNIROUTE_KEY")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.o.keys, ["labxdr", "t3code"])
        env = Path(self.env).read_text()
        self.assertIn("T3CODE_OMNIROUTE_KEY=sk-omni-SECRET-KEY\n", env, "the empty line is filled, not duplicated")
        self.assertEqual(env.count("T3CODE_OMNIROUTE_KEY="), 1)
        self.assertIn("LAB_BIND=127.0.0.1\n", env)
        self.assertEqual(stat.S_IMODE(os.stat(self.env).st_mode), 0o600)
        self.assertNotIn("sk-omni-SECRET", r.stdout + r.stderr)
        self.assertFalse([p for p in self.o.posts if p.startswith(("/api/provider", "/api/combos", "/api/settings"))], "no provider, combo or setting touched")
        fenced = [p for p, _ in self.o.patches if p.startswith("/api/keys/")]
        self.assertEqual(fenced, ["/api/keys/id-t3code"], "only its own key is fenced")
        body = next(b for p, b in self.o.patches if p == "/api/keys/id-t3code")
        self.assertTrue(body["usageLimitEnabled"] and not body["allowAutoCombos"] and "brain/*" in body["allowedModels"])
        r = self.run_tool("--client-key", "t3code", "--key-env", "T3CODE_OMNIROUTE_KEY")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.o.keys, ["labxdr", "t3code"], "a second run issues nothing")
        self.assertIn("present", r.stdout)
        r = self.run_tool("--client-key", "t3code", "--key-env", "bad var")
        self.assertNotEqual(r.returncode, 0)

    def test_hand_made_combos_round_trip_through_the_layout_file(self):
        """--export writes the live hand-made combos (not the generated tiers) and changes nothing; a run on a fresh
        OmniRoute recreates them, dropping steps whose provider it lacks, and never touches a combo that is there."""
        self.env = os.path.join(self.t, "env")
        Path(self.env).write_text("LAB_AI_ENDPOINTS=brain=http://192.168.1.40:8080/v1,gpu1=http://192.168.1.20:8080/v1\n")
        layout = os.path.join(self.t, "layout.json")
        self.o.password = "hunter2-very-secret"
        self.o.combos = [{"name": "t0-fast", "models": [{"kind": "model", "model": "gpu1/gpu1"}], "strategy": "priority", "sortOrder": 1},
                         {"name": "search-web", "strategy": "priority", "sortOrder": 9, "config": {"use_case": "web_search"},
                          "models": [{"kind": "model", "model": "ddgw/gpt-5.4-mini"}, {"kind": "model", "model": "cfp/glm"}]},
                         {"name": "coding-heavy", "strategy": "round-robin", "sortOrder": 5, "config": {"use_case": "coding"},
                          "models": [{"kind": "model", "model": "brain/big"}, {"kind": "model", "model": "gpu1/small"}]}]
        r = self.run_tool("--export", "--layout", layout)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.o.posts, ["/api/auth/login"], "export changes nothing")
        got = json.loads(Path(layout).read_text())["combos"]
        self.assertEqual([c["name"] for c in got], ["coding-heavy", "search-web"], "generated tiers left out, sortOrder kept")
        self.assertEqual(got[0], {"name": "coding-heavy", "strategy": "round-robin", "config": {"use_case": "coding"}, "models": ["brain/big", "gpu1/small"]})

        self.o.combos, self.o.extra_models = [{"name": "coding-heavy", "models": ["brain/other"], "strategy": "priority"}], ["ddgw/gpt-5.4-mini"]
        r = self.run_tool("--layout", layout)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        made = {c["name"]: c for c in self.o.combos}
        self.assertEqual(made["coding-heavy"]["models"], ["brain/other"], "an existing combo is never changed")
        self.assertEqual(made["search-web"], {"name": "search-web", "models": ["ddgw/gpt-5.4-mini"], "strategy": "priority", "config": {"use_case": "web_search"}})
        self.assertIn("left out: cfp/glm", r.stdout)

    def test_no_servers_configured_means_no_tiers_and_no_guessed_address(self):
        self.env = os.path.join(self.t, "env")
        Path(self.env).write_text("LAB_AI_ENDPOINTS=omniroute=http://omniroute:20128/v1|t2-brain,claude\n")
        self.o.password = "hunter2-very-secret"
        r = self.run_tool()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual((self.o.nodes, self.o.combos), ([], []))
        self.assertIn("LAB_LLAMA_SERVERS is empty", r.stdout)

    def test_tier_order_and_tier_steps_in_the_shipped_layout(self):
        """One server is enough for every tier; LAB_TIER_* overrides the order; "tier:NAME" steps resolve to it."""
        self.env = os.path.join(self.t, "env")
        Path(self.env).write_text("LAB_LLAMA_SERVERS=big=http://10.0.0.1:8080/v1,mid=http://10.0.0.2:8080/v1,tiny=http://10.0.0.3:8080/v1\nLAB_TIER_LONG=big,mid\n")
        self.o.password = "hunter2-very-secret"
        layout = os.path.join(self.t, "layout.json")
        Path(layout).write_text(json.dumps({"combos": [{"name": "coding", "models": ["tier:t2-brain", "tier:t1-long", "tier:t0-fast", "nope/x"]}]}))
        r = self.run_tool("--layout", layout)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        made = {c["name"]: [m.split("/")[0] for m in c["models"]] for c in self.o.combos}
        self.assertEqual((made["t0-fast"], made["t1-long"], made["t2-brain"]), (["tiny", "mid"], ["big", "mid"], ["big", "mid"]))
        self.assertEqual(made["coding"], ["big", "tiny"], "two tiers on one server are one step")

    def test_a_named_model_is_registered_and_used_by_the_tiers(self):
        self.o.password = "hunter2-very-secret"
        self.env = os.path.join(self.t, "env")
        Path(self.env).write_text("LAB_AI_ENDPOINTS=omniroute=http://omniroute:20128/v1|t2-brain\n"
                                  "LAB_LLAMA_SERVERS=main=http://10.0.0.1:11434/v1|org/some-model:8b\n")
        for _ in range(2):                                      # the second run adds nothing
            r = self.run_tool()
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.o.nodes[0]["baseUrl"], "http://10.0.0.1:11434/v1", "the model is not part of the address")
        self.assertEqual(list(self.o.pmodels.values()), [["org/some-model:8b"]])
        self.assertEqual({c["name"]: c["models"] for c in self.o.combos}["t2-brain"], ["main/org/some-model:8b"])

    def test_claude_ceiling_on_a_dashboard_made_anthropic_node_and_the_key_fence(self):
        """A Claude key added in the dashboard as an Anthropic-compatible node: t3-haiku/t3-sonnet on its prefix, the two
        models with output caps, effort forced to medium (idempotent), and --key-policy fences every key; never Opus."""
        self.env = os.path.join(self.t, "env")
        Path(self.env).write_text("LAB_AI_ENDPOINTS=omniroute=http://omniroute:20128/v1|t2-brain,claude\nLAB_LLAMA_SERVERS=brain=http://192.168.1.40:8080/v1,pve=http://192.168.1.30:8080/v1,gpu1=http://192.168.1.20:8080/v1\nLAB_AI_KEYS=brain=brain-k-123,omniroute=x\n")
        self.o.password = "hunter2-very-secret"
        node = "anthropic-compatible-1234"
        self.o.conns = [{"id": "conn-bb", "provider": node, "isActive": True,
                         "providerSpecificData": {"prefix": "big-brain", "baseUrl": "https://api.anthropic.com/v1"}}]
        self.o.keys, self.o.extra_models = ["labxdr", "oneui", "lab-mcp", "lab-admin"], ["ddgw/gpt-5.4-mini", "mmcode/MiniMax-M3", "auto/coding", "no-think/x"]
        r = self.run_tool("--key-policy")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.o.pmodels[node], ["claude-haiku-5-5", "claude-sonnet-5-5"])
        self.assertEqual(sorted((b["modelId"], b["maxOutputTokenOverride"]) for p, b in self.o.puts if p == "/api/provider-models"),
                         [("claude-haiku-5-5", 8192), ("claude-sonnet-5-5", 16384)])
        self.assertEqual(sorted(r_["sourceEffort"] for r_ in self.o.rules), ["high", "max", "missing", "ultra", "xhigh"])
        self.assertTrue(all(r_["connectionId"] == "conn-bb" and r_["targetEffort"] == "medium" and r_["effortMode"] == "force" for r_ in self.o.rules))
        made = {c["name"]: c["models"] for c in self.o.combos}
        self.assertEqual((made["t3-haiku"], made["t3-sonnet"]), (["big-brain/claude-haiku-5-5"], ["big-brain/claude-sonnet-5-5"]))
        self.assertNotIn("opus", json.dumps(made) + json.dumps(self.o.patches))
        fence = {p.rsplit("/", 1)[1]: b for p, b in self.o.patches if p.startswith("/api/keys/")}
        self.assertEqual([m for m in fence["id-labxdr"]["allowedModels"] if not m.startswith("big-brain/")], ["brain/*", "pve/*", "gpu1/*"],
                         "lab data: local models and Claude only")
        self.assertIn("big-brain/claude-sonnet-5-5-medium", fence["id-labxdr"]["allowedModels"], "the console's Sonnet choice works")
        o = fence["id-oneui"]
        self.assertEqual((o["modelAccessMode"], o["allowAutoCombos"], o["usageLimitEnabled"], o["dailyUsageLimitUsd"]), ("restricted", False, True, 2))
        self.assertIn("ddgw/*", o["allowedModels"]); self.assertIn("big-brain/claude-sonnet-5-5-medium", o["allowedModels"])
        self.assertFalse([m for m in o["allowedModels"] if m.startswith(("auto", "no-think")) or m.endswith(("-high", "-xhigh"))])
        self.assertEqual([m for m in fence["id-lab-mcp"]["allowedModels"] if not m.startswith("big-brain/")], ["brain/*", "pve/*", "gpu1/*"],
                         "lab-mcp carries lab data: no free web provider")
        self.assertIn("big-brain/claude-sonnet-5-5-medium", fence["id-lab-mcp"]["allowedModels"])
        self.assertEqual(fence["id-lab-admin"]["allowedModels"], fence["id-lab-mcp"]["allowedModels"], "the console's assistant: local models and Claude only")
        price = next(b for p, b in self.o.patches if p == "/api/pricing")
        self.assertEqual(price["openai-compatible-chat-lab-brain"]["brain"]["input"], 0, "local models priced at $0")
        self.assertEqual(price[node]["claude-sonnet-5-5-medium"], {"input": 2, "output": 10}, "Claude at Anthropic's rates")
        self.assertNotIn("long_context", price[node]["claude-haiku-5-5"])
        self.assertEqual(price[node]["claude-haiku-5-5"]["input"], 0.1, "never $0 for Claude, even when unpriced usage lists it")
        self.assertEqual(sorted(n["prefix"] for n in self.o.nodes), ["brain", "gpu1", "pve"], "OmniRoute-only endpoints: the servers of LAB_LLAMA_SERVERS")
        self.assertEqual(next(c for c in self.o.conns if "brain" in c["provider"])["apiKey"], "brain-k-123", "their keys from LAB_AI_KEYS")
        n = len(self.o.rules)
        self.o.rules = [dict(x, enabled=True) for x in self.o.rules]
        r = self.run_tool()
        self.assertEqual(len(self.o.rules), n, "a second run adds no rule")


if __name__ == "__main__":
    unittest.main(verbosity=1)

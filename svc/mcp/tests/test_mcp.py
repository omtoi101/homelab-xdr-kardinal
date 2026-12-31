"""lab-mcp against fakes of labxdr's read API, Prometheus and OmniRoute.

1. transport: bearer per client (hashes only), Origin refused, notifications 202, batches, GET 405, body limits;
2. tools: filters and limits, read-only (never labxdr's /ops), redaction of anything secret-shaped, local-only ask;
3. escalate: graded locally, checks to haiku, hard+stuck to sonnet, never above, cap, grader down -> haiku, size cap,
   daily budget refuses before calling Claude, the ledger never holds prompt text;
4. stdio and the `hash` command.
"""
import hashlib, json, os, subprocess, sys, tempfile, threading, unittest, urllib.error, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
SVC = HERE.parent
sys.path.insert(0, str(SVC))
from labmcp import server, tools as T  # noqa: E402

READ = "xdr-read-token-123"
OMNI = "omni-mcp-key-456"


class Fake:
    """labxdr + Prometheus + OmniRoute in one server, recording every request."""

    def __init__(self):
        self.calls, self.chats, self.grade = [], [], '{"difficulty": 2, "reason": "routine"}'
        self.claude_fail = False
        f = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def send(self, code, obj):
                b = json.dumps(obj).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(b)))
                self.end_headers()
                self.wfile.write(b)

            def do_GET(self):
                f.calls.append(("GET", self.path, self.headers.get("Authorization")))
                p = self.path.split("?")[0]
                if p.startswith("/api/v1/") and p.split("/")[3] in ("summary", "findings", "review", "resources", "activity", "attack"):
                    if self.headers.get("Authorization") != f"Bearer {READ}":
                        return self.send(401, {"error": "no"})
                    what = p.split("/")[3]
                    return self.send(200, {
                        "summary": {"hosts": {"gpu1": {"offline": False, "findings": {"HIGH": 2}}, "pve": {"offline": True}}, "open_actions": [{"id": "a"}]},
                        "findings": {"gpu1": [{"id": "1", "severity": "LOW", "area": "ssh", "text": "x"},
                                               {"id": "2", "severity": "HIGH", "area": "cve", "text": "CVE-1 kernel"},
                                               {"id": "3", "severity": "HIGH", "area": "docker", "text": "sock password=hunter2secret"}],
                                     "pve": [{"id": "4", "severity": "MED", "area": "cve", "text": "CVE-2"}]},
                        "review": {"actions": [{"id": "a1", "host": "gpu1", "verb": "config.change", "state": "pending", "approval": {"code": "SECRET-CODE"}}]},
                        "resources": {"hosts": [{"host": "gpu1", "disks": []}, {"host": "pve", "disks": []}]},
                        "activity": [{"host": "gpu1", "kind": "detection", "msg": "m"}],
                        "attack": {"days": 30, "window_minutes": 60, "techniques": [{"host": "gpu1", "technique": "T1110", "count": 2}, {"host": "pve", "technique": "T1071", "count": 1}]},
                    }[what])
                if p == "/api/v1/query":
                    q = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)["query"][0]
                    res = [{"metric": {"service": "labxdr"}, "value": [0, "1"]}, {"metric": {"service": "hermes-omni"}, "value": [0, "0"]}]
                    if q == "bad(":
                        return self.send(400, {"status": "error", "error": "parse error"})
                    return self.send(200, {"status": "success", "data": {"resultType": "vector", "result": res}})
                if p == "/api/v1/alerts":
                    return self.send(200, {"status": "success", "data": {"alerts": [{"labels": {"alertname": "DiskFull", "severity": "warning", "host": "pve"},
                                                                                    "state": "firing", "annotations": {"summary": "disk"}, "activeAt": "t"}]}})
                if p == "/v1/models":
                    return self.send(200, {"data": [{"id": "t2-brain"}, {"id": "t3-haiku"}, {"id": "brain/brain"}, {"id": "auto/coding"}]})
                self.send(404, {})

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)))
                f.calls.append(("POST", self.path, self.headers.get("Authorization")))
                if self.path != "/v1/chat/completions" or self.headers.get("Authorization") != f"Bearer {OMNI}":
                    return self.send(404, {})
                f.chats.append(body)
                if body["model"] == "t2-brain" and "grade" in body["messages"][0]["content"]:
                    if f.grade is None:
                        return self.send(503, {"error": {"message": "brain down"}})
                    return self.send(200, {"choices": [{"message": {"content": "<think>hm</think>" + f.grade}}], "usage": {}, "model": "brain"})
                if body["model"].startswith("t3") and f.claude_fail:
                    return self.send(400, {"error": {"message": "credit balance is too low"}})
                return self.send(200, {"choices": [{"message": {"content": f"answer from {body['model']}"}}],
                                       "usage": {"prompt_tokens": 1000, "completion_tokens": 200, "total_tokens": 1200}, "model": body["model"]})

        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=self.srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.srv.server_address[1]}"


class Base(unittest.TestCase):
    def setUp(self):
        self.fake = Fake()
        self.addCleanup(self.fake.srv.shutdown)
        self.state = tempfile.mkdtemp(prefix="mcp-")
        self.toks = os.path.join(self.state, "tokens")
        Path(self.toks).write_text("# clients\nclaude-code:%s\nhermes:%s\n" % (hashlib.sha256(b"tok-claude-0123456789abcdef").hexdigest(),
                                                                              hashlib.sha256(b"tok-hermes-0123456789abcdef").hexdigest()))
        self.env = {"LABXDR_URL": self.fake.url, "LABXDR_READ_TOKEN": READ, "PROMETHEUS_URL": self.fake.url, "OMNIROUTE_URL": self.fake.url,
                    "LAB_MCP_OMNIROUTE_KEY": OMNI, "LAB_MCP_STATE": self.state, "LAB_MCP_TOKENS_FILE": self.toks,
                    "LAB_MCP_CLAUDE_DAILY_CALLS": "3", "LAB_MCP_CLAUDE_DAILY_USD": "1"}
        p = mock.patch.dict(os.environ, self.env)
        p.start()
        self.addCleanup(p.stop)
        self.mcp = server.build()
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), server.make_handler(self.mcp, self.toks, {"https://allowed.example"}))
        threading.Thread(target=self.srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
        self.addCleanup(self.srv.shutdown)
        self.url = f"http://127.0.0.1:{self.srv.server_address[1]}/mcp"
        self.n = 0

    def post(self, body, tok="tok-claude-0123456789abcdef", headers=None):
        h = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
        if tok:
            h["Authorization"] = f"Bearer {tok}"
        h.update(headers or {})
        req = urllib.request.Request(self.url, data=json.dumps(body).encode(), headers=h, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=20) as r:
                raw = r.read()
                return r.status, json.loads(raw) if raw else None, dict(r.headers)
        except urllib.error.HTTPError as e:
            with e:
                raw = e.read()
                return e.code, json.loads(raw) if raw else None, dict(e.headers)

    def call(self, name, args=None, tok="tok-claude-0123456789abcdef"):
        self.n += 1
        code, d, _ = self.post({"jsonrpc": "2.0", "id": self.n, "method": "tools/call", "params": {"name": name, "arguments": args or {}}}, tok)
        self.assertEqual(code, 200, d)
        r = d["result"]
        return json.loads(r["content"][0]["text"]) if r["content"][0]["text"].startswith(("{", "[")) else r["content"][0]["text"], r["isError"], r


class Transport(Base):
    def test_auth_origin_and_protocol(self):
        init = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t"}}}
        code, d, h = self.post(init, tok=None)
        self.assertEqual(code, 401); self.assertIn("Bearer", h.get("WWW-Authenticate", ""))
        self.assertEqual(self.post(init, tok="wrong-token-0123456789abcdef")[0], 401)
        self.assertEqual(self.post(init, headers={"Origin": "http://evil.example"})[0], 403, "DNS rebinding: a browser origin is refused")
        self.assertEqual(self.post(init, headers={"Origin": "https://allowed.example"})[0], 200)
        code, d, _ = self.post(init)
        self.assertEqual((code, d["result"]["protocolVersion"], d["result"]["serverInfo"]["name"]), (200, "2025-06-18", "lab-mcp"))
        self.assertEqual(self.post(dict(init, params={"protocolVersion": "1999-01-01"}))[1]["result"]["protocolVersion"], server.PROTOCOLS[0])
        self.assertEqual(self.post({"jsonrpc": "2.0", "method": "notifications/initialized"})[0], 202)
        code, d, _ = self.post({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        names = [t["name"] for t in d["result"]["tools"]]
        self.assertIn("escalate", names); self.assertIn("lab_findings", names)
        self.assertFalse([n for n in names if any(w in n for w in ("approve", "reject", "run", "exec", "restart", "delete"))], "no action tools")
        for t in d["result"]["tools"]:
            self.assertEqual(t["inputSchema"]["type"], "object")
        code, d, _ = self.post([{"jsonrpc": "2.0", "id": 3, "method": "ping"}, {"jsonrpc": "2.0", "method": "notifications/x"}])
        self.assertEqual((code, d), (200, [{"jsonrpc": "2.0", "id": 3, "result": {}}]))
        self.assertEqual(self.post({"jsonrpc": "2.0", "id": 4, "method": "nope"})[1]["error"]["code"], -32601)
        self.assertEqual(self.post({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": [1]})[1]["error"]["code"], -32602)
        code, d, _ = self.post({"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": ["x"], "arguments": {}}})
        self.assertEqual((code, d["result"]["isError"]), (200, True), "an unhashable name is an error result, not a reset")
        req = urllib.request.Request(self.url, headers={"Authorization": "Bearer tok-hermes-0123456789abcdef"})
        with self.assertRaises(urllib.error.HTTPError) as cm:
            urllib.request.urlopen(req, timeout=5)
        self.assertEqual(cm.exception.code, 405)
        audit = Path(self.state, "audit.jsonl").read_text()
        self.assertIn('"denied": "bad or missing bearer"', audit)
        self.assertNotIn("wrong-token", audit)


class ToolsTest(Base):
    def test_read_tools(self):
        d, err, _ = self.call("lab_summary", {"host": "GPU1"})
        self.assertEqual((list(d["hosts"]), d["open_actions"], err), (["gpu1"], 1, False))
        d, _, _ = self.call("lab_findings", {"severity": "HIGH", "limit": 1})
        self.assertEqual((d["matched"], d["shown"]), (2, 1))
        d, _, _ = self.call("lab_findings", {"area": "cve"})
        self.assertEqual(sorted(f["id"] for fs in d["findings"].values() for f in fs), ["2", "4"])
        d, _, raw = self.call("lab_findings", {"contains": "sock"})
        self.assertNotIn("hunter2secret", raw["content"][0]["text"]); self.assertIn("[redacted]", raw["content"][0]["text"])
        self.assertNotIn("hunter2secret", json.dumps(raw.get("structuredContent")))
        d, _, _ = self.call("lab_review")
        self.assertEqual(d["actions"][0]["id"], "a1"); self.assertNotIn("SECRET-CODE", json.dumps(d), "no approval data")
        self.assertEqual([h["host"] for h in self.call("lab_resources", {"host": "pve"})[0]["hosts"]], ["pve"])
        self.assertEqual(self.call("lab_alerts")[0]["firing"], 1)
        d, err, _ = self.call("lab_attack", {"host": "pve"})
        self.assertEqual(([r["technique"] for r in d["techniques"]], d["chains"], err), (["T1071"], [], False))
        self.assertEqual(self.call("lab_services")[0]["services"]["hermes-omni"]["running"], 0)
        d, err, _ = self.call("lab_query", {"query": "x" * 501})
        self.assertTrue(err)
        d, err, _ = self.call("lab_query", {"query": "bad("})
        self.assertTrue(err); self.assertIn("parse error", d["error"])
        d, _, _ = self.call("gateway_models")
        self.assertEqual((d["combos"], d["models"]), (["t2-brain", "t3-haiku"], ["brain/brain"]))
        self.assertTrue(self.call("nope")[1])
        for m, p, auth in self.fake.calls:
            self.assertNotIn("/ops", p, "never labxdr's ops route")
            self.assertTrue(m == "GET" or p == "/v1/chat/completions", (m, p))

    def test_ask_local_is_local_only_and_redacts(self):
        d, err, _ = self.call("ask_local", {"prompt": "hi", "combo": "ddg-chat"})
        self.assertTrue(err)
        d, err, _ = self.call("ask_local", {"prompt": "why does API_KEY=abcdef123456 fail?", "combo": "t0-fast"})
        self.assertEqual((d["answer"], err), ("answer from t0-fast", False))
        self.assertNotIn("abcdef123456", json.dumps(self.fake.chats[-1]))

    def test_unexpected_backend_shape_is_an_error_not_a_crash(self):
        self.mcp.tools.lab.models = lambda: (_ for _ in ()).throw(AttributeError("'list' object has no attribute 'get'"))
        d, err, _ = self.call("gateway_models")
        self.assertTrue(err); self.assertIn("AttributeError", d["error"])

    def test_tool_without_backend_config_says_so(self):
        with mock.patch.dict(os.environ, {"LAB_MCP_OMNIROUTE_KEY": ""}):
            t = T.Tools(__import__("labmcp.backends", fromlist=["Lab"]).Lab(), None)
            out, err = t.call("gateway_models", {})
        self.assertTrue(err); self.assertIn("LAB_MCP_OMNIROUTE_KEY", out["error"])


class Escalation(Base):
    def models(self):
        return [c["model"] for c in self.fake.chats]

    def test_grading_routes_and_never_above_sonnet(self):
        d, err, _ = self.call("escalate", {"question": "check this audit summary against its findings", "why": "check"})
        self.assertEqual((d["tier"], d["difficulty"], err), ("t3-haiku", None, False))
        self.assertEqual(self.models(), ["t3-haiku"], "a check is not graded: straight to haiku")
        self.fake.chats.clear(); self.fake.grade = '{"difficulty": 5, "reason": "deep"}'
        d, _, _ = self.call("escalate", {"question": "why does the race still happen", "why": "stuck", "tried": "locks, retries"})
        self.assertEqual((d["tier"], d["difficulty"], self.models()), ("t3-sonnet", 5, ["t2-brain", "t3-sonnet"]))
        self.assertEqual(self.fake.chats[0]["temperature"], 0)
        self.fake.chats.clear(); self.fake.grade = '{"difficulty": 2}'
        self.assertEqual(self.call("escalate", {"question": "q", "why": "stuck"})[0]["tier"], "t3-haiku", "easy even when stuck")
        self.assertTrue(all("opus" not in m and "fable" not in m for m in self.models()))

    def test_cap_grader_down_size_budget_and_ledger(self):
        self.fake.grade = '{"difficulty": 5}'
        self.assertEqual(self.call("escalate", {"question": "q", "why": "hard", "cap": "haiku"})[0]["tier"], "t3-haiku")
        self.fake.grade = None
        d, _, _ = self.call("escalate", {"question": "q2", "why": "hard"})
        self.assertEqual((d["tier"], d["difficulty"]), ("t3-haiku", None), "grader down: the cheap side")
        d, err, _ = self.call("escalate", {"question": "x" * 13000, "why": "check"})
        self.assertTrue(err); self.assertIn("over 12000", d["error"])
        self.assertTrue(self.call("escalate", {"question": "q", "why": "because"})[1])
        n = len(self.fake.chats)
        d, _, _ = self.call("escalate", {"question": "my password=supersecret99 leaks", "why": "check"})
        self.assertNotIn("supersecret99", json.dumps(self.fake.chats[-1]))
        d, err, _ = self.call("escalate", {"question": "one more", "why": "check"})
        self.assertTrue(err); self.assertIn("budget is spent", d["error"])
        self.assertEqual(len(self.fake.chats), n + 1, "refused before any model call")
        ledger = Path(self.state, "escalations.jsonl").read_text()
        self.assertEqual(ledger.count("\n"), 3)
        for word in ("supersecret", "q2", "my password"):
            self.assertNotIn(word, ledger, "the ledger holds no prompt text")
        b, _, _ = self.call("escalation_budget")
        self.assertEqual((b["calls"], b["calls_left"]), (3, 0))
        self.assertGreater(b["usd"], 0)

    def test_claude_refusal_is_reported_and_costs_no_budget(self):
        self.fake.claude_fail = True
        for _ in range(5):
            d, err, _ = self.call("escalate", {"question": "q", "why": "summary"})
            self.assertTrue(err); self.assertIn("credit balance", d["error"])
        self.assertEqual(self.call("escalation_budget")[0]["calls"], 0, "failures spend nothing (daily calls = 3)")

    def test_concurrent_calls_reserve_their_slot(self):
        import concurrent.futures, time as _t
        slow = self.mcp.tools.esc.lab.chat

        def chat(*a, **k):
            _t.sleep(0.5)
            return slow(*a, **k)
        self.mcp.tools.esc.lab.chat = chat
        with concurrent.futures.ThreadPoolExecutor(6) as ex:
            res = list(ex.map(lambda i: self.mcp.tools.call("escalate", {"question": f"q{i}", "why": "check"}, "t")[0], range(6)))
        self.assertEqual(sum(1 for r in res if "answer" in r), 3, "daily calls = 3, however many arrive at once")
        self.assertEqual(sum(1 for r in res if "budget is spent" in r.get("error", "")), 3)


class Cli(unittest.TestCase):
    def test_stdio_and_hash(self):
        tool = str(SVC / "lab-mcp")
        r = subprocess.run([sys.executable, "-I", tool, "hash", "oneui"], input="t" * 30 + "\n", capture_output=True, text=True, timeout=30)
        self.assertEqual(r.stdout.strip(), "oneui:" + hashlib.sha256(b"t" * 30).hexdigest())
        self.assertNotEqual(subprocess.run([sys.executable, "-I", tool, "hash", "x"], input="short\n", capture_output=True, text=True).returncode, 0)
        msgs = [{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}},
                {"jsonrpc": "2.0", "method": "notifications/initialized"}, {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}]
        r = subprocess.run([sys.executable, "-I", tool, "stdio"], input="\n".join(json.dumps(m) for m in msgs) + "\nnot json\n",
                           capture_output=True, text=True, timeout=30, env=dict(os.environ, LAB_MCP_STATE=tempfile.mkdtemp()))
        out = [json.loads(x) for x in r.stdout.splitlines()]
        self.assertEqual([o.get("id") for o in out], [1, 2, None])
        self.assertEqual(out[2]["error"]["code"], -32700)


class Static(unittest.TestCase):
    def test_stdlib_only_non_root_image(self):
        for f in (SVC / "labmcp").glob("*.py"):
            src = f.read_text()
            for mod in ("requests", "httpx", "fastapi", "mcp"):
                self.assertNotIn(f"import {mod}\n", src, f)
        d = (SVC / "Dockerfile").read_text()
        self.assertIn("USER labmcp", d); self.assertNotIn("pip install", d)


if __name__ == "__main__":
    unittest.main(verbosity=1)

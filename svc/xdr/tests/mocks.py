"""Mock Discord (REST v10), Slack Web API and an OpenAI-compatible LLM, each on 127.0.0.1:0 in a thread.

They implement only what labxdr calls, with the real shapes: Discord reaction lists of user objects, a 429 with
`retry_after`, Slack `{ok, error}` envelopes and `reactions.get` message.reactions, `/chat/completions` choices.
Tests drive approvals by adding reactions as a given user id.
"""
import json, threading, urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class _Base:
    def __init__(self):
        mock = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _body(self):
                n = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(n) if n else b""
                try:
                    return json.loads(raw) if raw else {}
                except ValueError:
                    return {}

            def _send(self, code, obj, headers=None):
                b = json.dumps(obj).encode() if obj is not None else b""
                self.send_response(code)
                for k, v in (headers or {}).items():
                    self.send_header(k, v)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(b)))
                self.end_headers()
                self.wfile.write(b)

            def do_GET(self):
                mock.handle(self, "GET", None)

            def do_POST(self):
                mock.handle(self, "POST", self._body())

            def do_PUT(self):
                mock.handle(self, "PUT", self._body())

        self.lock = threading.Lock()
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.srv.daemon_threads = True
        threading.Thread(target=self.srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.srv.server_address[1]}"

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()


class Discord(_Base):
    BOT, TOKEN = "999", "discord-test-token"

    def __init__(self):
        self.messages, self.reactions, self.calls, self.rate_limit_next = [], {}, [], 0
        super().__init__()

    def react(self, mid, emoji, user):
        with self.lock:
            self.reactions.setdefault((str(mid), emoji), []).append(str(user))

    def handle(self, h, method, body):
        path = urllib.parse.unquote(h.path.split("?")[0])
        with self.lock:
            self.calls.append((method, path))
            if h.headers.get("Authorization") != "Bot " + self.TOKEN:
                return h._send(401, {"message": "401: Unauthorized", "code": 0})
            if self.rate_limit_next > 0:
                self.rate_limit_next -= 1
                return h._send(429, {"message": "You are being rate limited.", "retry_after": 0.05, "global": False})
            if path == "/api/v10/users/@me":
                return h._send(200, {"id": self.BOT, "username": "labxdr"})
            parts = path.split("/")
            if method == "POST" and path.endswith("/messages"):
                mid = str(1000 + len(self.messages))
                self.messages.append(dict(body, id=mid, channel=parts[4]))
                return h._send(200, {"id": mid, "channel_id": parts[4]})
            if "/reactions/" in path:
                mid, emoji = parts[6], parts[8]
                if not any(m["id"] == mid for m in self.messages):
                    return h._send(404, {"message": "Unknown Message", "code": 10008})
                if method == "PUT":
                    self.reactions.setdefault((mid, emoji), []).append(self.BOT)
                    return h._send(204, None)
                return h._send(200, [{"id": u, "username": f"u{u}"} for u in self.reactions.get((mid, emoji), [])])
            return h._send(404, {"message": "404: Not Found"})


class Slack(_Base):
    BOT, TOKEN = "UBOT", "xoxb-test"

    def __init__(self):
        self.messages, self.reactions, self.calls = [], {}, []
        super().__init__()

    def react(self, ts, name, user):
        with self.lock:
            self.reactions.setdefault((ts, name), []).append(user)

    def handle(self, h, method, body):
        path = h.path.split("?")[0].rsplit("/", 1)[-1]
        q = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(h.path).query))
        with self.lock:
            self.calls.append((method, path))
            if h.headers.get("Authorization") != "Bearer " + self.TOKEN:
                return h._send(200, {"ok": False, "error": "invalid_auth"})
            if path == "auth.test":
                return h._send(200, {"ok": True, "user_id": self.BOT})
            if path == "chat.postMessage":
                ts = f"1700000000.{len(self.messages):06d}"
                self.messages.append(dict(body, ts=ts))
                return h._send(200, {"ok": True, "ts": ts, "channel": body.get("channel")})
            if path == "reactions.add":
                self.reactions.setdefault((body["timestamp"], body["name"]), []).append(self.BOT)
                return h._send(200, {"ok": True})
            if path == "reactions.get":
                ts = q.get("timestamp")
                if not any(m["ts"] == ts for m in self.messages):
                    return h._send(200, {"ok": False, "error": "message_not_found"})
                rs = [{"name": n, "users": us, "count": len(us)} for (t, n), us in self.reactions.items() if t == ts]
                msg = {"type": "message", "ts": ts}
                if rs:
                    msg["reactions"] = rs
                return h._send(200, {"ok": True, "type": "message", "message": msg})
            return h._send(200, {"ok": False, "error": "unknown_method"})


class LLM(_Base):
    def __init__(self, reply='{"priority": 4, "risk": "low", "recommend": "approve", "note": "Tightens a secrets file; nothing reads it as another user."}'):
        self.reply, self.calls = reply, []
        super().__init__()

    def handle(self, h, method, body):
        with self.lock:
            self.calls.append(body)
        if h.path.rstrip("/").endswith("/chat/completions"):
            return h._send(200, {"id": "x", "object": "chat.completion", "choices": [{"index": 0, "message": {"role": "assistant", "content": self.reply}, "finish_reason": "stop"}]})
        return h._send(404, {"error": "nope"})


class Anthropic(_Base):
    """The Claude Messages API: x-api-key + anthropic-version, content blocks (thinking first, then text), stop_reason."""

    def __init__(self, key="sk-ant-test", reply='{"priority": 3, "risk": "medium", "recommend": "review", "note": "From Claude."}', refuse=False):
        self.key, self.reply, self.refuse, self.calls = key, reply, refuse, []
        super().__init__()

    def handle(self, h, method, body):
        with self.lock:
            self.calls.append({"path": h.path, "headers": {k.lower(): v for k, v in h.headers.items()}, "body": body})
        if h.headers.get("x-api-key") != self.key:
            return h._send(401, {"type": "error", "error": {"type": "authentication_error", "message": "invalid x-api-key"}})
        if not h.headers.get("anthropic-version"):
            return h._send(400, {"type": "error", "error": {"type": "invalid_request_error", "message": "anthropic-version header is required"}})
        if method == "GET" and h.path == "/v1/models":
            return h._send(200, {"data": [{"id": "claude-opus-5-5"}, {"id": "claude-haiku-5-5"}], "has_more": False})
        if method == "POST" and h.path == "/v1/messages":
            if "temperature" in body:
                return h._send(400, {"type": "error", "error": {"type": "invalid_request_error", "message": "temperature is not supported"}})
            if self.refuse:
                return h._send(200, {"content": [], "stop_reason": "refusal", "stop_details": {"type": "refusal", "category": "cyber"}})
            return h._send(200, {"content": [{"type": "thinking", "thinking": ""}, {"type": "text", "text": self.reply}], "stop_reason": "end_turn"})
        return h._send(404, {"type": "error", "error": {"type": "not_found_error", "message": "nope"}})


class Loki(_Base):
    """Loki push API: POST /loki/api/v1/push {streams:[{stream:{labels}, values:[[ns, line]]}]}. `down` = answer 503."""

    def __init__(self):
        self.pushes, self.down, self.auth = [], False, []
        super().__init__()

    def handle(self, h, method, body):
        with self.lock:
            self.auth.append(h.headers.get("Authorization"))
            if self.down:
                return h._send(503, {"error": "ingester not ready"})
            if method == "POST" and h.path == "/loki/api/v1/push":
                self.pushes.append(body)
                return h._send(204, None)
        return h._send(404, {"error": "nope"})

    def lines(self):
        with self.lock:
            return [(s["stream"], v) for p in self.pushes for s in p.get("streams", []) for v in s["values"]]

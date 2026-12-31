"""Stand-in for llama-server: /health (public), /props (key-gated), /v1/chat/completions with a REAL context limit.
Tokens are counted at 2.5 chars/token, stricter than the 3 the tool assumes, so a pass means real headroom."""
import json
import math
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class Mock:
    def __init__(self, n_ctx, key="", hide_ctx=False, answer=None):
        self.n_ctx, self.key, self.hide_ctx, self.answer = n_ctx, key, hide_ctx, answer
        self.records = []                       # one dict per chat call
        self.lock = threading.Lock()
        mock = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _send(self, code, obj):
                b = json.dumps(obj).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(b)))
                self.end_headers()
                self.wfile.write(b)

            def _authed(self):
                return not mock.key or self.headers.get("Authorization") == "Bearer " + mock.key

            def do_GET(self):
                if self.path == "/health":
                    return self._send(200, {"status": "ok"})
                if self.path == "/props":
                    if not self._authed():
                        return self._send(401, {"error": {"message": "Invalid API Key"}})
                    return self._send(200, {} if mock.hide_ctx else {"default_generation_settings": {"n_ctx": mock.n_ctx}})
                self._send(404, {})

            def do_POST(self):
                if self.path != "/v1/chat/completions":
                    return self._send(404, {})
                if not self._authed():
                    return self._send(401, {"error": {"message": "Invalid API Key"}})
                body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))))
                msgs = body["messages"]
                text = "\n".join(m["content"] for m in msgs)
                pt = int(math.ceil(len(text) / 2.5))
                mt = int(body.get("max_tokens", 256))
                rec = {"prompt_tokens": pt, "max_tokens": mt, "n_ctx": mock.n_ctx, "prompt": text,
                       "auth": self.headers.get("Authorization", ""), "role": "map" if "List ONLY errors" in text else "digest"}
                with mock.lock:
                    mock.records.append(rec)
                if pt + mt > mock.n_ctx:
                    return self._send(400, {"error": {"code": 400, "type": "exceed_context_size_error",
                                                      "message": "the request exceeds the available context size (%d tokens)" % mock.n_ctx}})
                if mock.answer:
                    out = mock.answer(rec)
                elif rec["role"] == "map":
                    hits = [m.group(0)[:90] for m in re.finditer(r"^L\d+: .*(?:ERROR|Traceback).*$", text, re.M)][:8]
                    out = "\n".join(hits) or "NONE"
                else:
                    first = re.search(r"^L(\d+): .*ERROR.*$", text, re.M)
                    out = "<think>hidden reasoning</think>outcome: fail. first failure at L%s. refs L%s" % (
                        first.group(1) if first else "?", first.group(1) if first else "?")
                self._send(200, {"choices": [{"message": {"content": out}}],
                                 "usage": {"prompt_tokens": pt, "completion_tokens": max(1, len(out) // 3)}})

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.url = "http://127.0.0.1:%d" % self.httpd.server_address[1]
        threading.Thread(target=self.httpd.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()

    def stop(self):
        self.httpd.shutdown()
        self.httpd.server_close()

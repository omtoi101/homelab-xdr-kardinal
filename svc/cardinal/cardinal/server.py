"""The cardinal's HTTP API (stdlib). No route changes a host or decides an action: decisions are labxdr's, made by a
human in the console.

  GET  /healthz                                   liveness
  GET  /metrics                                   Prometheus text (bearer CARDINAL_METRICS_TOKEN when set)
  GET  /api/v1/tasks                              every task, the last pass, AI use today (bearer CARDINAL_READ_TOKEN)
  POST /api/v1/tasks/ID/(dismiss|restore|refresh) the console's task operations (bearer CARDINAL_OPS_TOKEN)
  POST /api/v1/proposals                          propose one change a person asked for in the console (same bearer); it is
                                                  checked, put in the outbox and still needs a human's approval in labxdr
  POST /api/v1/cycle                              run a pass now (same bearer)
"""
import hmac, json, re, signal, sys, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .config import secret
from .engine import Engine, ORDER


class Handler(BaseHTTPRequestHandler):
    eng = None
    server_version = "lab-cardinal"
    sys_version = ""

    def log_message(self, fmt, *args):
        sys.stderr.write("cardinal: %s %s\n" % (self.command, self.path.split("?", 1)[0]))

    def _send(self, code, obj, ctype="application/json"):
        body = obj.encode() if isinstance(obj, str) else json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def _bearer(self, env_key):
        """True, False (wrong/missing bearer) or None (no token configured: the route is off)."""
        tok = secret(self.eng.cfg.get(env_key))
        if not tok:
            return None
        got = self.headers.get("Authorization", "")
        return got.startswith("Bearer ") and hmac.compare_digest(got[7:].strip().encode(), tok.encode())

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == "/healthz":
            return self._send(200, {"ok": True})
        if path == "/metrics":
            if self._bearer("metrics_token_env") is False:
                return self._send(401, {"error": "bearer token required"})
            return self._send(200, metrics(self.eng), "text/plain; version=0.0.4")
        if path == "/api/v1/tasks":
            ok = self._bearer("read_token_env")
            if not ok:
                return self._send(401 if ok is False else 403, {"error": "needs CARDINAL_READ_TOKEN and a matching bearer"})
            return self._send(200, self.eng.tasks())
        return self._send(404, {"error": "not found"})

    def do_POST(self):
        path = self.path.split("?", 1)[0]
        m = re.fullmatch(r"/api/v1/tasks/([0-9a-f]{12})/(dismiss|restore|refresh)", path)
        if not m and path not in ("/api/v1/cycle", "/api/v1/proposals"):
            return self._send(404, {"error": "not found"})
        ok = self._bearer("ops_token_env")
        if not ok:
            return self._send(401 if ok is False else 403, {"error": "needs CARDINAL_OPS_TOKEN and a matching bearer"})
        try:
            n = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            n = -1
        if not 0 <= n <= 4096:
            return self._send(413, {"error": "body too large"})
        try:
            body = json.loads(self.rfile.read(n) or b"{}")
        except ValueError:
            return self._send(400, {"error": "bad JSON"})
        body = body if isinstance(body, dict) else {}
        by = re.sub(r"[^A-Za-z0-9._@-]", "", str(body.get("by", "console")))[:40] or "console"
        if path == "/api/v1/cycle":
            self.eng.wake.set()
            return self._send(202, {"queued": "pass"})
        if path == "/api/v1/proposals":
            return self._send(*self.eng.request(body, by))
        code, detail = self.eng.op(m.group(1), m.group(2), by)
        return self._send(code, {"ok": code == 200, "detail": detail})

    def _405(self):
        self._send(405, {"error": "method not allowed"})

    do_PUT = do_DELETE = do_PATCH = do_OPTIONS = _405


def metrics(eng):
    v = eng.tasks()
    out = ["# HELP cardinal_tasks Tasks by state.", "# TYPE cardinal_tasks gauge"]
    for s in ORDER:
        out.append(f'cardinal_tasks{{state="{s}"}} {v["counts"].get(s, 0)}')
    p = v.get("pass") or {}
    out += ["# TYPE cardinal_pass_ok gauge", f"cardinal_pass_ok {1 if p.get('ok') else 0}",
            "# TYPE cardinal_ai_calls_today gauge", "# TYPE cardinal_ai_tokens_today gauge", "# TYPE cardinal_ai_failures_today gauge"]
    for tier, row in sorted((v["ai"].get("today") or {}).items()):
        out.append(f'cardinal_ai_calls_today{{tier="{tier}"}} {row.get("calls", 0)}')
        out.append(f'cardinal_ai_failures_today{{tier="{tier}"}} {row.get("fails", 0)}')
        out.append(f'cardinal_ai_tokens_today{{tier="{tier}",dir="in"}} {row.get("in", 0)}')
        out.append(f'cardinal_ai_tokens_today{{tier="{tier}",dir="out"}} {row.get("out", 0)}')
    out += ["# TYPE cardinal_escalations_left gauge", f"cardinal_escalations_left {v['ai']['escalations_left']}"]
    return "\n".join(out) + "\n"


class Server(ThreadingHTTPServer):
    daemon_threads = True


def make_server(eng):
    host, _, port = eng.cfg["listen"].rpartition(":")
    Handler.eng = eng
    return Server((host or "127.0.0.1", int(port)), Handler)


def serve(cfg, stop=None, loop=True):
    eng = Engine(cfg)
    srv = make_server(eng)
    stop = stop or threading.Event()

    def _term(signum, frame):
        stop.set()
        eng.wake.set()
        threading.Thread(target=srv.shutdown, daemon=True).start()
    try:
        signal.signal(signal.SIGTERM, _term)
    except ValueError:
        pass                                     # not the main thread (tests)
    if loop:
        threading.Thread(target=eng.loop, args=(stop,), daemon=True, name="passes").start()
    sys.stderr.write(f"cardinal: serving on {cfg['listen']} (a pass every {cfg['every_minutes']} min)\n")
    eng.httpd = srv
    try:
        srv.serve_forever()
    finally:
        stop.set()
        eng.save()
    return eng

"""MCP over Streamable HTTP (POST /mcp, JSON responses) and stdio, stdlib only.

Clients: Claude Code (`claude mcp add --transport http`), Hermes (`mcp_servers:` url + headers), Open WebUI (External
Tools, type MCP Streamable HTTP). Each client has its own bearer token; the server keeps only their SHA-256 hashes
(secrets/lab_mcp_tokens, written by deploy/gen-secrets.sh). Every tool call is audited (client, tool, ok; never the
arguments). A request with a browser Origin is refused unless allowed (DNS rebinding).
"""
import hashlib
import hmac
import json
import os
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import VERSION
from .backends import Lab, env
from .escalate import Escalator
from .tools import TOOLS, Tools, as_content

PROTOCOLS = ("2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05")
INSTRUCTIONS = ("The admin homelab, read-only: XDR findings and actions, resources, alerts, services, Prometheus. "
                "Start with lab_summary. Decisions (approve/reject/run) are never made here: only a human in the lab "
                "console. For thinking help use ask_local (free, local); use escalate (Claude, budgeted) only for checks, "
                "large summaries, or after local models failed twice.")
MAX_BODY = 1 << 20


def load_tokens(path):
    """{sha256 hex: client name} from lines `name:sha256hex` (comments and blanks ignored)."""
    out = {}
    try:
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line or line.startswith("#") or ":" not in line:
                    continue
                name, h = line.split(":", 1)
                h = h.strip().lower()
                if len(h) == 64 and all(c in "0123456789abcdef" for c in h):
                    out[h] = name.strip()[:40] or "?"
    except FileNotFoundError:
        pass
    return out


def hash_token(tok):
    return hashlib.sha256(tok.encode()).hexdigest()


class Mcp:
    """The JSON-RPC side, transport-free."""

    def __init__(self, tools, audit=None):
        self.tools, self.audit = tools, audit or (lambda e: None)

    def handle(self, msg, client):
        if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0" or not isinstance(msg.get("method"), str):
            return self._err(msg.get("id") if isinstance(msg, dict) else None, -32600, "invalid request")
        mid, method, params = msg.get("id"), msg["method"], msg.get("params") or {}
        if "id" not in msg:                                   # a notification: nothing to answer
            return None
        if not isinstance(params, dict):
            return self._err(mid, -32602, "params must be an object")
        if method == "initialize":
            want = (params or {}).get("protocolVersion")
            return self._ok(mid, {"protocolVersion": want if want in PROTOCOLS else PROTOCOLS[0],
                                  "capabilities": {"tools": {"listChanged": False}},
                                  "serverInfo": {"name": "lab-mcp", "title": "admin lab", "version": VERSION},
                                  "instructions": INSTRUCTIONS})
        if method == "ping":
            return self._ok(mid, {})
        if method == "tools/list":
            return self._ok(mid, {"tools": TOOLS})
        if method == "tools/call":
            name = (params or {}).get("name")
            t0 = time.time()
            try:
                result, is_error = self.tools.call(name, (params or {}).get("arguments") or {}, client)
            except Exception as e:                            # never a dropped connection: an MCP error result
                result, is_error = {"error": f"internal error: {type(e).__name__}"}, True
            self.audit({"client": client, "tool": str(name)[:60], "ok": not is_error, "ms": int((time.time() - t0) * 1000)})
            content, structured = as_content(result)
            out = {"content": content, "isError": bool(is_error)}
            if structured is not None:
                out["structuredContent"] = structured
            return self._ok(mid, out)
        if method in ("resources/list", "prompts/list"):
            return self._ok(mid, {method.split("/")[0]: []})
        return self._err(mid, -32601, f"method not found: {method}")

    @staticmethod
    def _ok(mid, result):
        return {"jsonrpc": "2.0", "id": mid, "result": result}

    @staticmethod
    def _err(mid, code, msg):
        return {"jsonrpc": "2.0", "id": mid, "error": {"code": code, "message": msg}}


class Audit:
    def __init__(self, path):
        self.path, self.lock = path, threading.Lock()

    def __call__(self, entry):
        entry = dict(entry, ts=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))
        line = json.dumps(entry, sort_keys=True)
        print("audit " + line, flush=True)
        if self.path:
            with self.lock:
                try:
                    os.makedirs(os.path.dirname(self.path), exist_ok=True)
                    with open(self.path, "a", encoding="utf-8") as fh:
                        fh.write(line + "\n")
                except OSError:
                    pass


def make_handler(mcp, tokens_file, origins):
    cache = {"t": 0.0, "tokens": {}}

    def tokens():                                             # re-read at most every 10 s: adding a client needs no restart
        if time.time() - cache["t"] > 10:
            cache["tokens"], cache["t"] = load_tokens(tokens_file), time.time()
        return cache["tokens"]

    class H(BaseHTTPRequestHandler):
        server_version = "lab-mcp"
        sys_version = ""

        def log_message(self, *a):
            pass

        def send(self, code, obj=None, extra=None):
            b = b"" if obj is None else json.dumps(obj).encode()
            self.send_response(code)
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            if obj is not None:
                self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(b)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            if b:
                self.wfile.write(b)

        def client(self):
            auth = self.headers.get("Authorization") or ""
            if not auth.lower().startswith("bearer "):
                return None
            h = hash_token(auth[7:].strip())
            for known, name in tokens().items():
                if hmac.compare_digest(known, h):
                    return name
            return None

        def guard(self):
            origin = self.headers.get("Origin")
            if origin and origin not in origins:
                self.send(403, {"error": "origin not allowed"})
                return None
            c = self.client()
            if not c:
                mcp.audit({"client": None, "tool": None, "ok": False, "denied": "bad or missing bearer", "peer": self.client_address[0]})
                self.send(401, {"error": "bearer token required"}, {"WWW-Authenticate": 'Bearer realm="lab-mcp"'})
            return c

        def do_GET(self):
            if self.path == "/healthz":
                return self.send(200, {"ok": True, "version": VERSION})
            if self.path.split("?")[0] == "/mcp":
                if self.guard():
                    self.send(405, {"error": "this server answers POST only (no server-initiated stream)"}, {"Allow": "POST"})
                return
            self.send(404, {"error": "not found"})

        def do_DELETE(self):
            if self.path.split("?")[0] == "/mcp" and self.guard():
                return self.send(405, {"error": "stateless: no session to end"}, {"Allow": "POST"})
            self.send(404, {"error": "not found"})

        def do_POST(self):
            if self.path.split("?")[0] != "/mcp":
                return self.send(404, {"error": "not found"})
            c = self.guard()
            if not c:
                return
            try:
                n = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                n = -1
            if n <= 0 or n > MAX_BODY:
                return self.send(413 if n > MAX_BODY else 400, {"error": "bad body size"})
            try:
                msg = json.loads(self.rfile.read(n))
            except ValueError:
                return self.send(400, Mcp._err(None, -32700, "parse error"))
            if isinstance(msg, list):                         # a batch (2025-03-26)
                out = [r for r in (mcp.handle(m, c) for m in msg[:50]) if r is not None]
                return self.send(200, out) if out else self.send(202)
            r = mcp.handle(msg, c)
            return self.send(202) if r is None else self.send(200, r)

        do_PUT = do_PATCH = lambda self: self.send(405, {"error": "method not allowed"})

    return H


def build():
    lab = Lab()
    state = env("LAB_MCP_STATE", "/var/lib/lab-mcp")
    return Mcp(Tools(lab, Escalator(lab, state)), Audit(os.path.join(state, "audit.jsonl")))


def serve(listen=None):
    host, _, port = (listen or env("LAB_MCP_LISTEN", "127.0.0.1:8095")).rpartition(":")
    origins = {o.strip() for o in env("LAB_MCP_ALLOWED_ORIGINS").split(",") if o.strip()}
    tokens_file = env("LAB_MCP_TOKENS_FILE", "/run/secrets/lab_mcp_tokens")
    if not load_tokens(tokens_file):
        print(f"lab-mcp: no client tokens in {tokens_file}: every request will be refused (deploy/gen-secrets.sh writes it)", file=sys.stderr)
    srv = ThreadingHTTPServer((host or "127.0.0.1", int(port)), make_handler(build(), tokens_file, origins))
    srv.daemon_threads = True
    print(f"lab-mcp {VERSION} on http://{host}:{port}/mcp", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


def stdio(client="stdio"):
    """One JSON-RPC message per line on stdin/stdout (a local client that spawns `lab-mcp stdio`)."""
    mcp = build()
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except ValueError:
            r = Mcp._err(None, -32700, "parse error")
        else:
            r = mcp.handle(msg, client)
        if r is not None:
            sys.stdout.write(json.dumps(r) + "\n")
            sys.stdout.flush()

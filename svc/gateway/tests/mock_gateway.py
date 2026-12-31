"""Mock OpenAI-compatible gateway for testing labtools. Not shipped."""
import json, re, sys
from http.server import BaseHTTPRequestHandler, HTTPServer

CALLS = []

class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0))
        req = json.loads(self.rfile.read(n))
        user = req["messages"][-1]["content"]
        model = req["model"]
        CALLS.append((model, len(user), self.headers.get("Authorization")))
        if user.startswith("Log chunk"):
            errs = re.findall(r"^\s*(\d+): (.*(?:ERROR|Traceback).*)$", user, re.M)
            out = "\n".join("L%s: %s" % (a, b[:60]) for a, b in errs[:8]) or "NONE"
        else:
            out = "outcome: fail. first failure around L%s; refs L5000 L9000. (%s, %d chars in)" % (
                re.findall(r"L(\d+):", user)[:1] or ["?"], model, len(user))
        body = json.dumps({"choices": [{"message": {"content": out}}]}).encode()
        self.send_response(200); self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body))); self.end_headers()
        self.wfile.write(body)
    def do_GET(self):
        body = json.dumps(CALLS).encode()
        self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers()
        self.wfile.write(body)

HTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()

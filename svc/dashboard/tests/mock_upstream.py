"""A tiny stand-in for the XDR read API and cve-intel, for the dashboard tests. Serves fixed JSON, requires a bearer
when one is configured, and can be told to be slow or to fail, so the tests can prove the dashboard degrades."""
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _json(self, code, obj):
        b = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(b)

    def do_GET(self):
        try:
            self._get()
        except (BrokenPipeError, ConnectionResetError):
            pass                                  # the client gave up (a timeout test): not the mock's problem

    def _get(self):
        cfg = self.server.cfg
        if cfg.get("sleep"):
            time.sleep(cfg["sleep"])
        path = self.path.split("?", 1)[0]
        if path == "/boom":
            self.send_response(500)
            self.end_headers()
            return
        if cfg.get("token"):
            if self.headers.get("Authorization") != "Bearer " + cfg["token"]:
                return self._json(401, {"error": "unauthorized"})
        body = cfg["routes"].get(path)
        if body is None:
            return self._json(404, {"error": "not found"})
        if body == "__badjson__":
            raw = b"this is not json"
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
            return
        self._json(200, body)

    do_HEAD = do_GET


class MockUpstream:
    """A mock HTTP server. `routes` maps a path to the JSON body it returns (or "__badjson__")."""

    def __init__(self, routes, token=None, sleep=0.0):
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.srv.cfg = {"routes": routes, "token": token, "sleep": sleep}
        self.port = self.srv.server_address[1]
        self.base = f"http://127.0.0.1:{self.port}"
        self._t = threading.Thread(target=self.srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)

    def __enter__(self):
        self._t.start()
        return self

    def __exit__(self, *a):
        self.srv.shutdown()
        self.srv.server_close()


# Representative XDR summary body (the shape svc/xdr/labxdr/pipeline.Controller.summary returns).
XDR_SUMMARY = {
    "hosts": {
        "homeserver": {"has_agent": True, "last_seen": "2026-11-28T10:00:00Z", "os": "Debian 12", "findings": {"HIGH": 0, "MED": 1}},
        "gpu1": {"has_agent": True, "last_seen": "2026-11-28T10:00:05Z", "findings": {"HIGH": 2}},
        "pve": {"has_agent": True, "last_seen": None, "findings": {}},
        "kali": {"has_agent": False, "last_seen": None, "findings": {"LOW": 3}},
    },
    "open_actions": [
        {"id": "a1b2c3", "host": "gpu1", "verb": "service.stop", "tier": 2, "state": "awaiting", "severity": "HIGH", "finding": "elasticsearch 9200 reachable", "verify": None},
        {"id": "d4e5f6", "host": "homeserver", "verb": "file.chmod", "tier": 1, "state": "approved", "severity": "MED", "finding": "/etc/shadow mode 644", "verify": None},
    ],
    "cycle": {"runs": 12},
}

XDR_ACTIVITY = [
    {"ts": "2026-11-28T10:00:00.000000", "host": "gpu1", "severity": "HIGH", "kind": "detection", "msg": "possible crypto miner: sleep process name xmrig"},
    {"ts": "2026-11-28T10:01:00.000000", "host": "homeserver", "severity": "INFO", "kind": "agent", "msg": "agent online"},
]

CVE_VULNS = {"items": [{"tier": "P1"}, {"tier": "P1"}, {"tier": "P2"}, {"tier": "P3"}], "total": 4, "limit": 100, "offset": 0, "has_more": False}

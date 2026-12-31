"""HTTP front of the dashboard (stdlib ThreadingHTTPServer). Read-only: there is no route that changes anything.

  GET /                     the page (text/html)
  GET /healthz              liveness, always open (container healthcheck)
  GET /api/overview         everything the page needs, aggregated (see sources.build_overview)
  GET /api/events           recent spool events (filters: source,type,host,severity,since,n)
  GET /api/activity         the XDR activity log, proxied (filters: host,kind,severity,since,n)
  GET /api/health           just the service-health tiles (fast)
  GET /metrics              Prometheus text: dashboard_up, services up, events/findings seen

Bind the LAN/WireGuard address only. If a token is configured (config.token_env) it is required on every /api/* and
/metrics request, as `Authorization: Bearer`, `X-Dashboard-Token`, or `?token=`; /healthz and / stay open so the
page can load and then send the token itself.
"""
import hmac
import json
import os
import sys
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import __version__, metrics, sources
from .page import PAGE


class Handler(BaseHTTPRequestHandler):
    server_version = "lab-dashboard/" + __version__
    # An idle or trickling client is dropped after this many seconds instead of holding its thread forever (the
    # server starts one thread per connection; a pile of silent sockets would otherwise exhaust a small container).
    timeout = 15
    sys_version = ""
    ctl = None           # {"cfg":..., "token":...}, set by make_server

    def log_message(self, fmt, *args):
        if os.environ.get("LAB_DASHBOARD_ACCESS_LOG"):
            sys.stderr.write("lab-dashboard: %s %s\n" % (self.address_string(), fmt % args))

    # ------------------------------------------------------------ helpers
    def _send(self, code, obj, ctype="application/json"):
        body = obj.encode("utf-8") if isinstance(obj, str) else json.dumps(obj, separators=(",", ":")).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _authed(self):
        """True when the request may see /api/* and /metrics. Open when no token is configured."""
        want = self.ctl["token"]
        if not want:
            return True
        got = self.headers.get("X-Dashboard-Token", "")
        if not got:
            auth = self.headers.get("Authorization", "")
            if auth.startswith("Bearer "):
                got = auth[7:]
        if not got:
            got = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(self.path).query)).get("token", "")
        return hmac.compare_digest(got.encode(), want.encode())

    def _query(self):
        return dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(self.path).query))

    # ------------------------------------------------------------ routes
    def do_GET(self):
        try:
            self._get()
        except BrokenPipeError:
            pass
        except Exception as e:                      # never a traceback on the wire
            sys.stderr.write(f"lab-dashboard: request failed: {type(e).__name__}: {e}\n")
            try:
                self._send(500, {"error": "internal error"})
            except OSError:
                pass

    do_HEAD = do_GET

    def _get(self):
        path = urllib.parse.urlsplit(self.path).path
        if path == "/healthz":
            return self._send(200, {"ok": True, "service": "lab-dashboard", "version": __version__, "time": int(time.time())})
        if path in ("/", "/index.html"):
            return self._send(200, PAGE, ctype="text/html; charset=utf-8")
        if path == "/favicon.ico":
            return self._send(204, "")
        # everything below needs the token when one is configured
        if path.startswith("/api/") or path == "/metrics":
            if not self._authed():
                return self._send(401, {"error": "a token is required: send Authorization: Bearer, X-Dashboard-Token, or ?token="})
        cfg = self.ctl["cfg"]
        if path == "/api/overview":
            return self._send(200, self.ctl["overview"].get())
        if path == "/api/events":
            q = self._query()
            n = _bounded_int(q.get("n"), cfg.get("event_limit", 300), 1, 5000)
            filters = {k: q.get(k) for k in ("source", "type", "host", "severity", "since") if q.get(k)}
            return self._send(200, sources.read_events(cfg.get("spool"), cfg.get("event_window_days", 3), n, filters))
        if path == "/api/activity":
            return self._send(200, sources.xdr_activity(cfg, self._query(), int(cfg.get("upstream_timeout", 5))))
        if path == "/api/health":
            return self._send(200, {"available": True, "items": sources.service_health(cfg.get("services") or [], int(cfg.get("upstream_timeout", 5)))})
        if path == "/metrics":
            return self._send(200, metrics.render(cfg), ctype="text/plain; version=0.0.4; charset=utf-8")
        self._send(404, {"error": "not found"})

    def _not_allowed(self):
        # The dashboard is strictly read-only: no method but GET/HEAD exists.
        self._send(405, {"error": "method not allowed: this dashboard is read-only"})

    do_POST = do_PUT = do_DELETE = do_PATCH = do_OPTIONS = _not_allowed

    def __getattr__(self, name):
        # Any other method (TRACE, CONNECT, or one nobody has heard of) is refused the same way, instead of the
        # stdlib's 501 "unsupported method": a read-only server answers 405 to everything that is not a read.
        if name.startswith("do_"):
            return self._not_allowed
        raise AttributeError(name)


def _bounded_int(v, default, lo, hi):
    try:
        return max(lo, min(hi, int(v)))
    except (TypeError, ValueError):
        return default


class SharedOverview:
    """The overview, computed at most once per `ttl` seconds however many tabs ask, and once at a time (concurrent
    askers wait for the one computation instead of each sweeping every service). Invisible against a 20 s refresh,
    and it keeps a hung upstream from costing one full timeout per open tab."""

    def __init__(self, cfg, ttl):
        self.cfg, self.ttl = cfg, ttl
        self.lock = threading.Lock()
        self.value, self.at = None, 0.0

    def get(self):
        with self.lock:
            if self.value is None or time.monotonic() - self.at >= self.ttl:
                self.value = sources.build_overview(self.cfg)
                self.at = time.monotonic()
            return self.value


class Server(ThreadingHTTPServer):
    request_queue_size = 128
    daemon_threads = True
    allow_reuse_address = True


def make_server(cfg):
    from .config import _numbers, token
    cfg = _numbers(dict(cfg))
    host, _, port = cfg["listen"].rpartition(":")
    ttl = min(5.0, cfg["refresh_seconds"] / 4)                       # refresh_seconds >= 5, so ttl >= 1.25 s
    # One handler class per server: its config, token and cache never leak into (or get rewired by) another server
    # made in the same process.
    handler = type("BoundHandler", (Handler,), {"ctl": {"cfg": cfg, "token": token(cfg), "overview": SharedOverview(cfg, ttl)}})
    srv = Server((host or "127.0.0.1", int(port)), handler)
    srv.ctl = handler.ctl
    return srv


def serve(cfg):
    import signal
    srv = make_server(cfg)
    bind = "%s:%d" % srv.server_address[:2]
    sys.stderr.write(f"lab-dashboard: serving on {bind} (spool {cfg.get('spool')}, "
                     f"{'token required' if srv.ctl['token'] else 'no token: LAN bind is the control'})\n")

    def stop(*_):
        raise KeyboardInterrupt              # leave serve_forever() on the main thread; the finally block cleans up
    signal.signal(signal.SIGTERM, stop)      # docker/systemd stop: exit at once, not after a 10 s SIGKILL
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()

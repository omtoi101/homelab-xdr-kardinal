"""The start page's web server (stdlib). Read-only: GET and HEAD only, no login, so it answers with names, links and
up/down states, never with findings, tokens or anything that changes the lab.

  GET /                     the page (web/)
  GET /api/page             title, search engine, starting setup, what was looked at
  GET /api/services         the services, in groups
  GET /api/check?id=        is this listed service up (never a URL from the browser)
  GET /fleet                the hosts' load, memory and disks: one fixed Prometheus query
  GET /healthz
"""
import http.client
import ipaddress
import json
import os
import re
import sys
import threading
import time
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import config
from .discover import Lab, log

WEB = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "web")
TYPES = {".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8", ".svg": "image/svg+xml", ".png": "image/png",
         ".woff2": "font/woff2", ".webmanifest": "application/manifest+json"}
FLEET = '{job="labxdr",__name__=~"lab_(host|gpu)_.+|labxdr_(agent_last_seen_seconds|host_info)"}'
LOCAL_NAMES = re.compile(r"(?:[a-z0-9-]+|.+\.(?:lan|local|localhost|internal|home|home\.arpa))\.?", re.I)
EMPTY = {"data": {"result": []}}


class Settings:
    """The settings file, read again when it changes."""

    def __init__(self, path, env=os.environ):
        self.path, self.env, self.stamp, self.lock = path, env, None, threading.Lock()
        self.cfg, self.problem = None, ""
        self()

    def __call__(self):
        try:
            st = os.stat(self.path)
            stamp = (st.st_mtime_ns, st.st_size, st.st_ino)
        except (OSError, TypeError):
            stamp = 0
        with self.lock:
            if stamp != self.stamp:
                self.cfg, self.problem = config.load(self.path, self.env)
                self.stamp = stamp
                if self.problem:
                    log(self.problem)
            return self.cfg


def allowed_host(header, env):
    """Only names that cannot belong to a website: a page without a login must not be readable through a stranger's domain
    that is made to point at it (DNS rebinding)."""
    try:
        name = urllib.parse.urlsplit("//" + (header or "")).hostname or ""
    except ValueError:
        return False
    try:
        ipaddress.ip_address(name)
        return True
    except ValueError:
        pass
    mine = {urllib.parse.urlsplit(env.get("LAB_HOME_PUBLIC_URL", "")).hostname} | {n.lower() for n in re.split(r"[\s,]+", env.get("LAB_HOME_NAMES", "")) if n}
    domain = env.get("LAB_TLS_DOMAIN", "").lower()
    return bool(LOCAL_NAMES.fullmatch(name)) or name in mine or bool(domain and name == "home." + domain)


class Handler(BaseHTTPRequestHandler):
    server_version, sys_version, timeout = "lab-homepage", "", 15

    def log_message(self, fmt, *args):
        pass

    def send(self, code, body, ctype="application/json", cache="no-store"):
        if not isinstance(body, bytes):
            body = json.dumps(body, separators=(",", ":")).encode()
        self.send_response(code)
        for k, v in (("Content-Type", ctype), ("Content-Length", str(len(body))), ("Cache-Control", cache), ("X-Content-Type-Options", "nosniff"),
                     ("Referrer-Policy", "no-referrer"),
                     ("Content-Security-Policy", "default-src 'self'; img-src 'self' https: data:; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'self'")):
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_GET(self):
        try:
            self.route()
        except (BrokenPipeError, ConnectionResetError, TimeoutError):
            pass
        except Exception as e:                 # never a traceback to the browser
            log(f"request failed: {type(e).__name__}: {e}")
            try:
                self.send(500, {"error": "internal error"})
            except OSError:
                pass

    do_HEAD = do_GET

    def __getattr__(self, name):
        if name.startswith("do_"):
            return lambda: self.send(405, {"error": "this page is read-only"})
        raise AttributeError(name)

    def route(self):
        app, url = self.server.app, urllib.parse.urlsplit(self.path)
        if url.path == "/healthz":
            return self.send(200, {"ok": True})
        if not allowed_host(self.headers.get("Host"), app.env):
            return self.send(421, {"error": "this name is not one of the start page's: open it by address, or set LAB_HOME_PUBLIC_URL to it"})
        if url.path == "/api/page":
            return self.send(200, app.page())
        if url.path == "/api/services":
            return self.send(200, app.groups())
        if url.path == "/api/check":
            answer = app.lab.status((urllib.parse.parse_qs(url.query).get("id") or [""])[0])
            return self.send(200 if answer else 404, answer or {"error": "not listed"})
        if url.path == "/fleet":
            return self.send(200, app.fleet())
        return self.file("index.html" if url.path == "/" else urllib.parse.unquote(url.path).lstrip("/"))

    def file(self, name):
        body = self.server.app.files.get(name)
        if body is None:
            return self.send(404, {"error": "not found"})
        self.send(200, body, TYPES[os.path.splitext(name)[1]], "max-age=86400" if name.startswith(("fonts/", "icons/")) else "no-cache")


class App:
    def __init__(self, env=os.environ):
        self.env = env
        self.settings = Settings(env.get("LAB_HOME_CONFIG", "/etc/lab-homepage/config.json"), env)
        self.lab = Lab(self.settings, env)
        self.fleet_lock, self.fleet_at, self.fleet_answer = threading.Lock(), -1e12, EMPTY
        # the page's files, read once: a request can only name one of these
        self.files = {}
        for top, _, names in os.walk(WEB):
            for n in names:
                if os.path.splitext(n)[1] in TYPES:
                    p = os.path.join(top, n)
                    with open(p, "rb") as fh:
                        self.files[os.path.relpath(p, WEB).replace(os.sep, "/")] = fh.read()

    def page(self):
        cfg = self.settings()
        hint = ""
        if self.lab.xdr == "unreachable":
            hint = "The XDR is not answering, so services on your hosts may be out of date."
        elif self.lab.xdr == "ok" and not self.lab.hosts and not cfg["scan"]["networks"]:
            hint = "No host has reported yet. Add one in the lab console (Hosts, Add client) and its services appear here."
        return {"title": cfg["title"], "search": cfg["search"], "setup": cfg["setup"], "machines": cfg["machines"], "iconsFromCdn": cfg["icons_from_cdn"],
                "problem": self.settings.problem, "hint": hint}

    def groups(self):
        out = {}
        for s in self.lab.services():
            icon = s["icon"]
            if "/" not in icon:
                local = [f for f in (icon, icon + ".png", icon + ".svg") if "icons/" + f in self.files]
                icon = "/icons/" + local[0] if local else icon if self.settings()["icons_from_cdn"] else ""
            out.setdefault(s["group"], []).append({"id": s["id"], "name": s["name"], "description": s["description"], "icon": icon, "href": s["href"], "host": s["host"],
                                                   "check": bool(s["check"])})
        return [{"name": g, "services": items} for g, items in out.items()]

    def fleet(self):
        base = self.env.get("LAB_PROMETHEUS_URL", "")
        if not base or not self.settings()["machines"]:
            return EMPTY
        with self.fleet_lock:
            if time.monotonic() - self.fleet_at > 10:
                try:
                    with urllib.request.urlopen(base.rstrip("/") + "/api/v1/query?" + urllib.parse.urlencode({"query": FLEET}), timeout=8) as r:
                        self.fleet_answer = {"data": {"result": json.loads(r.read(16 << 20))["data"]["result"]}}
                except (OSError, ValueError, KeyError, TypeError, http.client.HTTPException) as e:
                    log(f"prometheus: {type(e).__name__}: {e}")
                    self.fleet_answer = EMPTY
                self.fleet_at = time.monotonic()
            return self.fleet_answer


class Server(ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, request, client_address):
        if not isinstance(sys.exc_info()[1], OSError):
            log(f"connection failed: {sys.exc_info()[1]!r}")


def make_server(app, listen):
    host, _, port = listen.rpartition(":")
    server = Server((host, int(port)), Handler)
    server.app = app
    return server


def main():
    app = App()
    server = make_server(app, os.environ.get("LAB_HOME_LISTEN") or "127.0.0.1:8091")
    minutes = max(1.0, float(os.environ.get("LAB_HOME_REFRESH_MINUTES") or 5))

    def keep_looking():
        while True:
            try:
                app.lab.refresh()
            except Exception as e:             # the page outlives a bad answer from somewhere
                log(f"refresh failed: {type(e).__name__}: {e}")
            time.sleep(60 if app.lab.xdr == "unreachable" or not app.lab.hosts else minutes * 60)

    threading.Thread(target=keep_looking, daemon=True).start()
    log(f"listening on {server.server_address[0]}:{server.server_address[1]}")
    server.serve_forever()

"""HTTP front of lab-admin (stdlib ThreadingHTTPServer). Published on LAB_BIND only, like every port of the stack.

  GET  /healthz                                   open
  GET  /                                          the panel (it signs in, then calls the API)
  POST /api/login {token, name?} | /api/logout    session cookie
  GET  /api/session | /api/overview | /api/config | /api/config/T/history | /api/audit?n= | /api/links
  GET  /api/t3code                                T3 Code's status (re-validated: its agents share its container)
  GET  /api/services/S/logs?tail=N                admin only (redacted)
  POST /api/services/S/(start|stop|restart)       admin only; S must be allowed for that verb and not protected
  POST /api/config/T/validate {settings}          a dry run: errors and the exact changes
  POST /api/config/T {settings, note, expect, apply}            save (and restart T's service if apply)
  POST /api/config/T/restore {version, expect, apply} | /api/config/T/apply
  POST /api/xdr/ops {op: cycle} | {op: audit, host} | {op: backup_run, host, mode}   through labxdr's ops route
                   (backup_run fires an already-scheduled backup now; labxdr refuses a mode not scheduled on that host)
  POST /api/xdr/decide {id, decision, password?}                approve/reject/rollback/reverse via labxdr (it says when the password is needed)
  GET  /api/xdr/clients                                         enrolled hosts' client versions and the line that updates one
  POST /api/xdr/enroll {host, password}                         a one-time install line for a host (Add client), via labxdr
  GET  /api/cardinal/tasks | POST /api/cardinal/task {id, op} | /api/cardinal/pass     the AI fixer (svc/cardinal)
  GET  /api/cve | /api/cve/list?search=&tier=... | /api/cve/item?id=N|cve=CVE-..   cve-intel's read API (its token stays here)
  GET  /api/chat | /api/chat?id=C                 the assistant: its conversations, or one of them (admin only)
  POST /api/chat/send {chat?, text, tier?, context?} | /api/chat/stop {chat} | /api/chat/delete {chat}
  POST /api/chat/confirm {chat, card, digest, password?} | /api/chat/dismiss {chat, card}    a click on one of its cards: does what the
                   stored card says (never what the browser sends), through the same functions as the routes above
  GET  /metrics                                   bearer LAB_ADMIN_METRICS_TOKEN
Every POST but login needs the admin role and, for a cookie session, the CSRF header and a same-origin request.
Every change is in the audit log, successful or not. There is no route that runs a command, approves an XDR action
or returns a secret; the one exception is the install line /api/xdr/enroll answers with, which holds a token that works
once, for one hour, for one host name (never the host's key).
"""
import json
import os
import re
import secrets
import signal
import socket
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import __version__, auth, chat, chattools, cve, metrics, monitor, page, schema
from .config import companions, secret
from .docker import Docker, DockerError
from .monitor import Monitor
from .store import Conflict, Store

MAX_BODY = 256 * 1024
SVC_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,62}$")
HOST_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,62}$")
NAME_RE = re.compile(r"[^A-Za-z0-9 ._@-]")
IP_RE = re.compile(r"^(?:\d{1,3}(?:\.\d{1,3}){3}|[0-9A-Fa-f:]{2,39})$")
_PROXY = {"at": 0.0, "ips": frozenset()}


def trusted_proxies():
    """The addresses of LAB_ADMIN_TRUSTED_PROXY (a container name such as `caddy`), looked up again every 30 s; none
    while it is unset or not running, so a forwarded header is then never believed."""
    name = os.environ.get("LAB_ADMIN_TRUSTED_PROXY", "").strip()
    if not name:
        return frozenset()
    now = time.monotonic()
    if now - _PROXY["at"] > 30:
        try:
            ips = frozenset(ai[4][0] for ai in socket.getaddrinfo(name, None))
        except OSError:
            ips = frozenset()
        _PROXY.update(at=now, ips=ips)
    return _PROXY["ips"]


BACKUP_KEYS = ("backup.hosts", "backup.desktop_source", "backup.schedule.claude", "backup.schedule.full", "backup.schedule.desktop",
               "backup.schedule.sync", "backup.retention.daily", "backup.retention.weekly", "backup.retention.monthly",
               "backup.full_exclude", "backup.sync_paths", "backup.sync_exclude", "backup.sync_max_mb")


class Handler(BaseHTTPRequestHandler):
    server_version = "lab-admin/" + __version__
    sys_version = ""
    timeout = 30
    ctl = None

    def log_message(self, fmt, *args):
        pass

    # ------------------------------------------------------------ plumbing
    def _headers(self, ctype, length, extra=None, nonce=None):
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(length))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        csp = "default-src 'none'; connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
        if nonce:
            csp += f"; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'"
        self.send_header("Content-Security-Policy", csp)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()

    def _send(self, code, obj, extra=None):
        body = json.dumps(obj, separators=(",", ":"), default=str).encode()
        self.send_response(code)
        self._headers("application/json", len(body), extra)
        if self.command != "HEAD":
            self.wfile.write(body)

    def _ip(self):
        """The caller's address: the peer, or, when the peer is the lab's reverse proxy (LAB_ADMIN_TRUSTED_PROXY, a name
        resolved on the stack's network), the address that proxy saw (the last X-Forwarded-For entry, which it sets)."""
        peer = self.client_address[0] if self.client_address else "?"
        if peer in trusted_proxies():
            fwd = [x.strip() for x in (self.headers.get("X-Forwarded-For") or "").split(",") if x.strip()]
            if fwd and IP_RE.match(fwd[-1]):
                return fwd[-1]
        return peer

    def _who(self):
        """(role, who, session) of the caller, or (None, None, None)."""
        authz = self.headers.get("Authorization", "")
        if authz.startswith("Bearer "):
            role = self.ctl.auth.role_of(authz[7:].strip())
            return (role, f"{role}(token)@{self._ip()}", None) if role else (None, None, None)
        s = self.ctl.auth.session(auth.cookie_value(self.headers.get("Cookie")))
        if s:
            return s["role"], f"{s.get('name') or s['role']}@{s['ip']}", s
        return None, None, None

    def _body(self):
        try:
            n = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            n = -1
        if not 0 <= n <= MAX_BODY:
            raise ValueError("body too large")
        if n and "application/json" not in (self.headers.get("Content-Type") or ""):
            raise ValueError("send JSON (Content-Type: application/json)")
        doc = json.loads(self.rfile.read(n) or b"{}")
        if not isinstance(doc, dict):
            raise ValueError("send a JSON object")
        return doc

    def _path(self):
        return urllib.parse.urlsplit(self.path).path

    def _query(self):
        return dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(self.path).query))

    def handle_one_request(self):
        try:
            super().handle_one_request()
        except (ConnectionError, TimeoutError):
            self.close_connection = True

    # ------------------------------------------------------------ GET
    def do_GET(self):
        try:
            self._get()
        except Exception as e:                     # never a traceback on the wire
            self._fail(e)

    do_HEAD = do_GET

    def _fail(self, e):
        sys.stderr.write(f"lab-admin: request failed: {type(e).__name__}: {e}\n")
        self.ctl.counters["http_errors"] += 1
        try:
            self._send(500, {"error": "internal error"})
        except OSError:
            pass

    def _get(self):
        path, ctl = self._path(), self.ctl
        if path == "/healthz":
            return self._send(200, {"ok": True, "version": __version__})
        if path == "/":
            nonce = secrets.token_urlsafe(16)
            body = page.render(nonce).encode()
            self.send_response(200)
            self._headers("text/html; charset=utf-8", len(body), nonce=nonce)
            if self.command != "HEAD":
                self.wfile.write(body)
            return
        if path == "/metrics":
            want = secret(ctl.cfg, "metrics_token_env")
            got = self.headers.get("Authorization", "")
            if not want or not secrets.compare_digest(got.encode(), ("Bearer " + want).encode()):
                return self._send(401, {"error": "bearer LAB_ADMIN_METRICS_TOKEN required"})
            body = metrics.render(ctl).encode()
            self.send_response(200)
            self._headers("text/plain; version=0.0.4", len(body))
            if self.command != "HEAD":
                self.wfile.write(body)
            return
        if not path.startswith("/api/"):
            return self._send(404, {"error": "not found"})
        role, who, sess = self._who()
        if not role:
            return self._send(401, {"error": "sign in first"})
        if path == "/api/session":
            return self._send(200, {"role": role, "who": who, "csrf": sess["csrf"] if sess else None, "version": __version__,
                                    "expires": int(sess["expires"]) if sess else None, "grafana": ctl.cfg.get("grafana") or ""})
        if path == "/api/overview":
            return self._send(200, ctl.monitor.overview(fresh=self._query().get("fresh") == "1"))
        if path == "/api/links":
            return self._send(200, ctl.cfg.get("links") or {})
        if path == "/api/lab":
            lab = ctl.cfg.get("lab") or {}
            ok, d = monitor.lab_get(lab.get("base"), "/api/overview", secret(lab, "token_env"), int(ctl.cfg["upstream_timeout"]))
            return self._send(200, d if ok and isinstance(d, dict) else {"available": False, "error": d if isinstance(d, str) else "unexpected answer"})
        if path == "/api/xdr/attack":
            x = ctl.cfg["xdr"]
            ok, d = monitor.lab_get(x.get("base"), "/api/v1/attack", secret(x, "read_token_env"), int(ctl.cfg["upstream_timeout"]))
            return self._send(200, d if ok and isinstance(d, dict) else {"available": False, "error": d if isinstance(d, str) else "unexpected answer"})
        if path == "/api/xdr/resources":
            x = ctl.cfg["xdr"]
            ok, d = monitor.lab_get(x.get("base"), "/api/v1/resources", secret(x, "read_token_env"), int(ctl.cfg["upstream_timeout"]))
            return self._send(200, d if ok and isinstance(d, dict) else {"available": False, "error": d if isinstance(d, str) else "unexpected answer"})
        if path == "/api/xdr/clients":
            x = ctl.cfg["xdr"]
            ok, d = monitor.lab_get(x.get("base"), "/api/v1/clients", secret(x, "read_token_env"), int(ctl.cfg["upstream_timeout"]))
            return self._send(200, d if ok and isinstance(d, dict) else {"available": False, "error": d if isinstance(d, str) else "unexpected answer"})
        if path in ("/api/xdr/review", "/api/xdr/findings"):
            x = ctl.cfg["xdr"]
            q = self._query()
            sub = "/api/v1/review" if path.endswith("review") else "/api/v1/findings" + (
                "?host=" + urllib.parse.quote(q["host"]) if q.get("host") and HOST_RE.match(q["host"]) else "")
            ok, d = monitor.lab_get(x.get("base"), sub, secret(x, "read_token_env"), int(ctl.cfg["upstream_timeout"]))
            return self._send(200, d if ok and isinstance(d, dict) else {"available": False, "error": d if isinstance(d, str) else "unexpected answer"})
        if path == "/api/cardinal/tasks":
            c = ctl.cfg.get("cardinal") or {}
            if not c.get("base") or not secret(c, "read_token_env"):
                return self._send(200, {"available": False, "error": "the AI fixer is not configured for the console (CARDINAL_READ_TOKEN)"})
            ok, d = monitor.lab_get(c["base"], "/api/v1/tasks", secret(c, "read_token_env"), int(ctl.cfg["upstream_timeout"]))
            return self._send(200, d if ok and isinstance(d, dict) else {"available": False, "error": d if isinstance(d, str) else "unexpected answer"})
        if path == "/api/t3code":
            t = ctl.cfg.get("t3code") or {}
            if not t.get("base"):
                return self._send(200, {"available": False, "error": "T3 Code is not configured for the console"})
            ok, d = monitor.lab_get(t["base"], "/status", "", int(ctl.cfg["upstream_timeout"]))
            if not ok or not isinstance(d, dict):
                return self._send(200, {"available": False, "error": d if isinstance(d, str) else "unexpected answer"})
            return self._send(200, monitor.t3code_view(d, (ctl.cfg.get("links") or {}).get("T3 Code", ""), ctl.cfg.get("links") or {}))
        if path == "/api/cve":
            return self._send(200, cve.summary(ctl.cfg, int(ctl.cfg["upstream_timeout"])))
        if path == "/api/cve/list":
            return self._send(200, cve.search(ctl.cfg, self._query(), int(ctl.cfg["upstream_timeout"])))
        if path == "/api/cve/item":
            q = self._query()
            return self._send(200, cve.detail(ctl.cfg, vid=q.get("id"), cve=q.get("cve"), timeout=int(ctl.cfg["upstream_timeout"])))
        if path == "/api/now":
            return self._send(200, monitor.hosts_now(ctl.cfg.get("prometheus"), int(ctl.cfg["upstream_timeout"])))
        if path == "/api/activity":
            q = self._query()
            keep = {k: str(q[k])[:64] for k in ("host", "kind", "severity", "n") if q.get(k)}
            lab = ctl.cfg.get("lab") or {}
            ok, d = monitor.lab_get(lab.get("base"), "/api/activity?" + urllib.parse.urlencode(keep), secret(lab, "token_env"), int(ctl.cfg["upstream_timeout"]))
            return self._send(200, d if ok else {"available": False, "error": d if isinstance(d, str) else "unexpected answer"})
        if path == "/api/backups":
            v = ctl.store.view("labxdr")
            out = monitor.backups_view(ctl.cfg.get("prometheus"), (ctl.cfg.get("health") or {}).get("backup-server"), int(ctl.cfg["upstream_timeout"]))
            out["setting"] = {k: (v["effective"].get(k) or {}).get("value") for k in BACKUP_KEYS}
            out["version"] = v["version"] or ""
            out["service"] = v["service"]
            x = ctl.cfg["xdr"]
            ok, d = monitor.lab_get(x.get("base"), "/api/v1/backups", secret(x, "read_token_env"), int(ctl.cfg["upstream_timeout"]))
            out["xdr"] = d if ok and isinstance(d, dict) else {"available": False, "error": d if isinstance(d, str) else "unexpected answer"}
            return self._send(200, out)
        if path in ("/api/backups/repos", "/api/backups/snapshots", "/api/backups/ls"):
            # file and folder names inside the backups: the admin role only, every look audited; listings, never content
            if role != "admin":
                return self._send(403, {"error": "browsing backups needs the admin role"})
            q = self._query()
            keep = {}
            if q.get("repo"):
                if not HOST_RE.match(q["repo"]):
                    return self._send(400, {"error": "bad repository name"})
                keep["repo"] = q["repo"]
            if q.get("snapshot"):
                if not re.fullmatch(r"[0-9a-f]{8,64}", q["snapshot"]):
                    return self._send(400, {"error": "bad snapshot id"})
                keep["snapshot"] = q["snapshot"]
            if path.endswith("/ls"):
                p_ = str(q.get("path") or "/")
                if len(p_) > 1024 or "\x00" in p_:
                    return self._send(400, {"error": "bad path"})
                keep["path"] = p_
            sub = "/api/v1/backup/" + path.rsplit("/", 1)[1] + ("?" + urllib.parse.urlencode(keep) if keep else "")
            tok = ctl.ops_token()
            if not tok:
                return self._send(200, {"available": False, "error": "browsing needs LABXDR_OPS_TOKEN (the console's bearer for labxdr)"})
            ok, d = monitor.lab_get(ctl.cfg["xdr"].get("base"), sub, tok, 120)
            if not path.endswith("/repos"):
                ctl.store.audit(who, "backups.browse", ok=bool(ok), ip=self._ip(), role=role, repo=keep.get("repo"),
                                snapshot=(keep.get("snapshot") or "")[:12], path=keep.get("path"))
            return self._send(200, d if ok and isinstance(d, dict) else {"available": False, "error": d if isinstance(d, str) else "unexpected answer"})
        if path == "/api/chat":
            if role != "admin":
                return self._send(403, {"error": "the assistant needs the admin role"})
            cid = self._query().get("id")
            try:
                return self._send(200, ctl.chat.view(cid) if cid else ctl.chat.listing())
            except KeyError:
                return self._send(404, {"error": "no such conversation"})
        if path == "/api/config":
            return self._send(200, {"targets": [ctl.store.view(t) for t in ctl.cfg["targets"] if t in schema.SETTINGS]})
        m = re.fullmatch(r"/api/config/([a-z]+)/history", path)
        if m:
            try:
                return self._send(200, {"history": ctl.store.history(m.group(1))})
            except KeyError:
                return self._send(404, {"error": "unknown target"})
        if path == "/api/audit":
            try:
                n = int(self._query().get("n", "200"))
            except ValueError:
                n = 200
            ok, count, bad = ctl.store.verify_audit()
            return self._send(200, {"entries": ctl.store.audit_tail(n), "chain": {"ok": ok, "records": count, "bad_line": bad}})
        m = re.fullmatch(r"/api/services/([^/]+)/logs", path)
        if m:
            if role != "admin":
                return self._send(403, {"error": "logs need the admin role"})
            return self._logs(m.group(1), who)
        return self._send(404, {"error": "not found"})

    def _logs(self, svc, who):
        if not SVC_RE.match(svc):
            return self._send(400, {"error": "bad service name"})
        try:
            tail = max(10, min(int(self.ctl.cfg["log_tail"]) * 5, int(self._query().get("tail", self.ctl.cfg["log_tail"]))))
        except ValueError:
            tail = int(self.ctl.cfg["log_tail"])
        try:
            cs = [c for c in self.ctl.docker.containers() if c["service"] == svc]
            if not cs:
                return self._send(404, {"error": f"{svc} is not deployed"})
            lines = self.ctl.docker.logs(cs[0]["id"], tail)
        except DockerError as e:
            return self._send(502, {"error": str(e)[:300]})
        self.ctl.store.audit(who, "logs.view", ip=self._ip(), service=svc, lines=len(lines))
        return self._send(200, {"service": svc, "container": cs[0]["name"], "lines": lines})

    # ------------------------------------------------------------ POST
    def do_POST(self):
        try:
            self._post()
        except Exception as e:
            self._fail(e)

    def _not_allowed(self):
        self._send(405, {"error": "method not allowed"}, {"Allow": "GET, HEAD, POST"})

    do_PUT = do_DELETE = do_PATCH = do_OPTIONS = do_TRACE = _not_allowed

    def _post(self):
        path, ctl = self._path(), self.ctl
        if not auth.same_origin(self.headers.get("Origin"), self.headers.get("Host")):
            return self._send(403, {"error": "cross-origin request refused"})
        try:
            body = self._body()
        except ValueError as e:
            return self._send(400, {"error": str(e)[:200]})
        if path == "/api/login":
            return self._login(body)
        role, who, sess = self._who()
        if not role:
            return self._send(401, {"error": "sign in first"})
        if path == "/api/logout":
            if sess:
                ctl.auth.logout(sess["id"])
                ctl.store.audit(who, "logout", ip=self._ip(), role=role)
            return self._send(200, {"ok": True}, {"Set-Cookie": f"{auth.COOKIE}=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict"})
        if sess and not secrets.compare_digest((self.headers.get("X-CSRF-Token") or "").encode(), sess["csrf"].encode()):
            return self._send(403, {"error": "missing or wrong CSRF token: reload the page"})
        if role != "admin":
            ctl.store.audit(who, "denied", ok=False, ip=self._ip(), role=role, path=path)
            return self._send(403, {"error": "the viewer role cannot change anything"})
        m = re.fullmatch(r"/api/services/([^/]+)/(start|stop|restart)", path)
        if m:
            return self._send(*self._control(m.group(1), m.group(2), who))
        m = re.fullmatch(r"/api/config/([a-z]+)(/validate|/restore|/apply)?", path)
        if m:
            return self._send(*self._config(m.group(1), (m.group(2) or "/save")[1:], body, who))
        if path == "/api/xdr/ops":
            return self._send(*self._ops(body, who))
        if path == "/api/xdr/decide":
            return self._send(*self._decide(body, who))
        if path == "/api/xdr/enroll":
            return self._enroll(body, who)
        if path in ("/api/cardinal/task", "/api/cardinal/pass"):
            return self._send(*self._cardinal(path, body, who))
        if path in ("/api/chat/send", "/api/chat/stop", "/api/chat/delete", "/api/chat/confirm", "/api/chat/dismiss"):
            return self._send(*self._chat(path.rsplit("/", 1)[1], body, who))
        return self._send(404, {"error": "not found"})

    def _login(self, body):
        token, name = str(body.get("token", ""))[:512], NAME_RE.sub("", str(body.get("name", "")))[:40].strip()
        user, pw = NAME_RE.sub("", str(body.get("username", "")))[:40].strip().lower(), str(body.get("password", ""))[:512]
        if user:
            name = name or user
            sess, why = self.ctl.auth.login(self._ip(), username=user, password=pw)
        else:
            sess, why = self.ctl.auth.login(self._ip(), token)
        if not sess:
            self.ctl.store.audit(f"{name or '?'}@{self._ip()}", "login.failed", ok=False, ip=self._ip(), reason=why)
            time.sleep(0.5)                                     # slow every guess, beyond the lockout
            return self._send(401 if why.startswith("wrong") else 429, {"error": why})
        if name:
            with self.ctl.auth.lock:
                self.ctl.auth.sessions[sess["id"]]["name"] = name
        self.ctl.store.audit(f"{name or sess['role']}@{sess['ip']}", "login", ip=self._ip(), role=sess["role"])
        hours = int(self.ctl.cfg["session_hours"] * 3600)
        return self._send(200, {"role": sess["role"], "csrf": sess["csrf"]},
                          {"Set-Cookie": f"{auth.COOKIE}={sess['id']}; Path=/; Max-Age={hours}; HttpOnly; SameSite=Strict"})

    # ------------------------------------------------------------ control
    def _control(self, svc, verb, who):
        ctl = self.ctl
        if not SVC_RE.match(svc):
            return 400, {"error": "bad service name"}
        if svc in ctl.cfg["protected"] or svc not in ctl.cfg["controls"].get(verb, []):
            ctl.store.audit(who, f"service.{verb}", ok=False, ip=self._ip(), service=svc, detail="not allowed by the panel's config")
            return 403, {"error": f"{verb} of {svc} is not allowed (svc/admin config: controls.{verb})"}
        ok, detail = self._act(svc, verb)
        ctl.store.audit(who, f"service.{verb}", ok=ok, ip=self._ip(), service=svc, detail=detail)
        ctl.monitor.invalidate()
        return 200 if ok else 502, {"ok": ok, "service": svc, "verb": verb, "detail": detail}

    def _act(self, svc, verb):
        try:
            allc = self.ctl.docker.containers()                                       # fresh, never the cache
            if not any(c["service"] == svc for c in allc):
                return False, f"{svc} is not deployed"
            # an optional service (or a companion) that is off stays off: "restart" would start it alone, half on
            if verb == "restart" and svc in (self.ctl.cfg.get("optional") or []) and not any(
                    c["service"] == svc and c.get("state") == "running" for c in allc):
                return False, f"{svc} is off: turn it on instead (a restart would start it without what it needs)"
            comp = companions(self.ctl.cfg, svc, verb)       # start: companions first; stop: them after
            order = comp + [svc] if verb == "start" else [svc] + comp
            res = [f"{c['name']}: {self.ctl.docker.act(c['id'], verb)}" for s in order for c in allc if c["service"] == s]
            return True, "; ".join(res)
        except DockerError as e:
            return False, str(e)[:300]

    # ------------------------------------------------------------ config
    def _config(self, target, op, body, who):
        ctl = self.ctl
        try:
            t = ctl.store.target(target)
        except KeyError:
            return 404, {"error": "unknown target"}
        svc = t["service"]
        if op == "apply":
            return self._apply(target, svc, who)
        if op == "restore":
            try:
                settings = ctl.store.version(target, str(body.get("version", "")))
            except KeyError:
                return 404, {"error": "unknown version"}
            current = schema.flatten(target, ctl.store.read_override(target))
            changes = {k: settings.get(k) for k in set(current) | set(settings)}
        else:
            changes = body.get("settings")
        clean, errors = schema.validate(target, changes if isinstance(changes, dict) else None)
        if errors:
            return 400, {"ok": False, "errors": errors}
        current = schema.flatten(target, ctl.store.read_override(target))
        eff = schema.effective(target, ctl.store.base(target), current)
        diff = [{"key": k, "from": eff[k]["value"], "to": v if v is not None else schema.effective(target, ctl.store.base(target), {})[k]["value"],
                 "reset": v is None} for k, v in sorted(clean.items()) if current.get(k) != v]
        if op == "validate":
            return 200, {"ok": True, "changes": diff, "restart": svc}
        why = ctl.store.writable()
        if why:
            return 503, {"ok": False, "error": f"cannot save: {why}"}
        try:
            version, changed = ctl.store.save(target, clean, who, note=body.get("note", ""), expect=body.get("expect"),
                                              restore_of=body.get("version") if op == "restore" else None)
        except Conflict as e:
            ctl.store.audit(who, f"config.{op}", ok=False, ip=self._ip(), target=target, detail=str(e))
            return 409, {"ok": False, "error": str(e)}
        if not changed:                                  # nothing to save: nothing happened, nothing to audit
            return 200, {"ok": True, "version": version, "changed": [], "restart": svc, "applied": False}
        ctl.store.audit(who, "config.restore" if op == "restore" else "config.save", ip=self._ip(), target=target,
                        version=version, changed=changed, restored_from=body.get("version") if op == "restore" else None,
                        note=str(body.get("note", ""))[:200])
        out = {"ok": True, "version": version, "changed": changed, "restart": svc, "applied": False}
        if body.get("apply"):
            ok, detail = self._restart_for(target, svc, who)
            out.update(applied=ok, apply_detail=detail)
        return 200, out

    def _restart_for(self, target, svc, who):
        if svc not in self.ctl.cfg["controls"].get("restart", []):
            return False, f"saved; restart {svc} yourself (the panel may not restart it)"
        ok, detail = self._act(svc, "restart")
        self.ctl.store.audit(who, "config.apply", ok=ok, ip=self._ip(), target=target, service=svc, detail=detail)
        self.ctl.monitor.invalidate()
        return ok, detail

    def _apply(self, target, svc, who):
        ok, detail = self._restart_for(target, svc, who)
        return 200 if ok else 502, {"ok": ok, "service": svc, "detail": detail}

    # ------------------------------------------------------------ the assistant
    def _chat(self, op, body, who):
        ctl, cid = self.ctl, body.get("chat")
        try:
            if op == "send":
                cid = ctl.chat.send(cid, body.get("text"), body.get("tier"), body.get("context"), who, self._ip())
                return 202, {"ok": True, "chat": cid}
            if op == "confirm":
                return self._chat_confirm(cid, body.get("card"), body.get("digest"), str(body.get("password") or "")[:512], who)
            if op == "dismiss":
                ctl.chat.dismiss(cid, body.get("card"))
            elif op == "stop":
                ctl.chat.stop(cid)
            else:
                ctl.chat.delete(cid)
                ctl.store.audit(who, "chat.delete", ip=self._ip(), chat=cid)
            return 200, {"ok": True}
        except KeyError as e:
            return 404, {"error": str(e.args[0])}
        except chat.Busy as e:
            return 409, {"error": str(e)}
        except chat.Unavailable as e:
            return 503, {"error": str(e)}
        except ValueError as e:
            return 400, {"error": str(e)}

    def _chat_confirm(self, cid, card_id, digest, pw, who):
        """A person clicked a card. The stored card decides what happens; the guardrails run again on what is true now, the
        password is asked where the card (or labxdr) needs it, and the console's own handlers do it."""
        ctl = self.ctl
        card = ctl.chat.claim(cid, card_id, digest)
        done, state, result, action = False, "failed", "it failed inside the console: check whether it happened", None
        try:
            try:
                need = ctl.chat.tools.recheck(card) or card["password"] and card["kind"] != "decision"
            except chattools.Unreachable as e:                  # nothing was done: the card can be clicked again
                state, result = "pending", ""
                return 502, {"error": str(e)}
            except chattools.Refused as e:
                result = str(e)
                return 409, {"error": result}
            if need:
                ok, why = ctl.auth.step_up(self._ip(), pw) if pw else (False, "this needs your password")
                if not ok:
                    state, result = "pending", ""
                    if pw:
                        ctl.store.audit(who, "chat.confirm", ok=False, ip=self._ip(), chat=cid, card=card_id, detail=why)
                        time.sleep(0.5)
                    return 429 if why.startswith("too many") else 403, {"error": why, "password": True}
            code, res, action = self._do_card(card, pw, who)
            done = 200 <= code < 300
            if card["kind"] == "decision" and not done and code in (403, 429):        # no or a wrong password: the card stays
                state, result = "pending", ""
            else:
                state = "done" if done else "failed"
                errs = "; ".join(f"{k}: {v}" for k, v in (res.get("errors") or {}).items()) if isinstance(res.get("errors"), dict) else ""
                result = str(res.get("said") or res.get("detail") or res.get("error") or errs or ("done" if done else "failed"))
            return (200 if done else code), dict(res, ok=done, detail=result)
        finally:
            ctl.chat.settle(cid, card_id, state, result, action)
            if state != "pending":
                ctl.store.audit(who, "chat.confirm", ok=done, ip=self._ip(), chat=cid, card=card_id, kind=card["kind"], detail=f"{card['title']}: {result}")

    def _do_card(self, card, pw, who):
        """(code, answer, id of the XDR change it stands for). Every branch is a route's own function."""
        p, kind = card["payload"], card["kind"]
        if kind == "decision":
            code, res = self._decide({"id": p["id"], "decision": p["decision"], "password": pw}, who)
            return code, res, p["id"]
        if kind == "fix":
            code, res = self._cardinal("/proposals", p, who)
            if code in (200, 201) and re.fullmatch(r"[0-9a-f]{12}", str(res.get("id", ""))):
                queued, _ = self._xdr_ops({"op": "cycle", "by": NAME_RE.sub("", who)[:40]})      # so the approval shows up now, not next hour
                return code, dict(res, said="handed to the XDR" + ("" if queued == 202 else ": it asks for your approval on its next cycle")), res["id"]
            return (code if code >= 400 else 502), res, None
        if kind == "setting":
            code, res = self._config(p["target"], "save", {"settings": p["changes"], "expect": p["expect"], "apply": True,
                                                           "note": f"assistant: {card['title']}"}, who)
            if code == 200 and res.get("changed"):
                res = dict(res, said=f"saved version {res['version']}; " + (f"{res['restart']} restarted" if res["applied"] else f"not in use yet: {res.get('apply_detail')}"))
            elif code == 200:
                res = dict(res, said="nothing to change: the settings have these values already")
            return code, res, None
        if kind == "service":
            return self._control(p["service"], p["verb"], who) + (None,)
        if kind == "task":
            return self._cardinal("/api/cardinal/task", p, who) + (None,)
        if p["op"] == "fixer_pass":
            code, res = self._cardinal("/api/cardinal/pass", {}, who)
            return code, dict(res, said="the AI fixer looks again now") if code < 300 else res, None
        code, res = self._ops(p, who)
        return code, dict(res, said={"cycle": "the analysis is running", "audit": "queued: the agent audits on its next poll",
                                     "backup_run": "started: the host runs it on its next poll"}[p["op"]]) if code == 202 else res, None

    # ------------------------------------------------------------ XDR ops
    def _ops(self, body, who):
        ctl = self.ctl
        op = body.get("op")
        if op not in ("cycle", "audit", "backup_run"):
            return 400, {"error": "op must be cycle, audit or backup_run"}
        payload = {"op": op, "by": NAME_RE.sub("", who)[:40]}
        if op in ("audit", "backup_run"):
            host = str(body.get("host", "")).lower()
            if not HOST_RE.match(host):
                return 400, {"error": "bad host name"}
            payload["host"] = host
        if op == "backup_run":
            mode = str(body.get("mode", ""))
            if mode not in ("claude", "full", "desktop", "sync"):
                return 400, {"error": "mode must be claude, full, desktop or sync"}
            payload["mode"] = mode
        code, res = self._xdr_ops(payload)
        ok = code == 202
        ctl.store.audit(who, f"xdr.{op}", ok=ok, ip=self._ip(), host=payload.get("host"), detail=(res.get("error") if isinstance(res, dict) else None))
        return 202 if ok else (code if 400 <= code < 600 else 502), res if isinstance(res, dict) else {"error": "bad answer"}

    def _decide(self, body, who):
        """Approve / reject / roll back / reverse an XDR action. A password, when given, is checked here (step-up) and
        labxdr is told so; labxdr's own config decides which decisions need it (approval.console_password_from_tier,
        never settable from here) and refuses the others. labxdr also refuses unless its config allows console decisions,
        and binds every approval to the exact action. "reverse" = request the rollback and approve it, one decision."""
        ctl = self.ctl
        decision, aid = body.get("decision"), str(body.get("id", ""))
        if decision not in ("approve", "reject", "rollback", "reverse") or not re.fullmatch(r"[0-9a-f]{12}", aid):
            return 400, {"error": "decision must be approve, reject, rollback or reverse, with an action id"}
        pw, stepped = str(body.get("password", ""))[:512], False
        if not ctl.auth.users.get("admin"):
            return 403, {"error": "set a console password first (gen-secrets.sh makes one): decisions need it"}
        if pw:
            ok, why = ctl.auth.step_up(self._ip(), pw)
            if not ok:
                ctl.store.audit(who, f"xdr.{decision}", ok=False, ip=self._ip(), action_id=aid, detail=why)
                time.sleep(0.5)
                return 429 if why.startswith("too many") else 403, {"error": why}
            stepped = True
        by = NAME_RE.sub("", who)[:40]
        code, res = self._xdr_ops({"op": "rollback" if decision == "reverse" else decision, "id": aid, "by": by, "stepped_up": stepped})
        if decision == "reverse" and code == 200 and isinstance(res, dict) and res.get("ok") and re.fullmatch(r"[0-9a-f]{12}", str(res.get("id", ""))):
            rid = res["id"]
            code, res = self._xdr_ops({"op": "approve", "id": rid, "by": by, "stepped_up": stepped})
            if isinstance(res, dict):
                res["rollback_id"] = rid
                if res.get("ok"):
                    res["detail"] = f"reverse approved: the agent restores {aid} on its next poll ({rid})"
        done = code == 200 and isinstance(res, dict) and res.get("ok")
        if isinstance(res, dict) and res.get("password"):
            res = {"error": "this change needs your password", "password": True}
        ctl.store.audit(who, f"xdr.{decision}", ok=bool(done), ip=self._ip(), action_id=aid, password=stepped,
                        detail=(res or {}).get("detail") or (res or {}).get("error"))
        return 200 if done else (code if 400 <= code < 600 else 502), res if isinstance(res, dict) else {"error": "bad answer"}

    def _enroll(self, body, who):
        """A one-time install line for a host: always with the admin password again (it lets a machine into the lab).
        labxdr makes the token, and refuses while its own config keeps the console out of decisions."""
        ctl, host = self.ctl, str(body.get("host", "")).strip().lower()
        if not HOST_RE.match(host):
            return self._send(400, {"error": "a host name is lowercase letters, digits, '.', '_' and '-'"})
        if not ctl.auth.users.get("admin"):
            return self._send(403, {"error": "set a console password first (gen-secrets.sh makes one): adding a client needs it"})
        ok, why = ctl.auth.step_up(self._ip(), str(body.get("password", ""))[:512])
        if not ok:
            ctl.store.audit(who, "xdr.enroll", ok=False, ip=self._ip(), host=host, detail=why)
            time.sleep(0.5)
            return self._send(429 if why.startswith("too many") else 403, {"error": why})
        code, res = self._xdr_ops({"op": "enroll_token", "host": host, "by": NAME_RE.sub("", who)[:40], "stepped_up": True})
        done = code == 200 and isinstance(res, dict) and bool(res.get("ok"))
        ctl.store.audit(who, "xdr.enroll", ok=done, ip=self._ip(), host=host, detail=None if done else (res or {}).get("error"))   # never the line
        return self._send(200 if done else (code if 400 <= code < 600 else 502), res if isinstance(res, dict) else {"error": "bad answer"})

    def _cardinal(self, path, body, who):
        """The AI fixer's task operations: dismiss / restore / ask again, a pass now, or (from a confirmed card of the assistant
        only: no route leads there) a fix it hands to labxdr, which asks a person. None decides anything."""
        ctl = self.ctl
        c = ctl.cfg.get("cardinal") or {}
        tok = secret(c, "ops_token_env")
        if not c.get("base") or not tok:
            return 503, {"error": "CARDINAL_OPS_TOKEN is not set for the console (run gen-secrets.sh, then recreate admin)"}
        more = {}
        if path.endswith("/pass"):
            sub, what = "/api/v1/cycle", "cardinal.pass"
        elif path == "/proposals":
            sub, what, more = "/api/v1/proposals", "cardinal.propose", {k: body[k] for k in ("host", "verb", "args", "why")}
        else:
            tid, op = str(body.get("id", "")), body.get("op")
            if not re.fullmatch(r"[0-9a-f]{12}", tid) or op not in ("dismiss", "restore", "refresh"):
                return 400, {"error": "op must be dismiss, restore or refresh, with a task id"}
            sub, what = f"/api/v1/tasks/{tid}/{op}", f"cardinal.{op}"
        req = urllib.request.Request(c["base"].rstrip("/") + sub, data=json.dumps(dict(more, by=NAME_RE.sub("", who)[:40])).encode(), method="POST",
                                     headers={"Authorization": "Bearer " + tok, "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=max(10, int(ctl.cfg["upstream_timeout"])) if more else int(ctl.cfg["upstream_timeout"])) as r:    # noqa: S310
                code, res = r.status, json.loads(r.read(65536) or b"{}")
        except urllib.error.HTTPError as e:
            with e:
                code = e.code
                try:
                    res = json.loads(e.read(65536) or b"{}")
                except ValueError:
                    res = {"error": f"HTTP {e.code}"}
        except (urllib.error.URLError, OSError, ValueError) as e:
            code, res = 502, {"error": f"the AI fixer is not reachable: {getattr(e, 'reason', e)}"}
        ok = code in (200, 201, 202)
        ctl.store.audit(who, what, ok=ok, ip=self._ip(), task=body.get("id"), host=more.get("host"), verb=more.get("verb"), detail=(res or {}).get("detail") or (res or {}).get("error"))
        return code if 200 <= code < 600 else 502, res if isinstance(res, dict) else {"error": "bad answer"}

    def _xdr_ops(self, payload):
        ctl = self.ctl
        tok = ctl.ops_token()
        if not tok:
            return 503, {"error": "LABXDR_OPS_TOKEN is not set for the console (run gen-secrets.sh, then recreate admin and labxdr)"}
        data = json.dumps(payload).encode()
        req = urllib.request.Request(ctl.cfg["xdr"]["base"].rstrip("/") + "/api/v1/ops", data=data, method="POST",
                                     headers={"Authorization": "Bearer " + tok, "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=int(ctl.cfg["upstream_timeout"])) as r:    # noqa: S310
                code, res = r.status, json.loads(r.read(65536) or b"{}")
        except urllib.error.HTTPError as e:
            with e:
                code = e.code
                try:
                    res = json.loads(e.read(65536) or b"{}")
                except ValueError:
                    res = {"error": f"HTTP {e.code}"}
        except (urllib.error.URLError, OSError, ValueError) as e:
            code, res = 502, {"error": f"labxdr not reachable: {getattr(e, 'reason', e)}"}
        return code, res


class Server(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 64


class Controller:
    """Everything a request needs, built once."""

    def __init__(self, cfg, docker=None):
        self.cfg = cfg
        self.auth = auth.Auth(secret(cfg, "token_env"), secret(cfg, "view_token_env"), cfg["session_hours"],
                              os.environ.get(cfg.get("admin_password_hash_env") or "", ""), os.environ.get(cfg.get("view_password_hash_env") or "", ""))
        self.store = Store(cfg)
        self.docker = docker or Docker(cfg["docker"]["base"], int(cfg["docker"].get("timeout") or 10), cfg["docker"].get("project"))
        self.monitor = Monitor(cfg, self.docker)
        self.counters = {"http_errors": 0}
        self.started = time.time()
        self.chat = chat.Chat(self)

    def ops_token(self):
        return secret(self.cfg["xdr"], "ops_token_env")


def make_server(cfg, docker=None):
    ctl = Controller(cfg, docker)
    host, _, port = cfg["listen"].rpartition(":")
    handler = type("BoundHandler", (Handler,), {"ctl": ctl})
    srv = Server((host.strip("[]") or "127.0.0.1", int(port)), handler)
    srv.ctl = ctl
    return srv


def serve(cfg):
    srv = make_server(cfg)
    ctl = srv.ctl
    ctl.store.audit("lab-admin", "started", listen=cfg["listen"], version=__version__)

    def _term(signum, frame):
        raise KeyboardInterrupt
    signal.signal(signal.SIGTERM, _term)
    why = ctl.store.writable()
    sys.stderr.write(f"lab-admin: serving on {cfg['listen']} (docker {cfg['docker']['base']}"
                     + (f"; WARNING overrides: {why}" if why else "") + ")\n")
    t = threading.Thread(target=srv.serve_forever, name="http", daemon=True)
    t.start()
    try:
        while t.is_alive():
            t.join(1.0)
    except KeyboardInterrupt:
        pass
    srv.shutdown()
    srv.server_close()

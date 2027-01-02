"""HTTP front of labxdr (stdlib ThreadingHTTPServer). Bind it to the LAN/WireGuard address only.

  POST /api/v1/agent/poll|report|result   HMAC-signed by the agent; responses signed back (see crypto.py)
  GET  /metrics                           Prometheus (bearer LABXDR_METRICS_TOKEN if set)
  GET  /api/v1/summary | /api/v1/actions  read-only JSON for Hermes / Grafana (bearer LABXDR_READ_TOKEN; disabled if unset)
  GET  /api/v1/activity?host=&kind=&severity=&since=&n=   the activity log (same bearer)
  POST /api/v1/ops {"op": "cycle"} | {"op": "audit", "host": H} | {"op": "backup_run", "host": H, "mode": M}   queue
                                          work like the CLI does (bearer LABXDR_OPS_TOKEN, the console's; disabled if
                                          unset). backup_run fires an already-scheduled backup now; refused for any mode
                                          not scheduled on that host, so it never runs what was not approved.
                   {"op": "approve"|"reject"|"rollback", "id": ID, "by": WHO}   a decision from the lab console, which
                                          re-checks its user's password; refused unless approval.console is on in this
                                          server's config file (never overridable)
  GET  /api/v1/review | /api/v1/findings?host=H   the console's detail: open + recent actions in full, latest findings
  GET  /api/v1/resources                  storage / RAM bloat per host: disks, forecasts, places measured, recommendations
  GET  /api/v1/listeners                  the TCP ports each audited host serves beyond itself, for the start page (read bearer)
  GET  /api/v1/backups                    per-host backups for the console: switches, schedules, last runs, sizes (read bearer)
  GET  /api/v1/backup/repos | snapshots?repo= | ls?repo=&snapshot=&path=   read-only listing of the backups (restic run
                                          here with each repository's derived key): names, sizes, dates; never a file's
                                          content (bearer LABXDR_OPS_TOKEN, the console's; disabled if unset)
  POST /api/v1/alerts                     an Alertmanager webhook payload, relayed to the chat backend the approvals use
                                          (bearer LABXDR_ALERTS_TOKEN; disabled if unset). Notify-only.
                   {"op": "enroll_token", "host": H, "by": WHO}   a one-time install line for the console's Add client page;
                                          same gate as a decision (approval.console, and the password step-up, always)
  GET  /api/v1/clients                    which client version each host runs, and the line that updates one (read bearer)
  GET  /install.sh, /install.ps1          the client installer, Linux or Windows (public, no secret; the pasted line pins its sha256)
  GET  /trust.sh                          makes a device without the agent trust the lab's CA (public; its line pins the sha256)
  POST /api/v1/agent/enroll               signed with an install token, once: the host's config, its secret sealed
  POST /api/v1/agent/client               HMAC-signed by the agent: the client files it updates itself with (client.py)
  GET  /healthz
Decisions come from the lab console (gated as above), from Discord/Slack reactions by allowlisted user ids (all, or only
urgent ones: chat.reaction_approvals), or from `labxdr approve ID --code` on the controller. Every approval is bound to
the action's digest, and the host's agent refuses anything else.
"""
import hmac, json, os, re, ssl, subprocess, sys, threading, time, urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import client, crypto, metrics

MAX_BODY = 8 * 1024 * 1024


class Handler(BaseHTTPRequestHandler):
    server_version = "labxdr/1.0"
    sys_version = ""
    ctl = None   # set by serve()

    def log_message(self, fmt, *args):     # access log without query strings or bodies
        if os.environ.get("LABXDR_ACCESS_LOG"):
            sys.stderr.write("labxdr: %s %s\n" % (self.address_string(), fmt % args))

    def _send(self, code, obj, sig_secret=None, nonce=None, ctype="application/json"):
        body = obj.encode() if isinstance(obj, str) else json.dumps(obj, separators=(",", ":")).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        if sig_secret is not None:
            self.send_header("X-Lab-Sig", crypto.sign_response(sig_secret, self.path, nonce, body))
        self.end_headers()
        self.wfile.write(body)

    def _bearer_ok(self, env_name):
        want = os.environ.get(self.ctl.cfg.get(env_name) or "", "")
        if not want:
            return None                   # not configured
        got = self.headers.get("Authorization", "")
        return hmac.compare_digest(got.encode(), ("Bearer " + want).encode())

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == "/healthz":
            return self._send(200, {"ok": True, "time": int(time.time())})
        if path in ("/install.sh", "/install.ps1"):
            body = self.ctl.clients.install_script(path.rsplit(".", 1)[1])
            if body is None:
                return self._send(503, {"error": "no installer to serve here (see `lab-xdr install-command`)"})
            return self._send(200, body.decode(), ctype=("text/x-shellscript" if path.endswith(".sh") else "text/plain") + "; charset=utf-8")
        if path == "/trust.sh":
            body = self.ctl.clients.trust_script()
            if body is None:
                return self._send(503, {"error": "HTTPS is off here, or Caddy has not made its certificate yet"})
            return self._send(200, body.decode(), ctype="text/x-shellscript; charset=utf-8")
        if path == "/api/v1/clients":
            ok = self._bearer_ok("read_token_env")
            if not ok:
                return self._send(401 if ok is False else 403, {"error": "read API needs LABXDR_READ_TOKEN on the controller and a matching bearer"})
            return self._send(200, self.ctl.clients.view())
        if path == "/metrics":
            ok = self._bearer_ok("metrics_token_env")
            if ok is False:
                return self._send(401, {"error": "bearer token required"})
            return self._send(200, metrics.render(self.ctl), ctype="text/plain; version=0.0.4")
        if path == "/api/v1/activity":
            ok = self._bearer_ok("read_token_env")
            if not ok:
                return self._send(401 if ok is False else 403, {"error": "read API needs LABXDR_READ_TOKEN on the controller and a matching bearer"})
            q = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(self.path).query))
            try:
                n = max(1, min(5000, int(q.get("n", "200"))))
            except ValueError:
                n = 200
            return self._send(200, self.ctl.activity.tail(n, q.get("host"), q.get("kind"), q.get("since"), q.get("severity")))
        if path in ("/api/v1/review", "/api/v1/findings"):
            ok = self._bearer_ok("read_token_env")
            if not ok:
                return self._send(401 if ok is False else 403, {"error": "read API needs LABXDR_READ_TOKEN on the controller and a matching bearer"})
            if path.endswith("review"):
                return self._send(200, self.ctl.review())
            host = (urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query).get("host") or [None])[0]
            return self._send(200, self.ctl.findings(str(host).lower()[:63] if host else None))
        if path == "/api/v1/attack":
            ok = self._bearer_ok("read_token_env")
            if not ok:
                return self._send(401 if ok is False else 403, {"error": "read API needs LABXDR_READ_TOKEN on the controller and a matching bearer"})
            return self._send(200, self.ctl.attack_view())
        if path == "/api/v1/resources":
            ok = self._bearer_ok("read_token_env")
            if not ok:
                return self._send(401 if ok is False else 403, {"error": "read API needs LABXDR_READ_TOKEN on the controller and a matching bearer"})
            return self._send(200, self.ctl.resources_view())
        if path == "/api/v1/listeners":
            ok = self._bearer_ok("read_token_env")
            if not ok:
                return self._send(401 if ok is False else 403, {"error": "read API needs LABXDR_READ_TOKEN on the controller and a matching bearer"})
            return self._send(200, self.ctl.listeners())
        if path == "/api/v1/backups":
            ok = self._bearer_ok("read_token_env")
            if not ok:
                return self._send(401 if ok is False else 403, {"error": "read API needs LABXDR_READ_TOKEN on the controller and a matching bearer"})
            return self._send(200, self.ctl.backups.view())
        if path in ("/api/v1/backup/repos", "/api/v1/backup/snapshots", "/api/v1/backup/ls"):
            # Folder and file NAMES inside every host's backups: the console's bearer only (never the read token that
            # Hermes and Grafana hold). Read-only: listings, never a file's content, never a restore.
            ok = self._bearer_ok("ops_token_env")
            if not ok:
                return self._send(401 if ok is False else 404, {"error": "browsing needs LABXDR_OPS_TOKEN on the controller and a matching bearer"})
            q = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(self.path).query))
            try:
                if path.endswith("repos"):
                    return self._send(200, {"repos": self.ctl.backups.repos()})
                if path.endswith("snapshots"):
                    return self._send(200, self.ctl.backups.snapshots(str(q.get("repo", ""))[:63]))
                return self._send(200, self.ctl.backups.ls(str(q.get("repo", ""))[:63], q.get("snapshot"), q.get("path", "/")))
            except (LookupError, ValueError) as e:
                return self._send(404 if isinstance(e, LookupError) else 400, {"error": str(e)[:200]})
            except (RuntimeError, TimeoutError, OSError, subprocess.TimeoutExpired) as e:
                return self._send(502, {"error": str(e)[:200] or type(e).__name__})
        if path in ("/api/v1/summary", "/api/v1/actions"):
            ok = self._bearer_ok("read_token_env")
            if not ok:
                return self._send(401 if ok is False else 403, {"error": "read API needs LABXDR_READ_TOKEN on the controller and a matching bearer"})
            s = self.ctl.summary()
            return self._send(200, s if path.endswith("summary") else s["open_actions"])
        self._send(404, {"error": "not found"})

    def _not_allowed(self):
        self._send(405, {"error": "method not allowed"})

    do_PUT = do_DELETE = do_PATCH = do_HEAD = do_OPTIONS = _not_allowed

    def do_POST(self):
        try:
            self._post()
        except Exception as e:          # never a traceback on the wire; the controller keeps serving
            sys.stderr.write(f"labxdr: request failed: {type(e).__name__}: {e}\n")
            self.ctl.store.bump("http_errors")
            try:
                self._send(500, {"error": "internal error"})
            except OSError:
                pass

    OPS = ("cycle", "audit", "backup_run")
    # approve / reject / rollback: only when this server's config allows console decisions (approval.console), and
    # only through the console, which re-checks its user's password for each one. Bound to the action's digest.
    DECISIONS = ("approve", "reject", "rollback")

    def _ops(self):
        ok = self._bearer_ok("ops_token_env")
        if not ok:
            return self._send(401 if ok is False else 404, {"error": "ops needs LABXDR_OPS_TOKEN on the controller and a matching bearer"})
        try:
            n = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            n = -1
        if not 0 <= n <= 4096:
            return self._send(413, {"error": "body too large"})
        try:
            payload = json.loads(self.rfile.read(n) or b"{}")
        except ValueError:
            return self._send(400, {"error": "bad JSON"})
        op = payload.get("op") if isinstance(payload, dict) else None
        by = "admin:" + "".join(ch for ch in str(payload.get("by", "panel"))[:40] if ch.isalnum() or ch in "._@-")
        if op in self.DECISIONS:
            if not self.ctl.cfg["approval"].get("console"):
                return self._send(403, {"error": "console decisions are switched off in labxdr's config (approval.console)"})
            aid = str(payload.get("id", ""))
            if not re.fullmatch(r"[0-9a-f]{12}", aid):
                return self._send(400, {"error": "id must be an action id"})
            # stepped_up: the console checked the admin password for this decision. labxdr decides whether it was needed
            # (approval.console_password_from_tier in its own config file); the console cannot change that.
            detail = self.ctl._command({"op": op, "id": aid, "by": by, "platform": "console", "stepped_up": payload.get("stepped_up") is True})
            for ref, text in self.ctl._drain_say():
                self.ctl._say(ref, text)
            if op == "approve":
                self.ctl.wake.set()
            if detail and "needs your password" in detail:
                return self._send(403, {"ok": False, "detail": detail, "password": True})
            done = bool(detail) and not any(w in detail for w in ("not waiting", "cannot", "switched off", "no agent", "only an executed"))
            res = {"ok": done, "detail": detail}
            m = re.search(r"\(([0-9a-f]{12})\)$", detail or "") if op == "rollback" and done else None
            if m:
                res["id"] = m.group(1)                      # the roll-back is a new action: the console can decide it next
            return self._send(200 if done else 409, res)
        if op == "enroll_token":
            # A new host's key: the console's admin, password checked again, and only while this server's own config lets
            # the console decide. The answer is the only place the token is ever shown.
            if not self.ctl.cfg["approval"].get("console"):
                return self._send(403, {"error": "the console may not enroll hosts: approval.console is off in labxdr's config"})
            if payload.get("stepped_up") is not True:
                return self._send(403, {"error": "enrolling a host needs your password", "password": True})
            try:
                return self._send(200, dict(self.ctl.clients.mint(payload.get("host", ""), by), ok=True))
            except ValueError as e:
                return self._send(400, {"error": str(e)[:200]})
        if op not in self.OPS:
            return self._send(400, {"error": f"op must be one of {', '.join(self.OPS + self.DECISIONS)}"})
        cmd = {"op": op, "by": by}
        if op in ("audit", "backup_run"):
            host = str(payload.get("host", "")).lower()
            with self.ctl.store.lock:
                known = host in self.ctl.store.state["hosts"]
            if not known:
                return self._send(404, {"error": f"unknown host {host[:64]!r}"})
            cmd["host"] = host
        if op == "backup_run":
            mode = str(payload.get("mode", ""))
            if not re.fullmatch(r"[a-z]{1,16}", mode):
                return self._send(400, {"error": "backup_run needs a mode (claude, full, desktop or sync)"})
            cmd["mode"] = mode
        self.ctl.store.bump("ops_requests")
        self.ctl.enqueue(cmd)
        return self._send(202, {"queued": op, "host": cmd.get("host"), "by": by})

    def _alerts(self):
        ok = self._bearer_ok("alerts_token_env")
        if not ok:
            return self._send(401 if ok is False else 404, {"error": "alerts needs LABXDR_ALERTS_TOKEN on the controller and a matching bearer"})
        try:
            n = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            n = -1
        if not 0 <= n <= 256 * 1024:
            return self._send(413, {"error": "body too large"})
        try:
            payload = json.loads(self.rfile.read(n) or b"{}")
            if not isinstance(payload, dict):
                raise ValueError("payload must be an object")
            count = self.ctl.relay_alerts(payload)
        except ValueError as e:
            return self._send(400, {"error": f"bad alert payload: {str(e)[:100]}"})
        return self._send(202, {"relayed": count})

    def agent_routes(self):
        return {"/api/v1/agent/poll": self.ctl.agent_poll, "/api/v1/agent/report": self.ctl.agent_report,
                "/api/v1/agent/result": self.ctl.agent_result, "/api/v1/agent/client": self.ctl.agent_client}

    def _post(self):
        path = self.path
        if path == "/api/v1/ops":
            return self._ops()
        if path == "/api/v1/alerts":
            return self._alerts()
        routes = self.agent_routes()
        fn = routes.get(path)
        enroll = path == "/api/v1/agent/enroll"
        if not fn and not enroll:
            return self._send(404, {"error": "not found"})
        try:
            n = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            n = -1
        if not 0 <= n <= MAX_BODY:
            return self._send(413, {"error": "body too large"})
        body = self.rfile.read(n)
        host = self.headers.get("X-Lab-Host", "").lower()
        self.ctl.reload_agents()
        if enroll:                      # signed with an install token's key: X-Lab-Host carries the token's id
            token = self.ctl.clients.token(host)
            secret, fn = bytes.fromhex(token["key"]) if token else None, self.ctl.clients.redeem
        else:
            secret = self.ctl.store.secret_of(host)
        if secret is None:
            self.ctl.store.bump("auth_failures")
            return self._send(401, {"error": "this install line was used already or has expired: get a new one" if enroll
                                    else "unknown host: enroll it with `labxdr enroll HOST`"})
        why = crypto.verify_request(secret, "POST", path, self.headers, body, self.ctl.nonces)
        if why:
            self.ctl.store.bump("auth_failures")
            return self._send(401, {"error": why})
        try:
            payload = json.loads(body or b"{}")
            if not isinstance(payload, dict):
                raise ValueError("payload must be an object")
            res = fn(host, payload)
        except (ValueError, TypeError, KeyError) as e:
            res = {"ok": False, "error": f"bad request: {type(e).__name__}"}
            return self._send(400, res, secret, self.headers["X-Lab-Nonce"])
        return self._send(200, res, secret, self.headers["X-Lab-Nonce"])


class PlainHandler(Handler):
    """The port agents used before HTTPS (`agents_listen`; compose publishes it on the LAN). While HTTPS is off it is the
    same API. With HTTPS on it does one thing: a signed answer that tells an older agent to update and where to connect.
    No report is read, no job, backup login, installer or read API goes out here."""

    def _moved(self):
        self.close_connection = True
        self._send(426, {"error": "HTTPS only: use " + os.environ["LABXDR_HTTPS_URL"]})

    def agent_routes(self):
        if not client.https_only():
            return super().agent_routes()
        return {"/api/v1/agent/poll": self.ctl.agent_plain_poll, "/api/v1/agent/client": self.ctl.agent_client}

    def do_GET(self):
        if client.https_only() and self.path.split("?", 1)[0] != "/healthz":
            return self._moved()
        super().do_GET()

    def _post(self):
        if client.https_only() and self.path not in self.agent_routes():
            return self._moved()
        super()._post()


class Server(ThreadingHTTPServer):
    request_queue_size = 128        # the stdlib default (5) resets connections when a fleet polls at once
    daemon_threads = True


def make_plain_server(ctl):
    """The second listener (`agents_listen`), or None."""
    host, _, port = str(os.environ.get("LABXDR_AGENTS_LISTEN") or ctl.cfg.get("agents_listen") or "").rpartition(":")
    if not port:
        return None
    PlainHandler.ctl = ctl
    return Server(("" if host == "*" else host or "127.0.0.1", int(port)), PlainHandler)      # "*": inside a container


def make_server(ctl):
    host, _, port = ctl.cfg["listen"].rpartition(":")
    Handler.ctl = ctl
    srv = Server((host or "127.0.0.1", int(port)), Handler)
    srv.daemon_threads = True
    tls = ctl.cfg.get("tls") or {}
    if tls.get("cert") and tls.get("key"):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(tls["cert"], tls["key"])
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    return srv


def serve(ctl, stop=None, scheduler_thread=True, approvals_thread=True):
    """HTTP server + scheduler thread + approval poller. Returns when `stop` (a threading.Event) is set.
    Tests switch the two background threads off and drive run_cycle()/poll_approvals() themselves."""
    stop = stop or threading.Event()
    lock_fd = ctl.store.acquire_serve_lock()     # one controller per data dir; tells the CLI a service is running
    try:
        ctl.store.reload()                       # a predecessor (restart) or an offline CLI run may have saved since
        ctl.reload_agents()
        ctl.backups.write_htpasswd()             # before serving: the backup server reads it at start (compose waits for healthy)
        srv = make_server(ctl)
        plain = make_plain_server(ctl)
    except Exception:
        os.close(lock_fd)
        raise
    ctl.httpd = srv                       # tests read the bound port from here (listen "127.0.0.1:0")
    ctl.httpd_plain = plain
    threading.Thread(target=srv.serve_forever, name="http", daemon=True).start()
    if plain:
        threading.Thread(target=plain.serve_forever, name="http-agents", daemon=True).start()

    def scheduler():
        period = float(ctl.cfg["cycle_minutes"]) * 60
        nxt = 0.0
        while not stop.is_set():
            woke = ctl.wake.wait(timeout=max(1.0, min(30.0, nxt - time.time())) if nxt else 1.0)
            if woke:
                ctl.wake.clear()
                stop.wait(float(ctl.cfg.get("debounce_seconds", 20)))      # let the other homes / hosts report too
            if stop.is_set():
                break
            if woke or time.time() >= nxt:
                try:
                    ctl.run_cycle("report" if woke else "timer")
                except Exception as e:
                    sys.stderr.write(f"labxdr: cycle failed: {type(e).__name__}: {e}\n")
                nxt = time.time() + period

    def approvals():
        while not stop.is_set():
            try:
                ctl.process_commands()
                ctl.poll_approvals()
                ctl.poll_wazuh_alerts()                     # when due (wazuh.alerts, wazuh.poll_minutes); never raises
                ctl.compare_vulns()                         # Phase 4, every wazuh.vuln_compare_hours; never raises
                ctl.store.flush()
            except Exception as e:
                sys.stderr.write(f"labxdr: approval poll failed: {type(e).__name__}: {e}\n")
            stop.wait(float(ctl.cfg["chat"].get("poll_seconds", 20)))

    if scheduler_thread:
        threading.Thread(target=scheduler, name="scheduler", daemon=True).start()
        ctl.intel.start()                                   # blocklists and file reputations (labxdr/intel.py)
    if approvals_thread:
        threading.Thread(target=approvals, name="approvals", daemon=True).start()
    if ctl.activity.loki_url:
        threading.Thread(target=ctl.activity.run_pusher, args=(stop,), name="loki", daemon=True).start()
    ctl.activity.add("system", f"labxdr started on {ctl.cfg['listen']}", "labxdr")
    ov = ctl.cfg.get("_override")
    if ov:          # admin-panel settings are visible where every change is: the activity log (dashboard, Grafana)
        if ov.get("ok"):
            msg = f"config override {ov.get('version') or ''} in effect: {', '.join(ov['applied']) or 'no keys'}"
            if ov["ignored"]:
                msg += f"; ignored: {', '.join(ov['ignored'][:10])}"
            ctl.activity.add("system", msg[:600], "labxdr", "MED" if ov["ignored"] else "INFO")
        else:
            ctl.activity.add("system", f"config override ignored, running on the base config: {ov.get('error')}", "labxdr", "MED")
    sys.stderr.write(f"labxdr: serving on {ctl.cfg['listen']} (cycle {ctl.cfg['cycle_minutes']} min, agents audit every {ctl.cfg['audit_minutes']} min, chat {ctl.cfg['chat']['backend']})\n")
    try:
        stop.wait()
    except KeyboardInterrupt:
        pass
    srv.shutdown()
    srv.server_close()
    ctl.store.flush()
    os.close(lock_fd)

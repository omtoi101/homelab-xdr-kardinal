"""Who may use the console. Two roles:

  admin   user "admin" + password (LAB_ADMIN_PASSWORD_HASH), or LAB_ADMIN_TOKEN    everything the console can do
  viewer  user "viewer" + password (LAB_VIEW_PASSWORD_HASH), or LAB_ADMIN_VIEW_TOKEN   look at everything, change nothing

The token is required (the console will not start without it; scripts use it as a bearer); the passwords are optional
and what a person types on the login page. They are stored as PBKDF2-SHA256 hashes (stdlib), in a format without "$"
so .env and compose leave them intact: pbkdf2-sha256:ITERATIONS:SALT_HEX:HASH_HEX (`lab-admin hash-password`).

A browser signs in once with the token and gets a session cookie (HttpOnly, SameSite=Strict, random, expiring).
Every request that changes something must then also carry the session's CSRF token in X-CSRF-Token and, when the
browser sends one, an Origin matching the host it talks to. Scripts may instead send `Authorization: Bearer TOKEN`
(no cookie, so no CSRF). Failed sign-ins slow down per client address, then lock it out for a while.
"""
import hashlib
import hmac
import re
import secrets
import threading
import time

COOKIE = "lab_admin"
MIN_TOKEN = 24


PBKDF2_ITERATIONS = 310000
HASH_RE = re.compile(r"pbkdf2-sha256:(\d{4,8}):([0-9a-f]{16,64}):([0-9a-f]{64})")
_DUMMY = "pbkdf2-sha256:%d:%s:%s" % (PBKDF2_ITERATIONS, "00" * 16, "00" * 32)


def hash_password(password, iterations=PBKDF2_ITERATIONS):
    salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, iterations)
    return f"pbkdf2-sha256:{iterations}:{salt.hex()}:{dk.hex()}"


def check_password(password, stored):
    """Constant-time check; an absent or malformed hash costs the same work and never matches."""
    m = HASH_RE.fullmatch(stored or "")
    it, salt, want = (int(m.group(1)), bytes.fromhex(m.group(2)), m.group(3)) if m else (PBKDF2_ITERATIONS, b"\0" * 16, "")
    got = hashlib.pbkdf2_hmac("sha256", (password or "").encode(), salt, it).hex()
    return bool(m) and hmac.compare_digest(got, want)


class Auth:
    def __init__(self, admin_token, view_token="", session_hours=8, admin_password_hash="", view_password_hash=""):
        if len(admin_token or "") < MIN_TOKEN:
            raise ValueError(f"LAB_ADMIN_TOKEN must be set to at least {MIN_TOKEN} characters (gen-secrets.sh makes one)")
        if view_token and (len(view_token) < MIN_TOKEN or hmac.compare_digest(view_token, admin_token)):
            raise ValueError(f"LAB_ADMIN_VIEW_TOKEN must be at least {MIN_TOKEN} characters and differ from LAB_ADMIN_TOKEN")
        self.tokens = [("admin", admin_token)] + ([("viewer", view_token)] if view_token else [])
        for name, h in (("LAB_ADMIN_PASSWORD_HASH", admin_password_hash), ("LAB_VIEW_PASSWORD_HASH", view_password_hash)):
            if h and not HASH_RE.fullmatch(h):
                raise ValueError(f"{name} is not a pbkdf2-sha256 hash (make one with: lab-admin hash-password)")
        self.users = {"admin": admin_password_hash or "", "viewer": view_password_hash or ""}
        self.ttl = float(session_hours) * 3600
        self.sessions = {}
        self.fails = {}                       # ip -> (count, locked_until)
        self.lock = threading.Lock()
        self.stats = {"login_ok": 0, "login_failed": 0, "locked_out": 0}

    def role_of(self, token):
        token = token or ""
        role = None
        for r, t in self.tokens:              # compare against every token, always: no early exit timing
            if hmac.compare_digest(token.encode(), t.encode()):
                role = role or r
        return role

    # ------------------------------------------------------------ sign-in, with per-address backoff
    def locked(self, ip):
        with self.lock:
            n, until = self.fails.get(ip, (0, 0))
            return max(0, int(until - time.time()))

    def role_of_user(self, username, password):
        """'admin' / 'viewer' for the right user + password, else None. Unknown users cost the same work."""
        username = (username or "").strip().lower()
        stored = self.users.get(username) or ""
        ok = check_password(password, stored or _DUMMY)
        return username if ok and stored else None

    def login(self, ip, token=None, username=None, password=None):
        """Returns (session dict, '') or (None, why). A token, or a username + password."""
        wait = self.locked(ip)
        if wait:
            self.stats["locked_out"] += 1
            return None, f"too many failed sign-ins from {ip}: try again in {wait} s"
        role = self.role_of_user(username, password) if username else self.role_of(token)
        with self.lock:
            if role is None:
                n = self.fails.get(ip, (0, 0))[0] + 1
                lock_for = 0 if n < 5 else min(900, 30 * 2 ** (n - 5))      # 5 free tries, then 30 s, 60 s ... 15 min
                self.fails[ip] = (n, time.time() + lock_for)
                if len(self.fails) > 10000:                                 # bounded under a spray of addresses
                    self.fails.pop(next(iter(self.fails)))
                self.stats["login_failed"] += 1
                return None, "wrong username or password" if username else "wrong token"
            self.fails.pop(ip, None)
            self._expire()
            sid = secrets.token_urlsafe(32)
            s = {"id": sid, "role": role, "csrf": secrets.token_urlsafe(24), "expires": time.time() + self.ttl, "ip": ip, "created": time.time()}
            self.sessions[sid] = s
            if len(self.sessions) > 500:                                    # oldest first
                for k in sorted(self.sessions, key=lambda k: self.sessions[k]["created"])[:len(self.sessions) - 500]:
                    self.sessions.pop(k, None)
            self.stats["login_ok"] += 1
            return dict(s), ""

    def step_up(self, ip, password):
        """A decision that changes a host (approve / reject / roll back) asks for the admin password again, whatever the
        session: a stolen cookie alone cannot change a host. Failures count toward the same lockout as sign-ins."""
        if not self.users.get("admin"):
            return False, "set a console password first (gen-secrets.sh makes one): decisions need it"
        wait = self.locked(ip)
        if wait:
            self.stats["locked_out"] += 1
            return False, f"too many failed attempts from {ip}: try again in {wait} s"
        if self.role_of_user("admin", password) == "admin":
            with self.lock:
                self.fails.pop(ip, None)
            return True, ""
        with self.lock:
            n = self.fails.get(ip, (0, 0))[0] + 1
            self.fails[ip] = (n, time.time() + (0 if n < 5 else min(900, 30 * 2 ** (n - 5))))
            self.stats["login_failed"] += 1
        return False, "wrong password"

    def _expire(self):
        now = time.time()
        for k in [k for k, s in self.sessions.items() if s["expires"] < now]:
            self.sessions.pop(k, None)

    def logout(self, sid):
        with self.lock:
            self.sessions.pop(sid or "", None)

    def session(self, sid):
        if not sid:
            return None
        with self.lock:
            s = self.sessions.get(sid)
            if s and s["expires"] < time.time():
                self.sessions.pop(sid, None)
                return None
            return dict(s) if s else None


def cookie_value(header):
    """The session id from a Cookie header (no SimpleCookie: it is lenient in ways a security cookie should not be)."""
    for part in (header or "").split(";"):
        k, _, v = part.strip().partition("=")
        if k == COOKIE and v:
            return v.strip()
    return None


def same_origin(origin, host):
    """True when there is no Origin header (a script, an old browser) or it names the host the browser talks to."""
    if not origin:
        return True
    if origin == "null":
        return False
    rest = origin.split("://", 1)[-1].rstrip("/")
    return bool(host) and hmac.compare_digest(rest.lower(), host.lower())

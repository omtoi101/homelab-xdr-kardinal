"""Request signing between labxdr and labagent (the agent carries an identical copy; tests/test_xdr.py proves they agree).

A request carries X-Lab-Host, X-Lab-Ts (unix seconds), X-Lab-Nonce (16 hex) and X-Lab-Sig =
HMAC-SHA256(host secret, METHOD \\n PATH \\n TS \\n NONCE \\n sha256(body)). The secret never crosses the wire.
The response carries X-Lab-Sig = HMAC(secret, "RESP" \\n PATH \\n NONCE \\n sha256(body)): bound to the request nonce,
so an old response (an old job list) cannot be replayed to an agent.
"""
import hashlib, hmac, json, threading, time

SKEW = 300            # seconds a request timestamp may differ from the controller clock


def body_hash(body):
    return hashlib.sha256(body or b"").hexdigest()


def sign(secret, method, path, ts, nonce, body):
    msg = "\n".join([method.upper(), path, str(ts), nonce, body_hash(body)]).encode()
    return hmac.new(secret, msg, hashlib.sha256).hexdigest()


def sign_response(secret, path, nonce, body):
    return hmac.new(secret, "\n".join(["RESP", path, nonce, body_hash(body)]).encode(), hashlib.sha256).hexdigest()


def action_digest(action):
    """What a human approval is bound to. Changing host, verb, tier or any arg needs a new approval."""
    core = {k: action.get(k) for k in ("id", "host", "verb", "tier", "args")}
    return hashlib.sha256(json.dumps(core, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def approval_code(action):
    return action_digest(action)[:6].upper()


class NonceCache:
    """Remembers (host, nonce) for 2*SKEW seconds: a captured request cannot be replayed inside the clock window."""

    def __init__(self):
        self._seen, self._lock = {}, threading.Lock()

    def add(self, host, nonce, now=None):
        now = now or time.time()
        with self._lock:
            if len(self._seen) > 50000:
                self._seen = {k: t for k, t in self._seen.items() if now - t < 2 * SKEW}
            k = (host, nonce)
            if k in self._seen and now - self._seen[k] < 2 * SKEW:
                return False
            self._seen[k] = now
            return True


def verify_request(secret, method, path, headers, body, nonces, now=None):
    """None if the request is authentic, else a short reason (never echoes secrets)."""
    now = now or time.time()
    ts, nonce, sig, host = headers.get("X-Lab-Ts", ""), headers.get("X-Lab-Nonce", ""), headers.get("X-Lab-Sig", ""), headers.get("X-Lab-Host", "")
    if not (ts.isdigit() and len(nonce) == 16 and all(c in "0123456789abcdef" for c in nonce) and len(sig) == 64):
        return "missing or malformed signature headers"
    if abs(now - int(ts)) > SKEW:
        return "timestamp outside the allowed clock skew (check NTP on the host)"
    if not hmac.compare_digest(sig, sign(secret, method, path, ts, nonce, body)):
        return "bad signature"
    if not nonces.add(host, nonce, now):
        return "replayed request"
    return None


# ---------------------------------------------------------------- backups (svc/backup lab-backup, scheduled by the agent)
# A host's backup credentials are DERIVED from its enrollment secret, on the agent and on the controller alike, so
# nothing is ever sent for them, and the controller can always recompute them for a restore (`lab-xdr backup-env`).
# Rotating a host's secret therefore changes its repository password: add the new key first (`restic key add`).
def backup_secrets(secret):
    """{"rest_password", "repo_password"} for a host: rest-server login (user = host name) and restic repo key."""
    d = lambda label: hmac.new(secret, label, hashlib.sha256).hexdigest()
    return {"rest_password": d(b"lab-backup/rest/1"), "repo_password": d(b"lab-backup/repo/1")}


def _seal_keys(secret):
    return (hmac.new(secret, b"lab-seal/enc/1", hashlib.sha256).digest(), hmac.new(secret, b"lab-seal/mac/1", hashlib.sha256).digest())


def _keystream(key, nonce, n):
    out, i = bytearray(), 0
    while len(out) < n:
        out += hmac.new(key, nonce + i.to_bytes(4, "big"), hashlib.sha256).digest()
        i += 1
    return bytes(out[:n])


def seal(secret, plaintext):
    """Encrypt-then-MAC with keys derived from the host secret (HMAC-SHA256 keystream; stdlib only). For the one value
    that must travel to an agent: the shared desktop-profile repository's credentials, inside a signed poll response."""
    import secrets as _s
    k_enc, k_mac = _seal_keys(secret)
    nonce = _s.token_bytes(16)
    ct = bytes(a ^ b for a, b in zip(plaintext, _keystream(k_enc, nonce, len(plaintext))))
    return {"n": nonce.hex(), "c": ct.hex(), "t": hmac.new(k_mac, nonce + ct, hashlib.sha256).hexdigest()}


def unseal(secret, box):
    k_enc, k_mac = _seal_keys(secret)
    nonce, ct = bytes.fromhex(box["n"]), bytes.fromhex(box["c"])
    if not hmac.compare_digest(hmac.new(k_mac, nonce + ct, hashlib.sha256).hexdigest(), str(box.get("t", ""))):
        raise ValueError("sealed value failed its integrity check")
    return bytes(a ^ b for a, b in zip(ct, _keystream(k_enc, nonce, len(ct))))


def htpasswd_line(user, password):
    """rest-server accepts {SHA} entries (checked against restic/rest-server 0.15). The passwords are 256-bit HMAC
    outputs, so a fast hash costs nothing in brute-force resistance, and it keeps the controller stdlib-only."""
    import base64
    return f"{user}:{{SHA}}{base64.b64encode(hashlib.sha1(password.encode()).digest()).decode()}"

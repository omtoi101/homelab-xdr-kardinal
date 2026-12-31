"""The services lab-mcp reads: labxdr's read API, Prometheus, OmniRoute. Plain HTTP, stdlib only, bounded.

Nothing here can change the lab. labxdr is read with its read token (GET /api/v1/*: never /ops, never a decision),
Prometheus with GET /api/v1/query and /alerts only, OmniRoute with lab-mcp's own client key (inference and
/v1/models: no management scope).
"""
import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request

# What text may carry that must not leave through a tool answer or reach a model: bearer tokens, key=value
# secrets, private keys, webhook URLs, provider keys.
_REDACT = [
    (re.compile(r"(?i)(authorization:\s*(?:bearer|basic)\s+)\S+"), r"\1[redacted]"),
    (re.compile(r"(?i)\b(bearer\s+)[A-Za-z0-9._~+/=-]{8,}"), r"\1[redacted]"),
    (re.compile(r"(?i)\b([A-Z0-9_]*(?:token|secret|password|passwd|api_?key)[A-Z0-9_]*\s*[=:]\s*)(\"[^\"]*\"|'[^']*'|\S+)"), r"\1[redacted]"),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"), "[private key redacted]"),
    (re.compile(r"https://(?:discord(?:app)?\.com/api/webhooks|hooks\.slack\.com)/\S+"), "[webhook redacted]"),
    (re.compile(r"\b(?:sk|ghp|gho|xox[baprs])[-_][A-Za-z0-9_-]{10,}"), "[redacted]"),
]


def redact(text):
    for rx, repl in _REDACT:
        text = rx.sub(repl, text)
    return text


class BackendError(Exception):
    pass


def env(name, default=""):
    return (os.environ.get(name) or default).strip()


class Http:
    def __init__(self, timeout=20, limit=4 << 20):
        self.timeout, self.limit = timeout, limit

    def json(self, method, url, token=None, body=None, timeout=None):
        h = {"Accept": "application/json", "User-Agent": "lab-mcp"}
        if token:
            h["Authorization"] = f"Bearer {token}"
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            h["Content-Type"] = "application/json"
        req = urllib.request.Request(url, data=data, method=method, headers=h)
        try:
            with urllib.request.urlopen(req, timeout=timeout or self.timeout) as r:     # noqa: S310 (configured URL)
                raw, code = r.read(self.limit), r.status
        except urllib.error.HTTPError as e:
            with e:
                raw, code = e.read(65536), e.code
        except (urllib.error.URLError, OSError, ValueError) as e:
            raise BackendError(f"cannot reach {urllib.parse.urlsplit(url).netloc}: {getattr(e, 'reason', e)}")
        try:
            doc = json.loads(raw or b"null")
        except ValueError:
            doc = {"_text": raw[:300].decode("utf-8", "replace")}
        return code, doc


class Lab:
    """The three backends, configured from the environment (deploy/docker-compose.yml sets these)."""

    def __init__(self, http=None):
        self.http = http or Http()
        self.xdr = env("LABXDR_URL", "http://labxdr:8787").rstrip("/")
        self.xdr_token = env("LABXDR_READ_TOKEN")
        self.prom = env("PROMETHEUS_URL", "http://prometheus:9090").rstrip("/")
        self.omni = env("OMNIROUTE_URL", "http://omniroute:20128").rstrip("/")
        self.omni_key = env("LAB_MCP_OMNIROUTE_KEY")

    def xdr_get(self, path, query=None):
        if not self.xdr_token:
            raise BackendError("labxdr's read token is not configured (LABXDR_READ_TOKEN)")
        url = f"{self.xdr}/api/v1/{path}" + ("?" + urllib.parse.urlencode({k: v for k, v in query.items() if v not in (None, "")}) if query else "")
        code, doc = self.http.json("GET", url, self.xdr_token)
        if code != 200:
            raise BackendError(f"labxdr {path}: HTTP {code}")
        return doc

    def prom_get(self, path, query=None):
        url = f"{self.prom}/api/v1/{path}" + ("?" + urllib.parse.urlencode(query) if query else "")
        code, doc = self.http.json("GET", url)
        if code != 200 or not isinstance(doc, dict) or doc.get("status") != "success":
            err = doc.get("error") if isinstance(doc, dict) else None
            raise BackendError(f"prometheus {path}: HTTP {code}{': ' + str(err)[:200] if err else ''}")
        return doc.get("data")

    def chat(self, model, messages, max_tokens=1024, timeout=300, **extra):
        """One non-streamed chat completion through OmniRoute. Returns (text, usage, the model that answered)."""
        if not self.omni_key:
            raise BackendError("lab-mcp has no OmniRoute key (LAB_MCP_OMNIROUTE_KEY): see svc/mcp/README.md")
        body = dict({"model": model, "messages": messages, "max_tokens": max_tokens, "stream": False}, **extra)
        code, doc = self.http.json("POST", f"{self.omni}/v1/chat/completions", self.omni_key, body, timeout=timeout)
        if code != 200 or not isinstance(doc, dict):
            err = (doc.get("error") or {}) if isinstance(doc, dict) else {}
            msg = err.get("message") if isinstance(err, dict) else str(err)
            raise BackendError(f"OmniRoute {model}: HTTP {code} {str(msg or '')[:300]}")
        choice = (doc.get("choices") or [{}])[0]
        text = ((choice.get("message") or {}).get("content") or "").strip()
        return text, doc.get("usage") or {}, doc.get("model") or model

    def models(self):
        if not self.omni_key:
            raise BackendError("lab-mcp has no OmniRoute key (LAB_MCP_OMNIROUTE_KEY)")
        code, doc = self.http.json("GET", f"{self.omni}/v1/models", self.omni_key)
        if code != 200:
            raise BackendError(f"OmniRoute /v1/models: HTTP {code}")
        return [m.get("id") for m in (doc.get("data") or []) if isinstance(m, dict)]

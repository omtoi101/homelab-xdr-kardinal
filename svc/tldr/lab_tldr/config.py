"""Endpoint + settings store. Holds no secrets: an endpoint names the *environment variable* that carries its API key."""
import json
import os
import re
import tempfile

NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")
ROLES = ("map", "reduce")

# None built in: a log is only ever sent to a server you named (`lab-tldr add NAME --url ... --ctx ...`). Without one the
# deterministic digest still works. The live /props n_ctx always wins when it is smaller than an endpoint's ctx.
DEFAULT_ENDPOINTS = []

DEFAULT_SETTINGS = {
    "use_pct": 0.5,        # fraction of an endpoint's context a single prompt may use (the rest is headroom)
    "words": 120,          # max words in the final tl;dr
    "llm_threshold": 800,  # essential text at or under this many tokens is printed as is: zero model calls
    "max_in": 6000,        # most tokens of log content ever sent to a model per run (most essential lines win)
    "max_chunks": 6,       # most model calls one run may make for the map step
    "timeout": 120,        # seconds per model call
}
SETTING_LIMITS = {"use_pct": (0.1, 0.9, float), "words": (20, 400, int), "llm_threshold": (100, 20000, int), "max_in": (500, 200000, int),
                  "max_chunks": (1, 20, int), "timeout": (5, 1800, int)}


def home():
    h = os.environ.get("LAB_TLDR_HOME")
    if h:
        return h
    base = os.environ.get("XDG_CONFIG_HOME") or os.path.join(os.path.expanduser("~"), ".config")
    return os.path.join(base, "lab-tldr")


def load_env_files(extra=None):
    """Load KEY=VALUE files into os.environ without overriding anything already set. Returns the files used."""
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    cands = [os.environ.get("LAB_TLDR_ENV"), os.path.join(os.getcwd(), ".env"), os.path.join(home(), ".env"),
             os.path.join(here, ".env")] + list(extra or [])
    used = []
    for p in cands:
        if not p or not os.path.isfile(p):
            continue
        try:
            with open(p, encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if not line or line.startswith("#") or "=" not in line:
                        continue
                    k, v = line.split("=", 1)
                    k = k.strip()
                    if k.startswith("export "):
                        k = k[7:].strip()
                    v = v.strip()
                    if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
                        v = v[1:-1]
                    elif " #" in v:
                        v = v.split(" #", 1)[0].rstrip()
                    if k and re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", k) and k not in os.environ:
                        os.environ[k] = v
            used.append(p)
        except OSError:
            continue
    return used


def clean_url(u):
    u = (u or "").strip().rstrip("/")
    if u.endswith("/v1"):
        u = u[:-3].rstrip("/")
    if not re.match(r"^https?://[^\s/]+", u):
        raise ValueError("url must look like http://host:port")
    return u


def clean_endpoint(ep):
    name = str(ep.get("name", "")).strip().lower()
    if not NAME_RE.match(name):
        raise ValueError("name must be 1-32 chars of a-z 0-9 _ -")
    try:
        ctx = int(ep.get("ctx", 0))
    except (TypeError, ValueError):
        raise ValueError("ctx must be a number")
    if not 1000 <= ctx <= 2000000:
        raise ValueError("ctx must be between 1000 and 2000000 tokens")
    roles = [r for r in ep.get("roles", []) if r in ROLES]
    if not roles:
        raise ValueError("roles must include map and/or reduce")
    key_env = str(ep.get("key_env", "") or "").strip()
    if key_env and not re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", key_env):
        raise ValueError("key_env must be an environment variable NAME (the key itself goes in .env)")
    return {"name": name, "url": clean_url(ep.get("url")), "enabled": bool(ep.get("enabled", False)), "ctx": ctx,
            "roles": [r for r in ROLES if r in roles], "key_env": key_env,
            "model": str(ep.get("model", "") or "").strip(), "note": str(ep.get("note", "") or "")[:80]}


def clean_setting(key, value):
    if key not in SETTING_LIMITS:
        raise ValueError("unknown setting %r (one of: %s)" % (key, ", ".join(SETTING_LIMITS)))
    lo, hi, typ = SETTING_LIMITS[key]
    try:
        v = typ(value)
    except (TypeError, ValueError):
        raise ValueError("%s must be a number" % key)
    if not lo <= v <= hi:
        raise ValueError("%s must be between %s and %s" % (key, lo, hi))
    return v


class Config:
    def __init__(self, path=None):
        self.path = path or os.path.join(home(), "config.json")
        self.settings = dict(DEFAULT_SETTINGS)
        self.endpoints = [dict(e, roles=list(e["roles"])) for e in DEFAULT_ENDPOINTS]
        self.loaded_from_file = False

    @classmethod
    def load(cls, path=None):
        c = cls(path)
        try:
            with open(c.path, encoding="utf-8") as f:
                data = json.load(f)
        except FileNotFoundError:
            return c
        except (OSError, ValueError) as e:
            raise ValueError("cannot read %s: %s" % (c.path, e))
        for k, v in (data.get("settings") or {}).items():
            try:
                c.settings[k] = clean_setting(k, v)
            except ValueError:
                pass
        eps = []
        for raw in data.get("endpoints") or []:
            try:
                eps.append(clean_endpoint(raw))
            except ValueError:
                continue
        if eps:
            c.endpoints = eps
        c.loaded_from_file = True
        return c

    def save(self):
        d = os.path.dirname(self.path) or "."
        os.makedirs(d, mode=0o700, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=d, prefix=".config-", suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump({"version": 1, "settings": self.settings, "endpoints": self.endpoints}, f, indent=2)
                f.write("\n")
            os.chmod(tmp, 0o600)
            os.replace(tmp, self.path)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)

    # -- lookups / edits (callers save() after changing) --
    def get(self, name):
        name = (name or "").lower()
        for e in self.endpoints:
            if e["name"] == name:
                return e
        raise KeyError("no endpoint named %r (have: %s)" % (name, ", ".join(e["name"] for e in self.endpoints)))

    def add(self, ep):
        ep = clean_endpoint(ep)
        if any(e["name"] == ep["name"] for e in self.endpoints):
            raise ValueError("endpoint %r already exists" % ep["name"])
        self.endpoints.append(ep)
        return ep

    def remove(self, name):
        e = self.get(name)
        self.endpoints.remove(e)

    def update(self, name, **fields):
        e = self.get(name)
        new = dict(e, **fields)
        new = clean_endpoint(new)
        e.clear()
        e.update(new)
        return e

    def move(self, name, delta):
        i = self.endpoints.index(self.get(name))
        j = max(0, min(len(self.endpoints) - 1, i + delta))
        self.endpoints.insert(j, self.endpoints.pop(i))
        return j

    def set_setting(self, key, value):
        self.settings[key] = clean_setting(key, value)


def effective_url(ep):
    """LAB_TLDR_URL_<NAME> overrides the stored URL (handy per shell / per host)."""
    ov = os.environ.get("LAB_TLDR_URL_" + ep["name"].upper().replace("-", "_"))
    return clean_url(ov) if ov else ep["url"]


def api_key(ep):
    return os.environ.get(ep["key_env"], "") if ep.get("key_env") else ""


def key_state(ep):
    if not ep.get("key_env"):
        return "none"
    return "set" if api_key(ep) else "unset"

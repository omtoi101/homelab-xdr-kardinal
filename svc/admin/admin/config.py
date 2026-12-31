"""lab-admin configuration: one JSON file ($LAB_ADMIN_CONFIG, default /etc/lab-admin/config.json) merged over
DEFAULTS. Secrets only from the environment: the *_env keys name a variable. The file is mounted read-only, so the
panel can never widen its own permissions (which services it may stop, which keys it may edit)."""
import copy
import json
import os
import re

_VAR = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}")

# The stack's services, as compose names them. `protected` ones are never controlled from the panel: stopping the
# admin or its socket proxy from the admin would lock the operator out of the panel.
STACK = ["dashboard", "labxdr", "prometheus", "grafana", "loki", "alertmanager", "cve-intel", "omniroute", "redis", "backup-server",
         "hermes-omni", "hermes-omni-egress", "hermes-omni-relay", "cardinal", "t3code", "t3-sandbox", "t3-hermes", "forgejo", "homepage"]
# The privileged T3 Code sandbox daemon is listed (its state shows) but never controlled from the panel: it is turned on
# deliberately, on the host, with its compose profile.
NEVER_CONTROLLED = ["t3-sandbox"]

# Optional services are on or off by choice (the console shows Turn on / Turn off): stopped is their "off", never a
# problem or an alert. A service's companions start before it and stop after it (restart leaves them alone), each only
# when that verb is allowed for it too.
OPTIONAL = ["hermes-omni", "hermes-omni-egress", "hermes-omni-relay", "cardinal", "t3code", "t3-sandbox", "t3-hermes", "forgejo", "homepage"]
COMPANIONS = {"hermes-omni": ["hermes-omni-egress", "hermes-omni-relay"]}

DEFAULTS = {
    "listen": "127.0.0.1:8090",
    "state_dir": "/var/lib/lab-admin",                # audit log, config versions
    "overrides_dir": "/var/lib/lab/overrides",        # shared volume: read-only in labxdr and the dashboard
    "base_configs": {"labxdr": "/etc/lab-admin/base/labxdr.json", "dashboard": "/etc/lab-admin/base/dashboard.json"},
    "targets": {                                      # what the panel configures, and which service applies it
        "labxdr": {"service": "labxdr", "file": "labxdr.json"},
        "dashboard": {"service": "dashboard", "file": "dashboard.json"},
    },
    "docker": {"base": "http://docker-proxy:2375", "project": None, "timeout": 10},   # project None: read own label
    "controls": {v: [s for s in STACK if s not in NEVER_CONTROLLED] for v in ("restart", "stop", "start")},
    "protected": ["admin", "docker-proxy"],
    "optional": list(OPTIONAL),
    "companions": copy.deepcopy(COMPANIONS),
    "xdr": {"base": "http://labxdr:8787", "ops_token_env": "LABXDR_OPS_TOKEN", "read_token_env": "LABXDR_READ_TOKEN"},
    "prometheus": "http://prometheus:9090",
    "health": {                                       # checked from the admin container (compose DNS names)
        "labxdr": "http://labxdr:8787/healthz",
        "dashboard": "http://dashboard:8089/healthz",
        "prometheus": "http://prometheus:9090/-/ready",
        "grafana": "http://grafana:3000/api/health",
        "loki": "http://loki:3100/ready",
        "alertmanager": "http://alertmanager:9093/-/ready",
        "cve-intel": "http://cve-intel:8080/api/health",
        "omniroute": "http://omniroute:20128/healthz",
        "backup-server": "http://backup-server:8000/",     # restic rest-server: 401 without a login = up
        "cardinal": "http://cardinal:8097/healthz",
        "t3code": "http://t3code:8097/",
        "t3-hermes": "http://t3-hermes:9119/",            # Hermes' dashboard: a login page (or 401) = up
        "forgejo": "http://forgejo:3000/api/healthz",
        "homepage": "http://homepage:8091/healthz",
    },
    "grafana": "",                                    # Grafana's browser URL: each host links to its graphs there
    "links": {},                                      # name -> browser URL (Grafana, Prometheus, the dashboard...)
    "admin_password_hash_env": "LAB_ADMIN_PASSWORD_HASH",   # the login page's "admin" user (optional)
    "view_password_hash_env": "LAB_VIEW_PASSWORD_HASH",     # the login page's read-only "viewer" user (optional)
    # the lab's data (hosts, findings, actions, CVEs, events, activity): the internal read API of svc/dashboard
    "lab": {"base": "http://dashboard:8089", "token_env": "LAB_DASHBOARD_TOKEN"},
    # the Security page's CVE view: cve-intel's read API (its read-only bearer; empty base = no CVE view)
    "cve": {"base": "http://cve-intel:8080", "token_env": "CVE_INTEL_TOKEN"},
    # the Fixes page: the AI fixer's task list (read token) and its dismiss / restore / ask-again (ops token). Decisions on
    # its proposals go to labxdr like any other (POST /api/xdr/decide); the cardinal itself cannot decide anything.
    "cardinal": {"base": "http://cardinal:8097", "read_token_env": "CARDINAL_READ_TOKEN", "ops_token_env": "CARDINAL_OPS_TOKEN"},
    # the Coding page: T3 Code's read-only status (its instances, the agents' checks, the sandbox): no key, no pairing
    # detail. Pairing a device stays on the host (`docker compose exec t3code lab-t3code pair`): the link is a login.
    "t3code": {"base": "http://t3code:8098"},
    # the assistant (chat.py): models only through OmniRoute, on the console's own client key. `lan` tiers stay on the LAN; the
    # others (Claude) get home paths and addresses masked and have their own daily call cap. No key = the panel says so.
    "chat": {"enabled": True, "base": "${LAB_ADMIN_OMNIROUTE_URL:-http://omniroute:20128/v1}", "key_env": "LAB_ADMIN_OMNIROUTE_KEY",
             "tiers": {"local": {"label": "Local", "models": ["t2-brain", "t1-long"], "lan": True},
                       "haiku": {"label": "Claude Haiku", "models": ["t3-haiku"], "lan": False},
                       "sonnet": {"label": "Claude Sonnet", "models": ["t3-sonnet"], "lan": False}},
             "default_tier": "local", "timeout": 180, "temperature": 0.2, "max_steps": 8, "max_tokens": 2000, "max_input_chars": 28000,
             "daily_calls": 400, "claude_daily_calls": 40, "keep": 50},
    "token_env": "LAB_ADMIN_TOKEN",                   # full control. Required: the panel refuses to start without it
    "view_token_env": "LAB_ADMIN_VIEW_TOKEN",         # optional read-only access (monitoring, config, audit)
    "metrics_token_env": "LAB_ADMIN_METRICS_TOKEN",   # bearer for /metrics (Prometheus)
    "session_hours": 8,
    "upstream_timeout": 5,
    "cache_seconds": 10,
    "log_tail": 200,
}

NUMBERS = {"session_hours": (1, 72, 8), "upstream_timeout": (1, 30, 5), "cache_seconds": (2, 120, 10), "log_tail": (10, 2000, 200)}
CHAT_NUMBERS = {"timeout": (5, 900, 180), "max_steps": (1, 20, 8), "max_tokens": (200, 8000, 2000), "max_input_chars": (12000, 400000, 28000),
                "daily_calls": (0, 100000, 400), "claude_daily_calls": (0, 10000, 40), "keep": (1, 500, 50)}


def _env(name):
    """The variable, without a URL's trailing slash: "${LAB_URL_GRAFANA}/d/x" stays one clean link either way."""
    v = os.environ.get(name, "")
    return v.rstrip("/") if v.startswith(("http://", "https://")) else v


def _expand(v):
    """${NAME} / ${NAME:-default} in string values (browser links), from the environment. Never used for secrets."""
    if isinstance(v, str):
        return _VAR.sub(lambda m: _env(m.group(1)) or (m.group(2) if m.group(2) is not None else m.group(0)), v)
    if isinstance(v, list):
        return [_expand(x) for x in v]
    if isinstance(v, dict):
        return {k: _expand(x) for k, x in v.items()}
    return v


def merge(base, over):
    out = copy.deepcopy(base)
    for k, v in (over or {}).items():
        out[k] = merge(out[k], v) if isinstance(v, dict) and isinstance(out.get(k), dict) else v
    return out


def _clamp(cfg, table):
    for k, (lo, hi, dflt) in table.items():
        try:
            v = float(cfg.get(k, dflt))
            cfg[k] = dflt if v != v else max(lo, min(hi, v))
        except (TypeError, ValueError):
            cfg[k] = dflt


def _numbers(cfg):
    _clamp(cfg, NUMBERS)
    c = cfg["chat"] = cfg["chat"] if isinstance(cfg.get("chat"), dict) else copy.deepcopy(DEFAULTS["chat"])
    _clamp(c, CHAT_NUMBERS)
    tiers = c.get("tiers") if isinstance(c.get("tiers"), dict) else {}
    c["tiers"] = {k: t for k, t in tiers.items() if isinstance(t, dict) and isinstance(t.get("models"), list) and t["models"]
                  and all(isinstance(m, str) and m for m in t["models"])}
    if not c["tiers"]:
        c["tiers"] = copy.deepcopy(DEFAULTS["chat"]["tiers"])
    if c.get("default_tier") not in c["tiers"]:
        c["default_tier"] = next(iter(c["tiers"]))
    return cfg


def load(path=None):
    path = path or os.environ.get("LAB_ADMIN_CONFIG") or "/etc/lab-admin/config.json"
    over = {}
    if path and os.path.exists(path):
        with open(path, encoding="utf-8-sig") as fh:
            over = json.load(fh)
        if not isinstance(over, dict):
            raise ValueError(f"{path}: top-level JSON must be an object")
    cfg = _numbers(_expand(merge(DEFAULTS, over)))
    for verb in ("restart", "stop", "start"):
        cfg["controls"][verb] = [s for s in cfg["controls"].get(verb) or [] if s not in cfg["protected"] and s not in NEVER_CONTROLLED]
    _groups(cfg)
    cfg["_path"] = path
    return cfg


def _groups(cfg):
    """`optional` a list of names, `companions` a {name: [names]} map; protected services are never either."""
    prot = set(cfg.get("protected") or [])
    opt = cfg.get("optional")
    cfg["optional"] = [s for s in opt if isinstance(s, str) and s not in prot] if isinstance(opt, list) else []
    comp = cfg.get("companions")
    cfg["companions"] = {k: [s for s in v if isinstance(s, str) and s != k and s not in prot]
                         for k, v in (comp.items() if isinstance(comp, dict) else ()) if isinstance(k, str) and isinstance(v, list)}
    return cfg


def companions(cfg, svc, verb):
    """The services that go with `svc` for this verb: started first, stopped after; none for a restart."""
    if verb == "restart":
        return []
    allowed = cfg["controls"].get(verb) or []
    return [s for s in (cfg.get("companions") or {}).get(svc) or [] if s in allowed and s not in cfg["protected"]]


def secret(cfg, key):
    name = cfg.get(key) or ""
    return os.environ.get(name, "") if name else ""

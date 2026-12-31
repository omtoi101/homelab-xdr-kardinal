"""Dashboard configuration: one JSON file; secrets (bearer tokens) only from the environment.

Same shape as the other lab services (svc/xdr/labxdr/config.py): DEFAULTS merged with an optional JSON file at
--config / $LAB_DASHBOARD_CONFIG (default /etc/lab-dashboard/config.json). Nothing here holds a secret; the
`*_token_env` keys name an environment variable instead.
"""
import copy
import json
import os
import re
import sys

_VAR = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")


def _env(name, unknown):
    """The variable, without a URL's trailing slash: "${LAB_URL_GRAFANA}/alerting/list" stays one clean link either way."""
    v = os.environ.get(name, unknown)
    return v.rstrip("/") if v.startswith(("http://", "https://")) else v


def _expand(v):
    """Expand ${NAME} in string config values from the environment (an unknown name is left untouched). Lets a
    mounted config reference e.g. "${LAB_URL_GRAFANA}" for the browser-facing links in a compose deploy.
    Only non-secret config (URLs, paths) is written inline; tokens are named via *_token_env, never expanded here."""
    if isinstance(v, str):
        return _VAR.sub(lambda m: _env(m.group(1), m.group(0)), v)
    if isinstance(v, list):
        return [_expand(x) for x in v]
    if isinstance(v, dict):
        return {k: _expand(x) for k, x in v.items()}
    return v

DEFAULTS = {
    # Bind the LAN / WireGuard IP of the host that runs the stack, never 0.0.0.0 (invariant 5). In compose this is
    # the published port; inside the container the server itself listens on 0.0.0.0 but the host binding is LAB_BIND.
    "listen": "127.0.0.1:8089",
    # One directory, or a list (one per writer: the XDR's spool and the host producers' spool must not be shared).
    "spool": os.environ.get("LAB_SPOOL", "/var/lib/lab/spool"),
    "event_window_days": 3,          # how many days of events-*.jsonl to read
    "event_limit": 300,              # most events returned by /api/events (and shown) by default
    "refresh_seconds": 20,           # how often the page re-fetches (at least 5)
    "upstream_timeout": 5,           # seconds for any server-side call to XDR / cve-intel / a health check (1-30)
    "agent_silent_minutes": 15,      # an agent that has not polled for this long reads "silent" (the XDR's own threshold)
    # Optional bearer for THIS dashboard's own /api/* and /metrics. Unset -> open (LAN bind is the control, as for
    # Grafana / cve-intel). Set -> required as `Authorization: Bearer`, `X-Dashboard-Token`, or `?token=` (so the
    # page can carry it). /healthz is always open.
    "token_env": "LAB_DASHBOARD_TOKEN",
    # The XDR controller's read API (svc/xdr: GET /api/v1/summary|activity). `base` is reachable from the dashboard
    # process (a container service name in compose); `read_token_env` names the bearer (LABXDR_READ_TOKEN).
    "xdr": {"base": "http://127.0.0.1:8787", "read_token_env": "LABXDR_READ_TOKEN"},
    # cve-intel's read API (optional). Disabled unless a token is configured and enabled is true.
    "cve": {"enabled": False, "base": "http://127.0.0.1:8080", "token_env": "CVE_INTEL_TOKEN"},
    # Service tiles. `health` is fetched server-side (so it may use a container DNS name); `url` is the link the
    # browser opens (so it must be a LAN address the user can reach), or null for a service with no web UI.
    "services": [
        {"name": "XDR controller", "kind": "labxdr", "health": "http://127.0.0.1:8787/healthz", "url": None},
        {"name": "CVE intelligence", "kind": "cve-intel", "health": "http://127.0.0.1:8080/api/health", "url": "http://127.0.0.1:8080"},
        {"name": "Grafana", "kind": "grafana", "health": "http://127.0.0.1:3000/api/health", "url": "http://127.0.0.1:3000"},
        {"name": "Prometheus", "kind": "prometheus", "health": "http://127.0.0.1:9090/-/healthy", "url": "http://127.0.0.1:9090"},
        {"name": "Loki", "kind": "loki", "health": "http://127.0.0.1:3100/ready", "url": None},
        {"name": "OmniRoute gateway", "kind": "gateway", "health": "http://127.0.0.1:20128/healthz", "url": "http://127.0.0.1:20128"},
    ],
}


def merge(base, over):
    out = copy.deepcopy(base)
    for k, v in (over or {}).items():
        out[k] = merge(out[k], v) if isinstance(v, dict) and isinstance(out.get(k), dict) else v
    return out


# (key, default, lowest, highest): numbers a hand-edited config may get wrong. A bad value falls back to the default
# instead of turning into a 0-second cache, a page that refreshes in a tight loop, or a 500.
NUMBERS = (("refresh_seconds", 20, 5, 3600), ("upstream_timeout", 5, 1, 30), ("event_window_days", 3, 1, 31),
           ("event_limit", 300, 1, 5000), ("agent_silent_minutes", 15, 1, 10080))


def _numbers(cfg):
    for key, default, lo, hi in NUMBERS:
        v = cfg.get(key, default)
        try:
            v = float(v)
            cfg[key] = int(max(lo, min(hi, v))) if v == v else default
        except (TypeError, ValueError):
            cfg[key] = default
    return cfg


# What an override ($LAB_DASHBOARD_CONFIG_OVERRIDE, written by the admin panel) may set: display settings and the
# service tiles. Never `listen`, the spool, the XDR/cve-intel endpoints or a token's variable name.
OVERRIDABLE = ("refresh_seconds", "event_window_days", "event_limit", "upstream_timeout", "agent_silent_minutes", "cve.enabled", "services")
_URL = re.compile(r"https?://[A-Za-z0-9.\-\[\]:]+(/[^\s\"'<>${}]*)?")


def _tile_ok(t):
    if not isinstance(t, dict) or set(t) - {"name", "kind", "health", "url"}:
        return False
    if not (isinstance(t.get("name"), str) and 0 < len(t["name"]) <= 60 and "${" not in t["name"]):
        return False
    if not (t.get("kind") is None or (isinstance(t["kind"], str) and re.fullmatch(r"[a-z0-9-]{0,30}", t["kind"]))):
        return False
    return all(t.get(k) in (None, "") or (isinstance(t[k], str) and _URL.fullmatch(t[k])) for k in ("health", "url"))


def check_value(key, val):
    """'' if an override may set `key` to `val`, else why not. Strings are never ${VAR}-expanded: an override must not
    be able to pull an environment value (a token) into a link the browser sees."""
    if key == "cve.enabled":
        return "" if isinstance(val, bool) else "must be true or false"
    if key == "services":
        return "" if isinstance(val, list) and len(val) <= 40 and all(_tile_ok(t) for t in val) else "bad service tiles"
    if key in OVERRIDABLE:
        return "" if isinstance(val, (int, float)) and not isinstance(val, bool) else "must be a number"
    return "not overridable"


def apply_override(cfg, doc):
    applied, ignored = [], []
    flat = {}
    for k, v in doc.items():
        if k.startswith("_"):
            continue
        if isinstance(v, dict) and k != "services":
            for k2, v2 in v.items():
                flat[f"{k}.{k2}"] = v2
        else:
            flat[k] = v
    for key, val in flat.items():
        why = check_value(key, val)
        if why:
            ignored.append(f"{key} ({why})")
            continue
        node = cfg
        *parents, leaf = key.split(".")
        for part in parents:
            node = node.setdefault(part, {})
        node[leaf] = copy.deepcopy(val)
        applied.append(key)
    return cfg, applied, ignored


def load(path=None):
    path = path or os.environ.get("LAB_DASHBOARD_CONFIG") or "/etc/lab-dashboard/config.json"
    over = {}
    if path and os.path.exists(path):
        with open(path, encoding="utf-8-sig") as fh:
            over = json.load(fh)
        if not isinstance(over, dict):
            raise ValueError(f"{path}: top-level JSON must be an object")
    cfg = _expand(merge(DEFAULTS, over))
    cfg["_override"] = None
    ov = os.environ.get("LAB_DASHBOARD_CONFIG_OVERRIDE")
    if ov and os.path.exists(ov):
        try:
            with open(ov, encoding="utf-8-sig") as fh:
                doc = json.load(fh)
            if not isinstance(doc, dict):
                raise ValueError("top-level JSON must be an object")
            cfg, applied, ignored = apply_override(cfg, doc)      # after _expand: override strings stay literal
            cfg["_override"] = {"ok": True, "applied": applied, "ignored": ignored, "version": doc.get("_version")}
            if ignored:
                sys.stderr.write(f"lab-dashboard: config override: ignored {', '.join(ignored[:20])}\n")
        except (OSError, ValueError) as e:      # a broken override never stops the dashboard
            sys.stderr.write(f"lab-dashboard: ignoring config override {ov}: {e}\n")
            cfg["_override"] = {"ok": False, "error": str(e)[:200]}
    cfg = _numbers(cfg)
    cfg["_path"] = path
    return cfg


def token(cfg):
    """The configured bearer for this dashboard's own API, or '' if none."""
    name = cfg.get("token_env") or ""
    return os.environ.get(name, "") if name else ""

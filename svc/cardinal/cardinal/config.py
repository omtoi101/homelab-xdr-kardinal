"""The cardinal's configuration: a JSON file merged over DEFAULTS, plus secrets from the environment (never the file).

Endpoints, tokens and the model tiers live only here and in deploy/.env: nothing the cardinal reads from labxdr,
cve-intel or a model can change them.
"""
import copy, json, os

DEFAULTS = {
    "listen": "127.0.0.1:8097",
    "data_dir": "/var/lib/lab-cardinal",
    "every_minutes": 15,                      # one adjudication pass; cached verdicts make a quiet pass cost no tokens
    "console_url_env": "LAB_CONSOLE_URL",
    "read_token_env": "CARDINAL_READ_TOKEN",  # GET /api/v1/tasks (the console; Prometheus uses metrics_token_env)
    "ops_token_env": "CARDINAL_OPS_TOKEN",    # POST /api/v1/tasks/ID/(dismiss|restore|refresh) and /api/v1/cycle
    "metrics_token_env": "CARDINAL_METRICS_TOKEN",
    "xdr": {"base": "http://labxdr:8787", "read_token_env": "LABXDR_READ_TOKEN", "alerts_token_env": "LABXDR_ALERTS_TOKEN"},
    "cve": {"enabled": True, "base": "http://cve-intel:8080", "token_env": "CVE_INTEL_TOKEN",
            "fresh_hours": 72,                # "fresh off the press": published or first seen within this window
            "min_cvss": 7.0,                  # ... and at least this CVSS (or KEV / an exploit, whatever the score)
            "scan": 300},                     # newest records read per pass (cve-intel caps a page at 500)
    "watchlist": "/var/lib/lab/watchlist/watchlist.lab.yaml",   # labxdr's generated inventory: what runs where
    "outbox": "/var/lib/lab-cardinal/outbox/proposals.json",    # labxdr reads it (cardinal.enabled in its config)
    "ai": {
        "base": "http://omniroute:20128/v1",
        "key_env": "CARDINAL_OMNIROUTE_KEY",
        # OmniRoute combos per tier, tried in order. fast: yes/no and short reports (local small models).
        # plan: fix plans (t2-brain). escalate: Claude, only for a HIGH case the local tiers could not
        # answer, at most escalate_daily_calls a day, with home paths and addresses masked.
        "tiers": {"fast": ["t0-fast", "t1-long"], "plan": ["t2-brain", "t1-long"], "escalate": ["t3-haiku"]},
        "escalate_daily_calls": 6,
        "cases_per_call": 4,                  # cases batched into one plan call (the output budget scales with it)
        "max_calls_per_pass": 8,              # model calls per pass, all tiers
        "max_input_chars": 5000,              # one call's user text, after compaction
        "max_tokens": 900,
        "timeout": 240,
        "cache_days": 7,                      # an unchanged case keeps its verdict this long (no tokens spent on it)
    },
    "notify": {"enabled": True, "min_severity": "MED", "reports": True},
}
SEVS = ("HIGH", "MED", "LOW", "INFO")


def merge(base, over):
    out = copy.deepcopy(base)
    for k, v in (over or {}).items():
        if k.startswith("_"):
            continue
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = merge(out[k], v)
        else:
            out[k] = v
    return out


def load(path=None):
    cfg = copy.deepcopy(DEFAULTS)
    path = path or os.environ.get("CARDINAL_CONFIG")
    if path and os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            doc = json.load(f)
        if not isinstance(doc, dict):
            raise ValueError("config: top-level JSON must be an object")
        cfg = merge(cfg, doc)
    for env, key in (("CARDINAL_LISTEN", "listen"), ("CARDINAL_DATA", "data_dir")):
        if os.environ.get(env):
            cfg[key] = os.environ[env]
    for env, sect, key in (("CARDINAL_XDR_URL", "xdr", "base"), ("CARDINAL_CVE_URL", "cve", "base"), ("CARDINAL_AI_URL", "ai", "base")):
        if os.environ.get(env):
            cfg[sect][key] = os.environ[env]
    check(cfg)
    return cfg


def check(cfg):
    errs = []
    if not isinstance(cfg["every_minutes"], (int, float)) or not 1 <= cfg["every_minutes"] <= 1440:
        errs.append("every_minutes must be 1..1440")
    t = cfg["ai"].get("tiers")
    if not isinstance(t, dict) or not all(isinstance(t.get(k), list) and all(isinstance(m, str) for m in t[k]) for k in ("fast", "plan", "escalate")):
        errs.append("ai.tiers must give fast, plan and escalate as lists of model names")
    if cfg["notify"].get("min_severity") not in SEVS:
        errs.append("notify.min_severity must be HIGH, MED, LOW or INFO")
    for k in ("escalate_daily_calls", "cases_per_call", "max_calls_per_pass", "max_input_chars", "max_tokens"):
        if not isinstance(cfg["ai"].get(k), int) or cfg["ai"][k] < 0:
            errs.append(f"ai.{k} must be a whole number >= 0")
    if errs:
        raise ValueError("config: " + "; ".join(errs))


def secret(name):
    """A secret from the environment, or from NAME_FILE (a mounted file), stripped."""
    if not name:
        return ""
    v = os.environ.get(name, "")
    if not v and os.environ.get(name + "_FILE"):
        try:
            with open(os.environ[name + "_FILE"], encoding="utf-8") as f:
                v = f.read()
        except OSError:
            v = ""
    return v.strip()

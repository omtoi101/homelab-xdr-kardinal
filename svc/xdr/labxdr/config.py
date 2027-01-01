"""labxdr configuration: one JSON file, secrets only from the environment (systemd EnvironmentFile, mode 600).

An optional override file ($LABXDR_CONFIG_OVERRIDE, written by the admin panel, svc/admin) is merged on top, but only
for the keys in OVERRIDABLE: operational settings. Never the approval gate (who approves, from which tier), never
paths, binds, endpoints or secret names -- a stolen admin session must not be able to widen what the XDR does.
"""
import copy, json, os, sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]          # svc/xdr/labxdr -> repo root

DEFAULTS = {
    "listen": "127.0.0.1:8787",                     # set this host's LAN IP (e.g. 192.168.1.10:8787); never a public address
    "data_dir": "/var/lib/labxdr",
    "spool": os.environ.get("LAB_SPOOL", "/var/lib/lab/spool"),
    "bridge": str(REPO / "bridge" / "labbridge.py"),
    "inbox": None,                                  # dir of lab.audit/1 JSON from hosts without an agent (lab-audit-run.sh output)
    "cycle_minutes": 60,                            # analysis cycle; also runs shortly after any new report
    "audit_minutes": 180,                           # how often each agent audits its host (1h = 60, 3h = 180)
    "poll_seconds": 60,
    "llama_endpoints": [],                          # ["name=http://host:8080", ...]: llama-servers the audits check for a missing key; what `enroll` puts in agent configs
    "debounce_seconds": 20,                         # after a report arrives, wait this long for the other homes/hosts
    "job_ttl_hours": 6,                             # an approved job not picked up in this time fails
    "approval": {
        "require_from_tier": 1,                     # every tier >= this asks a human first. 1 = ask for everything that changes a host
        "ttl_hours": 24,                            # an unanswered request expires...
        "reask_hours": 24,                          # ...and is asked again at most this often
        "rejected_snooze_days": 7,                  # a rejected action is not asked again for this long
        "max_requests_per_cycle": 8,
        # Approve / reject / roll back from the lab console (svc/admin, POST /api/v1/ops, the console's bearer). The
        # console asks for the user's password again for every decision. Off unless this server-side file says so: the
        # console itself can never switch it on (not overridable).
        "console": False,
        # Which console decisions need the admin password again: those on an action of this tier or above. 0 = every
        # decision (the default); 1 = not for tier-0 notes; 2 = only impactful (tier-2) changes and their roll-backs.
        # Capped at 2: a tier-2 change always asks for the password. Not overridable: part of the approval gate.
        "console_password_from_tier": 0,
    },
    # svc/cardinal (the AI fixer) writes its proposals to one JSON file; labxdr reads it each cycle (read-only mount).
    # Each one is validated like a bridge proposal (known verb, playbook, host), is tier >= 1 and always asks a human:
    # never auto-approved by require_from_tier. Off unless this file says so (not overridable).
    "cardinal": {"enabled": False, "inbox": None, "max_actions": 50},
    "disabled_verbs": [],
    "chat": {"backend": "console", "poll_seconds": 20,
             # which requests a reaction may approve: "all", "urgent" (HIGH severity only: on the go), "none" (chat only
             # notifies; decide in the console). Not overridable: it is part of the approval gate.
             "reaction_approvals": "all",
             "console_url_env": "LAB_CONSOLE_URL",   # every message links here (the console's "Needs you" or "Lab changes" page)
             "discord": {"api": "https://discord.com/api/v10", "channel_id": "", "token_env": "LABXDR_DISCORD_TOKEN", "approvers": []},
             "slack": {"api": "https://slack.com/api", "channel": "", "token_env": "LABXDR_SLACK_TOKEN", "approvers": []},
             "webhook": {"url_env": "LABXDR_WEBHOOK_URL", "kind": "discord"},
             "console": {"file": None}},
    # The AI assistant (labxdr/triage.py): an advisory note on each fix it asks you about, and the cycle digest. Providers
    # are tried in `use` order, the first that answers wins; one that failed its check at the start of the cycle is
    # skipped. Keys only from the environment. `external` = outside the LAN: home paths and addresses are masked.
    "triage": {
        # Everything through OmniRoute, which holds the llama-servers' keys and does the fallback (t2-brain = brain, then
        # others); nothing here calls a llama-server directly. Claude too: OmniRoute's t3-haiku / t3-sonnet (capped there).
        "enabled": False, "use": ["omniroute", "-claude"], "claude_model": "claude-haiku-5-5",
        "timeout": 90, "max_tokens": 300, "digest_max_tokens": 700,
        "providers": {
            "omniroute": {"api": "openai", "base": "http://omniroute:20128/v1", "model": "t2-brain", "key_env": "LABXDR_AI_OMNIROUTE_KEY"},
            "claude": {"api": "openai", "base": "http://omniroute:20128/v1", "model": "t3-haiku", "key_env": "LABXDR_AI_OMNIROUTE_KEY",
                       "external": True, "via": "omniroute"},
        },
    },
    "cve": {"enabled": True, "base": "http://127.0.0.1:8080", "token_env": "CVE_INTEL_TOKEN", "every_minutes": 60, "min_priority": 40, "watchlist_out": None},
    "telemetry": {"gpu_hot_c": 85, "disk_free_ratio": 0.10, "mem_free_ratio": 0.05, "alert_cooldown_hours": 6},
    "runtime": {},                                  # detection thresholds and allowlists: see labxdr/runtime.py DEFAULTS
    "resources": {"enabled": True, "scan_minutes": 360},   # storage / RAM bloat; thresholds: labxdr/resources.py DEFAULTS
    # Wazuh: each host's agent health (expect_on = hosts that must run one), and phase 2, the indexer's alerts as
    # findings (alerts: off until the read-only users, the CA and indexer_url exist; labxdr/wazuh_alerts.py DEFAULTS).
    "attack": {"days": 30, "window_minutes": 60},        # ATT&CK view and chains across sources (labxdr/attack.py)
    "wazuh": {"enabled": True, "expect_on": [], "alerts": False, "min_level": 7, "quiet_hours": 24, "poll_minutes": 5, "devices": True},
    # Threat intel for runtime detections (labxdr/intel.py): blocklists downloaded and matched here (no address leaves
    # the lab), and hash lookups for executables a detection flagged (never the file). Keys are optional and free.
    "intel": {
        "enabled": True, "refresh_hours": 12, "hash_ttl_hours": 24, "cymru": True, "circl": True, "vt_min_engines": 3,
        "vt_key_env": "LABXDR_VT_KEY", "abusech_key_env": "LABXDR_ABUSECH_KEY",
        "feeds": {"feodo": "https://feodotracker.abuse.ch/downloads/ipblocklist.json",
                  "spamhaus_drop_v4": "https://www.spamhaus.org/drop/drop_v4.json",
                  "spamhaus_drop_v6": "https://www.spamhaus.org/drop/drop_v6.json"},
    },
    "activity": {"max_mb": 20, "keep": 5, "ring": 5000},
    "loki": {"url": None, "labels": {"job": "labxdr"}, "user_env": "LABXDR_LOKI_USER", "password_env": "LABXDR_LOKI_PASSWORD", "queue": 20000},
    "read_token_env": "LABXDR_READ_TOKEN",          # bearer for GET /api/v1/* (Hermes, Grafana JSON); approvals are never possible with it
    "metrics_token_env": "LABXDR_METRICS_TOKEN",    # bearer for /metrics if set (Prometheus `authorization: credentials_file`)
    "ops_token_env": "LABXDR_OPS_TOKEN",            # bearer for POST /api/v1/ops (queue a cycle or an audit; the admin panel). Unset = no route
    "alerts_token_env": "LABXDR_ALERTS_TOKEN",      # bearer for POST /api/v1/alerts (Alertmanager -> chat relay, notify-only). Unset = no route
    "tls": {"cert": None, "key": None},
    "agents_listen": "",                            # a second port, for agents only (the stack publishes it): with HTTPS on it only sends them there
    # Per-host scheduled backups (svc/backup lab-backup), switched on per host in the admin panel. A switch only makes a
    # proposal: the approval gate decides, and the agent installs a fixed systemd timer (playbook backup.schedule).
    "backup": {
        "url": None,                                # the restic rest-server agents reach (compose: from LAB_BIND + its port)
        "url_env": "LABXDR_BACKUP_URL",             # ...or from this environment variable
        "htpasswd": None,                           # rest-server's user file, written here (one user per host + desktop)
        "desktop_source": "",                       # the host whose desktop look the others copy (console: Backups > Make source); "" = none
        "schedule": {"claude": "daily", "full": "daily", "desktop": "daily", "sync": "daily"},
        # {"gpu1": {"claude": true, "full": "weekly", "sync": true}, ...}: true = the kind's schedule, or one of its own
        "hosts": {},
        "retention": {"daily": 14, "weekly": 8, "monthly": 12},     # snapshots kept per kind (claude, full, desktop)
        "full_exclude": [],                         # extra excludes for the full home backup (beside svc/backup's full.exclude)
        # Home sync: these folders (under each home) are kept in step on every host with sync on. Never deleted
        # anywhere; a file changed on two hosts keeps both versions. Credential stores are refused (labxdr/backup.py DENY).
        "sync_paths": ["Documents"],
        "sync_exclude": [".git", "node_modules", "__pycache__", ".venv", "*.pyc", ".cache", "*.tmp", "*.swp", "*~", ".DS_Store"],
        "sync_max_mb": 2048,
        # The backup server as labxdr itself reaches it, for the console's Backups -> Browse and Sizes (restic, read-only;
        # compose: http://backup-server:8000). Unset: `url`.
        "browse_url": None, "browse_url_env": "LABXDR_BACKUP_INTERNAL_URL",
    },
}


def merge(base, over):
    out = copy.deepcopy(base)
    for k, v in (over or {}).items():
        out[k] = merge(out[k], v) if isinstance(v, dict) and isinstance(out.get(k), dict) else v
    return out


# Dotted keys an override may set. svc/admin's schema must stay a subset (tests/test_integration.py checks it).
OVERRIDABLE = {
    "cycle_minutes", "audit_minutes", "poll_seconds", "debounce_seconds", "job_ttl_hours",
    "approval.ttl_hours", "approval.reask_hours", "approval.rejected_snooze_days", "approval.max_requests_per_cycle",
    "disabled_verbs", "chat.backend", "chat.poll_seconds", "chat.discord.channel_id", "chat.slack.channel",
    "triage.enabled", "triage.use", "triage.claude_model", "triage.model", "triage.timeout", "triage.max_tokens",
    "cve.enabled", "cve.every_minutes", "cve.min_priority", "intel.enabled", "resources.enabled", "resources.scan_minutes", "wazuh.enabled",
    "wazuh.alerts", "wazuh.min_level", "wazuh.quiet_hours", "wazuh.poll_minutes", "wazuh.devices",
    "telemetry.gpu_hot_c", "telemetry.disk_free_ratio", "telemetry.mem_free_ratio", "telemetry.alert_cooldown_hours",
    "activity.max_mb", "activity.keep",
    "backup.hosts", "backup.schedule.claude", "backup.schedule.full", "backup.schedule.desktop", "backup.schedule.sync", "backup.desktop_source",
    "backup.retention.daily", "backup.retention.weekly", "backup.retention.monthly", "backup.full_exclude",
    "backup.sync_paths", "backup.sync_exclude", "backup.sync_max_mb",
}


# Bounds an override value must meet, whoever wrote it (the admin validates the same, more strictly): a cycle of 0 minutes
# would spin the scheduler, a string where a number belongs would kill its thread.
BOUNDS = {
    "cycle_minutes": (5, 1440), "audit_minutes": (15, 1440), "poll_seconds": (10, 600), "debounce_seconds": (0, 600),
    "job_ttl_hours": (1, 168), "approval.ttl_hours": (1, 168), "approval.reask_hours": (1, 168),
    "approval.rejected_snooze_days": (0, 365), "approval.max_requests_per_cycle": (1, 100), "chat.poll_seconds": (5, 600),
    "triage.timeout": (5, 600), "triage.max_tokens": (50, 4000), "cve.every_minutes": (15, 1440), "cve.min_priority": (0, 100),
    "resources.scan_minutes": (30, 10080), "wazuh.min_level": (3, 15), "wazuh.quiet_hours": (1, 720), "wazuh.poll_minutes": (1, 1440),
    "telemetry.gpu_hot_c": (40, 120), "telemetry.disk_free_ratio": (0.01, 0.9), "telemetry.mem_free_ratio": (0.01, 0.9),
    "telemetry.alert_cooldown_hours": (0.25, 168), "activity.max_mb": (1, 1000), "activity.keep": (1, 50),
    "backup.retention.daily": (0, 1000), "backup.retention.weekly": (0, 1000), "backup.retention.monthly": (0, 1000),
    "backup.sync_max_mb": (1, 102400),
}
AI_PROVIDERS = ("omniroute", "claude")      # the defaults' names; LAB_AI_ENDPOINTS may define any
GATEWAY_CLAUDE = {"claude-haiku-5-5": "t3-haiku", "claude-sonnet-5-5": "t3-sonnet"}   # OmniRoute's combos for them
CLAUDE_MODELS = ("claude-haiku-5-5", "claude-sonnet-5-5")      # the lab's Claude ceiling is Sonnet (svc/gateway/ROUTING.md)
CHOICES = {"chat.backend": ("discord", "slack", "webhook", "console"), "triage.claude_model": CLAUDE_MODELS,
           "backup.schedule.claude": ("hourly", "daily", "weekly"), "backup.schedule.full": ("hourly", "daily", "weekly"),
           "backup.schedule.desktop": ("hourly", "daily", "weekly"), "backup.schedule.sync": ("hourly", "daily", "weekly")}
_TEXT = {"chat.discord.channel_id": r"[0-9]{0,24}", "chat.slack.channel": r"[A-Za-z0-9#_.-]{0,80}", "triage.model": r"[A-Za-z0-9._:/-]{1,80}",
         "backup.desktop_source": r"(?:[a-z0-9][a-z0-9_.-]{0,62})?"}


def _get(d, key):
    for part in key.split("."):
        if not isinstance(d, dict) or part not in d:
            return None
        d = d[part]
    return d


def check_value(key, val):
    """'' if an override may set `key` to `val`, else why not."""
    import math, re
    if key not in OVERRIDABLE:
        return "not overridable"
    if key in BOUNDS:
        lo, hi = BOUNDS[key]
        if isinstance(val, bool) or not isinstance(val, (int, float)) or not math.isfinite(val):
            return "must be a number"
        if isinstance(lo, int) and isinstance(hi, int) and int(val) != val:       # (0.25, 168) allows fractions
            return "must be a whole number"
        return "" if lo <= val <= hi else f"must be {lo}..{hi}"
    if key in CHOICES:
        return "" if val in CHOICES[key] else f"must be one of {', '.join(CHOICES[key])}"
    if key in _TEXT:
        return "" if isinstance(val, str) and re.fullmatch(_TEXT[key], val) else "bad text"
    if key == "backup.hosts":
        ok = (isinstance(val, dict) and len(val) <= 64 and all(
            isinstance(h, str) and re.fullmatch(r"[a-z0-9][a-z0-9_.-]{0,62}", h) and isinstance(m, dict)
            and set(m) <= {"claude", "full", "desktop", "sync"} and all(isinstance(x, bool) or x in ("hourly", "daily", "weekly") for x in m.values())
            for h, m in val.items()))
        return "" if ok else "must map host names to {claude, full, desktop, sync: true/false or hourly/daily/weekly}"
    if key in ("backup.sync_paths", "backup.sync_exclude", "backup.full_exclude"):
        from .backup import path_error, pattern_error
        if not isinstance(val, list) or len(val) > 64 or (key == "backup.sync_paths" and not val):
            return "must be a list of at most 64" + (" (at least one folder)" if key == "backup.sync_paths" else "")
        why = next((w for w in ((path_error if key == "backup.sync_paths" else pattern_error)(x) for x in val) if w), "")
        return why
    if key == "triage.use":
        names = [v[1:] if isinstance(v, str) and v.startswith("-") else v for v in val] if isinstance(val, list) else None
        ok = names is not None and len(val) <= 20 and all(isinstance(n, str) and re.fullmatch(AI_NAME, n) for n in names) and len(set(names)) == len(names)
        return "" if ok else "must be an ordered list of endpoint names (a '-' in front switches one off)"
    if key == "disabled_verbs":
        ok = isinstance(val, list) and len(val) <= 50 and all(isinstance(v, str) and re.fullmatch(r"[a-z]+\.[a-z.]{1,40}", v) for v in val)
        return "" if ok else "must be a list of verbs like service.stop"
    if isinstance(_get(DEFAULTS, key), bool):
        return "" if isinstance(val, bool) else "must be true or false"
    return "no rule"


def _flat(d, prefix=""):
    for k, v in d.items():
        key = f"{prefix}{k}"
        if isinstance(v, dict) and key not in OVERRIDABLE:
            yield from _flat(v, key + ".")
        else:
            yield key, v


def apply_override(cfg, over):
    """Merge the allowed keys of an override into cfg. Returns (cfg, applied keys, ignored keys)."""
    applied, ignored = [], []
    for key, val in _flat(over):
        if key.startswith("_") or "._" in key:
            continue                                   # comments / metadata (the admin writes _version, _by...)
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
    path = path or os.environ.get("LABXDR_CONFIG") or "/etc/labxdr/config.json"
    over = {}
    if path and os.path.exists(path):
        with open(path, encoding="utf-8") as fh:
            over = json.load(fh)
    cfg = merge(DEFAULTS, over)
    cfg["_path"] = path
    cfg["_override"] = None
    apply_ai_env(cfg, os.environ)
    cfg["triage"]["order"] = list(cfg["triage"].get("order") or cfg["triage"].get("use") or [])   # before the console's override
    ov = os.environ.get("LABXDR_CONFIG_OVERRIDE")
    if ov and os.path.exists(ov):
        try:
            with open(ov, encoding="utf-8-sig") as fh:
                doc = json.load(fh)
            if not isinstance(doc, dict):
                raise ValueError("top-level JSON must be an object")
            cfg, applied, ignored = apply_override(cfg, doc)
            cfg["_override"] = {"path": ov, "ok": True, "applied": applied, "ignored": ignored, "version": doc.get("_version")}
            if ignored:
                sys.stderr.write(f"labxdr: config override {ov}: ignored keys it may not set: {', '.join(ignored[:20])}\n")
        except (OSError, ValueError) as e:      # a broken override never stops the controller: it runs on its own config
            sys.stderr.write(f"labxdr: ignoring config override {ov}: {e}\n")
            cfg["_override"] = {"path": ov, "ok": False, "error": str(e)[:200]}
    return cfg


# ---------------------------------------------------------------- AI endpoints from the environment (deploy/.env)
AI_NAME = r"[a-z0-9][a-z0-9_.-]{0,31}"
CLAUDE_BASE = "https://api.anthropic.com/v1"


def _internal_host(host):
    """True for addresses and names that stay on the LAN: private/loopback IPs, single-label names (a compose service
    like `omniroute`), *.local / *.lan / *.home / *.internal."""
    import ipaddress
    try:
        a = ipaddress.ip_address(host.strip("[]"))
        return a.is_private or a.is_loopback or a.is_link_local
    except ValueError:
        return "." not in host or host.endswith((".local", ".lan", ".home", ".internal", ".home.arpa"))


def parse_ai_endpoints(text):
    """LAB_AI_ENDPOINTS -> ({name: provider}, [names in order], [errors]).

    Comma-separated entries, tried in that order: `name=URL` or `name=URL|model` for any OpenAI-compatible server
    (llama-server, OmniRoute, LiteLLM, Ollama, vLLM: the URL up to /v1), and `claude` or `claude|model` for the Claude
    API. A llama-server serves one model whatever it is called, so the model may be left out (it defaults to the name)."""
    import re
    from urllib.parse import urlsplit
    provs, order, errors = {}, [], []
    for raw in (text or "").split(","):
        item = raw.strip()
        if not item:
            continue
        name, eq, rest = item.partition("=")
        name = name.strip().lower()
        url, _, model = (rest.partition("|") if eq else ("", "", name.partition("|")[2]))
        name = name.partition("|")[0].strip()
        url, model = url.strip(), model.strip()
        if not re.fullmatch(AI_NAME, name):
            errors.append(f"{item[:40]!r}: a name is lowercase letters, digits, '_', '.', '-'")
            continue
        if name in provs:
            errors.append(f"{name}: listed twice")
            continue
        if name == "claude" and not url:              # `claude` alone: through the OmniRoute listed here (fixed up below)
            provs[name] = {"api": "openai", "base": "", "model": model or "t3-haiku", "key_name": "omniroute", "external": True,
                           "via": "omniroute", "model_set": bool(model)}
        elif name == "claude" or "api.anthropic.com" in url:
            provs[name] = {"api": "anthropic", "base": url or CLAUDE_BASE, "model": model or "claude-haiku-5-5", "key_name": name,
                           "key_env": "ANTHROPIC_API_KEY", "external": True, "model_set": bool(model)}
        else:
            u = urlsplit(url)
            if u.scheme not in ("http", "https") or not u.hostname:
                errors.append(f"{name}: needs a URL, like {name}=http://192.168.1.40:8080/v1")
                continue
            provs[name] = {"api": "openai", "base": url.rstrip("/"), "model": model or name, "key_name": name,
                           "external": not _internal_host(u.hostname)}
        order.append(name)
    gw = next((p for n, p in provs.items() if n == "omniroute" or ":20128" in p.get("base", "")), None)
    for name, p in list(provs.items()):
        if p.get("via") == "omniroute" and not p["base"]:
            if gw:
                p.update(base=gw["base"], key_name=gw.get("key_name") or "omniroute",
                         model=GATEWAY_CLAUDE.get(p["model"], p["model"]))      # claude|claude-sonnet-5-5 -> t3-sonnet
            else:                                     # no OmniRoute in the list: the Claude API itself, as before
                provs[name] = {"api": "anthropic", "base": CLAUDE_BASE, "model": p["model"] if p.get("model_set") else "claude-haiku-5-5",
                               "key_name": name, "key_env": "ANTHROPIC_API_KEY", "external": True, "model_set": bool(p.get("model_set"))}
    return provs, order, errors


def parse_ai_keys(text):
    """LAB_AI_KEYS ('name=key,name=key') -> {name: key}. A key may contain '=' (only the first one splits)."""
    out = {}
    for item in (text or "").split(","):
        name, eq, key = item.strip().partition("=")
        if eq and name.strip() and key.strip():
            out[name.strip().lower()] = key.strip()
    return out


def apply_ai_env(cfg, environ):
    """When LAB_AI_ENDPOINTS is set it defines the AI endpoints and their default order (the config file's providers
    are then unused); the console may still reorder them or switch some off."""
    text = environ.get("LAB_AI_ENDPOINTS", "").strip()
    if not text:
        return
    provs, order, errors = parse_ai_endpoints(text)
    t = cfg["triage"]
    t["providers"], t["order"], t["use"] = provs, order, list(order)
    t.pop("base", None)
    t["_env"] = {"endpoints": len(provs), "errors": errors}
    if errors:
        sys.stderr.write("labxdr: LAB_AI_ENDPOINTS: " + "; ".join(errors) + "\n")


def secret(cfg_section, key="token_env"):
    name = (cfg_section or {}).get(key)
    return os.environ.get(name, "") if name else ""

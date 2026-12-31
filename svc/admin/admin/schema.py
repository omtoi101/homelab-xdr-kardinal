"""What the panel may configure, per target, and how each value is checked.

Every key here must also be in the target service's own OVERRIDABLE list with bounds at least as wide
(svc/xdr/labxdr/config.py, svc/dashboard/dashboard/config.py); tests/test_integration.py fails otherwise. The
services check again when they load the override, so a value the panel would refuse is also refused there.

Deliberately absent (shown as `locked`): the XDR approval gate (approvers, from which tier a change needs a human),
endpoints, binds, paths and secret names. A stolen admin session must not be able to approve, or make itself an
approver, or point a service at a server of its choosing.
"""
import math
import re

VERB_RE = re.compile(r"[a-z]+\.[a-z.]{1,40}")
URL_RE = re.compile(r"https?://[A-Za-z0-9.\-\[\]:]+(/[^\s\"'<>${}]*)?")
AI_PROVIDERS = ["omniroute", "claude"]   # labxdr/config.py AI_PROVIDERS (endpoints: its config file)
CLAUDE_MODELS = ["claude-haiku-5-5", "claude-sonnet-5-5"]          # the lab's Claude ceiling is Sonnet
XDR_VERBS = ["file.chmod", "config.change", "host.update.security", "container.restart", "container.pause", "container.stop",
             "service.stop"]


def S(key, kind, label, default, help_="", **kw):
    d = {"key": key, "type": kind, "label": label, "default": default, "help": help_}
    d.update(kw)
    return d


SETTINGS = {
    "labxdr": [
        S("triage.enabled", "bool", "AI notes on each fix", False, "an advisory note (priority, risk, what to check) on every fix it asks you "
          "about, and a one-paragraph digest per cycle. Never decides", group="AI assistant"),
        S("triage.use", "order", "Endpoints, in the order tried", ["omniroute", "-claude"],
          "the first that answers writes the note; one down at the cycle's check is skipped. Add or change endpoints with "
          "LAB_AI_ENDPOINTS / LAB_AI_KEYS in deploy/.env; here you reorder them or switch some off. Claude leaves the LAN "
          "(home paths and IP addresses are masked)", choices=list(AI_PROVIDERS), group="AI assistant"),
        S("triage.claude_model", "choice", "Claude model", "claude-haiku-5-5", "used when Claude is in the list: Haiku checks a finding "
          "cheaply; Sonnet for harder notes. Nothing above Sonnet (the lab's ceiling)", choices=list(CLAUDE_MODELS), group="AI assistant"),
        S("triage.timeout", "int", "Give up on a provider after (s)", 90, "then the next one is tried", min=5, max=600, group="AI assistant"),
        S("triage.max_tokens", "int", "Note length (tokens)", 300, "local models; Claude gets room for its thinking", min=50, max=4000, group="AI assistant"),
        S("cve.enabled", "bool", "Match CVEs to your hosts", True, "compares cve-intel's watched CVEs with the software each host runs", group="CVEs"),
        S("cve.every_minutes", "int", "Check every (minutes)", 60, "", min=15, max=1440, group="CVEs"),
        S("cve.min_priority", "int", "Ignore CVEs below priority", 40, "cve-intel's 0-100 score: 40 skips most noise", min=0, max=100, group="CVEs"),
        S("intel.enabled", "bool", "Threat intel lookups", True, "blocklists (Feodo Tracker, Spamhaus DROP) matched inside the lab; the hash "
          "of a flagged file looked up (Team Cymru, CIRCL; VirusTotal, MalwareBazaar with a key). Never a file, never an address you talk to",
          group="Threat detection"),
        S("resources.enabled", "bool", "Find storage and RAM bloat", True, "agents measure known places (Docker, logs, caches, old kernels, big "
          "files) and memory per service; the Resources page shows what can go and how. Nothing is ever deleted for you", group="Resources"),
        S("resources.scan_minutes", "int", "Disk scan every (minutes)", 360, "a bounded scan of known places, about a second on a typical host",
          min=30, max=10080, group="Resources"),
        S("wazuh.enabled", "bool", "Watch each host's Wazuh agent", True, "a Wazuh agent that is stopped or not talking to its manager becomes a "
          "finding (read on the host by the lab agent; nothing talks to the Wazuh manager)", group="Threat detection"),
        S("wazuh.alerts", "bool", "Read Wazuh's alerts", False, "labxdr reads the Wazuh indexer (read-only user, TLS checked against "
          "Wazuh's CA): each rule that fires on a lab host becomes one finding with a count. Needs the setup in docs/WAZUH.md "
          "(Phase 0) first", group="Threat detection"),
        S("wazuh.min_level", "int", "Wazuh alerts from level", 7, "7-9 LOW, 10-11 MED, 12+ HIGH (urgent)", min=3, max=15, group="Threat detection"),
        S("wazuh.quiet_hours", "int", "A Wazuh rule clears after (h) without a hit", 24, "", min=1, max=720, group="Threat detection"),
        S("wazuh.poll_minutes", "int", "Read Wazuh's alerts every (minutes)", 5, "one search per poll, at most 500 alerts", min=1, max=1440,
          group="Threat detection"),
        S("wazuh.devices", "bool", "Show Wazuh devices that are not lab hosts", True, "a phone or laptop with a Wazuh agent gets its "
          "findings under its own name (no lab agent there: nothing can be fixed from the console)", group="Threat detection"),
        S("cycle_minutes", "int", "Analyse every (minutes)", 60, "a new report also starts one", min=5, max=1440, group="Schedule"),
        S("audit_minutes", "int", "Hosts audit every (minutes)", 180, "", min=15, max=1440, group="Schedule"),
        S("poll_seconds", "int", "Agents check in every (s)", 60, "how fast an approved fix starts", min=10, max=600, group="Schedule"),
        S("debounce_seconds", "int", "Wait after a report (s)", 20, "for the other hosts' reports before analysing", min=0, max=600, group="Schedule"),
        S("job_ttl_hours", "int", "An approved fix not started expires after (h)", 6, "", min=1, max=168, group="Schedule"),
        S("approval.ttl_hours", "int", "A request expires after (h)", 24, "", min=1, max=168, group="Requests"),
        S("approval.reask_hours", "int", "Ask again after (h)", 24, "if an expired request's problem is still there", min=1, max=168, group="Requests"),
        S("approval.rejected_snooze_days", "int", "After you reject, stay quiet for (days)", 7, "", min=0, max=365, group="Requests"),
        S("approval.max_requests_per_cycle", "int", "New requests per cycle (max)", 8, "the most severe first", min=1, max=100, group="Requests"),
        S("disabled_verbs", "verbs", "Never propose these fixes", [], "", choices=XDR_VERBS, group="Requests"),
        S("chat.backend", "choice", "Notifications go to", "console", "console = only here", choices=["discord", "slack", "webhook", "console"], group="Chat"),
        S("chat.poll_seconds", "int", "Read chat replies every (s)", 20, "", min=5, max=600, group="Chat"),
        S("chat.discord.channel_id", "text", "Discord channel id", "", "", pattern=r"[0-9]{0,24}", group="Chat"),
        S("chat.slack.channel", "text", "Slack channel", "", "", pattern=r"[A-Za-z0-9#_.-]{0,80}", group="Chat"),
        S("telemetry.gpu_hot_c", "int", "GPU too hot at (°C)", 85, "", min=40, max=120, group="Host alerts"),
        S("telemetry.disk_free_ratio", "float", "Disk nearly full below (free)", 0.10, "0.10 = 10 % free", min=0.01, max=0.9, group="Host alerts"),
        S("telemetry.mem_free_ratio", "float", "Memory low below (free)", 0.05, "0.05 = 5 % free", min=0.01, max=0.9, group="Host alerts"),
        S("telemetry.alert_cooldown_hours", "float", "Repeat an alert at most every (h)", 6, "", min=0.25, max=168, group="Host alerts"),
        S("backup.hosts", "backup_hosts", "Backups per host", {}, "each switch is a proposal you approve before the host's agent installs anything", group="Backups"),
        S("backup.schedule.claude", "choice", "Claude Code backup", "daily", "", choices=["hourly", "daily", "weekly"], group="Backups"),
        S("backup.schedule.full", "choice", "Full home backup", "daily", "", choices=["hourly", "daily", "weekly"], group="Backups"),
        S("backup.schedule.desktop", "choice", "Desktop sync", "daily", "", choices=["hourly", "daily", "weekly"], group="Backups"),
        S("backup.schedule.sync", "choice", "Home folder sync", "daily", "", choices=["hourly", "daily", "weekly"], group="Backups"),
        S("backup.retention.daily", "int", "Keep daily snapshots", 14, "Claude, full and desktop backups", min=0, max=1000, group="Backups"),
        S("backup.retention.weekly", "int", "Keep weekly snapshots", 8, "", min=0, max=1000, group="Backups"),
        S("backup.retention.monthly", "int", "Keep monthly snapshots", 12, "", min=0, max=1000, group="Backups"),
        S("backup.full_exclude", "patterns", "Also leave out of full backups", [], "one per line: a name (matches anywhere, e.g. *.iso) or "
          "a path under home (e.g. Videos/raw)", group="Backups"),
        S("backup.sync_paths", "paths", "Folders kept in sync", ["Documents"], "one per line, under each home (e.g. Documents, "
          "Projects/notes). Never a credential store (.ssh, .gnupg, ...)", group="Backups"),
        S("backup.sync_exclude", "patterns", "Never synced", [".git", "node_modules", "__pycache__", ".venv", "*.pyc", ".cache", "*.tmp",
          "*.swp", "*~", ".DS_Store"], "one per line: names or paths inside the sync folders", group="Backups"),
        S("backup.sync_max_mb", "int", "Largest sync set (MB)", 2048, "a host whose folders add up to more does not publish", min=1, max=102400,
          group="Backups"),
        S("backup.desktop_source", "text", "Desktop look comes from host", "", "the others copy its i3 / theme / terminal config",
          pattern=r"(?:[a-z0-9][a-z0-9_.-]{0,62})?", group="Backups"),
        S("activity.max_mb", "int", "Activity log size (MB)", 20, "then it rotates", min=1, max=1000, group="Activity log"),
        S("activity.keep", "int", "Old activity logs kept", 5, "", min=1, max=50, group="Activity log"),
    ],
    "dashboard": [
        S("refresh_seconds", "int", "Page refresh (s)", 20, "", min=5, max=3600, group="Display"),
        S("event_window_days", "int", "Event window (days)", 3, "", min=1, max=14, group="Display"),
        S("event_limit", "int", "Events shown (max)", 300, "", min=1, max=5000, group="Display"),
        S("upstream_timeout", "int", "Upstream timeout (s)", 5, "", min=1, max=30, group="Display"),
        S("agent_silent_minutes", "int", "Agent silent after (minutes)", 15, "", min=1, max=1440, group="Display"),
        S("cve.enabled", "bool", "CVE watchlist panel", True, "", group="Display"),
        S("services", "tiles", "Service tiles", None, "health is checked by the dashboard; url is what your browser opens", group="Tiles"),
    ],
}

LOCKED = {
    "labxdr": [
        ("approval.require_from_tier", "from which tier a change needs a human"),
        ("chat.*.approvers", "who may approve"),
        ("listen, data_dir, spool, bridge, inbox, endpoints, *_env", "binds, paths, endpoints and secret names"),
    ],
    "dashboard": [("listen, spool, xdr, cve.base, *_env", "binds, data sources and secret names")],
}


def spec(target, key):
    return next((s for s in SETTINGS.get(target, []) if s["key"] == key), None)


def _tile_errors(tiles):
    if not isinstance(tiles, list) or len(tiles) > 40:
        return "must be a list of at most 40 tiles"
    for i, t in enumerate(tiles, 1):
        if not isinstance(t, dict) or set(t) - {"name", "kind", "health", "url"}:
            return f"tile {i}: only name, kind, health and url"
        if not (isinstance(t.get("name"), str) and 0 < len(t["name"].strip()) <= 60) or "${" in t.get("name", ""):
            return f"tile {i}: a name of 1-60 characters"
        if t.get("kind") not in (None, "") and not (isinstance(t["kind"], str) and re.fullmatch(r"[a-z0-9-]{1,30}", t["kind"])):
            return f"tile {i}: kind is lowercase letters, digits and dashes"
        for k in ("health", "url"):
            v = t.get(k)
            if v not in (None, "") and not (isinstance(v, str) and URL_RE.fullmatch(v)):
                return f"tile {i}: {k} must be an http(s) URL (no ${{...}}, quotes or spaces)"
    return ""


BACKUP_MODES = ("claude", "full", "desktop", "sync")
SCHEDULES = ("hourly", "daily", "weekly")
HOST_RE = re.compile(r"[a-z0-9][a-z0-9_.-]{0,62}")
# The same rules as svc/xdr/labxdr/backup.py (path_error, pattern_error) and the agent; tests/test_integration.py checks.
SYNC_DENY = (".ssh", ".gnupg", ".password-store", ".aws", ".azure", ".kube", ".docker", ".netrc", ".pki", ".local/share/keyrings",
             ".config/gh", ".config/rclone", ".claude", ".codex", ".mozilla", ".config/google-chrome", ".config/chromium")
SYNC_PATH_RE = re.compile(r"[A-Za-z0-9 ._+@,()&'-]+(/[A-Za-z0-9 ._+@,()&'-]+)*")
PATTERN_RE = re.compile(r"[A-Za-z0-9 ._+@,()&'*?~\[\]/-]{1,200}")


def path_error(x):
    q = str(x).strip("/") if isinstance(x, str) else ""
    if not (q and len(q) <= 200 and SYNC_PATH_RE.fullmatch(q) and not any(c in ("", ".", "..") for c in q.split("/"))):
        return f"{str(x)[:60]!r} is not a folder under home (relative, no '..')"
    if any(q == d or q.startswith(d + "/") or d.startswith(q + "/") for d in SYNC_DENY):
        return f"{q!r} holds credentials and is never synced"
    return ""


def pattern_error(x):
    return "" if isinstance(x, str) and PATTERN_RE.fullmatch(x) and ".." not in x.split("/") else \
        f"{str(x)[:60]!r}: letters, digits, space . _ + @ , ( ) & ' * ? ~ [ ] / - only, no '..'"


def _backup_hosts_errors(val):
    if not isinstance(val, dict) or len(val) > 64:
        return "must map at most 64 host names to their backup switches"
    for h, m in val.items():
        if not (isinstance(h, str) and HOST_RE.fullmatch(h)):
            return f"{str(h)[:40]!r} is not a host name (lowercase letters, digits, . _ -)"
        if not isinstance(m, dict) or set(m) - set(BACKUP_MODES) or not all(isinstance(x, bool) or x in SCHEDULES for x in m.values()):
            return f"{h}: only claude, full, desktop and sync, each on, off, or a schedule of its own (hourly, daily, weekly)"
    return ""


def check(target, key, val):
    """'' if `val` is a valid value for `key`, else a message a person can act on."""
    s = spec(target, key)
    if s is None:
        return "this setting cannot be changed from the panel"
    t = s["type"]
    if t in ("int", "float"):
        if isinstance(val, bool) or not isinstance(val, (int, float)) or not math.isfinite(val):
            return "must be a number"
        if t == "int" and int(val) != val:
            return "must be a whole number"
        if not s["min"] <= val <= s["max"]:
            return f"must be between {s['min']} and {s['max']}"
        return ""
    if t == "bool":
        return "" if isinstance(val, bool) else "must be on or off"
    if t == "choice":
        return "" if val in s["choices"] else f"must be one of {', '.join(s['choices'])}"
    if t == "text":
        return "" if isinstance(val, str) and re.fullmatch(s["pattern"], val) else "contains characters that are not allowed"
    if t == "verbs":
        if not isinstance(val, list) or len(val) > 50 or not all(isinstance(v, str) and VERB_RE.fullmatch(v) for v in val):
            return "must be a list of verbs like service.stop"
        return ""
    if t == "order":       # endpoint names in order; "-name" = switched off. Names only: endpoints come from deploy/.env
        names = [v[1:] if isinstance(v, str) and v.startswith("-") else v for v in val] if isinstance(val, list) else None
        if names is None or len(val) > 20 or len(set(map(str, names))) != len(names) or \
                not all(isinstance(n, str) and re.fullmatch(r"[a-z0-9][a-z0-9_.-]{0,31}", n) for n in names):
            return "must be an ordered list of endpoint names (a '-' in front switches one off)"
        return ""
    if t == "tiles":
        return _tile_errors(val)
    if t == "backup_hosts":
        return _backup_hosts_errors(val)
    if t in ("paths", "patterns"):
        if not isinstance(val, list) or len(val) > 64:
            return "at most 64 lines"
        if t == "paths" and not val:
            return "at least one folder"
        return next((w for w in ((path_error if t == "paths" else pattern_error)(x) for x in val) if w), "")
    return "unknown type"


def validate(target, settings):
    """settings: {key: value | None}. None removes the key from the override (back to the base config).
    Returns (clean, errors)."""
    if target not in SETTINGS:
        return {}, {"_": "unknown target"}
    if not isinstance(settings, dict):
        return {}, {"_": "settings must be an object"}
    clean, errors = {}, {}
    for key, val in settings.items():
        if val is None:
            if spec(target, key) is None:
                errors[str(key)[:80]] = "this setting cannot be changed from the panel"
            else:
                clean[key] = None
            continue
        if isinstance(val, float) and spec(target, key) and spec(target, key)["type"] == "int" and val == int(val):
            val = int(val)
        why = check(target, key, val)
        if why:
            errors[str(key)[:80]] = why
        else:
            clean[key] = val
    return clean, errors


def get(doc, key):
    node = doc
    for part in key.split("."):
        if not isinstance(node, dict) or part not in node:
            return None
        node = node[part]
    return node


def flatten(target, doc):
    """The override document's settings as {key: value}, only for keys the schema knows."""
    out = {}
    for s in SETTINGS.get(target, []):
        v = get(doc or {}, s["key"])
        if v is not None:
            out[s["key"]] = v
    return out


def nest(flat):
    doc = {}
    for key, val in sorted(flat.items()):
        node = doc
        *parents, leaf = key.split(".")
        for p in parents:
            node = node.setdefault(p, {})
        node[leaf] = val
    return doc


def effective(target, base, override_flat):
    """{key: {"value", "source"}} for every setting: the override, else the base config file, else the default."""
    out = {}
    for s in SETTINGS.get(target, []):
        k = s["key"]
        if k in override_flat:
            out[k] = {"value": override_flat[k], "source": "panel"}
        elif get(base or {}, k) is not None:
            out[k] = {"value": get(base, k), "source": "config file"}
        else:
            out[k] = {"value": s["default"], "source": "default"}
    return out

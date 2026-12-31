"""Hard guardrails for what the console's assistant may put in front of you: plain rules, no model, no setting that
loosens them. They are applied when the assistant proposes something and again when you confirm it.

Changes to a host have their own (svc/cardinal/cardinal/guard.py, applied by the cardinal and again by labxdr). These
cover what the console changes itself: settings and services. A rule either refuses, or asks for the admin password
with a warning. Everything refused here can still be done by hand on the console's own pages.
"""
import json

from . import schema

# stopping these takes the console's own data, every host's agent link or the assistant away
NEVER_STOP = {"labxdr": "every host's agent, detection and approval goes through it", "dashboard": "the console reads the lab's data from it",
              "omniroute": "every model of the lab, this assistant included, goes through it", "backup-server": "every host's backups go to it"}
RESTART_NOTE = {"labxdr": "Agents and the console lose the XDR for some seconds.", "omniroute": "This assistant and every other AI use stop for up to a minute.",
                "backup-server": "A backup running right now fails and runs again on its next schedule."}
# the assistant never proposes these settings
NEVER_SET = {("dashboard", "services"): "service tiles hold addresses that your browser opens",
             ("labxdr", "chat.backend"): "it decides who hears about alerts", ("labxdr", "chat.discord.channel_id"): "it decides who hears about alerts",
             ("labxdr", "chat.slack.channel"): "it decides who hears about alerts"}
# turning one of these off, or moving a number this way, makes the lab see or keep less
PROTECTS = {"cve.enabled": "hosts are no longer matched against new CVEs", "intel.enabled": "blocklist and file-hash lookups stop",
            "wazuh.enabled": "a dead Wazuh agent is no longer reported", "wazuh.alerts": "Wazuh's alerts no longer become findings",
            "resources.enabled": "full disks and memory hogs are no longer predicted"}
LOOSER_UP = {"cve.min_priority": "more CVEs are ignored", "wazuh.min_level": "more Wazuh alerts are ignored", "cycle_minutes": "problems are noticed later",
             "audit_minutes": "problems are noticed later", "poll_seconds": "agents react later", "telemetry.gpu_hot_c": "a hot GPU is reported later",
             "telemetry.alert_cooldown_hours": "repeated alerts come less often", "approval.rejected_snooze_days": "a rejected problem stays quiet longer",
             "wazuh.poll_minutes": "Wazuh's alerts arrive later", "cve.every_minutes": "new CVEs are matched later"}
LOOSER_DOWN = {"telemetry.disk_free_ratio": "a full disk is reported later", "telemetry.mem_free_ratio": "low memory is reported later",
               "approval.max_requests_per_cycle": "fewer fixes are offered at once", "wazuh.quiet_hours": "a Wazuh finding disappears sooner",
               "activity.max_mb": "less history is kept", "activity.keep": "less history is kept",
               "backup.retention.daily": "older snapshots are deleted for good", "backup.retention.weekly": "older snapshots are deleted for good",
               "backup.retention.monthly": "older snapshots are deleted for good", "backup.sync_max_mb": "a larger folder set stops syncing"}
RATE = {"hourly": 3, "daily": 2, "weekly": 1, False: 0, None: 0, True: 2}
KEEP = ("backup.retention.daily", "backup.retention.weekly", "backup.retention.monthly")


def service(name, verb, cfg):
    """(why refused, needs the password, warning) for start / stop / restart of a service of the stack."""
    if verb not in ("start", "stop", "restart"):
        return "a service can only be started, stopped or restarted", False, ""
    if name in cfg["protected"] or name not in (cfg["controls"].get(verb) or []):
        return f"the console may not {verb} {name}", False, ""
    if verb == "stop":
        if name in NEVER_STOP:
            return f"the assistant never stops {name}: {NEVER_STOP[name]}", False, ""
        return "", True, f"{name} stays off until someone starts it again."
    return "", False, RESTART_NOTE.get(name, "") if verb == "restart" else ""


def settings(target, diff, effective):
    """(why refused, needs the password, [warnings]) for a list of {key, from, to}. `effective`: {key: value} now."""
    warn, after = [], dict(effective)
    for c in diff:
        why = NEVER_SET.get((target, c["key"]))
        if why:
            return f"{c['key']} is yours to change in Settings: {why}", False, []
        after[c["key"]] = c["to"]
        w = _looser(target, c["key"], c["from"], c["to"])
        if w:
            s = schema.spec(target, c["key"])
            warn.append(f"{s['label'] if s else c['key']}: {w}")
    if target == "labxdr" and any(c["key"] in KEEP for c in diff) and not any(_num(after.get(k)) for k in KEEP):
        return "that would keep no backup snapshots at all", False, []
    return "", bool(warn), warn


def _num(v):
    return v if isinstance(v, (int, float)) and not isinstance(v, bool) else 0


def _looser(target, key, old, new):
    """What gets weaker, or ''."""
    if target != "labxdr" or old == new:
        return ""
    if key in PROTECTS:
        return PROTECTS[key] if new is False else ""
    if key in LOOSER_UP:
        return LOOSER_UP[key] if _num(new) > _num(old) else ""
    if key in LOOSER_DOWN:
        return LOOSER_DOWN[key] if _num(new) < _num(old) else ""
    if key == "disabled_verbs":
        more = sorted(set(new or []) - set(old or []))
        return f"these fixes are no longer offered: {', '.join(more)}" if more else ""
    if key == "triage.use":
        on = lambda v: {x for x in v or [] if isinstance(x, str) and not x.startswith("-")}      # noqa: E731
        if "claude" in on(new) - on(old):
            return "findings are also sent to Claude, outside your LAN (home paths and addresses masked)"
        return ""
    if key.startswith("backup.schedule."):
        return "backups run less often" if RATE.get(new, 0) < RATE.get(old, 0) else ""
    if key == "backup.hosts":
        off = [f"{h} {m}" for h, ms in (old or {}).items() for m, v in ms.items() if RATE.get((new or {}).get(h, {}).get(m), 0) < RATE.get(v, 0)]
        return f"backups are switched off or run less often: {', '.join(off[:6])}" if off else ""
    if key in ("backup.full_exclude", "backup.sync_exclude"):
        more = sorted(set(new or []) - set(old or []))
        return f"no longer backed up or synced: {json.dumps(more)[:200]}" if more else ""
    if key == "backup.sync_paths":
        less = sorted(set(old or []) - set(new or []))
        return f"no longer synced: {', '.join(less)[:200]}" if less else ""
    return ""

"""Wazuh, agent health (docs/WAZUH.md): each agent reports its local Wazuh agent (labagent wazuh_status: installed,
running, connected, seconds since the manager's last ack, version). A Wazuh agent that is stopped, cut off from its
manager, or missing where you expect one is a finding (area "wazuh", ATT&CK T1562.001 when it stops: impairing
defences is what an intruder does first), raised after `polls` consecutive polls so a restart does not flap.

Read-only and local: nothing here talks to the Wazuh manager or indexer (that is phase 2), and nothing restarts the
Wazuh agent (a future fixed playbook, approval-gated like any other).
"""
import hashlib, re

DEFAULTS = {
    "enabled": True,
    "expect_on": [],            # hosts (fnmatch) that must run a Wazuh agent: ["*"] = every host with a lab agent
    "stale_minutes": 15,        # connected but no ack from the manager for this long = cut off
    "polls": 3,                 # consecutive polls with the problem before it is raised (and without, before it clears)
}
STATUSES = ("connected", "disconnected", "pending")


def clean(w):
    """Agent input, bounded."""
    if not isinstance(w, dict):
        return None
    tri = lambda v: v if isinstance(v, bool) else None
    ack = w.get("last_ack_s")
    ver = w.get("version")
    return {"installed": bool(w.get("installed")), "running": tri(w.get("running")),
            "status": w.get("status") if w.get("status") in STATUSES else None,
            "last_ack_s": int(ack) if isinstance(ack, (int, float)) and not isinstance(ack, bool) and 0 <= ack < 1e9 else None,
            "version": re.sub(r"[^0-9A-Za-z.+~-]", "", ver)[:20] if isinstance(ver, str) else None,
            # its identity, so the controller ties this Wazuh agent to the lab host that reported it (never its key)
            "id": _match(w.get("id"), r"^\d{1,8}$"), "name": _match(w.get("name"), r"^[a-z0-9._-]{1,63}$"),
            "manager": _match(w.get("manager"), r"^[A-Za-z0-9][A-Za-z0-9.:-]{0,252}$")}


def _match(v, pattern):
    return v if isinstance(v, str) and re.match(pattern, v) else None


def _expected(cfg, host):
    import fnmatch
    return any(fnmatch.fnmatch(host, p) for p in cfg.get("expect_on") or [])


def problem(cfg, host, w):
    """(key, severity, text, fix) of the current problem, or None."""
    if w is None:
        return None
    if not w["installed"]:
        if _expected(cfg, host):
            return ("missing", "LOW", "no Wazuh agent on this host (it is expected here: wazuh.expect_on)",
                    "install wazuh-agent and enrol it with the manager (the Wazuh dashboard: Agents > Deploy new agent)")
        return None
    if w["running"] is False:
        return ("stopped", "MED", "the Wazuh agent is installed but not running (T1562.001: a stopped security agent is the first thing to rule out)",
                "systemctl status wazuh-agent; journalctl -u wazuh-agent -n 50; then systemctl start wazuh-agent (Windows: Start-Service WazuhSvc)")
    if w["status"] == "disconnected" or (w["status"] == "connected" and w["last_ack_s"] is not None and w["last_ack_s"] > cfg["stale_minutes"] * 60):
        since = f", last ack from the manager {w['last_ack_s'] // 60} min ago" if w["last_ack_s"] is not None else ""
        return ("cut_off", "MED", f"the Wazuh agent runs but is not talking to its manager ({w['status']}{since})",
                "check the manager is up and reachable on 1514/tcp from this host; /var/ossec/logs/ossec.log says why")
    if w["status"] == "pending":
        return ("pending", "LOW", "the Wazuh agent runs but never completed its handshake with the manager (pending)",
                "the agent key may not be registered on the manager: re-enrol it (agent-auth) and restart the agent")
    return None


class Health:
    def __init__(self, cfg):
        self.cfg = dict(DEFAULTS, **(cfg.get("wazuh") or {}))

    def update(self, host, hs, w):
        """Caller holds the lock. Returns (raised, cleared, active finding or None)."""
        st = hs.setdefault("wz", {"streak": 0, "miss": 0, "active": None, "key": None})
        if not self.cfg["enabled"]:
            return None, None, None
        p = problem(self.cfg, host, w) if w is not None else ("__unknown__",)
        if p and p[0] == "__unknown__":           # this poll said nothing about Wazuh: no change
            return None, None, st["active"]
        raised = cleared = None
        if p:
            st["streak"] = st["streak"] + 1 if st.get("key") == p[0] else 1
            st["key"], st["miss"] = p[0], 0
            if st["streak"] >= self.cfg["polls"] and (st["active"] or {}).get("key") != p[0]:
                st["active"] = {"key": p[0], "severity": p[1], "text": p[2], "fix": p[3]}
                raised = st["active"]
        else:
            st["streak"], st["key"] = 0, None
            if st["active"]:
                st["miss"] += 1
                if st["miss"] >= self.cfg["polls"]:
                    cleared, st["active"], st["miss"] = st["active"], None, 0
        return raised, cleared, st["active"]

    @staticmethod
    def findings(host, active):
        if not active:
            return []
        return [dict({"id": hashlib.sha256(f"{host}|wazuh|{active['key']}".encode()).hexdigest()[:12], "severity": active["severity"],
                      "area": "wazuh", "text": active["text"], "fix": active["fix"]}, **({"technique": ["T1562.001"]} if active["key"] == "stopped" else {}))]

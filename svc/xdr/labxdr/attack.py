"""MITRE ATT&CK across sources (docs/WAZUH.md): one table of techniques seen per host, and chains.

Every source records the techniques it sees: the XDR's runtime detections ("xdr"), Wazuh alerts ("wazuh"), the
Wazuh-agent health check (T1562.001). The table (persisted in labxdr's state) keeps, per host and technique, the
count, first and last time and the sources, for `days` (30): the console's ATT&CK view and lab-mcp's lab_attack
read it.

A chain is the story an intrusion tells on one host inside `window_minutes` (60): getting in or running something
(access / execution), then staying (persistence), then using it (C2 / impact / defence evasion), each stage seen
after the one before. A chain is one HIGH finding (area "attack") naming the techniques in order; it clears once the
window has passed without the full sequence.
"""
import hashlib
import re
import time

DEFAULTS = {"days": 30, "window_minutes": 60, "merge_minutes": 10}
TECH_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$")
# Technique -> the stage of the story it tells (the parent technique decides for sub-techniques).
STAGE = {
    "T1110": "access", "T1078": "access", "T1021": "access", "T1133": "access", "T1190": "access",
    "T1059": "execution", "T1105": "execution", "T1620": "execution", "T1036": "execution", "T1204": "execution",
    "T1053": "persistence", "T1543": "persistence", "T1546": "persistence", "T1574": "persistence", "T1098": "persistence",
    "T1136": "persistence", "T1547": "persistence",
    "T1071": "impact", "T1496": "impact", "T1499": "impact", "T1486": "impact", "T1565": "impact",
    "T1562": "impact", "T1070": "impact", "T1611": "impact",
    "T1033": "discovery", "T1082": "discovery", "T1083": "discovery", "T1046": "discovery",
    "T1003": "credential", "T1552": "credential",
}
ORDER = (("access", "execution", "credential", "discovery"), ("persistence",), ("impact",))
NAMES = {"access": "getting in", "execution": "running code", "credential": "credentials", "discovery": "looking around",
         "persistence": "staying", "impact": "using it (C2, impact, evasion)"}


def stage(t):
    return STAGE.get(t) or STAGE.get(t.split(".")[0])


class Attack:
    def __init__(self, cfg):
        self.cfg = dict(DEFAULTS, **(cfg.get("attack") or {}))

    def record(self, st, host, techniques, source, now=None, ref=None):
        """st = state["attack"] (caller holds the lock). Returns the hosts whose table changed."""
        now = now or time.time()
        tbl = st.setdefault(host, {})
        changed = False
        for t in techniques or []:
            if not isinstance(t, str) or not TECH_RE.match(t):
                continue
            r = tbl.setdefault(t, {"count": 0, "first": now, "last": now, "sources": [], "refs": []})
            r["count"] += 1
            r["last"] = max(r["last"], now)
            if source not in r["sources"]:
                r["sources"] = (r["sources"] + [source])[-4:]
            if ref and ref not in r["refs"]:
                r["refs"] = (r["refs"] + [str(ref)[:120]])[-5:]
            seen = r.setdefault("seen", {})
            seen[source] = max(seen.get(source, 0), now)
            changed = True
        return changed

    def merged(self, st, host):
        """Techniques the XDR and Wazuh both saw on this host within merge_minutes of each other: one story, told once
        (the XDR's finding names Wazuh; Wazuh's own finding for it is left out)."""
        win = self.cfg["merge_minutes"] * 60
        return {t for t, r in (st.get(host) or {}).items()
                if "xdr" in (r.get("seen") or {}) and "wazuh" in (r.get("seen") or {}) and abs(r["seen"]["xdr"] - r["seen"]["wazuh"]) <= win}

    def prune(self, st, now=None):
        now = now or time.time()
        keep = self.cfg["days"] * 86400
        for host in list(st):
            for t in [t for t, r in st[host].items() if now - r["last"] > keep]:
                del st[host][t]
            if not st[host]:
                del st[host]

    def view(self, st, now=None):
        """[{host, technique, stage, count, first, last, sources, refs}], newest first."""
        now = now or time.time()
        rows = [dict(r, host=h, technique=t, stage=stage(t) or "other") for h, tbl in st.items() for t, r in tbl.items()
                if now - r["last"] <= self.cfg["days"] * 86400]
        return sorted(rows, key=lambda r: -r["last"])

    def chain(self, st, host, now=None):
        """The chain on this host in the window, as [(stage group index, technique, last seen)], or None."""
        now = now or time.time()
        win = self.cfg["window_minutes"] * 60
        recent = sorted(((r["last"], t) for t, r in (st.get(host) or {}).items() if now - r["last"] <= win and stage(t)))
        steps, at = [], None
        for i, group in enumerate(ORDER):              # each step strictly after the one before: a story, not one batch
            hit = next(((ts, t) for ts, t in recent if stage(t) in group and (at is None or ts > at)), None)
            if not hit:
                return None
            steps.append((i, hit[1], hit[0]))
            at = hit[0]
        return steps

    def findings(self, host, st, now=None):
        steps = self.chain(st, host, now)
        if not steps:
            return []
        techs = [t for _, t, _ in steps]
        srcs = sorted({s for t in techs for s in (st[host][t].get("sources") or [])})
        story = " -> ".join(f"{t} ({NAMES[stage(t)]})" for t in techs)
        return [{"id": hashlib.sha256(f"{host}|attack-chain|{'|'.join(techs)}".encode()).hexdigest()[:12], "severity": "HIGH", "area": "attack",
                 "text": f"attack chain on this host within {self.cfg['window_minutes']} min: {story}",
                 "fix": "treat the host as compromised until shown otherwise: look at each step's findings (ATT&CK view), isolate it if they hold up",
                 "technique": techs[:8], "sources": srcs[:4] or ["xdr"]}]

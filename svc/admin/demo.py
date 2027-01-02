#!/usr/bin/env python3
"""Look around without installing anything: the real console on a made-up lab. Nothing is stored, no host is touched.

    python3 svc/admin/demo.py            then open the address it prints

Needs Python 3.8+ only. Every host, finding and number here is invented (the example lab of docs/ARCHITECTURE.md); the CVEs
are real ones. The screenshots in docs/img come from this page (svc/admin/tests/screenshots.mjs)."""
import argparse
import json
import os
import sys
import threading
import time
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "tests"))
from test_admin import ADMIN, Lab, auth  # noqa: E402

PASSWORD = "demo"
GB = 1 << 30
MIN, HOUR, DAY = 60, 3600, 86400
START = time.time()


def iso(ago):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - ago))


# host: (os, cpu, memory GB, used, [(mount, size GB, used)], hottest °C, GPU (°C, use) or None, up days, containers)
HOSTS = {
    "homeserver": ("Debian GNU/Linux 12 (bookworm)", .18, 32, .58, [("/", 460, .41), ("/srv", 3600, .67)], 52, None, 41, 23),
    "gpu1": ("Debian GNU/Linux 12 (bookworm)", .34, 64, .71, [("/", 930, .88)], 64, (71, .83), 12, 6),
    "pve": ("Proxmox VE 9.1", .22, 128, .63, [("/", 94, .37), ("/var/lib/vz", 1800, .54)], 48, None, 87, 0),
    "desktop": ("Windows 11 Pro 24H2", .09, 32, .44, [("C:", 1860, .61)], 46, (43, .04), 2, 0),
    "kali": ("Kali GNU/Linux Rolling", .03, 16, .27, [("/", 230, .52)], 41, None, 5, 2),
    "fileserver": ("Debian GNU/Linux 12 (bookworm)", .06, 16, .35, [("/", 110, .33), ("/tank", 14400, .79)], 39, None, 133, 4)}
WAZUH = {h: f"{i:03d}" for i, h in enumerate(HOSTS, 1)}


def cve(i, name, title, vendor, product, tier, score, cvss, sev, epss, published, watch=None, kev=False, exploit=False, rce=None, text="", fixed=()):
    return {"id": i, "cve_id": name, "display_id": name, "title": title, "vendor": vendor, "product": product, "tier": tier, "priority_score": score,
            "cvss_score": cvss, "severity": sev, "epss_score": epss, "epss_percentile": min(.999, .6 + epss / 2.4), "kev": kev, "exploit_available": exploit,
            "rce_label": rce, "matched_watchlist": watch, "published_at": published + "T00:00:00Z", "first_seen_at": iso(9 * DAY), "description": text,
            "fixed_versions": list(fixed), "affected_products": [{"vendor": vendor, "product": product, "version_end_excluding": f} for f in fixed],
            "sources": [{"source_name": "NVD", "url": "https://nvd.nist.gov/vuln/detail/" + name}]}


CVES = [
    cve(1, "CVE-2024-1086", "Linux kernel nf_tables use-after-free: local privilege escalation", "Linux", "Kernel", "P0", 93, 7.8, "HIGH", .86, "2024-01-31", "Linux kernel",
        True, True, text="A use-after-free in the kernel's netfilter nf_tables component lets a local user become root.", fixed=["6.1.76", "6.6.15"]),
    cve(2, "CVE-2024-6387", "OpenSSH regreSSHion: race condition in sshd's signal handler", "OpenBSD", "OpenSSH", "P1", 78, 8.1, "HIGH", .43, "2024-07-01", "OpenSSH",
        exploit=True, rce="Confirmed RCE", text="A signal handler race in sshd on glibc-based Linux may let an unauthenticated attacker run code as root.", fixed=["9.8p1"]),
    cve(3, "CVE-2024-21626", "runc leaks a file descriptor: container escape", "Open Containers", "runc", "P1", 74, 8.6, "HIGH", .05, "2024-01-31", "runc",
        exploit=True, text="An internal file descriptor leak lets a container's process get a working directory on the host's file system.", fixed=["1.1.12"]),
    cve(4, "CVE-2023-4911", "glibc Looney Tunables: buffer overflow in ld.so", "GNU", "glibc", "P1", 71, 7.8, "HIGH", .67, "2023-10-03", "glibc", True, True,
        text="A buffer overflow while processing GLIBC_TUNABLES lets a local user gain privileges through SUID programs.", fixed=["2.39"]),
    cve(5, "CVE-2023-44487", "HTTP/2 Rapid Reset: denial of service", "IETF", "HTTP/2", "P2", 58, 7.5, "HIGH", .94, "2023-10-10", "nginx", True, True,
        text="Request cancellation can reset many streams quickly and exhaust a server."),
    cve(6, "CVE-2023-38545", "curl SOCKS5 heap buffer overflow", "haxx", "curl", "P2", 47, 9.8, "CRITICAL", .25, "2023-10-18", "curl",
        text="curl overflows a heap buffer in the SOCKS5 proxy handshake with a long host name.", fixed=["8.4.0"])]

FINDINGS = {
    "homeserver": [("HIGH", "auth", "sshd allows root login with a password (PermitRootLogin yes)", "PermitRootLogin prohibit-password"),
                   ("MED", "cve", "CVE-2024-21626 (P1, CVSS 8.6) affects runc 1.1.11: container escape", "update runc to 1.1.12"),
                   ("LOW", "docker", "2 containers run without a memory limit: photos, wiki", "set mem_limit in their compose files")],
    "gpu1": [("HIGH", "cve", "CVE-2024-1086 (P0, CVSS 7.8, known exploited) affects linux-image-amd64 6.1.69-1: local root", "apply the security update and reboot"),
             ("MED", "disk", "/ is 88% full and fills in about 9 days", "see Resources"), ("MED", "updates", "14 pending security package updates", "apt-get upgrade")],
    "pve": [("LOW", "backup", "guest 104 has no backup job", "add it to the nightly job")],
    "desktop": [("MED", "firewall", "RDP (3389) is open to any address", "limit it to the lab's network")],
    "kali": [("LOW", "cve", "CVE-2023-38545 (P2, CVSS 9.8) affects curl 8.3.0: SOCKS5 overflow", "update curl to 8.4.0")],
    "fileserver": [("MED", "files", "/srv/app/.env is readable by every user (mode 644)", "chmod 600 /srv/app/.env")]}
COUNTS = {h: {s: sum(1 for f in fs if f[0] == s) for s in ("HIGH", "MED", "LOW")} for h, fs in FINDINGS.items()}


def action(n, host, verb, tier, sev, finding, args, rationale, rollback, note=None, state="awaiting", lane="security", ago=2 * HOUR, by=None, **more):
    a = {"id": f"{n:012x}", "host": host, "verb": verb, "tier": tier, "args": args, "state": state, "severity": sev, "finding": finding, "fix": "", "lane": lane, "kind": "action",
         "rationale": rationale, "rollback": rollback, "executable": state != "manual", "rollbackable": state == "executed", "area": "backup" if lane == "lab" else "security",
         "triage": note and {"by": "omniroute", "priority": note[0], "risk": note[1], "recommend": note[2], "note": note[3]},
         "approval": by and {"by": by, "platform": "console", "at": iso(ago)}}
    a.update(more)
    return a


def backup(n, host, mode, sched="daily", state="awaiting", ago=HOUR, **args):
    return action(n, host, "config.change", 1, "LOW", "switched on the Backups page by admin", dict({"playbook": "backup.schedule", "mode": mode, "enabled": True, "schedule": sched}, **args),
                  "switched in the console", "restores the previous timer state", state=state, lane="lab", ago=ago, by="admin" if state == "executed" else None)


ACTIONS = [
    action(0xa1, "homeserver", "config.change", 2, "HIGH", FINDINGS["homeserver"][0][2],
           {"playbook": "sshd.dropin", "file": "/etc/ssh/sshd_config.d/01-lab-hardening.conf", "set": {"PermitRootLogin": "prohibit-password"}},
           "Root with a password is what every SSH scanner tries first. Key login keeps working.", "removes the drop-in file and reloads sshd",
           (5, "low", "approve", "Two keys are installed for root and the last password login was 94 days ago, so nobody should be locked out.")),
    action(0xa2, "gpu1", "host.update.security", 2, "HIGH", FINDINGS["gpu1"][0][2], {}, "The fix is in Debian's security archive. 14 packages change; a reboot is needed afterwards.",
           "apt keeps the old kernel; choose it in GRUB", (5, "medium", "approve", "Known to be exploited. Pick a moment when no training job runs: the GPU is at 83%.")),
    action(0xa3, "fileserver", "file.chmod", 1, "MED", FINDINGS["fileserver"][0][2], {"path": "/srv/app/.env", "mode": "600"}, "The file holds a database password.", "sets the old mode (644) again",
           (3, "low", "approve", "The service runs as the file's owner and keeps its access.")),
    backup(0xb1, "gpu1", "full"), backup(0xb2, "desktop", "sync"),
    action(0xc1, "kali", "file.chmod", 1, "MED", "/home/admin/.ssh/config is writable by the group (mode 664)", {"path": "/home/admin/.ssh/config", "mode": "600"}, "", "sets the old mode again",
           state="executed", ago=5 * HOUR, by="admin", verify="ok", result={"status": "ok", "detail": "mode 664 -> 600"}),
    action(0xc2, "pve", "host.update.security", 2, "MED", "6 pending security package updates", {}, "", "", state="executed", ago=DAY, by="admin", verify="ok", rollbackable=False,
           result={"status": "ok", "detail": "6 packages updated, no reboot needed"}),
    action(0xc3, "homeserver", "container.restart", 1, "MED", "container wiki is unhealthy for 40 minutes", {"name": "wiki"}, "", "", state="rejected", ago=2 * DAY, by="admin"),
    backup(0xd1, "homeserver", "full", state="executed", ago=3 * DAY), backup(0xd2, "fileserver", "full", "weekly", state="executed", ago=3 * DAY)]
OPEN = ("awaiting", "manual")


def task(n, state, sev, hosts, area, text, v, risk, why, steps, actions=(), sources=("xdr",), report=None, ago=3 * HOUR):
    return {"id": f"{n:012x}", "state": state, "severity": sev, "hosts": hosts, "area": area, "text": text, "fix": "", "items": [], "context": [], "sources": list(sources),
            "ai": {"v": v, "risk": risk, "why": why, "steps": steps, "tier": "local", "model": "qwen3-14b"}, "created": iso(ago), "report": report,
            "actions": [dict(a, reverse=None) for a in actions]}


def tasks():
    by = {a["id"]: a for a in ACTIONS}
    ssh, kernel = by[f"{0xa1:012x}"], by[f"{0xa2:012x}"]
    st = {"awaiting": "waiting", "dispatched": "running", "executed": "fixed", "rejected": "rejected"}
    ts = [task(1, st.get(kernel["state"], "waiting"), "HIGH", ["gpu1"], "cve", FINDINGS["gpu1"][0][2], "fix", "medium",
               "gpu1 runs containers for other people, so a local root hole matters here. Debian has the fixed kernel.",
               ["Check that no training job is running: `nvidia-smi`", "Approve the security update below", "Reboot gpu1, then look for the new kernel: `uname -r`"], [kernel], ("cve-intel", "wazuh")),
          task(2, st.get(ssh["state"], "waiting"), "HIGH", ["homeserver"], "auth", FINDINGS["homeserver"][0][2] + ". Wazuh counted 212 failed logins for root this week.", "fix", "low",
               "The attempts come from one machine on the guest network. Turning password login off for root ends them.", [], [ssh], ("xdr", "wazuh")),
          task(3, "steps", "MED", ["desktop"], "firewall", "RDP (3389) is open to any address", "fix", "low", "Only the lab's own network needs it.",
               ["Open Windows Defender Firewall > Inbound rules > Remote Desktop", "Set Scope > Remote IP address to 192.168.1.0/24"]),
          task(4, "fixed", "MED", ["pve"], "updates", "6 pending security package updates", "fix", "low", "Routine.", [], ago=DAY,
               report={"text": "The updates went in without a reboot, and the next audit no longer lists them.", "by": "qwen3-14b", "at": iso(22 * HOUR)})]
    counts = {}
    for t in ts:
        counts[t["state"]] = counts.get(t["state"], 0) + 1
    return {"tasks": ts, "counts": counts, "xdr": {"password_from_tier": 0, "console_decisions": True}, "pass": {"at": iso(6 * MIN), "ok": True},
            "ai": {"today": {"local": {"calls": 11, "in": 38200, "out": 4100}}, "escalations_left": 4}}


def overview():
    open_, hosts = [a for a in ACTIONS if a["state"] in OPEN], {}
    for h, x in HOSTS.items():
        modes = {m: {"on": bool(b["want"]), "scheduled": bool(b["scheduled"]), "last_ok": (b.get("last") or {}).get("ok"), "age": int(time.time() - b["last"]["time"]) if b.get("last") else None}
                 for m, b in backups()["hosts"][h]["modes"].items()}
        hosts[h] = {"has_agent": True, "silent": False, "last_seen_age": 20, "last_seen": iso(20), "last_audit": iso(50 * MIN), "os": x[0], "findings": COUNTS[h], "backup": {"modes": modes},
                    "wazuh": {"id": WAZUH[h], "name": h, "manager": "homeserver", "running": True, "connected": True, "version": "4.14.2"}}
    return {"headline": {"awaiting_approval": len(open_), "awaiting_lab": sum(a["lane"] == "lab" for a in open_), "hosts_total": len(HOSTS),
                         "findings": {s: sum(c[s] for c in COUNTS.values()) for s in ("HIGH", "MED", "LOW")}},
            "refresh_seconds": 20, "xdr": {"available": True, "hosts": hosts, "open_actions": open_}, "events": {"available": True, "events": []}}


def backups():
    def done(ago, size, files):
        return {"want": "daily", "scheduled": "daily", "current": True, "last": {"ok": True, "time": time.time() - ago, "bytes": size, "files": files}}
    asked = {(a["host"], a["args"]["mode"]): a for a in ACTIONS if a["lane"] == "lab"}

    def new(h, m):
        a = asked[h, m]
        if a["state"] == "executed":
            return {"want": "daily", "scheduled": "daily", "current": True}
        return {"want": "daily", "scheduled": None, "current": False, "request": {"id": a["id"], "state": a["state"]}}
    hosts = {"homeserver": {"full": done(9 * HOUR, 3 * GB, 4120), "sync": done(9 * HOUR, 40 << 20, 212)}, "gpu1": {"claude": done(9 * HOUR, 61 << 20, 318), "full": new("gpu1", "full")},
             "pve": {"full": done(9 * HOUR, 410 << 20, 96)}, "desktop": {"sync": new("desktop", "sync")}, "kali": {"claude": done(9 * HOUR, 22 << 20, 140)},
             "fileserver": {"full": dict(done(2 * DAY, 9 * GB, 20311), want="weekly", scheduled="weekly")}}
    return {"hosts": {h: {"agent": True, "ready": True, "modes": m, "usage": {"time": time.time() - 5 * HOUR, "home": 38 * GB, "top": [["Projects/", 21 * GB], ["Pictures/", 9 * GB]], "sync": {}}} for h, m in hosts.items()},
            "settings": {"keep": [14, 8, 12], "sync_paths": ["Documents"], "sync_exclude": ["node_modules"], "sync_max_mb": 2048, "schedule": {m: "daily" for m in ("claude", "full", "desktop", "sync")}},
            "storage": {"time": time.time() - 20 * MIN, "repos": {h: {"bytes": b * GB} for h, b in (("homeserver", 61), ("gpu1", 4), ("pve", 12), ("kali", 1), ("fileserver", 148))}, "total": 226 * GB}, "browse": True}


def resources():
    rec = {"gpu1": [("cache.hf", "MED", "Hugging Face models nobody loaded for 60 days", "~/.cache/huggingface: 5 models, 148 GB", 148, "review", "hf cache rm"),
                    ("docker.images", "MED", "unused container images", "31 images no container uses: 52 GB", 52, "safe", "docker image prune -a")],
           "homeserver": [("journal", "LOW", "systemd journal", "/var/log/journal: 3.9 GB", 3.9, "safe", "journalctl --vacuum-size=500M")],
           "fileserver": [("apt", "LOW", "apt's package cache", "/var/cache/apt: 1.2 GB", 1.2, "safe", "apt-get clean")]}
    top = {"gpu1": [("llama-server", "systemd", 31, 2.1), ("jupyter", "docker", 6, .2)], "homeserver": [("postgres", "docker", 4, .1), ("photos", "docker", 3, .3)], "pve": [("vm 101", "qemu", 32, .4)]}
    out = []
    for h, (_, _, mem, used, disks, *_) in HOSTS.items():
        out.append({"host": h, "scan_at": time.time() - 2 * HOUR, "scan_ms": 1840, "mem_total": mem * GB, "mem_avail": mem * GB * (1 - used), "swap_total": 0, "swap_free": 0,
                    "disks": [{"mount": m, "size": s * GB, "free": s * GB * (1 - u), "days_to_full": 9 if h == "gpu1" else None} for m, s, u in disks],
                    "top_mem": [{"name": n, "kind": k, "mem": m * GB, "cpu": c} for n, k, m, c in top.get(h, [])],
                    "recommendations": [{"id": f"{h}{i}", "area": a, "severity": s, "title": t, "detail": d, "bytes": b * GB, "risk": r, "how": how} for i, (a, s, t, d, b, r, how) in enumerate(rec.get(h, []))]})
    return {"enabled": True, "scan_minutes": 360, "hosts": out, "totals": {"reclaimable": 205 * GB, "soonest_full": [9, "gpu1", "/"], "least_ram": [.29, "gpu1"]}}


def attack():
    row = lambda h, t, stage, n, last, src, *refs: {"host": h, "technique": t, "stage": stage, "count": n, "first": time.time() - 6 * DAY, "last": time.time() - last, "sources": src, "refs": list(refs)}
    return {"days": 30, "window_minutes": 60, "techniques": [
        row("homeserver", "T1110.001", "access", 212, 2 * HOUR, ["wazuh", "xdr"], "5763", "auth.failures"), row("homeserver", "T1078", "access", 3, DAY, ["wazuh"], "5501"),
        row("gpu1", "T1059.004", "execution", 2, 3 * DAY, ["xdr"], "shell.from.service"), row("desktop", "T1021.001", "access", 9, 20 * HOUR, ["wazuh"], "92653"),
        row("kali", "T1046", "discovery", 4, 5 * HOUR, ["wazuh", "xdr"], "scan.tool")]}


def activity(q):
    ev = [(4 * MIN, "gpu1", "audit", "HIGH", "audit: 3 findings, 1 new: CVE-2024-1086 affects linux-image-amd64 6.1.69-1"), (6 * MIN, "", "system", "INFO", "AI fixer: looked at 4 problems, proposed 2 fixes"),
          (31 * MIN, "homeserver", "detection", "MED", "T1110.001 password guessing against root, 38 attempts in 10 minutes (Wazuh rule 5763)"),
          (5 * HOUR, "kali", "action", "INFO", "file.chmod done: /home/admin/.ssh/config is now 600; the next audit confirms it"), (5 * HOUR + 40, "kali", "approval", "INFO", "admin approved file.chmod in the console"),
          (9 * HOUR, "homeserver", "backup", "INFO", "full backup done: 4,120 files, 3.0 GB new"), (9 * HOUR + 300, "pve", "backup", "INFO", "full backup done: 96 files, 410 MB new"),
          (DAY, "pve", "action", "INFO", "host.update.security done: 6 packages updated, no reboot needed")]
    rows = [{"ts": iso(a), "host": h, "kind": k, "severity": s, "msg": m} for a, h, k, s, m in ev]
    return {"available": True, "rows": [r for r in rows if all(not q.get(k) or r[k] == q[k] for k in ("host", "kind", "severity"))]}


def prometheus():
    out = []

    def add(n, h, v, **lab):
        out.append({"metric": dict({"__name__": n, "host": h}, **lab), "value": [time.time(), str(v)]})
    for h, (_, cpu, mem, used, disks, temp, gpu, up, n) in HOSTS.items():
        wob = 1 + .06 * ((len(h) + int(time.time() / 20)) % 5 - 2)           # so that it moves a little
        for name, v in (("up", 1), ("cpu_ratio", round(cpu * wob, 3)), ("memory_total_bytes", mem * GB), ("memory_available_bytes", mem * GB * (1 - used)), ("temperature_celsius", temp),
                        ("uptime_seconds", up * DAY), ("failed_units", 0), ("containers", n)):
            add("lab_host_" + name, h, v)
        for m, s, u in disks:
            add("lab_host_disk_size_bytes", h, s * GB, mount=m)
            add("lab_host_disk_free_bytes", h, s * GB * (1 - u), mount=m)
        if gpu:
            add("lab_gpu_temperature_celsius", h, gpu[0], gpu="0")
            add("lab_gpu_utilization_ratio", h, gpu[1], gpu="0")
    for h, b in backups()["hosts"].items():
        add("labxdr_host_info", h, 1, os="Linux")
        for m in b["modes"]:
            add("lab_backup_enabled", h, 1, mode=m)
    return {"status": "success", "data": {"resultType": "vector", "result": out}}


def cves(q):
    xs = [v for v in CVES if (not q.get("tier") or v["tier"] == q["tier"]) and (not q.get("severity") or v["severity"] == q["severity"]) and (q.get("kev") != "true" or v["kev"])
          and (q.get("search") or "").lower() in json.dumps(v).lower()]
    return {"total": len(xs), "offset": 0, "limit": 50, "items": xs}


def decided(doc):
    """What the real lab does after a click: the agent fetches the change, runs it and reports back."""
    a = next((x for x in ACTIONS if x["id"] == doc.get("id")), None)
    if not a or doc["op"] == "rollback":
        return
    a["approval"] = {"by": "admin", "platform": "console", "at": iso(0)}
    a["state"] = "rejected" if doc["op"] == "reject" else "dispatched"
    if doc["op"] == "approve":
        def finish():
            a.update(state="executed", rollbackable=bool(a["rollback"]), result={"status": "ok", "detail": "done by the agent on " + a["host"]})
        t = threading.Timer(5, finish)
        t.daemon = True
        t.start()


def lab():
    os.environ.update(LAB_ADMIN_PASSWORD_HASH=auth.hash_password(PASSWORD), CARDINAL_READ_TOKEN="card-read-tok", CARDINAL_OPS_TOKEN="card-ops-tok")
    x = Lab()
    up, d = x.up, x.up.docker
    os.environ.update(LABXDR_READ_TOKEN=up.read_token, CVE_INTEL_TOKEN=up.cve_token)
    d.containers.clear()
    names = ("dashboard", "labxdr", "prometheus", "grafana", "loki", "alertmanager", "cve-intel", "omniroute", "redis", "backup-server", "cardinal", "homepage")
    for i, s in enumerate(names, 1):
        d.add(i, s, status="Up 12 days (healthy)", logs=b"")
    x.ctl.cfg["health"] = {s: f"{up.url}/health/{s}" for s in names}
    with open(x.ctl.cfg["base_configs"]["labxdr"], "w") as fh:
        want = {h: {m: "weekly" if v["want"] == "weekly" else True for m, v in b["modes"].items()} for h, b in backups()["hosts"].items()}
        json.dump({"cycle_minutes": 45, "chat": {"backend": "discord"}, "backup": {"hosts": want}}, fh)
    x.ctl.cfg["cardinal"] = {"base": up.url + "/card", "read_token_env": "CARDINAL_READ_TOKEN", "ops_token_env": "CARDINAL_OPS_TOKEN"}
    up.prom_targets = [dict(up.prom_targets[0], labels={"job": j, "instance": j}) for j in ("labxdr", "dashboard", "loki")]
    up.prom_alerts = [{"labels": {"alertname": "LabDiskFillingUp", "severity": "warning", "host": "gpu1"}, "state": "firing", "activeAt": iso(3 * HOUR), "annotations": {"summary": "/ on gpu1 is full in about 9 days"}}]
    up.on_op = decided
    health = {"status": "ok", "collectors": {"records": 48211, "sources_failing": 0, "sources_misconfigured": 0}, "pipeline": {"queue_depth": 0, "errors": 0}}
    sources = [{"id": i, "name": n, "enabled": True, "health": "ok", "last_success_at": iso(a * MIN)} for i, n, a in
               (("cvelist", "CVE List", 12), ("nvd", "NVD", 31), ("kev", "CISA Known Exploited Vulnerabilities", 44), ("epss", "FIRST EPSS", 180), ("ghsa", "GitHub Advisories", 9), ("vendor_rss", "Vendor advisories", 22))]
    up.routes = {
        "/lab/api/overview": lambda q: overview(), "/lab/api/activity": activity, "/api/v1/query": lambda q: prometheus(), "/api/v1/attack": lambda q: attack(),
        "/api/v1/resources": lambda q: resources(), "/api/v1/backups": lambda q: backups(), "/card/api/v1/tasks": lambda q: tasks(),
        "/api/v1/review": lambda q: {"console_decisions": True, "password_from_tier": 0, "actions": ACTIONS},
        "/api/v1/findings": {h: [{"id": f"{h}{i}", "severity": s, "area": a, "text": t, "fix": f} for i, (s, a, t, f) in enumerate(fs)] for h, fs in FINDINGS.items()},
        "/api/v1/clients": {"version": "c" * 64, "https": True, "update_command": "bash -c '…'", "windows_update_command": "& { … }", "trust_command": "bash -c '…'", "ca_fingerprint": ":".join(["AB", "CD"] * 16),
                            "hosts": [{"host": h, "state": "current", "auto": True, "tls": True} for h in HOSTS]},
        "/cve/api/overview": {"counts": {"total": 48211, "watched": 6, "kev": 3, "tiers": {"P0": 1, "P1": 3, "P2": 2}}, "latest": CVES}, "/cve/api/health": health, "/cve/api/sources": sources,
        "/cve/api/vulnerabilities": cves, "/t3/status": {"version": "", "instances": [], "omniroute": {}, "default": {}}}
    up.routes.update({f"/cve/api/vulnerabilities/{v['id']}": v for v in CVES})
    return x


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--json", action="store_true", help="print one JSON line and stop when stdin closes (for the screenshots)")
    a = ap.parse_args()
    x = lab()
    try:
        if a.json:
            print(json.dumps({"url": x.url, "token": ADMIN, "password": PASSWORD}), flush=True)
            sys.stdin.read()
        else:
            print(f"\n  The demo console is at {x.url}\n  Sign in as admin with the password {PASSWORD}. It asks for it again when you approve something.\n  Ctrl+C ends it; nothing is kept.\n", flush=True)
            threading.Event().wait()
    except KeyboardInterrupt:
        pass
    finally:
        x.close()


if __name__ == "__main__":
    with mock.patch.dict(os.environ):
        main()

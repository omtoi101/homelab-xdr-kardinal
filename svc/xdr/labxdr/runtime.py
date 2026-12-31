"""Runtime detections from what agents measure each poll (labagent Runtime.sample), each tagged with its MITRE ATT&CK
technique: crypto miners, fork bombs and storms, executables in temp dirs or running from memory, reverse shells
(a shell whose input/output is a TCP connection to another host), download-and-run one-liners, processes disguised as
kernel threads, persistence (ld.so.preload, startup files that run downloaded code, new SSH keys, new cron jobs and
systemd units), shell history sent to /dev/null, connections to known C2 addresses (labxdr/intel.py blocklists),
services burning CPU or holding GPU memory they should not, OOM kills. A flagged executable's hash is checked against
free reputation sources: known malware raises it to HIGH, a known-good file lowers it. The agent measures; this
decides, with persistence so one noisy sample neither raises nor clears.

A detection is raised after `polls_needed(kind)` consecutive polls with the signal and cleared after `clear_polls`
polls without it (OOM: an hour). Active detections become lab.audit/1 findings (area "runtime") in
reports/<host>/_runtime.json, so they flow through the same bridge rules, approvals and digest as audit findings.
"""
import fnmatch, hashlib, math, re

KINDS = {   # kind: (severity, short label)
    "miner.name": ("HIGH", "crypto miner (name)"),
    "miner.args": ("HIGH", "crypto miner (command line)"),
    "miner.pool": ("HIGH", "crypto miner (pool connection)"),
    "exec.tmp": ("HIGH", "executable in a temp dir"),
    "fork.bomb": ("HIGH", "fork bomb"),
    "exec.memfd": ("MED", "fileless executable"),
    "fork.storm": ("MED", "fork storm"),
    "cpu.sustained": ("MED", "sustained CPU"),
    "gpu.unknown": ("MED", "unexpected GPU use"),
    "oom": ("MED", "OOM kills"),
    "exe.deleted": ("INFO", "binary replaced on disk"),
    "shell.socket": ("HIGH", "reverse shell"),
    "exec.oneliner": ("HIGH", "download-and-run or socket one-liner"),
    "masq.kthread": ("HIGH", "process disguised as a kernel thread"),
    "persist.preload": ("HIGH", "ld.so.preload hook"),
    "persist.rc": ("HIGH", "shell startup file runs downloaded code"),
    "persist.sshkey": ("MED", "SSH key added"),
    "persist.cron": ("LOW", "cron job added or changed"),
    "persist.systemd": ("LOW", "systemd unit added or changed"),
    "evasion.history": ("MED", "shell history disabled"),
    "net.c2": ("HIGH", "connection to a known C2 address"),
    "discovery.burst": ("MED", "discovery burst"),
    "lateral.ssh": ("MED", "SSH to another LAN host from a service"),
    "evasion.logwipe": ("HIGH", "log file wiped"),
    "evasion.auditd": ("MED", "auditd stopped"),
    "escape.container": ("MED", "container with host access appeared"),
    "access.bruteforce": ("MED", "SSH brute force"),
}
# MITRE ATT&CK technique per kind: what an analyst would look up (https://attack.mitre.org/techniques/T1059/004/).
TECHNIQUE = {"miner.name": "T1496", "miner.args": "T1496", "miner.pool": "T1496", "cpu.sustained": "T1496", "gpu.unknown": "T1496",
             "exec.tmp": "T1036", "exec.memfd": "T1620", "fork.bomb": "T1499.001", "fork.storm": "T1499.001", "exe.deleted": "T1070.004",
             "shell.socket": "T1059.004", "exec.oneliner": "T1105", "masq.kthread": "T1036.004", "persist.preload": "T1574.006",
             "persist.rc": "T1546.004", "persist.sshkey": "T1098.004", "persist.cron": "T1053.003", "persist.systemd": "T1543.002",
             "evasion.history": "T1070.003", "net.c2": "T1071", "discovery.burst": "T1082", "lateral.ssh": "T1021.004",
             "evasion.logwipe": "T1070.002", "evasion.auditd": "T1562.001", "escape.container": "T1611", "access.bruteforce": "T1110"}
BEHAVIOUR_FIX = {
    "discovery.burst": "something is looking around this host: check what started those commands (its parent) and whether you expect it",
    "lateral.ssh": "a service does not normally SSH to other hosts: check which key it used and who started it",
    "evasion.logwipe": "someone may be erasing their tracks: compare with the Wazuh/Loki copy of the log and check who had root",
    "evasion.auditd": "start it again (systemctl start auditd) and find out why it stopped",
    "escape.container": "a privileged container or one with docker.sock is root on the host: check that you started it on purpose",
    "access.bruteforce": "someone is guessing SSH passwords: keep password logins off (sshd.dropin) and check the source in the auth log or Wazuh",
}
SEV_DOWN = {"HIGH": "MED", "MED": "LOW", "LOW": "INFO", "INFO": "INFO"}
LOC_RE = re.compile(r" (?:in container \S+|in systemd unit \S+\.service|in Proxmox \S+|run by user \S+)$")
DEFAULTS = {
    "allow_cpu": ["llama-server*", "llama*", "ollama*", "whisper*", "ffmpeg", "jellyfin*", "plex*", "HandBrake*", "make", "cc1*", "rustc", "cargo",
                  "go", "gcc", "clang*", "ld", "apt*", "dpkg", "unattended-upgr*", "kvm", "vm*", "ct*", "pveproxy*", "zfs*", "z_*", "kernel", "(rest)", "lab-audit*"],
    "allow_gpu": ["llama-server*", "llama*", "ollama*", "*whisper*", "comfy*", "python*", "Xorg", "gnome-shell"],
    "allow_suspects": [],                  # "kind:service" patterns to silence a known false positive, e.g. "exec.memfd:runc*"
    "cpu_hot_cores": 2.0, "cpu_hot_ratio": 0.25, "sustain_minutes": 15,
    "gpu_mem_mb": 512,
    "fork_rate_hot": 300, "fork_polls": 2,
    "procs_ratio_bomb": 0.8, "same_comm_bomb": 2000,
    "clear_polls": 3, "oom_clear_minutes": 60, "memfd_polls": 3, "gpu_polls": 3,
}


def _hid(*p):
    return hashlib.md5("|".join(map(str, p)).encode()).hexdigest()[:12]


def where(svc_kind, service):
    return {"docker": f" in container {service}", "systemd": f" in systemd unit {service}.service", "lxc": f" in Proxmox {service}",
            "vm": f" in Proxmox {service}", "user": f" run by user {service.split(':', 1)[0]}"}.get(svc_kind, "")


def _allowed(patterns, *names):
    for n in names:
        if n is None:
            continue
        for part in {n, n.split(":", 1)[-1]}:
            if any(fnmatch.fnmatchcase(part, p) for p in patterns):
                return True
    return False


class Detector:
    def __init__(self, cfg, intel=None):
        self.c = dict(DEFAULTS, **(cfg.get("runtime") or {}))
        self.poll = max(10.0, float(cfg.get("poll_seconds", 60)))
        self.intel = intel                         # labxdr/intel.py: blocklists and file reputation (optional)

    def polls_needed(self, kind):
        c = self.c
        return {"cpu.sustained": max(1, math.ceil(float(c["sustain_minutes"]) * 60 / self.poll)), "fork.storm": int(c["fork_polls"]),
                "exec.memfd": int(c["memfd_polls"]), "gpu.unknown": int(c["gpu_polls"])}.get(kind, 1)

    def clear_needed(self, kind):
        return max(1, math.ceil(float(self.c["oom_clear_minutes"]) * 60 / self.poll)) if kind == "oom" else int(self.c["clear_polls"])

    def candidates(self, rt):
        c, out = self.c, {}
        ncpu = rt.get("ncpu") or 1

        def add(kind, service, svc_kind, text, fix, key=None, sev=None, rep=None, **extra):
            key = key or f"{kind}|{service}"
            if _allowed(c["allow_suspects"], f"{kind}:{service}"):
                return
            sev = sev or KINDS[kind][0]
            note = ""
            if rep and rep.get("verdict") == "malicious":           # the file itself is known malware: the strongest evidence
                sev, note = "HIGH", f"; known malware ({rep.get('detail')})"
            elif rep and rep.get("verdict") == "known_good":       # a file the world knows as legitimate: likely a false positive
                sev, note = SEV_DOWN[sev], f"; {rep.get('detail')}: probably legitimate"
            if note:      # before " in container X": the bridge's stop-it rules read the location at the end
                m = LOC_RE.search(text)
                text = text[:m.start()] + note + text[m.start():] if m else text + note
            tech = TECHNIQUE.get(kind)
            out[key] = dict({"kind": kind, "severity": sev, "service": service, "svc_kind": svc_kind, "text": text,
                             "fix": f"[ATT&CK {tech}] {fix}" if tech else fix}, **extra)

        def reputation(s):
            return self.intel.hash_verdict(s.get("sha256"), s.get("md5")) if self.intel and s.get("sha256") else None

        for s in rt.get("suspects") or []:
            k, svc, sk, comm, pid = s["kind"], s["service"], s["svc_kind"], s["comm"], s.get("pid")
            loc = where(sk, svc)
            cpu = f"; {s['cpu']:.1f} cores" if isinstance(s.get("cpu"), (int, float)) else ""
            rep = reputation(s)
            if k.startswith("miner."):
                add(k, svc, sk, f"possible crypto miner: {comm} (pid {pid}) {s['evidence']}{cpu}{loc}",
                    "check it now (ls -l /proc/PID/exe; ss -tnp). If unexpected: stop it, find how it got in, rotate the credentials on that host", rep=rep)
            elif k == "exec.tmp":
                add(k, svc, sk, f"process {comm} (pid {pid}) {s['evidence']}{cpu}{loc}", "a binary running from a temp dir is a common malware pattern: inspect it", rep=rep)
            elif k == "shell.socket":
                add(k, svc, sk, f"possible reverse shell: {comm} (pid {pid}) {s['evidence']}{loc}",
                    "someone may be typing commands on this host from that address: check it now (ls -l /proc/PID/fd; ss -tnp), "
                    "stop it if unexpected, then find how it started (its parent, auth logs)", rep=rep)
            elif k == "exec.oneliner":
                add(k, svc, sk, f"possible download-and-run: {comm} (pid {pid}) {s['evidence']}{loc}",
                    "a command that fetches and runs code, or wires a shell to the network: find who started it and what it fetched", rep=rep)
            elif k == "masq.kthread":
                add(k, svc, sk, f"possible disguised process: {comm} (pid {pid}) {s['evidence']}{cpu}{loc}",
                    "kernel threads have no program file: this one does, a classic way to hide malware in ps. Inspect it", rep=rep)
            elif k.startswith("persist.") or k == "evasion.history":
                label = {"persist.preload": "possible persistence", "persist.rc": "possible persistence", "persist.sshkey": "SSH access",
                         "persist.cron": "scheduled task", "persist.systemd": "service", "evasion.history": "possible anti-forensics"}[k]
                fix = {"persist.preload": "every program loads that library: remove /etc/ld.so.preload unless you put it there",
                       "persist.rc": "that line runs whenever the user logs in: remove it unless you put it there",
                       "persist.sshkey": "someone can now log in with that key: remove it from authorized_keys unless it is yours",
                       "persist.cron": "check what it runs and who added it", "persist.systemd": "check what it runs and who added it",
                       "evasion.history": "commands typed there leave no trace: remove the link unless you made it"}[k]
                add(k, "host", "host", f"{label}: {s['evidence']}", fix, key=f"{k}|{s['evidence'][:80]}", sev=s.get("severity"))
            elif k in BEHAVIOUR_FIX:
                host_level = s.get("service") == "host"
                add(k, svc, sk, f"{KINDS[k][1]}: {s['evidence']}" + ("" if host_level else loc), BEHAVIOUR_FIX[k],
                    key=f"{k}|{s['evidence'][:80]}" if host_level else None, sev=s.get("severity"))
            elif k == "exec.memfd":
                add(k, svc, sk, f"process {comm} (pid {pid}) {s['evidence']}{loc}", "fileless execution: legitimate for runc for a moment, not for minutes; inspect it")
            elif k == "exe.deleted":
                add(k, svc, sk, f"{svc}: {comm} (pid {pid}) still runs a binary that was replaced on disk{loc}", "restart it to load the updated binary (needrestart)")
        if self.intel:
            for ip, port in (rt.get("peers") or [])[:300]:
                hit = self.intel.ip_listed(ip)
                if hit:
                    add("net.c2", "host", "host", f"possible C2 connection: this host talks to {ip}:{port}, listed by {hit[0]} ({hit[1]})",
                        "find the process (ss -tnp | grep IP), stop it, and treat the host as compromised until you know how it got there",
                        key=f"net.c2|{ip}")
        thr = max(float(c["cpu_hot_cores"]), float(c["cpu_hot_ratio"]) * ncpu)
        for s in rt.get("services") or []:
            if s["kind"] in ("kernel", "rest"):
                continue
            if isinstance(s.get("cpu"), (int, float)) and s["cpu"] >= thr and not _allowed(c["allow_cpu"], s["name"]):
                add("cpu.sustained", s["name"], s["kind"], f"{s['name']} ({s['kind']}) keeps using {s['cpu']:.1f} of {ncpu} cores (over {thr:.1f}){where(s['kind'], s['name'])}",
                    "expected? add it to runtime.allow_cpu; else inspect it (a miner often looks like this)", cpu=s["cpu"])
            if (s.get("gpu_mem") or 0) >= float(c["gpu_mem_mb"]) * 1048576 and not _allowed(c["allow_gpu"], s["name"]):
                add("gpu.unknown", s["name"], s["kind"], f"{s['name']} ({s['kind']}) holds {s['gpu_mem'] / 1073741824:.1f} GB of GPU memory{where(s['kind'], s['name'])}",
                    "expected? add it to runtime.allow_gpu; else inspect it (GPU miners)")
        procs, top = rt.get("procs") or 0, rt.get("top_comm") or ["", 0]
        lim = min(x for x in (rt.get("pid_max"), rt.get("threads_max"), 4194304) if x)
        if procs >= float(c["procs_ratio_bomb"]) * lim or (rt.get("threads") or 0) >= float(c["procs_ratio_bomb"]) * (rt.get("threads_max") or 4194304) \
                or (top and top[1] >= int(c["same_comm_bomb"])):
            add("fork.bomb", top[0] or "?", "process", f"possible fork bomb: {procs} processes, {top[0]} x{top[1]} (pid limit {lim})",
                "stop the parent (pkill -STOP then -KILL the command), cap it: systemd TasksMax / ulimit -u / docker --pids-limit")
        elif (rt.get("forks_ps") or 0) >= float(c["fork_rate_hot"]):
            add("fork.storm", "host", "host", f"fork storm: {rt['forks_ps']:.0f} new processes/s (top command {top[0]} x{top[1]})",
                "a build (make -j) does this briefly; minutes of it is a runaway loop or a fork bomb starting")
        if (rt.get("oom_kills") or 0) > 0:
            add("oom", "host", "host", f"the OOM killer fired {int(rt['oom_kills'])} time(s) since the previous poll", "journalctl -k | grep -i 'out of memory'; give the service a memory limit")
        return out

    def update(self, hs, rt):
        """Advance the per-host state with one sample. Returns (raised, cleared, active). A failed sample (rt None) changes nothing."""
        st = hs.setdefault("rt", {"streak": {}, "miss": {}, "active": {}})
        if not rt:
            return [], [], st["active"]
        cands = self.candidates(rt)
        raised, cleared = [], []
        for k, d in cands.items():
            st["streak"][k] = st["streak"].get(k, 0) + 1
            st["miss"].pop(k, None)
            if k in st["active"]:
                st["active"][k]["polls"] = st["active"][k].get("polls", 0) + 1
                for f in ("cpu", "text", "severity", "fix"):      # a reputation that arrives later updates the finding
                    if f in d:
                        st["active"][k][f] = d[f]
            elif st["streak"][k] >= self.polls_needed(d["kind"]):
                st["active"][k] = dict(d, polls=st["streak"][k])
                raised.append(st["active"][k])
        for k in [k for k in st["streak"] if k not in cands]:
            st["streak"].pop(k, None)
        for k in [k for k in st["active"] if k not in cands]:
            st["miss"][k] = st["miss"].get(k, 0) + 1
            if st["miss"][k] >= self.clear_needed(st["active"][k]["kind"]):
                cleared.append(st["active"].pop(k))
                st["miss"].pop(k, None)
        return raised, cleared, st["active"]

    @staticmethod
    def findings(host, active):
        return sorted((dict({"id": _hid(host, "runtime", k), "severity": d["severity"], "area": "runtime", "text": d["text"], "fix": d["fix"]},
                            **({"technique": [TECHNIQUE[d["kind"]]]} if TECHNIQUE.get(d.get("kind")) else {})) for k, d in active.items()),
                      key=lambda f: f["id"])

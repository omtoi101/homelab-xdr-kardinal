"""The labxdr controller: ingest -> diff -> CVE -> proposals -> policy -> ask a human -> dispatch -> verify.

Nothing here edits a host. The controller decides what to *ask*; a human approves in Discord/Slack (or on the
controller with `labxdr approve`); the host's own agent executes a fixed playbook and refuses anything its local
policy does not allow. Proposals come from the bridge (`labbridge actions`, the same rule table the rest of the lab
uses), CVE matches from cve-intel via `labbridge cve`, finding diffs from `labbridge events`.
"""
import collections, copy, hashlib, json, os, re, secrets, shutil, subprocess, sys, threading, time
from pathlib import Path

from . import chat as chatmod
from . import client, crypto, guard, triage
from .activity import Activity
from .backup import Backups
from .client import Clients
from .config import REPO
from .intel import Intel
from .runtime import Detector, KINDS as RT_KINDS, TECHNIQUE as RT_TECHNIQUE
from . import resources as resmod
from . import wazuh as wazuhmod
from . import wazuh_alerts as wzalerts
from . import attack as attackmod
from .store import OPEN_STATES, STATUS, Store, read_json, utc, write_json, HOST_RE, KEY_RE

SEV_RANK = {"HIGH": 0, "MED": 1, "LOW": 2, "INFO": 3}
MAX_REPORT = 6 * 1024 * 1024
ROLLBACKABLE = {"file.chmod", "container.pause", "container.stop", "service.stop", "config.change"}
# What svc/cardinal (the AI fixer) may propose, with each verb's lowest tier, and the playbooks a config.change may name.
# Anything else in its outbox is refused: it can only point at changes the agents already know how to make and undo.
CARDINAL_VERBS = {"file.chmod": 1, "container.restart": 1, "container.pause": 1, "container.stop": 2, "service.stop": 2,
                  "host.update.security": 2, "config.change": 2}
CARDINAL_PLAYBOOKS = ("sshd.dropin", "win.firewall.restrict")


def h12(*parts):
    return hashlib.md5("|".join(map(str, parts)).encode()).hexdigest()[:12]


class Controller:
    def __init__(self, cfg, chat_backend=None):
        self.cfg = cfg
        self.store = Store(cfg["data_dir"], cfg.get("spool"))
        self.nonces = crypto.NonceCache()
        self.wake = threading.Event()
        self._chat = chat_backend
        self._chat_err = None
        self._agents_mtime = 0
        self._cycle_lock = threading.Lock()
        self.digest = []                 # lines for the next digest message
        self.activity = Activity(self.store.dir, cfg)
        self.store.on_spool_error = lambda why: self.activity.add(
            "system", f"spool write failed, events are being dropped: {why} (check the spool dir's owner and free space)", "labxdr", "MED")
        self.store.on_ledger_tamper = lambda: self.activity.add(
            "system", "the decision ledger was truncated or rewritten since its last record was written: `lab-xdr ledger-verify` shows where", "labxdr", "HIGH")
        self.intel = Intel(cfg, self.store.dir)
        self.detector = Detector(cfg, self.intel)
        self.resources = resmod.Resources(cfg)
        self.wazuh = wazuhmod.Health(cfg)
        self.wazuh_alerts = wzalerts.Alerts(cfg)
        self.attack = attackmod.Attack(cfg)
        self.backups = Backups(self)
        self.clients = Clients(self, REPO)
        self._pending_say = []
        self._alert_q = collections.deque(maxlen=100)   # bounded: an alert storm during a chat outage drops the oldest
        self._alert_lock = threading.Lock()
        self._alert_ev = threading.Event()
        self._alert_thread = None
        (self.store.dir / "commands").mkdir(exist_ok=True)
        os.chmod(str(self.store.dir / "commands"), 0o700)

    # ------------------------------------------------------------ helpers
    @property
    def chat(self):
        if self._chat is None:
            try:
                self._chat = chatmod.make(self.cfg)
            except chatmod.ChatError as e:
                self._chat_err = str(e)
                sys.stderr.write(f"labxdr: chat backend unavailable ({e}); falling back to console\n")
                self._chat = chatmod.Console({})
        return self._chat

    def reload_agents(self):
        p = self.store.dir / "agents.json"
        try:
            m = p.stat().st_mtime
        except OSError:
            return
        if m != self._agents_mtime:
            with self.store.lock:
                self.store.agents = read_json(p, {})
            self._agents_mtime = m

    def bridge(self, *args, timeout=180):
        p = subprocess.run([sys.executable, "-I", self.cfg["bridge"], *map(str, args)], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           universal_newlines=True, timeout=timeout, env=dict(os.environ))
        if p.returncode != 0:
            raise RuntimeError(f"labbridge {args[0]} failed: {p.stderr.strip()[-300:]}")
        return p.stdout

    @staticmethod
    def jsonl(text):
        out = []
        for line in text.splitlines():
            line = line.strip()
            if line.startswith("{"):
                try:
                    out.append(json.loads(line))
                except ValueError:
                    pass
        return out

    def ledger(self, event, rec=None, **kw):
        if rec:
            kw.setdefault("action_id", rec["action"]["id"]); kw.setdefault("host", rec["action"]["host"]); kw.setdefault("verb", rec["action"]["verb"])
        self.store.ledger(event, **kw)

    def _set(self, rec, state, **kw):
        rec["state"] = state
        rec.setdefault("history", []).append([utc(), state] + ([kw["note"]] if kw.get("note") else []))
        rec["history"] = rec["history"][-30:]
        rec["action"]["status"] = STATUS.get(state, "proposed")

    # ------------------------------------------------------------ agent API (called from server threads; already authenticated)
    def agent_poll(self, host, p):
        now = time.time()
        with self.store.lock:
            hs = self.store.state["hosts"].setdefault(host, {})
            old = hs.get("stats") or {}
            new = self._stats(p.get("stats"))
            if not hs.get("last_seen") or hs.get("offline"):
                self.activity.add("agent", f"agent online (labagent {str(p.get('agent_version', ''))[:16]}, {str(p.get('os', ''))[:60]})", host)
                hs.pop("offline", None)
            hs.update({"last_seen": now, "agent_version": str(p.get("agent_version", ""))[:16], "os": str(p.get("os", ""))[:120],
                       "capabilities": self._caps(p.get("capabilities")), "stats": new, "has_agent": True})
            self._host_activity(host, hs, old, new)
            self._resources(host, hs, p.get("resources"), now)
            self._wazuh(host, hs, new.get("wazuh") if isinstance(p.get("stats"), dict) and "wazuh" in p["stats"] else None)
            self.backups.on_poll(host, hs, p)
            self.clients.on_poll(host, hs, p)
            backup_extra = self.backups.poll_extra(host, hs)
            jobs = []
            for rec in self.store.state["actions"].values():
                if rec["action"]["host"] != host or rec["state"] not in ("approved", "dispatched") or not rec.get("job"):
                    continue
                j = rec["job"]
                if j["expires"] < now:
                    self._set(rec, "failed", note="the agent did not pick the job up before it expired")
                    rec["result"] = {"status": "failed", "detail": "job expired before the agent ran it"}
                    self.ledger("job.expired", rec)
                    self.store.emit("action.failed", severity=rec["finding"].get("severity"), host=host, subject=rec["action"]["id"], data={"verb": rec["action"]["verb"], "reason": "expired"})
                    continue
                if rec["state"] == "approved" or now - j.get("delivered", 0) > 600:
                    j["delivered"] = now
                    if rec["state"] != "dispatched":
                        self._set(rec, "dispatched")
                    jobs.append({k: j[k] for k in ("job_id", "kind", "action", "approval", "expires")})
                if len(jobs) >= 5:
                    break
            audit_now = bool(hs.pop("audit_now", False))
            backup_run = [m for m in (hs.pop("backup_run", None) or []) if isinstance(m, str)]
            if jobs or audit_now or backup_run:
                self.store.save()          # a delivery must survive a restart
            else:
                self.store.touch()         # last_seen/stats only: flushed every few seconds
        rc = self.resources.cfg
        resp = {"jobs": jobs, "audit_minutes": int(self.cfg["audit_minutes"]), "audit_now": audit_now, "server_time": int(now),
                "resources_minutes": int(rc["scan_minutes"]) if rc["enabled"] else 0}
        if hs.pop("resources_now", False):
            resp["resources_now"] = True
        if backup_run:
            resp["backup_run"] = backup_run
        if backup_extra:
            resp["backup"] = backup_extra
        if self.clients.version:
            resp["client"] = {"version": self.clients.version}      # the agent fetches it if its own policy allows updates
        offer = client.tls_offer()
        if offer:
            resp["tls"] = offer
        return resp

    def agent_plain_poll(self, host, p):
        """A poll on the plain port while HTTPS is on: nothing it says is used but its client version, and the answer only
        helps it move. The huge interval keeps an agent from before HTTPS from sending an audit here meanwhile."""
        with self.store.lock:
            hs = self.store.state["hosts"].setdefault(host, {})
            if time.time() - hs.get("plain", 0) > 86400:
                self.activity.add("agent", "still connects without HTTPS: its reports are refused until it has moved (by itself with "
                                  "automatic updates, else with the update line on Add client)", host, "MED")
            hs["plain"] = time.time()
            self.clients.on_poll(host, hs, p)
            self.store.touch()
        resp = {"jobs": [], "audit_minutes": 10 ** 8, "audit_now": False, "server_time": int(time.time()), "resources_minutes": 10 ** 8}
        if self.clients.version:
            resp["client"] = {"version": self.clients.version}
        offer = client.tls_offer()
        if offer:
            resp["tls"] = offer
        return resp

    def agent_client(self, host, p):
        if not self.clients.bundle:
            raise ValueError("no client bundle")
        return self.clients.bundle

    def _host_activity(self, host, hs, old, new):
        """Caller holds the lock. Everything one poll tells us about the host: reboots, containers, units, detections."""
        if old.get("uptime") and new.get("uptime") is not None and new["uptime"] + 120 < old["uptime"]:
            self.activity.add("agent", f"host rebooted (up {int(new['uptime'] // 60)} min, was up {old['uptime'] / 3600:.1f} h)", host, "MED")
            self.digest.append(f"🔁 {host} rebooted")
        ort, nrt = old.get("runtime") or {}, new.get("runtime") or {}
        for field, noun in (("containers", "container"), ("failed_units", "unit")):
            a, b = ort.get(field), nrt.get(field)
            if a is None or b is None:
                continue
            for x in sorted(set(b) - set(a)):
                if field == "containers":
                    self.activity.add("container", f"container {x} started", host, "INFO", container=x)
                else:
                    self.activity.add("unit", f"systemd unit {x} failed", host, "MED", unit=x)
                    self.digest.append(f"⚠️ {host}: systemd unit {x} failed")
            for x in sorted(set(a) - set(b)):
                if field == "containers":
                    self.activity.add("container", f"container {x} stopped", host, "INFO", container=x)
                else:
                    self.activity.add("unit", f"systemd unit {x} recovered", host, "INFO", unit=x)
        if (nrt.get("oom_kills") or 0) > 0:
            hs["oom_total"] = hs.get("oom_total", 0) + int(nrt["oom_kills"])
            self.activity.add("oom", f"OOM killer fired {int(nrt['oom_kills'])} time(s); biggest services: "
                              + ", ".join(f"{s['name']} {s['mem'] / 1073741824:.1f}G" for s in sorted(nrt.get("services", []), key=lambda s: -s["mem"])[:3]), host, "MED")
        before = set((hs.get("rt") or {}).get("active", {}))
        raised, cleared, active = self.detector.update(hs, nrt if new.get("runtime") else None)
        for d in raised:
            self.store.state["counters"][f"det|{d['kind']}"] = self.store.state["counters"].get(f"det|{d['kind']}", 0) + 1
            tech = RT_TECHNIQUE.get(d["kind"])
            self.activity.add("detection", f"{RT_KINDS[d['kind']][1]}: {d['text']}", host, d["severity"], detection=d["kind"], service=d["service"],
                              technique=tech)
            if tech:
                self._techniques(host, [tech], "xdr", ref=d["kind"])
            self.store.emit("alert.raised", severity=d["severity"], host=host, subject=d["kind"], data={"kind": d["kind"], "service_kind": d["svc_kind"], "state": "raised"})
            if d["severity"] in ("HIGH", "MED"):
                self.digest.append(f"🚨 {d['severity']} {host}: {chatmod.clean(d['text'], 400)}")
        for d in cleared:
            self.activity.add("detection", f"cleared: {RT_KINDS[d['kind']][1]}: {d['service']} ({d.get('polls', 0)} polls)", host, "INFO", detection=d["kind"], service=d["service"])
            self.store.emit("alert.raised", severity="INFO", host=host, subject=d["kind"], data={"kind": d["kind"], "service_kind": d["svc_kind"], "state": "cleared"})
        if set(active) != before:
            self._write_runtime(host, hs)
            hs["runtime_at"] = time.time()
            if any(d["severity"] in ("HIGH", "MED") for d in raised + cleared):
                self.wake.set()                  # propose / withdraw now, not at the next timer cycle

    def _write_runtime(self, host, hs):
        """Caller holds the lock. The host's runtime findings; one whose technique Wazuh reported within merge_minutes
        is one finding naming both (sources xdr + wazuh, the rule ids in its text). Returns that set of techniques."""
        att = self.store.state.setdefault("attack", {})
        merged = self.attack.merged(att, host)
        wst = self.store.state.get("wazuh_alerts") or {}
        fs = []
        for f in Detector.findings(host, (hs.get("rt") or {}).get("active") or {}):
            both = [t for t in f.get("technique") or [] if t in merged]
            if both:
                ids = sorted({i for t in both for i in wzalerts.rules_for(wst, host, t)})
                f = dict(f, sources=["xdr", "wazuh"], text=f["text"] + (f" (Wazuh saw it too: rule {', '.join(ids[:4])})" if ids else " (Wazuh saw it too)"))
            fs.append(f)
        write_json(self.store.dir / "reports" / host / "_runtime.json",
                   {"schema": "lab.audit/1", "tool": "labxdr runtime", "collected_at": utc(), "host": host, "findings": fs})
        return merged

    def _resources(self, host, hs, scan, now):
        """Caller holds the lock. A new bloat scan and/or an hourly sample -> recommendations; MED/HIGH -> findings."""
        if not self.resources.cfg["enabled"]:
            return
        fresh = False
        if scan is not None:
            c = resmod.clean(scan)
            if c:
                hs["resources"], fresh = c, True
                rec = sum((i.get("reclaimable") or 0) for i in c["items"])
                self.activity.add("resources", f"disk scan: {len(c['items'])} place(s) measured, {resmod.size(rec)} reclaimable by their own measure"
                                  + (" (stopped early)" if c["truncated"] else ""), host, "INFO", scan_ms=c["scan_ms"])
        if not (self.resources.sample(hs, hs.get("stats") or {}, now) or fresh):
            return
        recs = self.resources.recommend(host, hs, now)
        fs = resmod.Resources.findings(recs)
        before = {f["id"]: f["severity"] for f in hs.get("res_findings") or []}
        after = {f["id"]: f["severity"] for f in fs}
        if after != before:
            for f in fs:
                if f["id"] not in before:
                    self.activity.add("resources", f["text"][:300], host, f["severity"])
                    self.digest.append(f"💾 {f['severity']} {host}: {chatmod.clean(f['text'], 300)}")
            write_json(self.store.dir / "reports" / host / "_resources.json",
                       {"schema": "lab.audit/1", "tool": "labxdr resources", "collected_at": utc(), "host": host, "findings": fs})
            hs["res_findings"], hs["resources_at"] = [{"id": f["id"], "severity": f["severity"]} for f in fs], now
            if set(after) - set(before):
                self.wake.set()

    def poll_wazuh_alerts(self, now=None):
        """Phase 2: read the Wazuh indexer when due (wazuh.alerts, every wazuh.poll_minutes). Never raises: Wazuh down
        is an activity line, the next poll retries. New rules wake an analysis cycle."""
        now = now or time.time()
        with self.store.lock:
            st = self.store.state.setdefault("wazuh_alerts", {})
            if not self.wazuh_alerts.due(st, now):
                return None
            known = set(self.store.state["hosts"])
            self.wazuh_alerts.learned = self.wazuh_identities()
            work = json.loads(json.dumps(st))
        try:
            res = self.wazuh_alerts.poll(work, known, now)
        except Exception as e:                             # WazuhError, or anything unexpected in a reply: never fatal
            why = f"{type(e).__name__}: {e}"[:200] if not isinstance(e, wzalerts.WazuhError) else str(e)[:200]
            with self.store.lock:
                st = self.store.state["wazuh_alerts"]
                first = st.get("error") != why
                st.update(error=why, polled_at=now)
                self.store.save()
            if first:
                self.activity.add("wazuh", f"cannot read Wazuh alerts: {why} (retrying every {self.wazuh_alerts.cfg['poll_minutes']} min)", "labxdr", "LOW")
            return "error"
        with self.store.lock:
            self.store.state["wazuh_alerts"] = work
            hosts = {r["host"] for r in work.get("rules", {}).values()}
            reports = self.store.dir / "reports"
            for d in reports.iterdir() if reports.exists() else []:
                if d.is_dir() and (d / "_wazuh_alerts.json").exists() and d.name not in hosts:
                    (d / "_wazuh_alerts.json").unlink()            # every rule of this host went quiet
            for host, techs, at in res.get("techniques", []):  # first: what the merge and the chains read
                self._techniques(host, techs, "wazuh", now=at, ref="wazuh")
            for host in sorted(hosts):
                hs = self.store.state["hosts"].get(host)
                merged = self._write_runtime(host, hs) if hs and (hs.get("rt") or {}).get("active") else set()
                own = wzalerts.techniques(read_json(reports / host / "_runtime.json", {}).get("findings"))
                write_json(reports / host / "_wazuh_alerts.json", {"schema": "lab.audit/1", "tool": "wazuh", "collected_at": utc(), "host": host,
                                                                   "findings": self.wazuh_alerts.findings(host, work, own, merged)})
            self.store.state["cycle"]["dirty"] = True
            self.store.save()
        for host, r in res["new"][:50]:
            sev = self.wazuh_alerts.severity(r["level"]) or "INFO"
            self.activity.add("wazuh", f"Wazuh rule {r['rule']} (level {r['level']}): {r['desc']}" + (f" [{', '.join(r['mitre'])}]" if r["mitre"] else ""),
                              host, sev, rule=r["rule"], level=r["level"])
        for agent in res["unknown"][:20]:
            self.activity.add("wazuh", f"Wazuh agent {agent} is not a lab host: " + ("its findings are listed under its own name"
                              if self.wazuh_alerts.cfg["devices"] else "ignored (wazuh.devices is off)") + "; map it with wazuh.aliases if it is one", "labxdr", "INFO")
        if res["new"]:
            self.wake.set()                                 # the findings go through the next cycle (proposals, chat)
        return res["hits"]

    def compare_vulns(self, now=None):
        """Phase 4, every wazuh.vuln_compare_hours: per lab host with both a Wazuh agent and the XDR's CVE matches, the
        two CVE lists side by side. Never raises; read-only on both sides."""
        now = now or time.time()
        wa_ = self.wazuh_alerts
        with self.store.lock:
            st = self.store.state.setdefault("wazuh_vulns", {})
            if not wa_.ready() or now - (st.get("at") or 0) < wa_.cfg["vuln_compare_hours"] * 3600:
                return None
            st["at"] = now                                  # one try per period, even when it fails
            reports = self.store.dir / "reports"
            xdr = {}
            for p in sorted(reports.glob("*/_cve.json")) if reports.exists() else []:
                ids = set()
                for f in read_json(p, {}).get("findings") or []:
                    ids.update(x.upper() for x in re.findall(r"\b(CVE-\d{4}-\d{4,}|GHSA-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4})\b", f.get("text") or "", re.I))
                xdr[p.parent.name] = ids
            agents = [a for a in (self.store.state.get("wazuh_alerts") or {}).get("agents") or [] if a.get("host")]
        hosts = {}
        try:
            client = wa_.client or wzalerts.Client(wa_.cfg)
            for a in agents[:30]:
                if a["host"] in xdr:
                    hosts[a["host"]] = dict(wzalerts.compare_vulns(client.vuln_ids(a["name"]), xdr[a["host"]]), agent=a["name"])
        except Exception as e:
            with self.store.lock:
                self.store.state["wazuh_vulns"]["error"] = f"{type(e).__name__}: {e}"[:200]
            return "error"
        with self.store.lock:
            self.store.state["wazuh_vulns"] = {"at": now, "hosts": hosts, "error": None}
            self.store.save()
        for h, c in sorted(hosts.items()):
            self.activity.add("wazuh", f"vulnerabilities, Wazuh vs XDR: {c['both']} in both, {c['wazuh_only']} only Wazuh, {c['xdr_only']} only the XDR "
                              f"(agreement {c['agreement'] if c['agreement'] is not None else '-'})", h, "INFO")
        return len(hosts)

    def _techniques(self, host, techs, source, ref=None, now=None):
        """Caller holds the lock. Record ATT&CK techniques seen on a host (labxdr/attack.py) and re-check it for a chain."""
        if self.attack.record(self.store.state.setdefault("attack", {}), host, techs, source, now, ref):
            self._chain(host, now)

    def _chain(self, host, now=None):
        """Caller holds the lock. Write the host's chain finding (or clear it) when it changed."""
        fs = self.attack.findings(host, self.store.state.setdefault("attack", {}), now)
        p = self.store.dir / "reports" / host / "_attack.json"
        old = read_json(p, {}).get("findings") or []
        if [f["id"] for f in fs] == [f["id"] for f in old]:
            return
        write_json(p, {"schema": "lab.audit/1", "tool": "labxdr attack", "collected_at": utc(), "host": host, "findings": fs})
        if fs:
            self.activity.add("attack", fs[0]["text"], host, "HIGH", technique=",".join(fs[0]["technique"]))
            self.digest.append(f"⛓️ HIGH {host}: {chatmod.clean(fs[0]['text'], 400)}")
            self.store.emit("alert.raised", severity="HIGH", host=host, subject="attack.chain", data={"kind": "attack.chain", "state": "raised"})
        else:
            self.activity.add("attack", "attack chain cleared: no full sequence inside the window any more", host, "INFO")
        self.wake.set()

    def attack_tick(self, now=None):
        """Each cycle: forget techniques older than attack.days, let chains whose window passed clear."""
        with self.store.lock:
            st = self.store.state.setdefault("attack", {})
            self.attack.prune(st, now)
            reports = self.store.dir / "reports"
            for p in sorted(reports.glob("*/_attack.json")) if reports.exists() else []:
                if read_json(p, {}).get("findings"):
                    self._chain(p.parent.name, now)

    def attack_view(self):
        with self.store.lock:
            return {"days": self.attack.cfg["days"], "window_minutes": self.attack.cfg["window_minutes"],
                    "techniques": self.attack.view(self.store.state.get("attack") or {}),
                    "vulns": self.store.state.get("wazuh_vulns") or {}}

    def wazuh_identities(self):
        """Caller holds the lock. {Wazuh agent name: lab host} from what each host's labagent reports (a name two
        hosts claim maps to neither: wazuh.aliases decides it)."""
        seen = {}
        for host, hs in self.store.state["hosts"].items():
            n = (hs.get("wazuh_agent") or {}).get("name")
            if n:
                seen.setdefault(n, []).append(host)
        return {n: hs_[0] for n, hs_ in seen.items() if len(hs_) == 1}

    def _wazuh_identity(self, host, hs, w):
        """Caller holds the lock. Ties the host's Wazuh agent (id, name, manager) to the lab host: Wazuh's alerts for that
        name are this host's from now on, whatever name it was enrolled under."""
        if w is None:                        # this poll said nothing about Wazuh
            return
        ident = {k: w.get(k) for k in ("id", "name", "manager")} if w.get("installed") and w.get("name") else None
        old = hs.get("wazuh_agent")
        if ident == old:
            return
        if ident is None:
            hs.pop("wazuh_agent", None)
            return
        hs["wazuh_agent"] = ident
        others = [h for h, s in self.store.state["hosts"].items() if h != host and (s.get("wazuh_agent") or {}).get("name") == ident["name"]]
        if others:
            self.activity.add("wazuh", f"Wazuh agent name '{ident['name']}' is reported by {host} and {', '.join(others)}: "
                              "not correlated until wazuh.aliases names the right host (or one agent is renamed)", host, "LOW")
            return
        want = wzalerts.agent_manager(self.wazuh_alerts.cfg)
        far = f"; it reports to {ident['manager']}, not the lab's manager {want}" if want and ident.get("manager") and ident["manager"] != want else ""
        self.activity.add("wazuh", f"Wazuh agent {ident['id'] or '?'} '{ident['name']}' is this host's: its Wazuh alerts are "
                          f"correlated with {host}{far}", host, "LOW" if far else "INFO")

    @staticmethod
    def _wazuh_summary(hs):
        """The host's Wazuh agent for the summary: its identity (id, name, manager; never its key) and what the last poll
        saw (installed, running, connected, version). None when the agent reported no Wazuh agent at all."""
        w = (hs.get("stats") or {}).get("wazuh") or {}
        ident = hs.get("wazuh_agent") or {}
        if not ident and not w.get("installed"):
            return None
        out = {k: ident.get(k, w.get(k)) for k in ("id", "name", "manager")}
        out.update({"installed": bool(w.get("installed")) or bool(ident), "running": w.get("running"),
                    "connected": (w.get("status") == "connected") if w.get("status") else None, "version": w.get("version")})
        return out

    def _wazuh(self, host, hs, w):
        """Caller holds the lock. The host's Wazuh agent: stopped / cut off / missing where expected -> a finding."""
        self._wazuh_identity(host, hs, w)
        raised, cleared, active = self.wazuh.update(host, hs, w)
        if raised:
            self.activity.add("wazuh", raised["text"], host, raised["severity"])
            if raised.get("key") == "stopped":
                self._techniques(host, ["T1562.001"], "xdr", ref="wazuh agent stopped")
            if raised["severity"] in ("HIGH", "MED"):
                self.digest.append(f"🛡️ {raised['severity']} {host}: {chatmod.clean(raised['text'], 300)}")
        if cleared:
            self.activity.add("wazuh", "Wazuh agent healthy again (was: " + cleared["text"][:120] + ")", host, "INFO")
        if raised or cleared:
            write_json(self.store.dir / "reports" / host / "_wazuh.json", {"schema": "lab.audit/1", "tool": "labxdr wazuh", "collected_at": utc(),
                                                                           "host": host, "findings": wazuhmod.Health.findings(host, active)})
            hs["wazuh_at"] = time.time()
            self.wake.set()

    def resources_view(self):
        with self.store.lock:
            hosts = [self.resources.view(h, hs) for h, hs in sorted(self.store.state["hosts"].items()) if hs.get("stats")]
        full = [(d["days_to_full"], h["host"], d["mount"]) for h in hosts for d in h["disks"] if d.get("days_to_full") is not None]
        tight = [((h["mem_avail"] or 0) / h["mem_total"], h["host"]) for h in hosts if h.get("mem_total")]
        return {"enabled": bool(self.resources.cfg["enabled"]), "scan_minutes": self.resources.cfg["scan_minutes"], "hosts": hosts,
                "totals": {"reclaimable": sum(h["reclaimable"] for h in hosts),
                           "recommendations": sum(len(h["recommendations"]) for h in hosts),
                           "soonest_full": min(full) if full else None, "least_ram": min(tight) if tight else None}}

    @staticmethod
    def _caps(c):
        c = c if isinstance(c, dict) else {}
        ok = lambda xs: sorted({str(x) for x in (xs or []) if re.fullmatch(r"[a-z][a-z0-9_.-]{1,40}", str(x))})[:40]
        try:
            mt = max(0, min(2, int(c.get("max_tier", 2))))
        except (TypeError, ValueError):
            mt = 0
        return {"verbs": ok(c.get("verbs")), "playbooks": ok(c.get("playbooks")), "max_tier": mt}

    @staticmethod
    def _stats(s):
        """Agent stats are untrusted input: keep only bounded numbers and short labels."""
        s = s if isinstance(s, dict) else {}

        def num(x, lo=-1e18, hi=1e18):
            return float(x) if isinstance(x, (int, float)) and not isinstance(x, bool) and lo <= x <= hi else None
        lab = lambda x: re.sub(r"[^A-Za-z0-9 _./:\\-]", "", str(x))[:60]
        out = {k: num(s.get(k)) for k in ("uptime", "load1", "mem_total", "mem_avail")}
        out.update({k: num(s.get(k), 0) for k in ("swap_total", "swap_free")})
        out["cpu"] = num(s.get("cpu"), 0, 1)
        out["disks"] = [{"mount": lab(d.get("mount")), "size": num(d.get("size"), 0), "free": num(d.get("free"), 0)} for d in (s.get("disks") or [])[:12] if isinstance(d, dict)]
        out["temps"] = [{"sensor": lab(t.get("sensor")), "celsius": num(t.get("celsius"), -50, 200)} for t in (s.get("temps") or [])[:16] if isinstance(t, dict)]
        seen = set()
        for t in out["temps"]:                          # several zones of one name (laptops): acpitz, acpitz-2, acpitz-3
            base, n = t["sensor"], 1
            while t["sensor"] in seen:
                n += 1
                t["sensor"] = f"{base}-{n}"
            seen.add(t["sensor"])
        out["gpus"] = [{"index": lab(g.get("index")), "name": lab(g.get("name")), **{k: num(g.get(k), 0, 1e7) for k in ("temp", "util", "mem_used", "mem_total", "power", "fan")}}
                       for g in (s.get("gpus") or [])[:8] if isinstance(g, dict)]
        out["runtime"] = Controller._runtime_stats(s.get("runtime"), lab, num)
        out["wazuh"] = wazuhmod.clean(s.get("wazuh"))
        return out

    @staticmethod
    def _runtime_stats(r, lab, num):
        """The agent's process view, bounded: <= 80 services, 40 suspects, 8 interfaces/disks, 200 container/unit names."""
        if not isinstance(r, dict):
            return None
        name = lambda x: re.sub(r"[^A-Za-z0-9 _.:@+()/-]", "", str(x))[:80]
        out = {k: num(r.get(k), 0, 1e12) for k in ("procs", "threads", "ncpu", "pid_max", "threads_max", "procs_running", "procs_blocked", "forks_ps", "ctxt_ps", "oom_kills", "scan_ms")}
        out["truncated"] = bool(r.get("truncated"))
        tc = r.get("top_comm")
        out["top_comm"] = [name(tc[0]), num(tc[1], 0, 1e9) or 0] if isinstance(tc, (list, tuple)) and len(tc) == 2 else None
        kinds = {"systemd", "docker", "lxc", "vm", "user", "kernel", "other", "process", "rest", "host"}
        out["services"] = [{"name": name(x.get("name")), "kind": x.get("kind") if x.get("kind") in kinds else "other", "cpu": num(x.get("cpu"), 0, 4096),
                            "mem": num(x.get("mem"), 0, 1e15) or 0, "procs": num(x.get("procs"), 0, 1e9) or 0, "threads": num(x.get("threads"), 0, 1e9) or 0,
                            "gpu_mem": num(x.get("gpu_mem"), 0, 1e15) or 0} for x in (r.get("services") or [])[:80] if isinstance(x, dict)]
        sk = {"miner.name", "miner.args", "miner.pool", "exec.tmp", "exec.memfd", "exe.deleted"}
        out["suspects"] = [{"kind": x["kind"], "service": name(x.get("service")), "svc_kind": x.get("svc_kind") if x.get("svc_kind") in kinds else "other",
                            "comm": name(x.get("comm")), "pid": int(num(x.get("pid"), 0, 1e9) or 0), "evidence": chatmod.clean(str(x.get("evidence", ""))[:200], 200),
                            "cpu": num(x.get("cpu"), 0, 4096)} for x in (r.get("suspects") or [])[:40] if isinstance(x, dict) and x.get("kind") in sk]
        out["net"] = [{"iface": lab(x.get("iface")), "rx_bps": num(x.get("rx_bps"), 0, 1e12), "tx_bps": num(x.get("tx_bps"), 0, 1e12)} for x in (r.get("net") or [])[:8] if isinstance(x, dict)]
        out["disk"] = [{"dev": lab(x.get("dev")), "read_bps": num(x.get("read_bps"), 0, 1e12), "write_bps": num(x.get("write_bps"), 0, 1e12)} for x in (r.get("disk") or [])[:8] if isinstance(x, dict)]
        for k in ("containers", "failed_units"):
            v = r.get(k)
            out[k] = sorted({name(x) for x in v[:200]}) if isinstance(v, list) else None
        return out

    def agent_report(self, host, p):
        key = str(p.get("key", "")).lower()
        doc = p.get("doc")
        if not KEY_RE.match(key) or not isinstance(doc, dict):
            return {"ok": False, "error": "bad report key or document"}
        errs = self.validate(doc, "audit")
        if errs:
            return {"ok": False, "error": "not a valid lab.audit/1 document: " + errs[0]}
        doc["host"] = host                      # identity is the enrolled name, not what the document claims
        changed = self.store.put_report(host, key, doc)
        # the homes this agent audits now: a report of any other (the config was used on another machine, a home was
        # dropped) would otherwise keep its findings open for ever
        homes = {h.get("home_key") for h in ((self.store.state["hosts"][host].get("backup") or {}).get("homes") or [])}
        if key in homes:
            self.store.drop_reports_except(host, homes)
        self.store.bump("reports")
        self.ledger("report.received", host=host, key=key, findings=len(doc.get("findings", [])))
        c = {s: sum(1 for f in doc.get("findings", []) if f.get("severity") == s) for s in ("HIGH", "MED", "LOW")}
        self.activity.add("audit", f"audit received ({key}): HIGH {c['HIGH']} MED {c['MED']} LOW {c['LOW']}" + ("" if changed else ", unchanged"), host)
        if changed:
            self.wake.set()
        return {"ok": True, "changed": changed}

    def agent_result(self, host, p):
        jid = str(p.get("job_id", ""))
        status = p.get("status")
        if status not in ("executed", "failed", "refused", "rolled_back"):
            return {"ok": False, "error": "bad status"}
        detail = chatmod.clean(str(p.get("detail", ""))[:2000], 2000)
        with self.store.lock:
            rec = next((r for r in self.store.state["actions"].values() if (r.get("job") or {}).get("job_id") == jid and r["action"]["host"] == host), None)
            if not rec:
                return {"ok": False, "error": "unknown job"}
            if rec["state"] not in ("dispatched", "approved"):
                return {"ok": True, "duplicate": True}
            rec["result"] = {"status": status, "detail": detail, "at": utc()}
            kind = rec.get("kind", "action")
            if kind == "rollback":
                orig = self.store.state["actions"].get(rec["action"]["args"].get("rollback_of", ""))
                final = "executed" if status == "rolled_back" else ("refused" if status == "refused" else "failed")
                self._set(rec, final, note=detail[:120])
                if orig and status == "rolled_back":
                    self._set(orig, "rolled_back", note=f"rolled back by {rec['action']['id']}")
                    self.store.emit("action.executed", host=host, subject=orig["action"]["id"], data={"verb": orig["action"]["verb"], "rollback": True})
            else:
                self._set(rec, status if status != "rolled_back" else "failed", note=detail[:120])
                if status == "executed":
                    rec["executed_at"] = time.time()
                    if not (rec.get("finding") or {}).get("requested"):     # asked for by a person: no finding to look for again
                        rec["verify"] = "pending"
                    self.store.state["hosts"].setdefault(host, {})["audit_now"] = True
            self.store.bump(f"exec_{status}")
            self.store.state.setdefault("exec", {}).setdefault(f"{rec['action']['verb']}|{status}", 0)
            self.store.state["exec"][f"{rec['action']['verb']}|{status}"] += 1
            self.ledger("job.result", rec, status=status, detail=detail[:300])
            evt = {"executed": "action.executed", "rolled_back": "action.executed"}.get(status, "action.failed")
            self.store.emit(evt, severity=rec["finding"].get("severity"), host=host, subject=rec["action"]["id"], data={"verb": rec["action"]["verb"], "result": status})
            self.store.save()
            ref = rec.get("ref")
        msg = f"{'✅' if status in ('executed', 'rolled_back') else '⚠️'} {host} {rec['action']['verb']} ({rec['action']['id']}): {status}. {chatmod.clean(detail, 1500)}"
        self.activity.add("action", f"{rec['action']['verb']} {status}: {detail[:300]}", host, "INFO" if status in ("executed", "rolled_back") else "MED", action=rec["action"]["id"])
        self._say(ref, msg)
        return {"ok": True}

    # ------------------------------------------------------------ Alertmanager relay (POST /api/v1/alerts)
    ALERT_SEV = {"critical": "HIGH", "page": "HIGH", "high": "HIGH", "warning": "MED", "warn": "MED", "medium": "MED",
                 "low": "LOW", "info": "INFO", "none": "INFO"}
    ALERTS_PER_MESSAGE = 25

    def relay_alerts(self, payload):
        """An Alertmanager webhook payload (version 4) -> one activity entry per alert and one chat message, sent by the
        backend the approvals use (so Alertmanager needs no Discord webhook of its own). Notify-only: nothing here can
        propose, approve or execute. Returns the number of alerts accepted; the chat delivery happens in the background
        so a slow chat API never makes Alertmanager time out and resend."""
        alerts = payload.get("alerts")
        if not isinstance(alerts, list):
            raise ValueError("alerts must be a list")
        lines = []
        for a in alerts[: self.ALERTS_PER_MESSAGE]:
            if not isinstance(a, dict):
                continue
            lab = a.get("labels") if isinstance(a.get("labels"), dict) else {}
            ann = a.get("annotations") if isinstance(a.get("annotations"), dict) else {}
            resolved = a.get("status") == "resolved"
            name = chatmod.clean(" ".join(str(lab.get("alertname") or "alert").split())[:80], 80)
            host = str(lab.get("host") or "").lower()[:63]
            host = host if HOST_RE.match(host) else "lab"
            sev = self.ALERT_SEV.get(str(lab.get("severity", "")).lower(), "MED")
            text = chatmod.clean(" ".join(str(ann.get("summary") or ann.get("description") or "").split())[:300], 300)
            self.activity.add("alert", f"{'resolved' if resolved else 'firing'}: {name}" + (f": {text}" if text else ""), host,
                              "INFO" if resolved else sev, alert=name)
            mark = "✅ resolved" if resolved else {"HIGH": "🔥", "MED": "⚠️", "LOW": "ℹ️"}.get(sev, "ℹ️")
            lines.append(f"{mark} **{name}** · {host}" + (f" · {text}" if text else ""))
        if not lines:
            return 0
        extra = len(alerts) - len(lines)
        head = "AI fixer (cardinal):" if payload.get("receiver") == "cardinal" else "Prometheus alerts:"
        msg = head + "\n" + "\n".join(lines) + (f"\n… and {extra} more (see Alertmanager)" if extra > 0 else "")
        self.store.bump("alerts_relayed", len(lines))
        with self._alert_lock:
            self._alert_q.append(msg)
            if self._alert_thread is None:
                self._alert_thread = threading.Thread(target=self._alert_worker, name="alerts", daemon=True)
                self._alert_thread.start()
        self._alert_ev.set()
        return len(lines)

    def _alert_worker(self):
        while True:
            self._alert_ev.wait()
            self._alert_ev.clear()
            while True:
                with self._alert_lock:
                    if not self._alert_q:
                        break
                    msg = self._alert_q.popleft()
                try:
                    self.chat.notify(msg)
                except Exception as e:              # a chat outage must not kill the relay; Alertmanager re-sends on repeat
                    self.store.bump("chat_errors")
                    sys.stderr.write(f"labxdr: alert relay: chat delivery failed: {type(e).__name__}: {str(e)[:200]}\n")

    def _say(self, ref, text):
        try:
            if ref and ref.get("backend") not in (None, "console"):
                self.chat.reply(ref, text)
            else:
                self.chat.notify(text)
        except chatmod.ChatError as e:
            self.store.bump("chat_errors")
            self.digest.append(f"(chat error: {e}) {text[:200]}")

    # ------------------------------------------------------------ validation (contracts, through the bridge's own validator)
    _schemas = {}

    def validate(self, doc, name):
        if name not in self._schemas:
            contracts = Path(self.cfg["bridge"]).resolve().parent.parent / "contracts"
            self._schemas[name] = json.loads((contracts / {"audit": "audit-report.schema.json"}.get(name, f"{name}.schema.json")).read_text())
            sys.path.insert(0, str(Path(self.cfg["bridge"]).resolve().parent))
        import labbridge  # noqa: E402  (stdlib-only glue; its validator is the contract's reference implementation)
        return labbridge.validate(doc, self._schemas[name])

    # ------------------------------------------------------------ inbox (hosts without an agent: lab-audit-run.sh output)
    def ingest(self, paths=None):
        n = 0
        dirs = [Path(p) for p in (paths or ([self.cfg["inbox"]] if self.cfg.get("inbox") else []))]
        for d in dirs:
            files = sorted(d.glob("*.json")) if d.is_dir() else [d]
            is_inbox = d.is_dir() and bool(self.cfg.get("inbox")) and Path(self.cfg["inbox"]) == d
            for f in files:
                if not f.is_file():
                    continue
                doc, why = None, None
                try:
                    doc = read_json(f) if f.stat().st_size <= MAX_REPORT and not f.name.endswith(".tldr.json") else None
                    if isinstance(doc, dict) and doc.get("schema") == "lab.audit/1" and not self.validate(doc, "audit"):
                        host = re.sub(r"[^a-z0-9_.-]", "-", str(doc["host"]).lower())[:62]
                        m = re.match(r"^([a-z0-9_.-]+?)-lab-audit-", f.name.lower())
                        key = (m.group(1) if m else "inbox")[:40]
                        if not (HOST_RE.match(host) and KEY_RE.match(key)):
                            why = f"host {host!r} or report key {key!r} (from the file name) is not a valid name"
                        else:
                            if self.store.put_report(host, key, doc):
                                n += 1
                            self.store.state["hosts"].setdefault(host, {}).setdefault("has_agent", False)
                            if is_inbox:
                                (d / "done").mkdir(exist_ok=True)
                                os.replace(str(f), str(d / "done" / f.name))
                            continue
                except (ValueError, OSError) as e:        # UnicodeDecodeError is a ValueError: a UTF-16 file, a binary
                    why = f"cannot be read as a report ({type(e).__name__})"
                    doc = None
                if is_inbox:                  # never retried forever: set aside for a human to look at, and say why
                    try:
                        (d / "rejected").mkdir(exist_ok=True)
                        os.replace(str(f), str(d / "rejected" / f.name))
                    except OSError as e:
                        why = (why or "rejected") + f"; could not move it to rejected/ ({type(e).__name__})"
                    self.activity.add("audit", f"inbox report {f.name[:80]} set aside in rejected/: {why or self._why_rejected(f, doc)}", "labxdr", "MED")
        return n

    def _why_rejected(self, f, doc):
        """One phrase a person can act on. The file has already moved to rejected/ (same name)."""
        moved = f.parent / "rejected" / f.name
        if not os.access(str(moved), os.R_OK):
            return "the controller cannot read it (copied in as another user? hand reports over with the ingest helper)"
        if moved.stat().st_size > MAX_REPORT:
            return f"larger than {MAX_REPORT // 1048576} MB"
        if f.name.endswith(".tldr.json"):
            return "a tl;dr digest, not an audit report"
        if not isinstance(doc, dict):
            return "not a JSON object"
        if doc.get("schema") != "lab.audit/1":
            return f"schema is {str(doc.get('schema'))[:40]!r}, not lab.audit/1"
        return "invalid lab.audit/1: " + "; ".join(self.validate(doc, "audit"))[:200]

    # ------------------------------------------------------------ cycle
    def run_cycle(self, reason="timer"):
        if not self._cycle_lock.acquire(blocking=False):
            return {"skipped": "a cycle is already running"}
        t0 = time.time()
        try:
            self.reload_agents()
            self.process_commands()
            self.ingest()
            stats = {"reason": reason}
            self.attack_tick()
            stats["events"] = self._diff_events()
            stats["cve"] = self._cve()
            import tempfile
            with tempfile.TemporaryDirectory(dir=str(self.store.dir)) as tmp:
                proposals, findex, seen = self._proposals(tmp)
            with self.store.lock:
                proposals += self.backups.proposals()        # per-host backups switched on/off vs what the agents run
                self.backups.seen(seen)
            proposals += self._cardinal_proposals(proposals)  # the AI fixer's proposals: validated, always asked
            self.backups.write_htpasswd()
            stats["proposals"] = len(proposals)
            stats["new"] = self._reconcile(proposals, findex, seen)
            with self.store.lock:
                stats["new"] += self.backups.revive()
            try:                                             # which AI providers answer now (a 5 s look each, nothing billed)
                self.ai_probe = triage.probe(self.cfg)
            except Exception as e:                           # never fails the cycle
                self.ai_probe = {"_": {"state": "error", "detail": f"{type(e).__name__}: {e}"[:200]}}
            stats["asked"] = self._ask()
            self._telemetry_alerts()
            self._flush_digest()
            with self.store.lock:
                c = self.store.state["cycle"]
                c.update({"last_ok": time.time(), "last_duration": round(time.time() - t0, 3), "last_reason": reason, "dirty": False})
                self.store.bump("cycles")
                self.store.save()
            return stats
        except Exception as e:
            self.store.bump("cycle_errors")
            with self.store.lock:
                self.store.state["cycle"]["last_error"] = f"{type(e).__name__}: {e}"[:300]
                self.store.save()
            self.activity.add("system", f"analysis cycle failed: {type(e).__name__}: {str(e)[:200]}", "labxdr", "MED")
            raise
        finally:
            self._cycle_lock.release()

    def _diff_events(self):
        """One `labbridge events PREVDIR NEWDIR` per cycle over every report that changed since the last diff."""
        import tempfile
        with self.store.lock:
            done = self.store.state["cycle"].setdefault("diffed", {})
        todo = []
        for latest in self.store.latest_reports():
            prev = latest.with_name(latest.name[:-5] + ".prev.json")
            k = f"{latest.parent.name}/{latest.name}"
            sig = str(latest.stat().st_mtime_ns)
            if prev.exists() and done.get(k) != sig:
                todo.append((k, sig, prev, latest))
            elif not prev.exists():
                done[k] = sig
        if not todo:
            return 0
        n = 0
        with tempfile.TemporaryDirectory(dir=str(self.store.dir)) as tmp:
            for d in ("prev", "new"):
                os.mkdir(os.path.join(tmp, d))
            for k, sig, prev, latest in todo:
                name = k.replace("/", "__")
                shutil.copyfile(str(prev), os.path.join(tmp, "prev", name))
                shutil.copyfile(str(latest), os.path.join(tmp, "new", name))
            for ev in self.jsonl(self.bridge("events", os.path.join(tmp, "prev"), os.path.join(tmp, "new"))):
                self.store.emit_raw(ev)
                n += 1
                if ev["type"] in ("finding.opened", "finding.resolved", "finding.changed") and ev.get("severity") != "INFO":
                    self.activity.add("finding", f"{ev['type'].split('.')[1]}: {ev.get('data', {}).get('area', '')}: {ev.get('data', {}).get('text', '')}",
                                      ev.get("host", "lab"), ev.get("severity", "INFO"), finding=ev.get("subject"))
                if ev.get("severity") in ("HIGH", "MED") and ev["type"] in ("finding.opened", "finding.resolved"):
                    word = "NEW" if ev["type"] == "finding.opened" else "resolved"
                    self.digest.append(f"{word} {ev['severity']} {ev.get('host')}: {chatmod.clean(ev.get('data', {}).get('text', ''), 300)}")
        for k, sig, _, _ in todo:
            done[k] = sig
        return n

    def _cve(self):
        c = self.cfg.get("cve") or {}
        if not c.get("enabled"):
            return "off"
        with self.store.lock:
            last = self.store.state["cycle"].get("cve_at", 0)
        if time.time() - last < float(c.get("every_minutes", 60)) * 60:
            return "not due"
        reports = [str(p) for p in self.store.latest_reports()]
        if not reports:
            return "no reports"
        if c.get("watchlist_out"):
            wl = self.bridge("watchlist", *reports)
            p = Path(c["watchlist_out"])
            if not p.exists() or p.read_text() != wl:
                write_json_text(p, wl)
                self.digest.append(f"cve-intel watchlist updated ({wl.count('- name:')} products): restart cve-intel to load it")
        env_tok = c.get("token_env", "CVE_INTEL_TOKEN")
        try:
            out = self.bridge("cve", "--base", c["base"], "--token-env", env_tok, "--min-priority", c.get("min_priority", 40), "--audit", *reports, timeout=300)
        except RuntimeError as e:
            self.digest.append(f"cve-intel unreachable: {str(e)[-160:]}")
            return "error"
        docs = self.jsonl(out)
        with self.store.lock:
            for host_dir in (self.store.dir / "reports").iterdir():
                p = host_dir / "_cve.json"
                if p.exists():
                    p.unlink()
            for d in docs:
                if HOST_RE.match(d["host"]):
                    write_json(self.store.dir / "reports" / d["host"] / "_cve.json", d)
            self.store.state["cycle"]["cve_at"] = time.time()
            self.store.state["cycle"]["cve_matches"] = {d["host"]: len(d["findings"]) for d in docs}
        return len(docs)

    def _snapshot(self, tmp):
        """Copy every latest report (+ cve docs) into tmp under the lock: one consistent view per cycle.
        Returns (paths, {host: newest report time in this view}). A report that lands mid-cycle waits for the next one,
        so 'audited after the fix' is judged against the reports the proposals were actually computed from."""
        paths, seen = [], {}
        with self.store.lock:
            for p in self.store.latest_reports() + sorted((self.store.dir / "reports").glob("*/_cve.json")) + sorted((self.store.dir / "reports").glob("*/_runtime.json")) \
                    + sorted((self.store.dir / "reports").glob("*/_resources.json")) + sorted((self.store.dir / "reports").glob("*/_wazuh.json")) \
                    + sorted((self.store.dir / "reports").glob("*/_wazuh_alerts.json")) + sorted((self.store.dir / "reports").glob("*/_attack.json")):
                q = Path(tmp) / f"{p.parent.name}__{p.name}"
                try:
                    shutil.copyfile(str(p), str(q))
                except OSError:
                    continue
                paths.append(q)
            wst = self.store.state.get("wazuh_alerts") or {}
            wz_hosts = {r.get("host") for r in (wst.get("rules") or {}).values()}
            wz_rule = {}                                   # finding id -> that rule's last hit: "still there after the fix?"
            for r in (wst.get("rules") or {}).values():
                wz_rule.setdefault(r["host"], {})[hashlib.sha256(f"{r['host']}|wazuh-alert|{r['rule']}".encode()).hexdigest()[:12]] = r.get("last") or 0
            reports_dir = self.store.dir / "reports"
            wz_hosts |= {p.parent.name for p in reports_dir.glob("*/_wazuh_alerts.json")} if reports_dir.exists() else set()
            for host in sorted(set(self.store.state["hosts"]) | wz_hosts):    # devices have no lab agent but have findings
                hs = self.store.state["hosts"].get(host) or {}
                seen[host] = {"audit": hs.get("last_audit", 0), "runtime": hs.get("runtime_at", 0), "resources": hs.get("resources_at", 0), "wazuh": hs.get("wazuh_at", 0),
                              # polled_at is the whole poll's time: a host with no (more) rules was still observed then, so a
                              # proposal for a now-cleared rule can go obsolete (per-rule "still there?" uses wazuh_rule below).
                              "wazuh_alerts": wst.get("polled_at", 0), "wazuh_rule": wz_rule.get(host, {}),
                              "attack": max([r["last"] for r in ((self.store.state.get("attack") or {}).get(host) or {}).values()] or [0])}
        return paths, seen

    def _proposals(self, tmp):
        """bridge actions over the snapshot -> lab.action/1 proposals, plus an index of the findings and report times."""
        paths, seen = self._snapshot(tmp)
        findex = {}
        for p in paths:
            doc = read_json(p, {})
            name = p.name.split("__", 1)[1]
            key = name[:-5] if not name.startswith("_") else name[1:-5]          # "_cve.json" -> cve, "_runtime.json" -> runtime
            for f in doc.get("findings", []):
                findex.setdefault((doc.get("host"), f["id"]), {"finding": f, "keys": []})["keys"].append(key)
        if not paths:
            return [], findex, seen
        props = [a for a in self.jsonl(self.bridge("actions", *map(str, paths))) if a.get("schema") == "lab.action/1"]
        out, done = [], set()
        for a in props:
            hit = findex.get((a["host"], a.get("finding_id")), {"finding": {}, "keys": ["?"]})
            path = str((a.get("args") or {}).get("path", ""))
            if path.startswith("~"):              # "~" belongs to the audited home: one action per home, resolved by the agent
                for key in sorted(set(hit["keys"])):
                    b = copy.deepcopy(a)
                    b["id"] = h12(a["id"], key)
                    b["args"]["home_key"] = key
                    if b["id"] not in done:
                        done.add(b["id"]); out.append((b, hit["finding"], key))
            elif a["id"] not in done:
                done.add(a["id"]); out.append((a, hit["finding"], hit["keys"][0]))
        return out, findex, seen

    def _cardinal_proposals(self, others):
        """svc/cardinal's outbox -> [(lab.action/1, finding, "cardinal")]. Read-only, re-read every cycle: an action it
        no longer lists is withdrawn. Every action is checked here again whatever the cardinal checked: a known host, a
        verb from CARDINAL_VERBS at no less than its tier, a known playbook, the hard guardrails (guard.py), the
        contract, an id bound to the content, and not a duplicate of a proposal the bridge already makes. One with a
        `request` nonce was asked for by a person in the console: it answers no finding, so none is re-checked after it."""
        c = self.cfg.get("cardinal") or {}
        if not c.get("enabled") or not c.get("inbox"):
            return []
        p = Path(c["inbox"])
        try:
            if p.stat().st_size > 2 * 1024 * 1024:
                raise ValueError("larger than 2 MB")
            doc = json.loads(p.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return []
        except (OSError, ValueError) as e:
            self._cardinal_note(f"cardinal outbox unreadable: {type(e).__name__}: {str(e)[:120]}")
            return []
        if not isinstance(doc, dict) or doc.get("schema") != "cardinal.outbox/1" or not isinstance(doc.get("actions"), list):
            self._cardinal_note("cardinal outbox ignored: not a cardinal.outbox/1 document")
            return []
        taken = {(a["host"], a["verb"], json.dumps({k: v for k, v in (a.get("args") or {}).items() if k != "home_key"}, sort_keys=True))
                 for a, _, _ in others}
        out, bad = [], []
        with self.store.lock:
            hosts = {h: str(v.get("os") or "") for h, v in self.store.state["hosts"].items()}
            done = {(a["host"], a["verb"], json.dumps({k: v for k, v in (a.get("args") or {}).items() if k != "home_key"}, sort_keys=True))
                    for a, _, _ in others if self.store.state["actions"].get(a["id"], {}).get("state", "new") not in OPEN_STATES}
        for a in doc["actions"][: int(c.get("max_actions", 50))]:
            why = self._cardinal_bad(a, hosts)
            if why:
                bad.append(why)
                continue
            args = a["args"]
            key = (a["host"], a["verb"], json.dumps(args, sort_keys=True))
            if key in taken and not (a.get("request") and key in done):
                continue                                  # the bridge already proposes exactly this: one request, not two
            f = a.get("finding") if isinstance(a.get("finding"), dict) else {}
            sev = f.get("severity") if f.get("severity") in SEV_RANK else "MED"
            act = {"schema": "lab.action/1", "id": a["id"], "created": str(a.get("created") or utc())[:30], "host": a["host"], "verb": a["verb"],
                   "tier": max(int(a["tier"]), CARDINAL_VERBS[a["verb"]]), "requires_approval": True, "status": "proposed", "args": args,
                   "rationale": ("Console assistant: " if a.get("request") else "AI fixer (cardinal): ") + chatmod.shorten(" ".join(str(a.get("rationale", "")).split()), 400),
                   "rollback": " ".join(str(a.get("rollback", "")).split())[:300], "finding_id": str(f.get("id", ""))[:40]}
            if self.validate(act, "action"):
                bad.append(f"{a['id']}: not a valid lab.action/1")
                continue
            finding = {"id": act["finding_id"], "severity": sev, "area": "cardinal", "text": chatmod.shorten(" ".join(str(f.get("text", "")).split()), 400),
                       "fix": chatmod.shorten(" ".join(str(f.get("fix", "")).split()), 400),
                       "basis_key": f.get("basis_key") if isinstance(f.get("basis_key"), str) and KEY_RE.match(f["basis_key"]) else "audit"}
            if a.get("request"):
                finding.update(requested=True, severity="LOW")
            out.append((act, finding, "cardinal"))
        if bad:
            self._cardinal_note(f"cardinal outbox: {len(bad)} proposal(s) refused: " + "; ".join(bad[:3])[:300])
        return out

    def _cardinal_note(self, text):
        """One activity line per distinct complaint (not one per cycle)."""
        with self.store.lock:
            if self.store.state["cycle"].get("cardinal_note") == text:
                return
            self.store.state["cycle"]["cardinal_note"] = text
        self.activity.add("system", text, "labxdr", "LOW")

    @staticmethod
    def _cardinal_bad(a, hosts):
        if not isinstance(a, dict):
            return "not an object"
        aid, host, verb, args = str(a.get("id", "")), a.get("host"), a.get("verb"), a.get("args")
        if not re.fullmatch(r"[0-9a-f]{12}", aid):
            return "bad id"
        if not isinstance(host, str) or host not in hosts:
            return f"{aid}: unknown host"
        if verb not in CARDINAL_VERBS:
            return f"{aid}: verb {str(verb)[:30]!r} is not one the cardinal may propose"
        if not isinstance(args, dict) or len(json.dumps(args)) > 2000:
            return f"{aid}: bad args"
        if verb == "config.change" and args.get("playbook") not in CARDINAL_PLAYBOOKS:
            return f"{aid}: config.change without a known playbook"
        if not isinstance(a.get("tier"), int) or isinstance(a.get("tier"), bool) or not 0 <= a["tier"] <= 2:
            return f"{aid}: bad tier"
        req = a.get("request")
        if req is not None and not (isinstance(req, str) and re.fullmatch(r"[0-9a-f]{12}", req)):
            return f"{aid}: bad request nonce"
        if aid != h12(host, "cardinal", verb, json.dumps(args, sort_keys=True), *([req] if req else [])):
            return f"{aid}: id does not match its content"
        why = guard.refuse(verb, args, host, hosts[host])
        return f"{aid}: {why}" if why else ""

    def _executable(self, a):
        hs = self.store.state["hosts"].get(a["host"], {})
        caps = hs.get("capabilities") or {}
        if a["verb"] == "notify" or a["verb"] in self.cfg.get("disabled_verbs", []):
            return False, "no automatic remedy: needs you"
        if not hs.get("has_agent"):
            return False, "no agent on this host: apply by hand"
        if a["verb"] not in caps.get("verbs", []) or a["tier"] > caps.get("max_tier", 0):
            return False, f"the {a['host']} agent cannot do {a['verb']} (not installed or disabled by its policy)"
        if a["verb"] == "config.change" and (a.get("args") or {}).get("playbook") not in caps.get("playbooks", []):
            return False, "no safe playbook for this change: apply by hand"
        return True, ""

    def _reconcile(self, proposals, findex, seen):
        now, new = time.time(), 0
        ap = self.cfg["approval"]
        with self.store.lock:
            acts = self.store.state["actions"]
            live = set()
            for a, f, key in proposals:
                live.add(a["id"])
                rec = acts.get(a["id"])
                if rec is None:
                    rec = acts[a["id"]] = {"kind": "action", "action": a, "finding": f, "key": key, "created": now, "state": "new", "history": []}
                    self._set(rec, "new")
                    new += 1
                    continue
                rec["finding"] = f or rec.get("finding", {})
                if rec["state"] == "rejected" and float(ap.get("rejected_snooze_days", 7)) > 0 and now - rec.get("decided_at", now) > float(ap["rejected_snooze_days"]) * 86400:
                    self._set(rec, "new", note="snooze over; finding still present")
                if rec["state"] == "obsolete":
                    self._set(rec, "new", note="finding is back")
                if key == "backup" and self._again(rec):
                    for k in ("approval", "result", "verify", "decided_at", "executed_at", "withdrawn", "job", "triage"):
                        rec.pop(k, None)                    # the ledger keeps the earlier decision; this is a new question
                    rec["created"] = now
                    self._set(rec, "new", note="switched again in the console")
                if rec["state"] == "executed" and rec.get("verify") == "pending":
                    if self._seen(seen, a["host"], rec, hit=True) > rec.get("executed_at", now):   # a report from AFTER the fix still has it
                        rec["verify"] = "still_present"
                        self.digest.append(f"⚠️ {a['host']}: {a['verb']} ran but the finding is still there ({a['id']}): {chatmod.clean(f.get('text', ''), 300)}")
                        self.ledger("verify.failed", rec)
            for aid, rec in acts.items():
                if aid in live or rec.get("kind") == "rollback":
                    continue
                fresh = self._seen(seen, rec["action"]["host"], rec) > rec.get("created", 0)   # its own source reported again
                if rec.get("key") == "backup":
                    rec["withdrawn"] = True                 # no longer what the console asks for (see _again)
                if rec["state"] == "executed" and rec.get("verify") in ("pending", "still_present") and self._seen(seen, rec["action"]["host"], rec) > rec.get("executed_at", now):
                    rec["verify"] = "ok"
                    self.ledger("verify.ok", rec)
                    self.digest.append(f"✔ verified on {rec['action']['host']}: {rec['action']['verb']} fixed it ({aid})")
                elif rec["state"] in ("new", "manual", "awaiting", "expired") and (fresh or rec.get("key") == "cardinal"):
                    was = rec["state"]
                    self._set(rec, "obsolete", note="withdrawn by the cardinal" if rec.get("key") == "cardinal" and not fresh else "finding no longer reported")
                    self.ledger("action.obsolete", rec)
                    self.activity.add("finding", f"gone before anyone acted: {rec['finding'].get('text', '')[:200]}", rec["action"]["host"], "INFO", action=aid)
                    if was == "awaiting":
                        self._pending_say.append((rec.get("ref"), f"Withdrawn: {rec['action']['host']} {rec['action']['verb']} ({aid}): the finding is gone."))
            # expire unanswered requests
            for rec in acts.values():
                if rec["state"] == "awaiting" and now > rec.get("expires_at", now + 1):
                    self._set(rec, "expired", note="no answer before the deadline")
                    self.ledger("approval.expired", rec)
            self.store.save()
        for ref, text in self._drain_say():
            self._say(ref, text)
        return new

    @staticmethod
    def _again(rec):
        """A backup switch has the same id every time it is set the same way, so one that is needed again must be asked
        again: a change that was carried out and verified (the host has moved on since), or one that failed, was refused,
        rejected or undone and that the console did not ask for in between. Otherwise a no stays a no."""
        if rec["state"] == "executed" and rec.get("verify") == "ok":
            return True
        return bool(rec.get("withdrawn")) and (rec["state"] in ("failed", "refused", "rejected", "rolled_back")
                                               or (rec["state"] == "executed" and rec.get("verify") == "still_present"))

    @staticmethod
    def lane(rec):
        """Which of the console's two decision pages a record belongs to: "lab" (Lab changes: what a person switched in the
        console, and undoing it) or "security" (Needs you: what a finding asks for). By what caused it, never by its verb."""
        return "lab" if rec.get("key") == "backup" else "security"

    @staticmethod
    def _seen(seen, host, rec, hit=False):
        """When the source of this record's finding last reported: runtime detections vs audits are judged separately.
        hit: for a Wazuh rule, when that rule last fired (it stays listed for quiet_hours after its last hit, so a poll
        after the fix that still lists it says nothing; a new hit does)."""
        s = seen.get(host) or {}
        if rec.get("key") == "cardinal":          # judged by the source of the finding the cardinal answered
            rec = dict(rec, key=(rec.get("finding") or {}).get("basis_key") or "audit")
        if hit and rec.get("key") == "wazuh_alerts":
            return (s.get("wazuh_rule") or {}).get(rec.get("action", {}).get("finding_id"), 0)
        return s.get(rec.get("key") if rec.get("key") in ("runtime", "backup", "resources", "wazuh", "wazuh_alerts", "attack") else "audit", 0)

    def _drain_say(self):
        out, self._pending_say = self._pending_say, []
        return out

    def _ask(self):
        """Decide what each new/expired record needs: a request, a 'manual' line, or (policy) auto-approval."""
        now = time.time()
        ap = self.cfg["approval"]
        to_ask, manual = [], []
        with self.store.lock:
            for rec in self.store.state["actions"].values():
                a = rec["action"]
                if rec["state"] == "manual" and rec.get("kind") != "rollback" and self._executable(a)[0]:
                    self._set(rec, "new", note="the host's agent can do this now")   # an agent enrolled or gained the playbook
                    rec.pop("manual_reason", None)
                if rec["state"] == "new":
                    ok, why = self._executable(a)
                    if not ok:
                        self._set(rec, "manual", note=why)
                        rec["manual_reason"] = why
                        manual.append(rec)
                        self.store.emit("action.proposed", severity=rec["finding"].get("severity"), host=a["host"], subject=a["id"], data={"verb": a["verb"], "tier": a["tier"], "manual": True})
                        continue
                    if a["tier"] < int(ap["require_from_tier"]) and rec.get("key") != "cardinal":
                        self._approve(rec, "policy", f"auto: tier {a['tier']} below require_from_tier {ap['require_from_tier']}")
                        continue
                    to_ask.append(rec)
                elif rec["state"] == "expired" and now - rec.get("asked_at", 0) > float(ap["reask_hours"]) * 3600:
                    if self._executable(a)[0]:
                        to_ask.append(rec)
            to_ask.sort(key=lambda r: (SEV_RANK.get(r["finding"].get("severity"), 9), r["action"]["tier"] * -1, r["action"]["host"]))
            to_ask = to_ask[: int(ap["max_requests_per_cycle"])]
            self.store.save()
        if manual:
            manual.sort(key=lambda r: (SEV_RANK.get(r["finding"].get("severity"), 9), r["action"]["host"]))
            self.digest.append(f"Needs you ({len(manual)} new, no automatic remedy):")
            for r in manual[:10]:
                self.digest.append(f"  • {r['finding'].get('severity', '?')} {r['action']['host']}: {chatmod.clean(r['finding'].get('text', ''), 400)} → {chatmod.clean(r['finding'].get('fix', ''), 400)}")
            if len(manual) > 10:
                self.digest.append(f"  … and {len(manual) - 10} more: they are in the console")
        asked = 0
        briefs = {}
        for rec in to_ask:
            a = rec["action"]
            if self.cfg.get("triage", {}).get("enabled"):
                if a["host"] not in briefs:
                    try:
                        briefs[a["host"]] = self.bridge("packet", *[str(p) for p in self.store.latest_reports() if p.parent.name == a["host"]][:3])
                    except RuntimeError:
                        briefs[a["host"]] = ""
                rec["triage"] = triage.triage(self.cfg, rec, briefs[a["host"]])
            ttl = float(ap["ttl_hours"]) * 3600
            rec["code"] = crypto.approval_code(a)
            rec["expires_utc"] = utc(now + ttl)
            mode = self.cfg["chat"].get("reaction_approvals", "all")
            rec["reactable"] = mode == "all" or (mode == "urgent" and (rec.get("finding") or {}).get("severity") == "HIGH")
            rec["lane"] = self.lane(rec)
            rec["console_url"] = self.console_url("changes" if rec["lane"] == "lab" else "actions")
            try:
                ref = self.chat.request(rec)
            except chatmod.ChatError as e:
                self.store.bump("chat_errors")
                self.digest.append(f"could not post an approval request ({e}); it is retried next cycle")
                continue
            with self.store.lock:
                if rec["state"] not in ("new", "expired"):
                    continue
                rec.update({"ref": ref, "asked_at": now, "expires_at": now + ttl, "digest": crypto.action_digest(a)})
                self._set(rec, "awaiting")
                self.ledger("approval.requested", rec, via=ref.get("backend"))
                self.activity.add("approval", f"asked ({ref.get('backend')}): {a['verb']} for: {rec['finding'].get('text', '')[:200]}", a["host"], rec["finding"].get("severity", "INFO"), action=a["id"])
                self.store.emit("action.proposed", severity=rec["finding"].get("severity"), host=a["host"], subject=a["id"], data={"verb": a["verb"], "tier": a["tier"]})
                asked += 1
        if asked:
            with self.store.lock:
                self.store.save()
        return asked

    def _approve(self, rec, platform, by):
        """Caller holds the lock. Creates the job the agent will receive."""
        a = rec["action"]
        rec["approval"] = {"by": str(by)[:80], "platform": platform, "at": utc(), "digest": crypto.action_digest(a)}
        rec["decided_at"] = time.time()
        rec["job"] = {"job_id": secrets.token_hex(8), "kind": rec.get("kind", "action"), "action": dict(self.store.action_doc(rec), status="approved"),
                      "approval": rec["approval"], "expires": time.time() + float(self.cfg["job_ttl_hours"]) * 3600}
        self._set(rec, "approved", note=f"{platform}:{by}")
        self.ledger("approval.granted", rec, by=str(by)[:80], platform=platform)
        self.activity.add("approval", f"approved by {platform}:{str(by)[:40]}: {a['verb']} {json.dumps(a.get('args') or {}, sort_keys=True)[:200]}", a["host"], "INFO", action=a["id"])
        self.store.emit("action.approved", severity=rec["finding"].get("severity"), host=a["host"], subject=a["id"], data={"verb": a["verb"], "via": platform})

    def _reject(self, rec, platform, by):
        rec["decided_at"] = time.time()
        rec["approval"] = {"by": str(by)[:80], "platform": platform, "at": utc(), "rejected": True}
        self._set(rec, "rejected", note=f"{platform}:{by}")
        self.ledger("approval.rejected", rec, by=str(by)[:80], platform=platform)
        self.activity.add("approval", f"rejected by {platform}:{str(by)[:40]}: {rec['action']['verb']}", rec["action"]["host"], "INFO", action=rec["action"]["id"])
        self.store.emit("action.rejected", severity=rec["finding"].get("severity"), host=rec["action"]["host"], subject=rec["action"]["id"], data={"verb": rec["action"]["verb"], "via": platform})

    # ------------------------------------------------------------ approvals (chat poll) and local commands
    def poll_approvals(self):
        if not getattr(self.chat, "can_approve", False):
            return 0
        with self.store.lock:
            # only requests a reaction may decide ("urgent" mode: HIGH severity); the others are decided in the console
            waiting = [(r["action"]["id"], r["ref"]) for r in self.store.state["actions"].values() if r["state"] == "awaiting"
                       and r.get("ref", {}).get("backend") == type(self.chat).__name__.lower() and r.get("reactable", True)]
        n = 0
        for aid, ref in waiting:
            try:
                res = self.chat.check(ref)
            except chatmod.ChatError as e:
                if "deleted" in str(e):
                    with self.store.lock:
                        rec = self.store.state["actions"][aid]
                        if rec["state"] == "awaiting":
                            self._set(rec, "expired", note="request message deleted")
                continue
            if not res:
                continue
            verdict, user = res
            with self.store.lock:
                rec = self.store.state["actions"].get(aid)
                if not rec or rec["state"] != "awaiting" or rec.get("digest") != crypto.action_digest(rec["action"]):
                    continue
                (self._approve if verdict == "approved" else self._reject)(rec, rec["ref"]["backend"], user)
                self.store.save()
            n += 1
            self._say(ref, f"{'Approved' if verdict == 'approved' else 'Rejected'} by <{user}>: {rec['action']['host']} {rec['action']['verb']} ({aid})."
                      + (" The agent runs it on its next poll." if verdict == "approved" else ""))
        return n

    def enqueue(self, cmd):
        d = self.store.dir / "commands"
        name = f"{time.time_ns()}-{secrets.token_hex(4)}.json"
        write_json(d / name, cmd)
        return name

    def process_commands(self):
        d = self.store.dir / "commands"
        done = 0
        for f in sorted(d.glob("*.json")):
            cmd = read_json(f, {})
            try:
                f.unlink()
            except OSError:
                continue
            msg = self._command(cmd)
            done += 1
            if msg:
                self.store.ledger("command", command=cmd.get("op"), by=cmd.get("by"), result=msg[:200])
                self._say(None, msg)
        return done

    def console_url(self, page=""):
        base = os.environ.get(self.cfg["chat"].get("console_url_env") or "", "").rstrip("/")
        return f"{base}/#{page}" if base and page else base

    def password_from_tier(self):
        """Console decisions on actions of this tier or above need the password again (labxdr's own config; max 2)."""
        try:
            return max(0, min(2, int(self.cfg["approval"].get("console_password_from_tier", 0))))
        except (TypeError, ValueError):
            return 0

    def _command(self, c):
        op, aid, by = c.get("op"), str(c.get("id", "")), str(c.get("by", "cli"))[:60]
        console = c.get("platform") == "console"
        with self.store.lock:
            rec = self.store.state["actions"].get(aid)
            if op in ("approve", "reject"):
                if not rec or rec["state"] not in ("awaiting", "expired", "new", "manual"):
                    return f"{op} {aid}: not waiting for a decision"
                if not self._executable(rec["action"])[0] and op == "approve":
                    return f"approve {aid}: no agent can execute it ({self._executable(rec['action'])[1]})"
                if console:
                    # the console re-checked the user's password; it can decide only when this server's config allows it
                    if not self.cfg["approval"].get("console"):
                        return f"{op} {aid}: console decisions are switched off in labxdr's config (approval.console)"
                    if not c.get("stepped_up") and rec["action"]["tier"] >= self.password_from_tier():
                        return f"{op} {aid}: needs your password (tier {rec['action']['tier']})"
                elif str(c.get("code", "")).upper() != crypto.approval_code(rec["action"]):
                    self.store.bump("bad_codes")
                    return f"cli {op} {aid}: wrong approval code"
                (self._approve if op == "approve" else self._reject)(rec, "console" if console else "cli", by)
                self.store.save()
                if rec.get("ref") and rec["ref"].get("backend") not in (None, "console"):
                    self._pending_say.append((rec["ref"], f"{'Approved' if op == 'approve' else 'Rejected'} in the console by {by}: {rec['action']['host']} {rec['action']['verb']} ({aid})."))
                return f"{op}d by {by}{' in the console' if console else ' on the controller'}: {rec['action']['host']} {rec['action']['verb']} ({aid})"
            if op == "rollback":
                if console and not self.cfg["approval"].get("console"):
                    return f"rollback {aid}: console decisions are switched off in labxdr's config (approval.console)"
                if not rec or rec["state"] != "executed" or rec.get("kind") == "rollback":
                    return f"rollback {aid}: only an executed action can be rolled back"
                if rec["action"]["verb"] not in ROLLBACKABLE:
                    return f"rollback {aid}: {rec['action']['verb']} cannot be undone by the agent (restore a snapshot)"
                if console and not c.get("stepped_up") and rec["action"]["tier"] >= self.password_from_tier():
                    return f"rollback {aid}: needs your password (tier {rec['action']['tier']})"
                a = copy.deepcopy(rec["action"])
                a["id"] = h12(aid, "rollback", time.time_ns())
                a["args"] = dict(a.get("args") or {}, rollback_of=aid)
                a["rationale"] = f"roll back {aid}: {rec['action'].get('rollback') or 'restore the previous state'}"
                a["finding_id"] = rec["action"].get("finding_id", "")
                self.store.state["actions"][a["id"]] = nr = {"kind": "rollback", "action": a, "finding": rec.get("finding", {}), "key": rec.get("key"), "created": time.time(), "state": "new", "history": []}
                self._set(nr, "new", note=f"requested by {by}")
                self.store.save()
                self.wake.set()
                return f"rollback of {aid} requested by {by}: it needs approval like any change ({a['id']})"
            if op == "cycle":
                # `lab-xdr cycle` / `ingest` while the service runs: the service does the work, in its own process,
                # instead of a second process writing state.json behind its back
                self.activity.add("system", f"analysis cycle requested by {by}", "labxdr")
                self.wake.set()
                return None
            if op == "audit":
                host = str(c.get("host", "")).lower()
                if host in self.store.state["hosts"]:
                    self.store.state["hosts"][host]["audit_now"] = True
                    self.store.save()
                    return None
                return f"audit-now: unknown host {host}"
            if op == "backup_run":
                # Run an already-scheduled backup on a host, now. Not a lab.action/1 job and not a config change: it only
                # fires a timer the host already runs unattended, so it never passes the approval gate -- and it is refused
                # unless that mode is currently scheduled there (the agent checks the same again before it starts anything).
                host, mode = str(c.get("host", "")).lower(), str(c.get("mode", ""))[:16]
                hs = self.store.state["hosts"].get(host)
                if not hs:
                    return f"backup-run: unknown host {host[:64]}"
                if mode not in ((hs.get("backup") or {}).get("scheduled") or {}):
                    return f"backup-run {host}: {mode!r} is not scheduled there (nothing is run that was not approved)"
                pend = hs.setdefault("backup_run", [])
                if mode not in pend:
                    pend.append(mode)
                self.store.save()
                self.activity.add("backup", f"{mode} backup run-now requested by {by}", host, "INFO", mode=mode)
                return None
        return f"unknown command {op!r}"

    # ------------------------------------------------------------ telemetry alerts (from agent stats)
    def _telemetry_alerts(self):
        t, now = self.cfg["telemetry"], time.time()
        cool = float(t["alert_cooldown_hours"]) * 3600
        with self.store.lock:
            alerts = self.store.state["alerts"]
            for host, hs in self.store.state["hosts"].items():
                st = hs.get("stats") or {}
                found = []
                for g in st.get("gpus", []):
                    if (g.get("temp") or 0) >= float(t["gpu_hot_c"]):
                        found.append((f"gpu{g.get('index')}", "HIGH" if g["temp"] >= 92 else "MED", f"GPU {g.get('name', '')} at {g['temp']:.0f}°C", {"kind": "gpu_hot", "celsius": g["temp"]}))
                for d in st.get("disks", []):
                    if d.get("size") and d.get("free") is not None and d["free"] / d["size"] < float(t["disk_free_ratio"]):
                        found.append((f"disk:{d['mount']}", "MED", f"disk {d['mount']} has {d['free'] / d['size']:.0%} free", {"kind": "disk_low", "free_ratio": round(d["free"] / d["size"], 3)}))
                if st.get("mem_total") and st.get("mem_avail") is not None and st["mem_avail"] / st["mem_total"] < float(t["mem_free_ratio"]):
                    found.append(("mem", "MED", f"memory {st['mem_avail'] / st['mem_total']:.0%} available", {"kind": "mem_low"}))
                if hs.get("has_agent") and now - hs.get("last_seen", now) > max(900, 5 * float(self.cfg["poll_seconds"])):
                    found.append(("agent", "MED", f"agent silent for {int((now - hs['last_seen']) / 60)} min", {"kind": "agent_offline"}))
                    if not hs.get("offline"):
                        hs["offline"] = True
                        self.activity.add("agent", f"agent offline: no poll for {int((now - hs['last_seen']) / 60)} min (host down, network, or labagent stopped)", host, "MED")
                for key, sev, text, data in found:
                    k = f"{host}|{key}"
                    if now - alerts.get(k, 0) < cool:
                        continue
                    alerts[k] = now
                    self.digest.append(f"📈 {sev} {host}: {text}")
                    self.activity.add("alert", text, host, sev, alert=data["kind"])
                    self.store.emit("alert.raised", severity=sev, host=host, subject=data["kind"], data=data)
            self.store.save()

    def _flush_digest(self):
        if not self.digest:
            return
        with self.store.lock:                     # poll threads append under the same lock
            lines, self.digest = self.digest, []
        head = triage.summarize(self.cfg, "\n".join(lines))
        url = self.console_url("overview")
        text = ("**lab XDR digest**" + (f"\n> {head}" if head else "") + "\n" + "\n".join(lines[:30])
                + (f"\n… {len(lines) - 30} more in the console" if len(lines) > 30 else "") + (f"\n🔗 {url}" if url else ""))
        try:
            self.chat.notify(text)
        except chatmod.ChatError as e:
            self.store.bump("chat_errors")
            sys.stderr.write(f"labxdr: digest not delivered: {e}\n")

    # ------------------------------------------------------------ read API
    def review(self, days=7):
        """Everything the console needs to decide: every open action in full (finding, exact change, why, rollback,
        advisory triage, whether the console may decide it), and those decided in the last `days` with their outcome.
        Never the approval code."""
        cut = time.time() - days * 86400
        out = []
        with self.store.lock:
            for r in self.store.state["actions"].values():
                if not (r["state"] in OPEN_STATES or r.get("verify") == "still_present" or r.get("decided_at", r.get("created", 0)) >= cut):
                    continue
                a, f = r["action"], r.get("finding") or {}
                ok, why = self._executable(a)
                out.append({"id": a["id"], "host": a["host"], "verb": a["verb"], "tier": a["tier"], "args": a.get("args") or {}, "kind": r.get("kind", "action"),
                            "state": r["state"], "severity": f.get("severity"), "area": f.get("area"), "finding": f.get("text", ""), "fix": f.get("fix", ""),
                            "rationale": a.get("rationale", ""), "rollback": a.get("rollback", ""), "triage": r.get("triage"),
                            "created": utc(r["created"]) if r.get("created") else None, "approval": r.get("approval"), "result": r.get("result"),
                            "verify": r.get("verify"), "executable": ok, "why_not": why, "reactable": r.get("reactable", True),
                            "rollbackable": r["state"] == "executed" and a["verb"] in ROLLBACKABLE and r.get("kind") != "rollback",
                            "source": "cardinal" if r.get("key") == "cardinal" else "xdr", "requested": bool(f.get("requested")), "finding_id": a.get("finding_id"), "key": r.get("key"), "lane": self.lane(r), "rollback_of": (a.get("args") or {}).get("rollback_of"),
                            "executed_at": utc(r["executed_at"]) if r.get("executed_at") else None})
        out.sort(key=lambda x: (x["state"] not in ("awaiting", "new", "expired", "manual"), SEV_RANK.get(x["severity"], 9), x["host"]))
        return {"actions": out, "console_decisions": bool(self.cfg["approval"].get("console")), "password_from_tier": self.password_from_tier(),
                "ai": triage.status(self.cfg, getattr(self, "ai_probe", None))}

    def findings(self, host=None):
        """The latest findings per host, de-duplicated across its audited homes and sources (audit, CVE, runtime)."""
        out = {}
        # Every source, not only the audits: latest_reports() leaves out _cve.json and _runtime.json (they are not audit
        # input), and reading only it hid every CVE match and runtime detection from the console.
        extra = [p for p in (self.store.dir / "reports").glob("*/_*.json") if not p.name.endswith(".prev.json")]
        for p in self.store.latest_reports() + sorted(extra):
            h = p.parent.name
            if host and h != host:
                continue
            for f in read_json(p, {}).get("findings", []):
                if isinstance(f, dict) and f.get("id") not in {x["id"] for x in out.get(h, [])}:
                    out.setdefault(h, []).append({k: f.get(k) for k in ("id", "severity", "area", "text", "fix")})
        for h in out:
            out[h].sort(key=lambda f: (SEV_RANK.get(f.get("severity"), 9), str(f.get("area"))))
        return out

    def listeners(self):
        """The TCP ports each host serves beyond itself, from its latest audits (svc/homepage makes the start page of
        them). Loopback ports are left out; findings and everything else in the report stay here."""
        out = {}
        for p in self.store.latest_reports():
            d = read_json(p, {})
            if not isinstance(d, dict):
                continue
            facts = d.get("facts") if isinstance(d.get("facts"), dict) else {}
            h = out.setdefault(p.parent.name, {"host": p.parent.name, "ips": "", "os": "", "collected_at": "", "ports": {}})
            if str(d.get("collected_at", "")) >= h["collected_at"]:
                h.update(ips=str(facts.get("ips") or "")[:2000], os=str(facts.get("os") or "")[:200], collected_at=str(d.get("collected_at", ""))[:40])
            for l in (d.get("listeners") or [])[:2000]:
                if not isinstance(l, dict) or l.get("proto") != "tcp" or l.get("scope") == "loopback" or not isinstance(l.get("port"), int):
                    continue
                new = {k: str(l.get(k) or "")[:200] for k in ("scope", "process", "container", "image")}
                old = h["ports"].setdefault(l["port"], {"port": l["port"], **new})
                if new["scope"] == "ALL-IFACES":
                    old["scope"] = "ALL-IFACES"
                for k in ("process", "container", "image"):
                    old[k] = old[k] or new[k]
        return {"hosts": [dict(h, ports=[h["ports"][n] for n in sorted(h["ports"])]) for _, h in sorted(out.items())]}

    def summary(self):
        with self.store.lock:
            hosts = {}
            for host, hs in self.store.state["hosts"].items():
                counts = {}
                for p in (self.store.dir / "reports" / host).glob("*.json") if (self.store.dir / "reports" / host).exists() else []:
                    if p.name.endswith(".prev.json"):
                        continue
                    for f in read_json(p, {}).get("findings", []):
                        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
                hosts[host] = {"has_agent": hs.get("has_agent", False), "last_seen": utc(hs["last_seen"]) if hs.get("last_seen") else None,
                               "offline": bool(hs.get("offline")), "last_seen_age": int(time.time() - hs["last_seen"]) if hs.get("last_seen") else None,
                               "last_audit": utc(hs["last_audit"]) if hs.get("last_audit") else None, "os": hs.get("os"), "capabilities": hs.get("capabilities"), "findings": counts,
                               "backup": self.backups.summary(host, hs), "wazuh": self._wazuh_summary(hs)}
            acts = [{"id": r["action"]["id"], "host": r["action"]["host"], "verb": r["action"]["verb"], "tier": r["action"]["tier"], "state": r["state"],
                     "severity": r["finding"].get("severity"), "finding": chatmod.shorten(r["finding"].get("text", ""), 300), "verify": r.get("verify"), "lane": self.lane(r)}
                    for r in self.store.state["actions"].values() if r["state"] in OPEN_STATES or r.get("verify") == "still_present"]
            return {"hosts": hosts, "open_actions": sorted(acts, key=lambda x: (SEV_RANK.get(x["severity"], 9), x["host"])), "cycle": {k: v for k, v in self.store.state["cycle"].items() if k != "diffed"}}


def write_json_text(path, text):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(text)
    os.replace(str(tmp), str(path))

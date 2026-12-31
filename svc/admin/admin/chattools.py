"""What the console's assistant can do: look things up, and propose. It has no tool that changes anything.

A look-up reads the same sources as the console's pages. A proposal becomes a card: this module checks it against the
guardrails (chatguard.py, guard.py) and writes, from the data, exactly what would happen; the model's own words are only
the "why". Nothing happens until a person confirms the card, and then the console's own handlers do it (server.py),
with the checks, the password and the audit entry they always have. The only POST made here asks the cardinal for a dry
run of a fix. Everything a look-up returns has secrets removed before a model sees it.
"""
import difflib
import hashlib
import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request

from . import chatguard, cve, guard, monitor, schema
from .config import STACK, secret
from .docker import DockerError

HOST_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,62}$")
ID_RE = re.compile(r"^[0-9a-f]{12}$")
SVC_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,62}$")
OPEN = ("awaiting", "new", "expired")
CARD_TTL = 1800
RESULT_CHARS = 6000
MODES = ("claude", "full", "desktop", "sync")
# the only changes that may be asked for on a host, and what each needs (the cardinal and labxdr check them again)
FIXES = {"file.chmod": ("path", "mode"), "container.restart": ("container",), "container.pause": ("container",), "container.stop": ("container",),
         "service.stop": ("unit",), "host.update.security": (), "config.change": ("playbook",)}


class Refused(Exception):
    """A look-up or a proposal that cannot be done, in words the model can pass on."""


class Unreachable(Refused):
    """...because a source did not answer: worth another try."""


def spec(name, args, help_):
    return {"name": name, "args": args, "help": help_}


READ = [
    spec("lab_status", "{}", "every host (up, load, findings), what waits for a decision, services with problems, alerts"),
    spec("host", '{"host"}', "one host: agent, load, findings, its open changes"),
    spec("needs_you", "{}", "every change waiting for the user's decision, with its id"),
    spec("action", '{"id"}', "one change in full: what it runs, why, how it is undone, its result"),
    spec("findings", '{"host"?,"severity"?:"HIGH|MED|LOW","search"?}', "security findings of the hosts"),
    spec("cve_search", '{"search"?,"tier"?:"P0..P4","watched"?:true}', "CVEs from cve-intel; watched = software the lab runs"),
    spec("cve_detail", '{"cve":"CVE-..."}', "one CVE: description, affected versions, fix, exploits, and the lab's findings that name it"),
    spec("fix_tasks", '{"state"?,"host"?}', "the cardinal's (AI fixer's) tasks: its plan, steps and state for each problem"),
    spec("resources", '{"host"?}', "disk and memory use, when a disk fills up, what can be freed and how"),
    spec("backups", '{"host"?}', "backup schedules and last results per host"),
    spec("activity", '{"host"?,"kind"?,"severity"?}', "what happened lately on the hosts and in the XDR"),
    spec("attack", '{"host"?}', "ATT&CK techniques seen on the hosts"),
    spec("service_logs", '{"service"}', "the last log lines of one of the lab's own services"),
    spec("settings", '{"group"?,"search"?}', "the settings that can be changed, with their value, limits and meaning"),
    spec("audit_log", "{}", "the last things people did in this console"),
    spec("clients", "{}", "the agent version on each host"),
]
PROPOSE = [
    spec("propose_fix", '{"host","verb","args","why"}', "a change on a host. verb and args, only these: file.chmod {path,mode} (tighten key, .env, "
         "shadow, sudoers.d files); container.restart|container.pause|container.stop {container}; service.stop {unit}; host.update.security {}; "
         'config.change {"playbook":"sshd.dropin","set":"PasswordAuthentication no"|"PermitRootLogin prohibit-password"|"PermitRootLogin no"|"PermitEmptyPasswords no"}; '
         'config.change {"playbook":"win.firewall.restrict","port":N,"remote":["LAN IP"]}'),
    spec("propose_decision", '{"id","decision":"approve|reject|reverse","why"}', "decide a change that exists (ids from needs_you, host or fix_tasks); reverse undoes one that ran"),
    spec("propose_setting", '{"target":"labxdr|dashboard","changes":{"key":value},"why"}', "change settings (keys from the settings tool; null = back to the default). "
         "backup.hosts takes only the hosts and modes that change"),
    spec("propose_service", '{"service","verb":"start|stop|restart","why"}', "start, stop or restart one of the lab's own services"),
    spec("propose_op", '{"op":"cycle|audit|backup_run|fixer_pass","host"?,"mode"?:"claude|full|desktop|sync","why"}', "run an analysis now, audit a host now, run a "
         "scheduled backup now, or let the AI fixer look again"),
    spec("propose_task", '{"id","op":"dismiss|restore|refresh","why"}', "dismiss, restore or ask again about one of the AI fixer's tasks"),
]
NAMES = {s["name"] for s in READ + PROPOSE}
LABEL = {"lab_status": "Read the lab's status", "host": "Looked at a host", "needs_you": "Read what waits for you", "action": "Read a change", "findings": "Read findings",
         "cve_search": "Searched CVEs", "cve_detail": "Read a CVE", "fix_tasks": "Read the AI fixer's tasks", "resources": "Read disk and memory use",
         "backups": "Read backups", "activity": "Read the activity log", "attack": "Read ATT&CK sightings", "service_logs": "Read a service's log",
         "settings": "Read settings", "audit_log": "Read the audit log", "clients": "Read agent versions", "propose_fix": "Checked a fix",
         "propose_decision": "Checked a decision", "propose_setting": "Checked a settings change", "propose_service": "Checked a service change",
         "propose_op": "Checked a request", "propose_task": "Checked a task change"}


def _cut(v, n=200):
    s = " ".join(str(v if v is not None else "").split())
    return s if len(s) <= n else s[:n - 1] + "…"


def _up(s):
    return s[:1].upper() + s[1:]


def _pick(d, *keys, n=200):
    return {k: (_cut(d[k], n) if isinstance(d[k], str) else d[k]) for k in keys if isinstance(d, dict) and d.get(k) not in (None, "", [], {})}


def _dicts(v):
    return [x for x in v if isinstance(x, dict)] if isinstance(v, list) else []


def _dict(v):
    return v if isinstance(v, dict) else {}


def _gb(v):
    return round(v / (1 << 30), 1) if isinstance(v, (int, float)) and not isinstance(v, bool) else None


PLAIN = {"container.restart": "restart container {container}", "container.pause": "pause container {container}", "container.stop": "stop container {container}",
         "service.stop": "stop service {unit}", "file.chmod": "set {path} to mode {mode}", "host.update.security": "install security updates",
         "sshd.dropin": "set {set} in sshd", "win.firewall.restrict": "limit port {port}"}


def plain(verb, args):
    """A change in words: `restart container web`; its verb when it is one this file does not know."""
    a = _dict(args)
    try:
        return _cut(PLAIN[a.get("playbook") if verb == "config.change" else verb].format(**{k: str(v) for k, v in a.items()}), 120)
    except (KeyError, IndexError, ValueError, TypeError):
        return _cut(verb, 60)


def digest(payload, lines, warning):
    return hashlib.sha256(json.dumps([payload, lines, warning], sort_keys=True, default=str).encode()).hexdigest()[:16]


class Tools:
    def __init__(self, ctl):
        self.ctl = ctl

    # ------------------------------------------------------------ sources
    @property
    def timeout(self):
        return int(self.ctl.cfg["upstream_timeout"])

    def _src(self, name, path, token_env):
        c = self.ctl.cfg.get(name) or {}
        ok, d = monitor.lab_get(c.get("base"), path, secret(c, token_env), self.timeout)
        if not ok or not isinstance(d, dict):
            raise Unreachable(f"{ {'xdr': 'labxdr', 'lab': 'the dashboard', 'cardinal': 'the AI fixer (cardinal)'}[name] } did not answer: "
                          + (d if isinstance(d, str) else "unexpected answer")[:200])
        return d

    def _xdr(self, path):
        return self._src("xdr", path, "read_token_env")

    def review(self):
        return self._xdr("/api/v1/review")

    def _lab(self):
        return self._src("lab", "/api/overview", "token_env")

    def _hosts(self):
        return _dict(_dict(self._lab().get("xdr")).get("hosts"))

    def _host(self, args, need=False):
        h = str(args.get("host") or "").strip().lower()
        if not h and not need:
            return ""
        if not HOST_RE.match(h):
            raise Refused("needs a host name")
        known = self._hosts()
        if h not in known:
            raise Refused(f"no host named {h}; the hosts are: {', '.join(sorted(known)) or 'none'}")
        return h

    def _actions(self):
        return _dicts(self.review().get("actions"))

    def _action(self, aid):
        if not ID_RE.match(str(aid or "")):
            raise Refused("needs the 12-character id of a change")
        a = next((a for a in self._actions() if a.get("id") == aid), None)
        if not a:
            raise Refused(f"there is no change {aid} (any more)")
        return a

    # ------------------------------------------------------------ entry
    def run(self, name, args, who="", ip=""):
        """(result for the model, card or None). Raises Refused."""
        if name not in NAMES:
            near = difflib.get_close_matches(str(name)[:40], sorted(NAMES), 3, 0.5)
            raise Refused(f"there is no tool {str(name)[:40]!r}; " + (f"did you mean {' or '.join(near)}?" if near else "the tools are: " + ", ".join(sorted(NAMES))))
        return getattr(self, "t_" + name)(args if isinstance(args, dict) else {}, who, ip)

    # ------------------------------------------------------------ look-ups
    def t_lab_status(self, args, who, ip):
        lab, out = self._lab(), {}
        x = _dict(lab.get("xdr"))
        now = monitor.hosts_now(self.ctl.cfg.get("prometheus"), self.timeout)["hosts"]
        out["hosts"] = {h: dict(self._host_line(_dict(v)), **self._now(now.get(h))) for h, v in sorted(_dict(x.get("hosts")).items())}
        out["waiting_for_a_decision"] = [_pick(a, "id", "host", "verb", "tier", "severity", "finding", "state", n=120) for a in _dicts(x.get("open_actions"))[:15]]
        ov = self.ctl.monitor.overview()
        out["service_problems"] = [_pick(s, "service", "verdict", "status") for s in ov["services"] if s["verdict"] in ("stopped", "unhealthy", "failing health check")]
        out["services_ok"] = ov["summary"]["ok"]
        out["alerts"] = [{"name": _cut(a.get("name"), 80), "summary": _cut(a.get("summary"), 160), "host": _cut(_dict(a.get("labels")).get("host"), 60)}
                         for a in _dicts(_dict(ov.get("prometheus")).get("alerts")) if a.get("state") == "firing"][:15]
        return out, None

    @staticmethod
    def _host_line(h):
        out = _pick(h, "os", "findings", "last_audit")
        out["agent"] = "none" if not h.get("has_agent") else "offline" if h.get("offline") else "online"
        return out

    @staticmethod
    def _now(n):
        n = _dict(n)
        out = {k + "_pct": round(n[k] * 100) for k in ("cpu", "mem", "disk") if isinstance(n.get(k), (int, float))}
        if n.get("temp"):
            out["temp_c"] = n["temp"]
        return out

    def t_host(self, args, who, ip):
        h = self._host(args, True)
        known = _dict(self._hosts().get(h))
        out = dict(self._host_line(known), host=h, **self._now(monitor.hosts_now(self.ctl.cfg.get("prometheus"), self.timeout)["hosts"].get(h)))
        out["agent_can"] = _dict(known.get("capabilities")).get("verbs")
        fs = _dicts(self._xdr("/api/v1/findings?host=" + urllib.parse.quote(h)).get(h))
        out["findings_list"] = [_pick(f, "severity", "area", "text", "fix", n=180) for f in fs[:15]]
        out["findings_total"] = len(fs)
        out["changes"] = [_pick(a, "id", "verb", "state", "finding", n=140) for a in self._actions() if a.get("host") == h][:12]
        return out, None

    def t_needs_you(self, args, who, ip):
        d = self.review()
        rows = [a for a in _dicts(d.get("actions")) if a.get("state") in OPEN + ("manual",)]
        return {"password_needed_from_tier": d.get("password_from_tier"), "total": len(rows),
                "changes": [dict(_pick(a, "id", "host", "verb", "tier", "args", "state", "severity", "finding", n=200), agent_can_run_it=bool(a.get("executable")))
                            for a in rows[:20]]}, None

    def t_action(self, args, who, ip):
        a = self._action(args.get("id"))
        out = _pick(a, "id", "host", "verb", "tier", "args", "state", "severity", "finding", "fix", "rationale", "rollback", "why_not", "verify", "created", "executed_at",
                    "source", n=500)
        out.update(agent_can_run_it=bool(a.get("executable")), can_be_reversed=bool(a.get("rollbackable")), result=_cut(json.dumps(a.get("result"), default=str), 800) if a.get("result") else None)
        return out, None

    def t_findings(self, args, who, ip):
        h, sev, q = self._host(args), str(args.get("severity") or "").upper(), str(args.get("search") or "").lower()[:100]
        d = self._xdr("/api/v1/findings" + ("?host=" + urllib.parse.quote(h) if h else ""))
        rows = [dict(_pick(f, "severity", "area", "text", "fix", n=200), host=k) for k, fs in sorted(d.items()) for f in _dicts(fs)
                if (not sev or f.get("severity") == sev) and (not q or q in f"{f.get('text')} {f.get('area')}".lower())]
        rows.sort(key=lambda f: {"HIGH": 0, "MED": 1, "LOW": 2}.get(f.get("severity"), 3))
        return {"total": len(rows), "findings": rows[:25]}, None

    def t_cve_search(self, args, who, ip):
        w, one = args.get("watched"), re.search(r"CVE-\d{4}-\d{4,}", str(args.get("search") or "").upper())
        if one:                                          # one CVE: the full record also says whether the lab has it
            return self.t_cve_detail({"cve": one.group(0)}, who, ip)
        d = cve.search(self.ctl.cfg, {"search": args.get("search"), "tier": args.get("tier"), "limit": 15,
                                      "watched": "" if w is None and args.get("search") else "false" if w is False else "true"}, self.timeout)
        if not d.get("available"):
            raise Refused(f"cve-intel: {d.get('error')}"[:200])
        return {"total": d["total"], "cves": [_pick(v, "cve", "tier", "priority", "cvss", "epss", "kev", "title", "product", "published", n=160) for v in d["items"]]}, None

    def t_cve_detail(self, args, who, ip):
        cid = str(args.get("cve") or "").strip().upper()
        d = cve.detail(self.ctl.cfg, cve=cid, timeout=self.timeout)
        if not d.get("available"):
            raise Refused(f"cve-intel: {d.get('error')}"[:200])
        out = _pick(d, "cve", "tier", "priority", "cvss", "epss", "kev", "title", "vendor", "product", "description", "fixed", "ransomware", "network", "auth", n=1500)
        out["affected"] = [_pick(a, *a) for a in d.get("affected", [])[:8]]
        out["public_exploits"] = len(d.get("exploits") or [])
        try:
            out["in_the_lab"] = [{"host": h, "finding": _cut(f.get("text"), 200)} for h, fs in self._xdr("/api/v1/findings").items() for f in _dicts(fs)
                                 if cid in str(f.get("text")).upper()][:10] or "no finding on any host names this CVE. That is not proof: the software may still be installed, so say it was not found, not that it is safe"
        except Refused as e:
            out["in_the_lab"] = str(e)
        return out, None

    def t_fix_tasks(self, args, who, ip):
        h, st = self._host(args), str(args.get("state") or "")
        d = self._src("cardinal", "/api/v1/tasks", "read_token_env")
        rows = [t for t in _dicts(d.get("tasks")) if (not h or h in (t.get("hosts") or [])) and (t.get("state") == st if st else t.get("state") != "dismissed")]
        out = []
        for t in rows[:12]:
            ai = _dict(t.get("ai"))
            out.append(dict(_pick(t, "id", "state", "severity", "hosts", "area", "text", n=200), plan=_cut(ai.get("why"), 240), steps=[_cut(s, 160) for s in (ai.get("steps") or [])[:5]],
                            changes=[_pick(a, "id", "host", "verb", "state") for a in _dicts(t.get("actions"))[:4]]))
        return {"counts": d.get("counts"), "total": len(rows), "tasks": out}, None

    def t_resources(self, args, who, ip):
        h = self._host(args)
        d = self._xdr("/api/v1/resources")
        out = []
        for r in _dicts(d.get("hosts")):
            if h and r.get("host") != h:
                continue
            out.append({"host": r.get("host"), "mem_total_gb": _gb(r.get("mem_total")), "mem_free_gb": _gb(r.get("mem_avail")),
                        "disks": [{"mount": x.get("mount"), "size_gb": _gb(x.get("size")), "free_gb": _gb(x.get("free")), "days_to_full": x.get("days_to_full")} for x in _dicts(r.get("disks"))[:8]],
                        "top_memory": [{"name": _cut(x.get("name"), 60), "gb": _gb(x.get("mem"))} for x in _dicts(r.get("top_mem"))[:5]],
                        "advice": [dict(_pick(x, "severity", "title", "detail", "risk", "how", n=180), frees_gb=_gb(x.get("bytes"))) for x in _dicts(r.get("recommendations"))[:8 if h else 3]]})
        return {"reclaimable_gb": _gb(_dict(d.get("totals")).get("reclaimable")), "hosts": out}, None

    def t_backups(self, args, who, ip):
        h = self._host(args)
        d = self._xdr("/api/v1/backups")
        out = {}
        for name, v in sorted(_dict(d.get("hosts")).items()):
            if h and name != h:
                continue
            out[name] = {}
            for mode, m in _dict(_dict(v).get("modes")).items():
                last = _dict(_dict(m).get("last"))
                out[name][mode] = dict(_pick(_dict(m), "want", "scheduled"), last=None if not last else {
                    "ok": last.get("ok"), "at": self._when(last.get("time")), "why": _cut(last.get("why") or last.get("error"), 160)})
        eff = self.ctl.store.view("labxdr")["effective"]
        return {"hosts": out, "switched_on_in_settings": eff["backup.hosts"]["value"], "total_stored_gb": _gb(_dict(d.get("storage")).get("total"))}, None

    @staticmethod
    def _when(t):
        return time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(t)) if isinstance(t, (int, float)) and 0 < t < 4e9 else None

    def t_activity(self, args, who, ip):
        q = {k: str(args[k])[:64] for k in ("kind", "severity") if args.get(k)}
        h = self._host(args)
        if h:
            q["host"] = h
        d = self._src("lab", "/api/activity?" + urllib.parse.urlencode(dict(q, n=40)), "token_env")
        return {"newest_first": [_pick(r, "ts", "host", "kind", "severity", "msg", n=200) for r in _dicts(d.get("rows"))[:40]]}, None

    def t_attack(self, args, who, ip):
        h = self._host(args)
        rows = [r for r in _dicts(self._xdr("/api/v1/attack").get("techniques")) if not h or r.get("host") == h]
        return {"total": len(rows), "techniques": [dict(_pick(r, "host", "technique", "name", "stage", "count", "sources"), last=self._when(r.get("last"))) for r in rows[:25]]}, None

    def t_service_logs(self, args, who, ip):
        svc = str(args.get("service") or "")
        if not SVC_RE.match(svc):
            raise Refused("needs a service name")
        try:
            cs = [c for c in self.ctl.docker.containers() if c["service"] == svc]
            if not cs:
                raise Refused(f"{svc} is not deployed")
            lines = self.ctl.docker.logs(cs[0]["id"], 60)
        except DockerError as e:
            raise Refused(str(e)[:200])
        self.ctl.store.audit(who, "logs.view", ip=ip, service=svc, lines=len(lines), via="assistant")
        out = []                                        # the newest lines that fit
        for line in reversed(lines):
            line = _cut(line, 300)
            if sum(map(len, out)) + len(line) > RESULT_CHARS - 600:
                break
            out.insert(0, line)
        return {"service": svc, "lines": out}, None

    def t_settings(self, args, who, ip):
        grp, q, out = str(args.get("group") or "").lower(), str(args.get("search") or "").lower()[:60], []
        groups = {}
        for t in schema.SETTINGS:
            eff = self.ctl.store.view(t)["effective"]
            for s in schema.SETTINGS[t]:
                if (t, s["key"]) in chatguard.NEVER_SET:
                    continue
                groups.setdefault(t, {}).setdefault(s.get("group"), {})[s["key"]] = eff[s["key"]]["value"]
                text = f"{s['key']} {s['label']} {s.get('group')} {s['help']}".lower()
                if (grp or q) and (not grp or grp in str(s.get("group")).lower()) and all(w in text for w in q.split()):
                    out.append(dict(_pick(s, "key", "label", "type", "choices", "min", "max", "help", n=160), target=t, value=eff[s["key"]]["value"]))
        return ({"settings": out[:25], "total": len(out)} if out else {"nothing_matched": bool(grp or q), "values_by_group": groups}), None

    def t_audit_log(self, args, who, ip):
        keep = lambda e: {k: _cut(v, 120) if isinstance(v, str) else v for k, v in e.items() if k in ("ts", "who", "action", "ok", "service", "host", "detail", "target", "changed")}      # noqa: E731
        return {"newest_first": [keep(e) for e in self.ctl.store.audit_tail(30)]}, None

    def t_clients(self, args, who, ip):
        d = self._xdr("/api/v1/clients")
        return {"hosts": [dict(_pick(h, "host", "os", "state", "auto", "error"), last_seen=self._when(h.get("last_seen"))) for h in _dicts(d.get("hosts"))]}, None

    # ------------------------------------------------------------ proposals: each returns a card
    def _card(self, kind, title, lines, payload, why, warning="", password=False, button="Confirm", **more):
        lines = [[str(k), v if isinstance(v, str) else json.dumps(v, ensure_ascii=False)] for k, v in lines if v not in (None, "")]
        c = {"kind": kind, "title": title, "lines": lines, "payload": payload, "why": _cut(why, 400), "warning": warning, "password": bool(password), "button": button,
             "created": time.time(), "expires": time.time() + CARD_TTL, "state": "pending", "result": ""}
        c.update(more)
        c["digest"] = digest(payload, lines, warning)
        return c

    def _shown(self, card, note=""):
        return {"card_shown": card["title"], "exactly": dict(card["lines"]), "status": "NOT done: it waits for the user's click" + (" and password" if card["password"] else ""),
                "note": note or card["warning"] or None}, card

    def _fixer(self, body):
        """The cardinal's own check of a change, for this host, as a dry run."""
        c = self.ctl.cfg.get("cardinal") or {}
        tok = secret(c, "ops_token_env")
        if not c.get("base") or not tok:
            raise Refused("the AI fixer (cardinal) is off or not connected to the console, so new fixes cannot be proposed (the profile is cardinal)")
        req = urllib.request.Request(c["base"].rstrip("/") + "/api/v1/proposals", data=json.dumps(dict(body, dry_run=True)).encode(), method="POST",
                                     headers={"Authorization": "Bearer " + tok, "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=max(10, self.timeout)) as r:    # noqa: S310
                d = json.loads(r.read(65536) or b"{}")
        except urllib.error.HTTPError as e:
            with e:
                try:
                    d = _dict(json.loads(e.read(65536) or b"{}"))
                except ValueError:
                    d = {}
            raise Refused(("the guardrails refuse this: " if d.get("guard") else "") + str(d.get("error") or f"the AI fixer answered HTTP {e.code}")[:300])
        except (urllib.error.URLError, OSError, ValueError) as e:
            raise Refused(f"the AI fixer is not reachable: {getattr(e, 'reason', e)}"[:200])
        if not isinstance(d, dict) or not isinstance(d.get("args"), dict):
            raise Refused("the AI fixer gave an odd answer")
        return d

    def t_propose_fix(self, args, who, ip):
        host, verb, a = self._host(args, True), str(args.get("verb") or ""), _dict(args.get("args"))
        if not a:                                        # some models leave the inner object out
            a = {k: v for k, v in args.items() if k not in ("host", "verb", "args", "why")}
        if verb not in FIXES:
            raise Refused(f"the agents have no change {_cut(verb, 40)!r}: there is no shell and no deleting. They can only do: " + ", ".join(FIXES))
        lack = [k for k in FIXES[verb] if a.get(k) in (None, "")]
        if lack:
            raise Refused(f"{verb} needs args with {' and '.join(FIXES[verb])}; {' and '.join(lack)} is missing")
        why = guard.refuse(verb, a, host, str(_dict(self._hosts().get(host)).get("os") or ""))
        if why:
            raise Refused("the guardrails refuse this: " + why)
        d = self._fixer({"host": host, "verb": verb, "args": a, "why": _cut(args.get("why"), 300)})
        if d.get("exists") and ID_RE.match(str(d.get("id"))):
            res, card = self.t_propose_decision({"id": d["id"], "decision": "approve", "why": args.get("why")}, who, ip)
            return dict(res, note="this change was already waiting: the card decides that one"), card
        payload = {"host": host, "verb": verb, "args": d["args"], "why": _cut(args.get("why"), 300)}
        lines = [["Host", host], ["Change", verb]] + [[k, v] for k, v in d["args"].items()] + [["Undo", str(d.get("rollback") or "")], ["Tier", str(d.get("tier"))]]
        return self._shown(self._card("fix", f"{_up(plain(verb, d['args']))} on {host}", lines, payload, args.get("why"), warning=str(d.get("warning") or "")[:300], button="Send for approval", host=host),
                           "after the click the change goes to the XDR, and the card then offers Approve and run")

    def t_propose_decision(self, args, who, ip):
        dec, d = str(args.get("decision") or ""), self.review()
        if dec not in ("approve", "reject", "reverse"):
            raise Refused("decision is approve, reject or reverse")
        a = self.decidable(self._action(args.get("id")), dec)
        if not d.get("console_decisions"):
            raise Refused("labxdr's own config keeps decisions out of the console (approval.console)")
        pw = (a.get("tier") or 0) >= (d.get("password_from_tier") or 0)
        lines = [["Host", a["host"]], ["Change", a["verb"]]] + [[k, v] for k, v in _dict(a.get("args")).items()] + [
            ["Finding", _cut(a.get("finding"), 300)], ["Undo", _cut(a.get("rollback"), 200)], ["Tier", str(a.get("tier"))]]
        title = {"approve": "Approve and run", "reject": "Reject", "reverse": "Reverse"}[dec]
        return self._shown(self._card("decision", f"{title}: {plain(a['verb'], a.get('args'))} on {a['host']}", lines, {"id": a["id"], "decision": dec, "what": self.what(a)}, args.get("why"),
                                      warning=guard.warning(a["verb"], a.get("args")) if dec == "approve" else "", password=pw, button=title, action=a["id"], host=a["host"]))

    @staticmethod
    def what(a):
        return digest([a.get("host"), a.get("verb"), a.get("args"), a.get("tier")], [], "")

    def decidable(self, a, dec):
        """The change, if this decision may be offered on it now (checked again on the click)."""
        if dec == "reverse":
            if a.get("state") != "executed" or not a.get("rollbackable"):
                raise Refused(f"change {a['id']} cannot be reversed (state: {a.get('state')})")
            return a
        if a.get("state") not in OPEN + (("manual",) if dec == "reject" else ()):
            raise Refused(f"change {a['id']} is not waiting for a decision (state: {a.get('state')})")
        if dec == "approve":
            if not a.get("executable"):
                raise Refused(f"no agent can run change {a['id']}: {_cut(a.get('why_not'), 200) or 'it is a manual step'}")
            why = guard.refuse(a.get("verb"), a.get("args"), a.get("host") or "", str(_dict(self._hosts().get(a.get("host"))).get("os") or ""))
            if why:
                raise Refused(f"the guardrails refuse this: {why}. The user can still decide it on the Needs you page")
        return a

    def setting_changes(self, target, changes):
        """(clean changes, diff, warnings, version) of a settings change, after the schema and the guardrails."""
        if target not in schema.SETTINGS or target not in self.ctl.cfg["targets"]:
            raise Refused("target is labxdr or dashboard")
        if not isinstance(changes, dict) or not 1 <= len(changes) <= 12:
            raise Refused("changes is an object of 1 to 12 settings")
        v = self.ctl.store.view(target)
        eff = {k: x["value"] for k, x in v["effective"].items()}
        clean, errors = schema.validate(target, changes)
        if errors:
            raise Refused("not valid: " + "; ".join(f"{k}: {w}" for k, w in list(errors.items())[:6])[:500])
        dflt = schema.effective(target, self.ctl.store.base(target), {})
        diff = [{"key": k, "from": eff[k], "to": dflt[k]["value"] if x is None else x} for k, x in sorted(clean.items())]
        diff = [c for c in diff if c["from"] != c["to"]]
        if not diff:
            raise Refused("nothing would change: the settings have these values already")
        why, pw, warn = chatguard.settings(target, diff, eff)
        if why:
            raise Refused("the guardrails refuse this: " + why)
        return {c["key"]: clean[c["key"]] for c in diff}, diff, pw, warn, v["version"] or ""

    def t_propose_setting(self, args, who, ip):
        target, changes = str(args.get("target") or ""), args.get("changes")
        if isinstance(changes, dict) and changes:
            keys = {s["key"] for t in schema.SETTINGS for s in schema.SETTINGS[t]}       # "schedule.audit_minutes": the group before the key
            changes = {k if k in keys or k.partition(".")[2] not in keys else k.partition(".")[2]: v for k, v in changes.items()}
            if target not in schema.SETTINGS or not any(schema.spec(target, k) for k in changes):      # left out or wrong: the one whose settings these are
                has = [t for t in schema.SETTINGS if all(schema.spec(t, k) for k in changes)]
                target = has[0] if len(has) == 1 else target
            odd = [k for k in changes if not schema.spec(target, k)] if target in schema.SETTINGS else []
            near = difflib.get_close_matches(str(odd[0]), sorted(keys), 3, 0.4) if odd else []
            if odd:
                raise Refused(f"there is no setting {_cut(odd[0], 60)!r} that can be changed here" + (f"; near it: {', '.join(near)}" if near else "") + ". Look with the settings tool")
        if target == "labxdr" and isinstance(changes, dict) and isinstance(changes.get("backup.hosts"), dict):
            cur = self.ctl.store.view("labxdr")["effective"]["backup.hosts"]["value"] or {}      # only what it names changes
            known = self._hosts()
            for h, m in changes["backup.hosts"].items():
                if h not in known and h not in cur:
                    raise Refused(f"no host named {_cut(h, 40)}")
                if not isinstance(m, dict):
                    raise Refused('backup.hosts looks like {"host": {"mode": "daily"}}')
            changes = dict(changes, **{"backup.hosts": dict(cur, **{h: dict(_dict(cur.get(h)), **m) for h, m in changes["backup.hosts"].items()})})
        clean, diff, pw, warn, version = self.setting_changes(target, changes)
        svc = self.ctl.store.target(target)["service"]
        labels = {s["key"]: s["label"] for s in schema.SETTINGS[target]}
        note = "What changes on a host then waits for your approval in Lab changes." if any(c["key"].startswith("backup.") for c in diff) else ""
        return self._shown(self._card("setting", f"Change {len(diff)} setting{'s' if len(diff) > 1 else ''} of {target}", [["Then", f"{svc} restarts to use {'them' if len(diff) > 1 else 'it'}"]],
                                      {"target": target, "changes": clean, "expect": version}, args.get("why"), warning=" ".join(x + "." for x in warn) or note, password=pw,
                                      button="Save and restart", diff=[dict(c, label=labels.get(c["key"], c["key"])) for c in diff]))

    def service_ok(self, svc, verb):
        if verb in ("start", "stop", "restart") and svc not in STACK and svc not in self.ctl.cfg["protected"]:
            raise Refused(f"{_cut(svc, 40) or 'that'} is not one of the lab's own services. On a host, use propose_fix with container.restart or container.stop {{container}}, or service.stop {{unit}}")
        why, pw, warn = chatguard.service(svc, verb, self.ctl.cfg)
        if why:
            raise Refused("the guardrails refuse this: " + why)
        return pw, warn

    def t_propose_service(self, args, who, ip):
        svc, verb = str(args.get("service") or ""), str(args.get("verb") or "")
        pw, warn = self.service_ok(svc, verb)
        try:
            cs = [c for c in self.ctl.docker.containers() if c["service"] == svc]
        except DockerError as e:
            raise Refused(str(e)[:200])
        if not cs:
            raise Refused(f"{svc} is not deployed")
        running = cs[0]["state"] == "running"
        if verb == "stop" and not running or verb == "start" and running:
            raise Refused(f"{svc} is {'running' if running else 'stopped'} already")
        return self._shown(self._card("service", f"{verb.capitalize()} {svc}", [["Service", svc], ["Before", cs[0]["state"]]], {"service": svc, "verb": verb}, args.get("why"),
                                      warning=warn, password=pw, button=f"{verb.capitalize()} {svc}"))

    def t_propose_op(self, args, who, ip):
        op, p, lines = str(args.get("op") or ""), {}, []
        if op == "cycle":
            p, title, btn = {"op": "cycle"}, "Run an analysis now", "Run it"
        elif op == "fixer_pass":
            p, title, btn = {"op": "fixer_pass"}, "Let the AI fixer look again", "Run it"
        elif op in ("audit", "backup_run"):
            h = self._host(args, True)
            if not _dict(self._hosts().get(h)).get("has_agent"):
                raise Refused(f"{h} has no agent")
            p, title, btn, lines = {"op": op, "host": h}, f"Audit {h} now", "Run the audit", [["Host", h]]
            if op == "backup_run":
                mode = str(args.get("mode") or "")
                if mode not in MODES:
                    raise Refused("mode is claude, full, desktop or sync")
                m = _dict(_dict(_dict(_dict(self._xdr("/api/v1/backups").get("hosts")).get(h)).get("modes")).get(mode))
                if not m.get("scheduled"):
                    raise Refused(f"the {mode} backup is not scheduled on {h}: switch it on first (setting backup.hosts)")
                p["mode"], title, btn = mode, f"Run the {mode} backup of {h} now", "Run the backup"
                lines.append(["Backup", mode])
        else:
            raise Refused("op is cycle, audit, backup_run or fixer_pass")
        return self._shown(self._card("op", title, lines, p, args.get("why"), button=btn))

    def t_propose_task(self, args, who, ip):
        tid, op = str(args.get("id") or ""), str(args.get("op") or "")
        if op not in ("dismiss", "restore", "refresh"):
            raise Refused("op is dismiss, restore or refresh")
        t = next((t for t in _dicts(self._src("cardinal", "/api/v1/tasks", "read_token_env").get("tasks")) if t.get("id") == tid), None)
        if not t:
            raise Refused(f"the AI fixer has no task {_cut(tid, 20)}")
        title = {"dismiss": "Dismiss a task of the AI fixer", "restore": "Restore a task of the AI fixer", "refresh": "Ask the AI fixer again"}[op]
        return self._shown(self._card("task", title, [["Host", ", ".join(map(str, t.get("hosts") or []))], ["Problem", _cut(t.get("text"), 300)]], {"id": tid, "op": op}, args.get("why"),
                                      warning="The problem itself stays: the AI fixer only stops showing it." if op == "dismiss" else "", button={"dismiss": "Dismiss", "restore": "Restore", "refresh": "Ask again"}[op]))

    # ------------------------------------------------------------ the click
    def recheck(self, card):
        """The guardrails again, on what is true now. Raises Refused; returns whether the password is needed."""
        p = card["payload"]
        if card["kind"] == "decision":
            a = self.decidable(self._action(p["id"]), p["decision"])
            if self.what(a) != p["what"]:
                raise Refused("this change is not the one the card showed")
            return False                                     # labxdr says when a decision needs the password
        if card["kind"] == "fix":
            why = guard.refuse(p["verb"], p["args"], p["host"], str(_dict(self._hosts().get(p["host"])).get("os") or ""))
            if why:
                raise Refused("the guardrails refuse this: " + why)
        if card["kind"] == "setting":
            return self.setting_changes(p["target"], p["changes"])[2]
        if card["kind"] == "service":
            return self.service_ok(p["service"], p["verb"])[0]
        return False

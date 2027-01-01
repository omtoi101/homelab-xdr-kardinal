"""Per-host backups: what you switched on (the `backup.hosts` setting, from the admin panel) vs what each agent reports it
has scheduled. A difference becomes a `config.change` / `backup.schedule` proposal that goes through the normal
approval gate; the agent then installs or removes a systemd timer running svc/backup's `lab-backup` as the host's user.
What a kind includes or keeps (the sync folders, extra excludes, retention) travels in that action's `options`, so a
change made in the console is again a request you approve, never a silent push.

Nothing here touches a host. The controller also:
  - writes rest-server's htpasswd (one user per enrolled host, plus `desktop`), with passwords DERIVED from each host's
    enrollment secret (crypto.backup_secrets): the agent derives the same, so no credential is ever sent for them;
  - hands each agent that needs it the rest-server URL and, sealed with its own secret, the shared repository's
    credentials (desktop look and home sync), plus the sha256 of each set the other hosts last published: clients
    refuse any other set (a poisoned i3 config would run commands at every login);
  - turns each new backup result an agent reports into an activity entry and a lab.event/1 backup.completed/failed;
  - for the console: each repository's size on the backup server (read API), and, with the console's own bearer
    (LABXDR_OPS_TOKEN), a read-only listing of snapshots and their folders (restic, run here with each repository's
    derived key; names, sizes and dates, never a file's content).
"""
import hashlib, json, os, re, secrets, subprocess, threading, time
from pathlib import Path

from . import client, crypto
from .store import HOST_RE, KEY_RE, utc, write_json

MODES = ("claude", "full", "desktop", "sync")
SCHEDULES = ("hourly", "daily", "weekly")
PLAYBOOK = "backup.schedule"
LABEL = {"claude": "Claude Code backup", "full": "full home backup", "desktop": "desktop look-and-feel sync", "sync": "home folder sync"}
DEFAULT_KEEP = [14, 8, 12]
SYNC_EXCLUDE = [".git", "node_modules", "__pycache__", ".venv", "*.pyc", ".cache", "*.tmp", "*.swp", "*~", ".DS_Store"]
SHARED = "shared"                 # the console's name for the shared repository (desktop look + home sync sets)

# The same rules as the agent's backup_options() (svc/xdr/agent/labagent.py; tests prove they agree).
DENY = (".ssh", ".gnupg", ".password-store", ".aws", ".azure", ".kube", ".docker", ".netrc", ".pki", ".local/share/keyrings",
        ".config/gh", ".config/rclone", ".claude", ".codex", ".mozilla", ".config/google-chrome", ".config/chromium")
PATH_RE = re.compile(r"[A-Za-z0-9 ._+@,()&'-]+(/[A-Za-z0-9 ._+@,()&'-]+)*")
PATTERN_RE = re.compile(r"[A-Za-z0-9 ._+@,()&'*?~\[\]/-]{1,200}")


def h12(*parts):
    return hashlib.md5("|".join(map(str, parts)).encode()).hexdigest()[:12]


def path_error(x):
    """'' if x is a folder (or file) under home that may be synced, else why not."""
    q = str(x).strip("/") if isinstance(x, str) else ""
    if not (q and len(q) <= 200 and PATH_RE.fullmatch(q) and not any(c in ("", ".", "..") for c in q.split("/"))):
        return f"{str(x)[:60]!r} is not a folder under home (relative, no '..')"
    if any(q == d or q.startswith(d + "/") or d.startswith(q + "/") for d in DENY):
        return f"{q!r} holds credentials and is never synced"
    return ""


def pattern_error(x):
    return "" if isinstance(x, str) and PATTERN_RE.fullmatch(x) and ".." not in x.split("/") else \
        f"{str(x)[:60]!r}: letters, digits, space . _ + @ , ( ) & ' * ? ~ [ ] / - only, no '..'"


def backup_options(mode, o):
    """(clean options, '') or (None, why). keep: [daily, weekly, monthly]; full/sync: exclude patterns; sync: paths, max_mb."""
    o = {} if o is None else o
    if not isinstance(o, dict) or set(o) - {"keep", "exclude", "paths", "max_mb"}:
        return None, "options: only keep, exclude, paths and max_mb"
    out = {}
    if "keep" in o:
        k = o["keep"]
        if not (isinstance(k, list) and len(k) == 3 and all(type(x) is int and 0 <= x <= 1000 for x in k)) or not any(k):
            return None, "keep must be [daily, weekly, monthly], whole numbers 0-1000, not all 0"
        out["keep"] = k
    if "exclude" in o:
        e = o["exclude"]
        if mode not in ("full", "sync") or not isinstance(e, list) or len(e) > 64 or any(pattern_error(x) for x in e):
            return None, "exclude: at most 64 names or paths (letters, digits, space . _ + @ , ( ) & ' * ? ~ [ ] / -), full and sync only"
        out["exclude"] = e
    if "paths" in o or mode == "sync":
        ps = o.get("paths")
        if mode != "sync" or not isinstance(ps, list) or not 1 <= len(ps) <= 64:
            return None, "paths: the sync folders, 1-64 of them, sync only"
        for x in ps:
            why = path_error(x)
            if why:
                return None, "paths: " + why
        out["paths"] = [str(x).strip("/") for x in ps]
    if "max_mb" in o:
        if mode != "sync" or type(o["max_mb"]) is not int or not 1 <= o["max_mb"] <= 102400:
            return None, "max_mb: 1-102400, sync only"
        out["max_mb"] = o["max_mb"]
    return out, ""


def options_sha(o):
    return hashlib.sha256(json.dumps(o or {}, sort_keys=True, separators=(",", ":")).encode()).hexdigest()[:16]


def cfg_of(cfg):
    b = cfg.get("backup") or {}
    sched = b.get("schedule") if isinstance(b.get("schedule"), dict) else {}
    ret = b.get("retention") if isinstance(b.get("retention"), dict) else {}
    keep = [ret.get(k, d) for k, d in zip(("daily", "weekly", "monthly"), DEFAULT_KEEP)]
    if not all(type(x) is int and 0 <= x <= 1000 for x in keep) or not any(keep):
        keep = list(DEFAULT_KEEP)
    lst = lambda v, d: list(v) if isinstance(v, list) else list(d)
    return {"url": os.environ.get(b.get("url_env") or "", "") or b.get("url") or "",
            "browse_url": os.environ.get(b.get("browse_url_env") or "", "") or b.get("browse_url") or "",
            "hosts": b.get("hosts") if isinstance(b.get("hosts"), dict) else {},
            "schedule": {m: sched.get(m) if sched.get(m) in SCHEDULES else "daily" for m in MODES},
            "desktop_source": str(b.get("desktop_source") or "").lower(),
            "htpasswd": b.get("htpasswd"),
            "keep": keep, "full_exclude": lst(b.get("full_exclude"), []),
            "sync_paths": lst(b.get("sync_paths"), []), "sync_exclude": lst(b.get("sync_exclude"), SYNC_EXCLUDE),
            "sync_max_mb": b.get("sync_max_mb") if type(b.get("sync_max_mb")) is int else 2048}


def desired(cfg, host):
    """{mode: the schedule it should run on, or None (off)}. A switch is true (the kind's schedule) or a schedule of its own."""
    c = cfg_of(cfg)
    want = c["hosts"].get(host) or {}
    if not isinstance(want, dict):
        return {m: None for m in MODES}
    out = {}
    for m in MODES:
        v = want.get(m)
        out[m] = c["schedule"][m] if v is True else (v if v in SCHEDULES else None)
    return out


def options_for(c, mode):
    """What a kind's timer should be told (only what differs from lab-backup's own defaults, so nothing churns)."""
    o = {}
    if mode in ("claude", "full", "desktop") and c["keep"] != DEFAULT_KEEP:
        o["keep"] = c["keep"]
    if mode == "full" and c["full_exclude"]:
        o["exclude"] = c["full_exclude"]
    if mode == "sync":
        o.update(paths=c["sync_paths"], exclude=c["sync_exclude"], max_mb=c["sync_max_mb"])
    return backup_options(mode, o)


def _hex(v, n):
    return v if isinstance(v, str) and re.fullmatch(r"[0-9a-f]{%d}" % n, v) else None


def sanitize(p):
    """The `backup` block of an agent poll -> bounded, typed fields (it comes from the host: treat it as untrusted)."""
    p = p if isinstance(p, dict) else {}
    num = lambda x: int(x) if isinstance(x, (int, float)) and not isinstance(x, bool) and 0 <= x < 1e15 else 0
    out = {"ready": bool(p.get("ready")), "why": str(p.get("why") or "")[:160], "homes": [], "scheduled": {}, "last": {}}
    for h in (p.get("homes") or [])[:8]:
        if isinstance(h, dict) and KEY_RE.match(str(h.get("home_key", ""))) and re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", str(h.get("user", ""))):
            out["homes"].append({"home_key": h["home_key"], "user": h["user"]})
    for m, s in (p.get("scheduled") or {}).items() if isinstance(p.get("scheduled"), dict) else ():
        if m in MODES and isinstance(s, dict):
            rec = {"user": str(s.get("user", ""))[:32], "schedule": s.get("schedule") if s.get("schedule") in SCHEDULES else "?",
                   "role": s.get("role") if s.get("role") in ("publish", "sync") else None}
            if "options_sha" in s:          # agents before 1.2 do not report it: their options are never judged
                rec["options_sha"] = _hex(s.get("options_sha"), 16) or ""
            out["scheduled"][m] = rec
    for m, r in (p.get("last") or {}).items() if isinstance(p.get("last"), dict) else ():
        if m in MODES and isinstance(r, dict):
            rec = {"ok": bool(r.get("ok")), "time": num(r.get("time")), "files": num(r.get("files")), "bytes": num(r.get("bytes")),
                   "snapshot": re.sub(r"[^0-9a-f]", "", str(r.get("snapshot", "")))[:16], "note": str(r.get("note", ""))[:200]}
            if r.get("role") in ("publish", "sync"):
                rec["role"] = r["role"]
            if _hex(r.get("sha256"), 64):
                rec["sha256"] = r["sha256"]
            out["last"][m] = rec
    u = p.get("usage")
    if isinstance(u, dict):
        clean_name = lambda n: "".join(ch for ch in str(n) if ch.isprintable() and ch not in "<>\"'`")[:80]
        top = [[clean_name(x[0]), num(x[1])] for x in (u.get("top") or [])[:40]
               if isinstance(x, list) and len(x) == 2 and isinstance(x[0], str) and x[0]]
        sync = {k: num(v) for k, v in list((u.get("sync") or {}).items())[:64]
                if isinstance(u.get("sync"), dict) and not path_error(k)} if isinstance(u.get("sync"), dict) else {}
        out["usage"] = {"time": num(u.get("time")), "home": num(u.get("home")), "top": top, "sync": sync, "partial": bool(u.get("partial")),
                        "user": str(u.get("user", ""))[:32] if re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", str(u.get("user", ""))) else ""}
    return out


class Backups:
    def __init__(self, ctl):
        self.ctl = ctl
        self._restic_slots = threading.BoundedSemaphore(2)
        self._cache, self._cache_lock = {}, threading.Lock()
        self._storage = {"time": 0, "busy": False, "data": None, "stale": False}

    # ------------------------------------------------------------ secrets
    def desktop_key(self):
        """The controller-held key of the shared repository (desktop look + home sync), created once, kept with the host secrets."""
        p = self.ctl.store.dir / "backup-desktop.key"
        try:
            return bytes.fromhex(p.read_text().strip())
        except (OSError, ValueError):
            pass
        k = secrets.token_bytes(32)
        tmp = p.with_name(f".{p.name}.{os.getpid()}.{secrets.token_hex(4)}")
        fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as fh:
            fh.write(k.hex())
        try:
            os.link(str(tmp), str(p))        # atomic create-if-absent: the CLI and the service never end up with two keys
        except FileExistsError:
            k = bytes.fromhex(p.read_text().strip())
        finally:
            os.unlink(str(tmp))
        return k

    def env_for(self, host):
        """What `lab-xdr backup-env HOST` prints for a manual restore: the same values the agent derives."""
        sec = self.ctl.store.secret_of(host)
        c = cfg_of(self.ctl.cfg)
        if sec is None:
            raise KeyError(host)
        b = crypto.backup_secrets(sec)
        url = c["url"].rstrip("/")
        scheme, _, rest = url.partition("://")
        d = crypto.backup_secrets(self.desktop_key())
        return {"RESTIC_REPOSITORY": f"rest:{scheme}://{host}:{b['rest_password']}@{rest}/{host}/" if url else "",
                "RESTIC_PASSWORD": b["repo_password"],
                "LAB_BACKUP_DESKTOP_REPOSITORY": f"rest:{scheme}://desktop:{d['rest_password']}@{rest}/desktop/" if url else "",
                "LAB_BACKUP_DESKTOP_PASSWORD": d["repo_password"]}

    def write_htpasswd(self):
        """rest-server's user list: every enrolled host + `desktop`. It reloads the file by itself (~30 s)."""
        path = cfg_of(self.ctl.cfg)["htpasswd"]
        if not path:
            return False
        lines = [crypto.htpasswd_line(h, crypto.backup_secrets(bytes.fromhex(a["secret"]))["rest_password"])
                 for h, a in sorted(self.ctl.store.agents.items()) if HOST_RE.match(h) and h != "desktop"]
        lines.append(crypto.htpasswd_line("desktop", crypto.backup_secrets(self.desktop_key())["rest_password"]))
        text = "\n".join(lines) + "\n"
        p = Path(path)
        try:
            if p.exists() and p.read_text() == text:
                return False
            p.parent.mkdir(parents=True, exist_ok=True)
            tmp = p.with_name(p.name + ".tmp")
            tmp.write_text(text)
            os.chmod(str(tmp), 0o644)        # rest-server reads it; it holds only salted-free hashes of random 256-bit passwords
            os.replace(str(tmp), str(p))
        except OSError as e:
            self.ctl.activity.add("backup", f"cannot write the backup server's user list: {e.strerror}", "labxdr", "MED")
            return False
        return True

    # ------------------------------------------------------------ poll in / out
    def on_poll(self, host, hs, p):
        """Store the agent's backup report; announce each new result (activity + lab.event/1). Under store.lock."""
        if "backup" not in p:
            return
        new = sanitize(p.get("backup"))
        old = (hs.get("backup") or {}).get("last") or {}
        for m, r in new["last"].items():
            if r["time"] and r["time"] != (old.get(m) or {}).get("time"):
                what = LABEL[m]
                if r["ok"]:
                    self.ctl.activity.add("backup", f"{what} ok: {r['files']} file(s), {r['bytes'] // 1048576} MiB" + (f" ({r['note']})" if r["note"] else ""), host, "INFO", mode=m)
                else:
                    self.ctl.activity.add("backup", f"{what} FAILED" + (f": {r['note']}" if r["note"] else ""), host, "MED", mode=m)
                self._storage["stale"] = True    # a run changed a repository: measure again soon, not in an hour
                self.ctl.store.emit("backup.completed" if r["ok"] else "backup.failed", source="backup", host=host, subject=f"lab-backup-{m}",
                                    severity=None if r["ok"] else "MED", data={"mode": m, "files": r["files"], "bytes": r["bytes"]})
        new["last_success"] = dict((hs.get("backup") or {}).get("last_success") or {})
        for m, r in new["last"].items():
            if r["ok"] and r["time"]:
                new["last_success"][m] = max(r["time"], new["last_success"].get(m, 0))
        if "usage" not in new and (hs.get("backup") or {}).get("usage"):
            new["usage"] = hs["backup"]["usage"]
        new["seen"] = time.time()
        hs["backup"] = new

    def sync_peers(self, host):
        """{peer: sha256} of every other host with sync switched on whose last sync run published a set."""
        out = {}
        for h, hs in self.ctl.store.state["hosts"].items():
            if h == host or not HOST_RE.match(str(h)) or not desired(self.ctl.cfg, h)["sync"]:
                continue
            last = ((hs.get("backup") or {}).get("last") or {}).get("sync") or {}
            if last.get("sha256"):
                out[h] = last["sha256"]
        return out

    def poll_extra(self, host, hs):
        """The `backup` block of the poll response: only for a host with a backup switched on or scheduled."""
        c = cfg_of(self.ctl.cfg)
        want = desired(self.ctl.cfg, host)
        sched = (hs.get("backup") or {}).get("scheduled") or {}
        if not c["url"] or not (any(want.values()) or sched):
            return None
        out = {"url": c["url"]}
        if client.https_only() and os.environ.get("LABXDR_BACKUP_HTTPS_URL") and (hs.get("client") or {}).get("tls"):
            out["url"] = os.environ["LABXDR_BACKUP_HTTPS_URL"]      # an agent that has the CA: its login no longer travels in the clear
        if want["desktop"] or "desktop" in sched or want["sync"] or "sync" in sched:
            src = c["desktop_source"]
            d = crypto.backup_secrets(self.desktop_key())
            secret = self.ctl.store.secret_of(host)
            box = crypto.seal(secret, json.dumps({"rest_password": d["rest_password"], "repo_password": d["repo_password"]}).encode())
            published = ((self.ctl.store.state["hosts"].get(src) or {}).get("backup") or {}).get("last", {}).get("desktop") or {}
            out["desktop"] = {"source": src, "sealed": box,
                              "sha256": published.get("sha256") if published.get("ok") and published.get("role") != "sync" else None}   # a set it copied is not one it published
        if want["sync"] or "sync" in sched:
            out["sync"] = {"peers": self.sync_peers(host) if want["sync"] else {}}
        return out

    # ------------------------------------------------------------ proposals
    def proposals(self):
        """(lab.action/1, finding, key) for every difference between what is switched on and what an agent runs."""
        c = cfg_of(self.ctl.cfg)
        out = []
        hosts = self.ctl.store.state["hosts"]
        names = set(c["hosts"]) | {h for h, hs in hosts.items() if (hs.get("backup") or {}).get("scheduled")}
        for host in sorted(n for n in names if HOST_RE.match(str(n))):
            hs = hosts.get(host) or {}
            rep = hs.get("backup") or {}
            want = desired(self.ctl.cfg, host)
            sched = rep.get("scheduled") or {}
            homes = rep.get("homes") or []
            for m in MODES:
                role = ("publish" if host == c["desktop_source"] else "sync") if m == "desktop" else None
                if want[m]:
                    if m == "desktop" and not c["desktop_source"]:
                        continue                 # nothing to sync from: the admin panel says so beside the toggle
                    opts, _why = options_for(c, m)
                    if opts is None:
                        continue                 # e.g. sync with no folders chosen: the Backups page says so
                    cur = sched.get(m)
                    same_opts = cur is not None and ("options_sha" not in cur or cur["options_sha"] == options_sha(opts))
                    if cur and cur.get("schedule") == want[m] and cur.get("role") == role and same_opts:
                        continue
                    key = homes[0]["home_key"] if homes else ""
                    args = {"playbook": PLAYBOOK, "mode": m, "enabled": True, "schedule": want[m], "home_key": key}
                    if role:
                        args["role"] = role
                    if opts:
                        args["options"] = opts
                    why = "" if rep.get("ready") or not hs.get("has_agent") else f" (the agent says: {rep.get('why') or 'not ready'})"
                    if cur and cur.get("schedule") == want[m] and cur.get("role") == role:
                        text = f"what the {LABEL[m]} on {host} includes or keeps was changed in the console; it applies once you approve" + why
                    elif cur:
                        was, now = (" as ".join(x for x in (s, {"publish": "the source", "sync": "a copy"}.get(r)) if x)
                                    for s, r in ((cur.get("schedule"), cur.get("role")), (want[m], role)))
                        text = f"{LABEL[m]} on {host} changes from {was} to {now}" + why
                    else:
                        text = (f"{LABEL[m]} is switched on for {host} but not scheduled there"
                                + (f" ({role} role)" if role else "") + f"; it would run {want[m]}" + why)
                    if m == "sync":
                        text += f" (folders: {', '.join(opts['paths'][:8])}{', ...' if len(opts['paths']) > 8 else ''})"
                    sev = "LOW"
                else:
                    if m not in sched:
                        continue
                    args = {"playbook": PLAYBOOK, "mode": m, "enabled": False, "home_key": ""}
                    text = f"{LABEL[m]} is switched off for {host} but still scheduled there"
                    sev = "INFO"
                aid = h12(host, "backup", m, json.dumps(args, sort_keys=True))
                action = {"schema": "lab.action/1", "id": aid, "created": utc(), "finding_id": h12(host, "backup-finding", m, args["enabled"]),
                          "host": host, "verb": "config.change", "args": args, "tier": 1, "requires_approval": True, "status": "proposed",
                          "rationale": text + ". A systemd timer runs svc/backup's lab-backup as the host's user; restic stores it on the lab's backup server"
                          + (" (home sync: nothing is ever deleted, and a file changed on two hosts keeps both versions)" if m == "sync" else "") + ".",
                          "rollback": "restores the previous timer state (lab-xdr rollback)"}
                finding = {"id": action["finding_id"], "area": "backup", "severity": sev, "text": text}
                out.append((action, finding, "backup"))
        return out

    def revive(self):
        """A backup switch on a host that could not do it yet (no restic, no agent, policy) became `manual`. Once the
        agent reports it can, ask again instead of leaving it stuck. Under store.lock; returns how many."""
        n = 0
        for rec in self.ctl.store.state["actions"].values():
            if rec["state"] == "manual" and (rec.get("finding") or {}).get("area") == "backup" and self.ctl._executable(rec["action"])[0]:
                self.ctl._set(rec, "new", note="the host's agent can do it now")
                n += 1
        return n

    def seen(self, seen):
        """Make reconcile judge backup records by the agent's last backup report (not by audits)."""
        for host, hs in self.ctl.store.state["hosts"].items():
            t = (hs.get("backup") or {}).get("seen")
            if t:
                seen.setdefault(host, {})["backup"] = t

    def summary(self, host, hs):
        rep = hs.get("backup") or {}
        want = desired(self.ctl.cfg, host)
        if not rep and not any(want.values()):
            return None
        last = rep.get("last") or {}
        return {"ready": rep.get("ready"), "why": rep.get("why"),
                "modes": {m: {"on": bool(want[m]), "scheduled": m in (rep.get("scheduled") or {}),
                              "schedule": ((rep.get("scheduled") or {}).get(m) or {}).get("schedule"),
                              "last_ok": (last.get(m) or {}).get("ok"),
                              "last": utc((last.get(m) or {})["time"]) if (last.get(m) or {}).get("time") else None,
                              "age": int(time.time() - last[m]["time"]) if (last.get(m) or {}).get("time") else None,
                              "note": (last.get(m) or {}).get("note") or None}
                          for m in MODES}}

    # ------------------------------------------------------------ the console's Backups page
    def view(self):
        """Everything the Backups page shows, from what the agents reported (read API: names, sizes, states; no secret)."""
        c = cfg_of(self.ctl.cfg)
        with self.ctl.store.lock:
            hosts = {h: hs.get("backup") or {} for h, hs in self.ctl.store.state["hosts"].items() if HOST_RE.match(str(h))}
            agents = {h for h, hs in self.ctl.store.state["hosts"].items() if hs.get("has_agent")}
            acts = self.ctl.store.state["actions"]
            # what was asked for each difference, so the page never says "waiting for you" about something that is not
            asked = {(a["host"], a["args"]["mode"]): {"id": a["id"], "state": acts[a["id"]]["state"]}
                     for a, _f, _k in self.proposals() if a["id"] in acts}
        out = {"hosts": {}, "settings": {k: c[k] for k in ("schedule", "desktop_source", "keep", "full_exclude", "sync_paths",
                                                           "sync_exclude", "sync_max_mb")},
               "defaults": {"keep": DEFAULT_KEEP, "sync_exclude": SYNC_EXCLUDE, "deny": list(DENY)},
               "server": bool(c["url"]), "browse": bool(c["browse_url"] or c["url"])}
        sync_opts, sync_why = options_for(c, "sync")
        out["sync_problem"] = "" if sync_opts is not None else sync_why
        for h in sorted(set(hosts) | set(c["hosts"])):
            rep = hosts.get(h) or {}
            want = desired(self.ctl.cfg, h)
            sched = rep.get("scheduled") or {}
            modes = {}
            for m in MODES:
                last = (rep.get("last") or {}).get(m) or {}
                opts, _ = options_for(c, m)
                cur = sched.get(m)
                role = ("publish" if h == c["desktop_source"] else "sync") if m == "desktop" else None
                modes[m] = {"want": want[m], "scheduled": cur.get("schedule") if cur else None,
                            "current": bool(cur) and cur.get("schedule") == want[m] and cur.get("role") == role and (
                                "options_sha" not in cur or opts is None or cur["options_sha"] == options_sha(opts)),
                            "request": asked.get((h, m)),
                            "last": {k: last.get(k) for k in ("ok", "time", "files", "bytes", "note", "snapshot")} if last else None,
                            "last_success": (rep.get("last_success") or {}).get(m)}
            out["hosts"][h] = {"agent": h in agents, "ready": rep.get("ready"), "why": rep.get("why"), "modes": modes,
                               "usage": rep.get("usage"), "seen": rep.get("seen")}
        st = self.storage()
        out["storage"] = st
        return out

    def storage(self):
        """What each repository takes on the backup server (restic stats --mode raw-data: after dedup and compression),
        measured in the background hourly, and again (at most every 2 minutes) after a host reports a new run.
        {"time", "repos": {name: bytes}, "total", "errors"} or None."""
        c = cfg_of(self.ctl.cfg)
        if not (c["browse_url"] or c["url"]):
            return None
        s = self._storage
        age = time.time() - s["time"]
        if not s["busy"] and (age > 3600 or (s["stale"] and age > 120)):
            s["busy"], s["stale"] = True, False
            threading.Thread(target=self._measure_storage, daemon=True, name="backup-storage").start()
        return s["data"]

    def _measure_storage(self):
        repos, errors = {}, {}
        try:
            for r in self.repos():
                try:
                    d = json.loads(self._restic(r, ["stats", "--mode", "raw-data"], timeout=300) or b"{}")
                    repos[r] = {"bytes": int(d.get("total_size") or 0), "blobs": int(d.get("total_blob_count") or 0),
                                "snapshots": int(d.get("snapshots_count") or 0),
                                "uncompressed": int(d.get("total_uncompressed_size") or 0)}
                except LookupError as e:
                    errors[r] = str(e)[:120]
                except (RuntimeError, TimeoutError, OSError, ValueError, subprocess.TimeoutExpired) as e:
                    errors[r] = (str(e) or type(e).__name__)[:120]
            self._storage["data"] = {"time": int(time.time()), "repos": repos, "total": sum(x["bytes"] for x in repos.values()),
                                     "errors": errors}
        finally:
            self._storage["time"] = time.time()
            self._storage["busy"] = False

    # ------------------------------------------------------------ browsing (read-only, the console's ops bearer)
    def _repo_env(self, repo):
        c = cfg_of(self.ctl.cfg)
        url = (c["browse_url"] or c["url"]).rstrip("/")
        if not url:
            raise LookupError("no backup server configured")
        scheme, _, rest = url.partition("://")
        if repo == SHARED:
            d = crypto.backup_secrets(self.desktop_key())
            user = "desktop"
        else:
            sec = self.ctl.store.secret_of(repo)
            if sec is None:
                raise LookupError("unknown host")
            d, user = crypto.backup_secrets(sec), repo
        cache = Path(self.ctl.store.dir) / "restic-cache"
        cache.mkdir(mode=0o700, exist_ok=True)
        return {"RESTIC_REPOSITORY": f"rest:{scheme}://{user}:{d['rest_password']}@{rest}/{user}/", "RESTIC_PASSWORD": d["repo_password"],
                "RESTIC_CACHE_DIR": str(cache), "HOME": str(self.ctl.store.dir), "PATH": os.environ.get("PATH", "/usr/bin:/bin")}

    def _restic(self, repo, args, limit=8 << 20, timeout=90):
        """restic with a fixed argv (no shell), this repository's derived key, bounded time and output."""
        env = self._repo_env(repo)
        if not self._restic_slots.acquire(timeout=30):
            raise TimeoutError("the backup browser is busy: try again")
        try:
            p = subprocess.run(["restic", "--no-lock", "--json", "--quiet"] + args, env=env, stdin=subprocess.DEVNULL,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout)
        except FileNotFoundError:
            raise LookupError("restic is not installed in the labxdr image")
        finally:
            self._restic_slots.release()
        if p.returncode != 0:
            err = p.stderr.decode("utf-8", "replace")
            err = re.sub(r"rest:[^\s]*@", "rest:<server>@", err)          # never echo a repository URL with its login
            if "does not exist" in err or "unable to open config" in err.lower() or "404" in err:
                raise LookupError("no backups in this repository yet")
            raise RuntimeError("restic failed: " + err.strip().splitlines()[-1][:200] if err.strip() else f"restic exited {p.returncode}")
        return p.stdout[:limit]

    def repos(self):
        self.ctl.reload_agents()                # a host enrolled from the CLI (another process) has a repository too
        with self.ctl.store.lock:
            names = sorted(h for h in self.ctl.store.agents if HOST_RE.match(h) and h != "desktop")
        return names + [SHARED]

    def _cached(self, key, ttl, fn):
        now = time.time()
        with self._cache_lock:
            hit = self._cache.get(key)
            if hit and (ttl is None or now - hit[0] < ttl):
                return hit[1]
        val = fn()
        with self._cache_lock:
            if len(self._cache) > 400:
                for k in sorted(self._cache, key=lambda k: self._cache[k][0])[:100]:
                    del self._cache[k]
            self._cache[key] = (now, val)
        return val

    def snapshots(self, repo):
        """The repository's snapshots, newest first: id, time, kind (from the lab-* tag), host, paths, size and file count."""
        if repo not in self.repos():
            raise LookupError("unknown repository")

        def load():
            doc = json.loads(self._restic(repo, ["snapshots"]) or b"[]")
            out = []
            for s in doc if isinstance(doc, list) else []:
                if not isinstance(s, dict):
                    continue
                tags = [t for t in s.get("tags") or [] if isinstance(t, str)]
                kind = next((t[4:] for t in tags if t.startswith("lab-")), "other")
                summ = s.get("summary") if isinstance(s.get("summary"), dict) else {}
                out.append({"id": str(s.get("id", ""))[:64], "short": str(s.get("short_id", ""))[:16], "time": str(s.get("time", ""))[:40],
                            "host": str(s.get("hostname", ""))[:63], "kind": kind[:20], "paths": [str(p)[:300] for p in (s.get("paths") or [])[:4]],
                            "bytes": summ.get("total_bytes_processed"), "files": summ.get("total_files_processed"),
                            "added": summ.get("data_added")})
            out.sort(key=lambda s: s["time"], reverse=True)
            return out
        return {"repo": repo, "snapshots": self._cached(("snaps", repo), 60, load)}

    def ls(self, repo, snap, path):
        """One folder of a snapshot: its direct children (name, type, size, mtime). Snapshots never change: cached."""
        if repo not in self.repos():
            raise LookupError("unknown repository")
        if not re.fullmatch(r"[0-9a-f]{8,64}", str(snap or "")):
            raise ValueError("bad snapshot id")
        path = "/" + "/".join(x for x in str(path or "/").split("/") if x)
        if len(path) > 1024 or "\x00" in path or any(x in (".", "..") for x in path.split("/")):
            raise ValueError("bad path")

        def load():
            raw = self._restic(repo, ["ls", snap, path], limit=16 << 20)
            entries, truncated = [], False
            for line in raw.decode("utf-8", "replace").splitlines():
                try:
                    n = json.loads(line)
                except ValueError:
                    continue
                if not isinstance(n, dict) or n.get("struct_type", "node") != "node" or n.get("message_type") == "snapshot":
                    continue
                p = str(n.get("path", "")).rstrip("/") or "/"
                if p == path or (os.path.dirname(p) or "/") != path:
                    continue                          # the folder itself, or (older restic) anything deeper
                if len(entries) >= 5000:
                    truncated = True
                    break
                entries.append({"name": str(n.get("name", ""))[:255], "type": n.get("type") if n.get("type") in ("file", "dir", "symlink") else "other",
                                "size": n.get("size") if isinstance(n.get("size"), int) else None, "mtime": str(n.get("mtime", ""))[:40]})
            entries.sort(key=lambda e: (e["type"] != "dir", e["name"].lower()))
            return {"entries": entries, "truncated": truncated}
        d = self._cached(("ls", repo, snap, path), None, load)
        return {"repo": repo, "snapshot": snap, "path": path, **d}

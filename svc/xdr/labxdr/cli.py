"""lab-xdr: the lab's XDR controller (runs on the server).

  serve                     HTTP API for agents + scheduler + approval poller (the systemd service)
  cycle                     run one analysis cycle now (offline-safe; also processes queued commands)
  install-command [HOST]    the line to paste on a client (--windows: for a Windows PC). With HOST: one use, valid 1 h,
                            enrolls it under that name.
                            Without: updates (or repairs) a host that is already enrolled
  enroll HOST [--controller URL] [--out FILE] [--rotate]   print a host's agent config, with its secret (keep it
                            secret). A known host keeps its secret; --rotate makes a new one, which cuts off its running
                            agent and changes its backup repository's password (`restic key add` the new one first)
  revoke HOST               forget a host's secret (its agent is refused from then on)
  agents                    enrolled hosts, last poll, capabilities
  actions [--state S] [--host H] [--json]       action records
  show ID                   one record with its history
  approve ID --code CODE    approve on the controller (the code is in the request message)
  reject ID --code CODE
  rollback ID               ask (with approval, like any change) to undo an executed action
  audit-now HOST            ask a host's agent to audit on its next poll
  backup-run HOST --mode M  run an already-scheduled backup (claude|full|desktop|sync) on HOST now; refused for any
                            mode not scheduled there, so it only fires what was already approved to run unattended
  ingest PATH...            load lab.audit/1 reports of hosts without an agent (e.g. a lab-audit-run.sh run dir)
  log [--host H] [--kind K] [--severity S] [-n N] [--follow] [--json]   the activity log, readable
  metrics                   print the Prometheus exposition
  ledger-verify             check the hash chain of the decision ledger
  check                     validate config, bridge, chat backend, data dir
  backup-env HOST [--desktop]   print the restic environment of HOST's backups (for a restore: keep it secret);
                            the same values its agent derives from its secret. --desktop: the shared desktop repository
  backup-htpasswd           write the backup server's user list now (labxdr also does it every cycle)

Config: --config or $LABXDR_CONFIG (default /etc/labxdr/config.json). Secrets only in the environment.
"""
import argparse, getpass, json, os, signal, sys, time

from . import chat as chatmod
from . import client
from . import config as cfgmod
from . import metrics
from .pipeline import Controller
from .store import utc, write_json


def _ctl(a):
    return Controller(cfgmod.load(a.config))


_wildcard = client.wildcard


def main(argv=None):
    p = argparse.ArgumentParser(prog="lab-xdr", description=__doc__.split("\n")[0])
    p.add_argument("--config", default=None)
    sp = p.add_subparsers(dest="cmd", required=True)
    sp.add_parser("serve"); sp.add_parser("cycle"); sp.add_parser("agents"); sp.add_parser("metrics"); sp.add_parser("ledger-verify"); sp.add_parser("check")
    s = sp.add_parser("enroll"); s.add_argument("host"); s.add_argument("--controller"); s.add_argument("--out")
    s.add_argument("--home", action="append", default=[], help="home dir the agent audits (repeatable; default the agent user's)")
    s.add_argument("--rotate", action="store_true", help="a new secret for a host that already has one")
    s = sp.add_parser("install-command"); s.add_argument("host", nargs="?"); s.add_argument("--windows", action="store_true")
    sp.add_parser("trust-command", help="the line that makes a Linux device without the agent trust the lab's HTTPS")
    s = sp.add_parser("revoke"); s.add_argument("host")
    s = sp.add_parser("backup-env"); s.add_argument("host"); s.add_argument("--desktop", action="store_true")
    sp.add_parser("backup-htpasswd")
    sp.add_parser("wazuh-enroll", help="where installers put new Wazuh agents: {manager, version} (no secret)")
    s = sp.add_parser("actions"); s.add_argument("--state"); s.add_argument("--host"); s.add_argument("--json", action="store_true")
    s = sp.add_parser("show"); s.add_argument("id")
    for c in ("approve", "reject"):
        s = sp.add_parser(c); s.add_argument("id"); s.add_argument("--code", required=True)
    s = sp.add_parser("rollback"); s.add_argument("id")
    s = sp.add_parser("audit-now"); s.add_argument("host")
    s = sp.add_parser("backup-run"); s.add_argument("host"); s.add_argument("--mode", required=True, choices=["claude", "full", "desktop", "sync"])
    s = sp.add_parser("ingest"); s.add_argument("paths", nargs="+")
    s = sp.add_parser("log"); s.add_argument("--host"); s.add_argument("--kind"); s.add_argument("--severity", choices=["HIGH", "MED", "LOW", "INFO"])
    s.add_argument("-n", type=int, default=50); s.add_argument("--since"); s.add_argument("--follow", "-f", action="store_true"); s.add_argument("--json", action="store_true")
    a = p.parse_args(argv)
    ctl = _ctl(a)

    if a.cmd == "serve":
        import threading
        from .server import serve
        stop = threading.Event()
        # systemd stop / docker stop send SIGTERM: shut down through serve()'s normal path (flush state, release
        # serve.lock) instead of dying mid-write. Without a handler, python as a container's PID 1 ignores SIGTERM.
        signal.signal(signal.SIGTERM, lambda *_: stop.set())
        serve(ctl, stop)
        return 0
    if a.cmd == "cycle":
        fd = ctl.store.claim_lock("cli", wait=600)
        if fd is None:
            ctl.enqueue({"op": "cycle", "by": getpass.getuser(), "at": utc()})
            print(f"the controller service is running: it runs the cycle itself within ~{_apply_secs(ctl)}s "
                  "(follow it with `lab-xdr log -f`)", file=sys.stderr)
            print(json.dumps({"queued": "cycle"}))
            return 0
        try:                                 # offline: this process is the one writer while it holds the lock
            ctl.store.reload()
            print(json.dumps(ctl.run_cycle("cli")))
        finally:
            os.close(fd)
        return 0
    if a.cmd == "wazuh-enroll":
        from . import wazuh_alerts
        print(json.dumps(wazuh_alerts.enrollment(ctl.cfg) or {}))
        return 0
    if a.cmd == "enroll":
        try:
            controller = client.public_url(ctl.cfg, a.controller)
        except ValueError as e:
            print(f"lab-xdr: {e}", file=sys.stderr)
            return 2
        host = a.host.lower()
        if host in ctl.store.agents and not a.rotate:
            print(f"{host} is enrolled already: same secret (--rotate for a new one)", file=sys.stderr)
        cfg = client.agent_config(ctl.cfg, host, ctl.store.enroll(host, rotate=a.rotate), controller, a.home)
        if a.out:
            write_json(a.out, cfg)
            print(f"wrote {a.out} (mode 600). Copy it to the host as /etc/labagent/agent.json (Windows: C:\\ProgramData\\labagent\\agent.json)", file=sys.stderr)
        else:
            print(json.dumps(cfg, indent=1))
            print("^ the agent config holds the host secret: copy it over SSH, never paste it into chat", file=sys.stderr)
        return 0
    if a.cmd == "install-command":
        try:
            if not a.host:
                print(ctl.clients.windows_command() if a.windows else ctl.clients.command())
                return 0
            d = ctl.clients.mint(a.host, getpass.getuser())
        except ValueError as e:
            print(f"lab-xdr: {e}", file=sys.stderr)
            return 2
        print(d["windows_command"] if a.windows else d["command"])
        print(f"^ run it on {d['host']}{' in PowerShell as administrator' if a.windows else ''} within {client.TOKEN_TTL // 60} minutes; it works once"
              + (" (already enrolled: it keeps its key, backups and history)" if d["known"] else ""), file=sys.stderr)
        return 0
    if a.cmd == "trust-command":
        line = ctl.clients.trust_command()
        if not line:
            print("lab-xdr: HTTPS is off here, or Caddy has not made its certificate yet", file=sys.stderr); return 1
        print(line); return 0
    if a.cmd == "backup-env":
        try:
            env = ctl.backups.env_for(a.host.lower())
        except KeyError:
            print(f"lab-xdr: {a.host} is not enrolled", file=sys.stderr); return 1
        if not env["RESTIC_REPOSITORY"]:
            print("lab-xdr: no backup server URL configured (backup.url / LABXDR_BACKUP_URL)", file=sys.stderr); return 1
        keys = ("LAB_BACKUP_DESKTOP_REPOSITORY", "LAB_BACKUP_DESKTOP_PASSWORD") if a.desktop else ("RESTIC_REPOSITORY", "RESTIC_PASSWORD")
        names = ("RESTIC_REPOSITORY", "RESTIC_PASSWORD")
        print("# restore with: restic snapshots / restic restore latest --tag lab-full --target DIR (keep this secret)", file=sys.stderr)
        for k, n in zip(keys, names):
            print(f"export {n}='{env[k]}'")
        return 0
    if a.cmd == "backup-htpasswd":
        changed = ctl.backups.write_htpasswd()
        path = ctl.cfg.get("backup", {}).get("htpasswd")
        print(f"{path or '(backup.htpasswd not configured)'}: {'written' if changed else 'unchanged'}")
        return 0
    if a.cmd == "revoke":
        print("revoked" if ctl.store.revoke(a.host) else "no such host")
        return 0
    if a.cmd == "agents":
        st = ctl.store.state["hosts"]
        for host in sorted(set(ctl.store.agents) | set(st)):
            hs = st.get(host, {})
            seen = f"{int(time.time() - hs['last_seen'])}s ago" if hs.get("last_seen") else "never"
            caps = ",".join((hs.get("capabilities") or {}).get("verbs", [])) or "-"
            print(f"{host:<18} {'enrolled' if host in ctl.store.agents else 'report-only':<11} poll {seen:<12} audit {utc(hs['last_audit']) if hs.get('last_audit') else 'never':<21} {caps}")
        return 0
    if a.cmd == "actions":
        rows = [r for r in ctl.store.state["actions"].values() if (not a.state or r["state"] == a.state) and (not a.host or r["action"]["host"] == a.host)]
        rows.sort(key=lambda r: ({"HIGH": 0, "MED": 1}.get(r["finding"].get("severity"), 2), r["action"]["host"], r["action"]["verb"]))
        if a.json:
            print(json.dumps([ctl.store.action_doc(r) for r in rows], indent=1))
            return 0
        for r in rows:
            x = r["action"]
            print(f"{x['id']}  {r['state']:<10} {r['finding'].get('severity', '?'):<4} {x['host']:<16} t{x['tier']} {x['verb']:<20} {r['finding'].get('text', '')[:70]}")
        print(f"{len(rows)} record(s)", file=sys.stderr)
        return 0
    if a.cmd == "show":
        r = ctl.store.state["actions"].get(a.id)
        if not r:
            print("no such action", file=sys.stderr)
            return 1
        print(json.dumps({k: v for k, v in r.items() if k not in ("job",)}, indent=1))
        return 0
    if a.cmd == "backup-run":
        ctl.enqueue({"op": "backup_run", "host": a.host, "mode": a.mode, "by": getpass.getuser(), "at": utc()})
        print(f"queued backup-run {a.mode} on {a.host}: the host runs it on its next poll (refused if {a.mode} is not scheduled there)")
        return 0
    if a.cmd in ("approve", "reject", "rollback", "audit-now"):
        op = {"audit-now": "audit"}.get(a.cmd, a.cmd)
        cmd = {"op": op, "id": getattr(a, "id", None), "code": getattr(a, "code", None), "host": getattr(a, "host", None), "by": getpass.getuser(), "at": utc()}
        ctl.enqueue(cmd)
        print(f"queued {a.cmd}: the running controller applies it within ~{ctl.cfg['chat'].get('poll_seconds', 20)}s (or run `lab-xdr cycle`)")
        return 0
    if a.cmd == "ingest":
        fd = ctl.store.claim_lock("cli", wait=600)
        if fd is None:
            return _ingest_via_inbox(ctl, a.paths)
        try:
            ctl.store.reload()
            n = ctl.ingest(a.paths)
            ctl.store.save()
        finally:
            os.close(fd)
        print(f"{n} changed report(s) ingested; run `lab-xdr cycle` (or wait for the service) to act on them")
        return 0
    if a.cmd == "log":
        return show_log(ctl, a)
    if a.cmd == "metrics":
        sys.stdout.write(metrics.render(ctl))
        return 0
    if a.cmd == "ledger-verify":
        ok, n, bad = ctl.store.verify_ledger()
        print(f"ledger: {n} record(s), " + ("chain intact" if ok else f"BROKEN at line {bad}: {ctl.store.ledger_problem}"))
        return 0 if ok else 1
    if a.cmd == "check":
        return check(ctl)
    return 2


def _apply_secs(ctl):
    return int(float(ctl.cfg["chat"].get("poll_seconds", 20)) + float(ctl.cfg.get("debounce_seconds", 20)))


def _ingest_via_inbox(ctl, paths):
    """The service is running: hand the reports to its inbox and ask it for a cycle, rather than writing state.json
    from this process (the service would overwrite it at its next flush)."""
    import re, secrets, shutil
    from pathlib import Path
    inbox = ctl.cfg.get("inbox")
    if not inbox:
        print("lab-xdr: the controller service is running and has no `inbox` configured: set `inbox` in its config "
              "(the compose stack does), or stop the service to ingest directly", file=sys.stderr)
        return 2
    files, unreadable = [], []
    for p in map(Path, paths):
        if p.is_dir():        # what lab-audit-run.sh writes, as both wrappers pick it (not masscan.json & co)
            files += sorted(f for f in p.glob("*lab-audit-*.json") if not f.name.endswith(".tldr.json"))
        elif p.is_file():
            files.append(p)
        else:
            unreadable.append(str(p))
    for f in list(files):
        if not os.access(str(f), os.R_OK):
            files.remove(f)
            unreadable.append(str(f))
    if unreadable:
        print(f"lab-xdr: cannot read (or no such file): {' '.join(unreadable)}", file=sys.stderr)
    if not files:
        print(f"lab-xdr: no report found in: {' '.join(paths)} (a run directory contributes its *lab-audit-*.json)", file=sys.stderr)
        return 1
    Path(inbox).mkdir(parents=True, exist_ok=True)
    for f in files:
        # the inbox reads *.json and keys a report on the name before "-lab-audit-": keep that, end in .json, and never
        # overwrite a report with the same name from another directory
        stem = re.sub(r"[^A-Za-z0-9._-]", "-", f.name[:-5] if f.name.endswith(".json") else f.name)[:150] or "report"
        dst = Path(inbox) / f"{stem}.json"
        while dst.exists():
            dst = Path(inbox) / f"{stem}.{secrets.token_hex(3)}.json"
        tmp = dst.with_name("." + dst.name + ".part")     # the inbox globs *.json: never let it see a half-copied file
        shutil.copyfile(str(f), str(tmp))
        os.chmod(str(tmp), 0o600)
        os.replace(str(tmp), str(dst))
    ctl.enqueue({"op": "cycle", "by": getpass.getuser(), "at": utc()})
    print(f"{len(files)} report(s) handed to the running service (inbox {inbox}); it ingests them within ~{_apply_secs(ctl)}s")
    return 0


def show_log(ctl, a):
    """Reads activity.jsonl itself (the service may be running in another process)."""
    from .activity import fmt
    path = ctl.store.dir / "activity.jsonl"
    rank = {"HIGH": 0, "MED": 1, "LOW": 2, "INFO": 3}

    def keep(r):
        return (not a.host or r.get("host") == a.host) and (not a.kind or r.get("kind") == a.kind) and (not a.since or r.get("ts", "") >= a.since) \
            and (not a.severity or rank.get(r.get("severity"), 3) <= rank[a.severity])

    def emit(r):
        print(json.dumps(r, sort_keys=True) if a.json else fmt(r), flush=True)
    rows = []
    for p in sorted(path.parent.glob("activity.jsonl.*"), key=lambda p: -int(p.suffix[1:]) if p.suffix[1:].isdigit() else 0) + [path]:
        try:
            with open(p, encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    try:
                        r = json.loads(line)
                    except ValueError:
                        continue
                    if keep(r):
                        rows.append(r)
        except OSError:
            continue
    for r in rows[-a.n:]:
        emit(r)
    if not a.follow:
        return 0
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            fh.seek(0, 2)
            while True:
                line = fh.readline()
                if not line:
                    time.sleep(0.5)
                    if not path.exists() or path.stat().st_size < fh.tell():      # rotated
                        fh.close(); fh = open(path, encoding="utf-8", errors="replace")
                    continue
                try:
                    r = json.loads(line)
                except ValueError:
                    continue
                if keep(r):
                    emit(r)
    except KeyboardInterrupt:
        return 0


def check(ctl):
    cfg, ok = ctl.cfg, True

    def say(good, msg):
        nonlocal ok
        ok &= good
        print(("ok   " if good else "FAIL ") + msg)
    say(os.path.exists(cfg["bridge"]), f"bridge at {cfg['bridge']}")
    say(os.access(str(ctl.store.dir), os.W_OK), f"data dir {ctl.store.dir} writable")
    mode = os.stat(str(ctl.store.dir)).st_mode & 0o777
    say(mode & 0o077 == 0, f"data dir mode {oct(mode)} (want 700: it holds host secrets)")
    host = cfg["listen"].rpartition(":")[0]
    published = os.environ.get("LABXDR_PUBLISHED_ON", "")      # set by deploy/docker-compose.yml to ${LAB_BIND}
    if _wildcard(host) and published:
        # Inside a container: the process must listen on 0.0.0.0, and Docker publishes the port on one host address.
        say(not _wildcard(published), f"listen {cfg['listen']} inside a container, published on {published} only (LAN/WireGuard)")
    else:
        say(not _wildcard(host), f"listen {cfg['listen']} is a specific address (LAN/WireGuard only)")
    try:
        say(True, f"agents connect to {client.public_url(cfg)}" + (" only" if client.https_only() else ""))
    except ValueError as e:
        say(False, str(e))
    try:
        b = chatmod.make(cfg)
        say(True, f"chat backend {cfg['chat']['backend']} configured" + ("" if b.can_approve else " (notify only: approve with `lab-xdr approve`)"))
    except chatmod.ChatError as e:
        say(False, f"chat backend: {e}")
    if cfg["approval"]["require_from_tier"] > 1:
        print("warn tier-1 actions are auto-approved by this config (approval.require_from_tier > 1); agents still refuse them unless their policy allows it")
    say(len(ctl.store.agents) > 0 or bool(cfg.get("inbox")), f"{len(ctl.store.agents)} enrolled agent(s)")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())

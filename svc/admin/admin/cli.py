"""lab-admin: the lab's admin panel.

  serve            run the HTTP server (the container entrypoint)
  check            config, token, the overrides dir, Docker (through the proxy), Prometheus, the XDR ops token
  overview         print the monitoring overview JSON once
  audit [-n N]     print the newest audit log entries
  verify-audit     check the audit log's hash chain (exit 1 if broken)
  hash-password    read a password (stdin, or prompted) and print its LAB_ADMIN_PASSWORD_HASH / LAB_VIEW_PASSWORD_HASH

Config: --config or $LAB_ADMIN_CONFIG (default /etc/lab-admin/config.json). Secrets only in the environment.
"""
import argparse
import json
import os
import sys

from . import config as cfgmod


def main(argv=None):
    p = argparse.ArgumentParser(prog="lab-admin", description=__doc__.split("\n")[0])
    p.add_argument("--config", default=None)
    sp = p.add_subparsers(dest="cmd")
    for c in ("serve", "check", "overview", "verify-audit"):
        sp.add_parser(c)
    a_audit = sp.add_parser("audit")
    a_audit.add_argument("-n", type=int, default=50)
    sp.add_parser("hash-password")
    a = p.parse_args(argv)
    cmd = a.cmd or "serve"
    if cmd == "hash-password":
        from .auth import hash_password
        if sys.stdin.isatty():
            import getpass
            pw = getpass.getpass("password: ")
            if pw != getpass.getpass("again: "):
                print("lab-admin: the two passwords differ", file=sys.stderr); return 1
        else:
            pw = sys.stdin.readline().rstrip("\n")
        if len(pw) < 10:
            print("lab-admin: use at least 10 characters", file=sys.stderr); return 1
        print(hash_password(pw))
        return 0
    try:
        cfg = cfgmod.load(a.config)
    except (OSError, ValueError) as e:
        print(f"lab-admin: cannot load config ({a.config or '$LAB_ADMIN_CONFIG'}): {e}", file=sys.stderr)
        return 2
    if cmd in ("audit", "verify-audit"):
        from .store import Store
        st = Store(cfg)
        if cmd == "audit":
            for e in reversed(st.audit_tail(a.n)):
                print(json.dumps(e, sort_keys=True))
            return 0
        ok, n, bad = st.verify_audit()
        print(f"audit log: {n} record(s), " + ("chain intact" if ok else f"BROKEN at line {bad}"))
        return 0 if ok else 1
    if cmd == "check":
        return check(cfg)
    try:
        if cmd == "serve":
            from .server import serve
            serve(cfg)
            return 0
        from .server import Controller
        print(json.dumps(Controller(cfg).monitor.overview(), indent=1, default=str))
        return 0
    except ValueError as e:                     # no / weak token: say so, never a traceback
        print(f"lab-admin: {e}", file=sys.stderr)
        return 2


def check(cfg):
    from .auth import MIN_TOKEN
    from .docker import Docker, DockerError
    from .monitor import prometheus_view
    from .store import Store
    ok = True

    def say(good, msg):
        nonlocal ok
        ok &= bool(good)
        print(("ok   " if good else "FAIL ") + msg)

    host = cfg["listen"].rpartition(":")[0].strip("[]")
    published = os.environ.get("LAB_ADMIN_PUBLISHED_ON", "")
    wild = lambda h: (h or "").strip("[]") in ("", "0.0.0.0", "::", "*")      # noqa: E731
    if wild(host) and published:
        say(not wild(published), f"listen {cfg['listen']} in a container, published on {published} only")
    else:
        say(not wild(host), f"listen {cfg['listen']} is a specific address")
    tok = cfgmod.secret(cfg, "token_env")
    say(len(tok) >= MIN_TOKEN, f"{cfg['token_env']} is set (at least {MIN_TOKEN} characters)")
    st = Store(cfg)
    why = st.writable()
    say(not why, f"overrides dir {cfg['overrides_dir']} is writable" + (f" ({why})" if why else ""))
    a_ok, n, bad = st.verify_audit()
    say(a_ok, f"audit log: {n} record(s), " + ("chain intact" if a_ok else f"BROKEN at line {bad}"))
    for t, path in (cfg.get("base_configs") or {}).items():
        print(("ok   " if os.path.exists(path) else "note ") + f"base config of {t}: {path}" + ("" if os.path.exists(path) else " missing (the panel shows defaults)"))
    d = Docker(cfg["docker"]["base"], 5, cfg["docker"].get("project"))
    try:
        cs = d.containers()
        say(True, f"docker proxy {cfg['docker']['base']}: project {d.project}, {len(cs)} container(s)")
    except DockerError as e:
        say(False, f"docker proxy: {e}")
    pv = prometheus_view(cfg.get("prometheus"), 5)
    print(("ok   " if pv["available"] else "note ") + f"prometheus {cfg.get('prometheus')}: " + ("reachable" if pv["available"] else pv["error"]))
    print(("ok   " if cfgmod.secret(cfg["xdr"], "ops_token_env") else "note ") + "XDR ops token " + ("set" if cfgmod.secret(cfg["xdr"], "ops_token_env") else "not set: the XDR tab cannot queue work"))
    c = cfg["chat"]
    key = bool(cfgmod.secret(c, "key_env"))
    print(("ok   " if key and c.get("enabled") else "note ") + (f"assistant: {c['base']}, models " + ", ".join(m for t in c["tiers"].values() for m in t["models"]) if key and c.get("enabled")
          else "assistant: switched off (chat.enabled)" if not c.get("enabled") else f"assistant: no model yet ({c['key_env']} is not set)"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())

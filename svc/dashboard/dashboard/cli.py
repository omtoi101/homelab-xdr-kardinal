"""lab-dashboard: the lab's read-only web front door.

  serve                     run the HTTP server (the systemd service / container entrypoint)
  overview                  print the aggregated overview JSON once and exit (no server)
  metrics                   print the Prometheus exposition once and exit
  check                     validate config, the spool path and every service health URL

Config: --config or $LAB_DASHBOARD_CONFIG (default /etc/lab-dashboard/config.json). Secrets only in the environment.
"""
import argparse
import json
import os
import sys

from . import config as cfgmod
from . import metrics, sources


def main(argv=None):
    p = argparse.ArgumentParser(prog="lab-dashboard", description=__doc__.split("\n")[0])
    p.add_argument("--config", default=None)
    sp = p.add_subparsers(dest="cmd")
    sp.add_parser("serve")
    sp.add_parser("overview")
    sp.add_parser("metrics")
    sp.add_parser("check")
    a = p.parse_args(argv)
    cmd = a.cmd or "serve"

    try:
        cfg = cfgmod.load(a.config)
    except (OSError, ValueError, json.JSONDecodeError) as e:
        print(f"lab-dashboard: cannot load config ({a.config or '$LAB_DASHBOARD_CONFIG'}): {e}", file=sys.stderr)
        return 2

    if cmd == "serve":
        from .server import serve
        serve(cfg)
        return 0
    if cmd == "overview":
        print(json.dumps(sources.build_overview(cfg), indent=1))
        return 0
    if cmd == "metrics":
        sys.stdout.write(metrics.render(cfg))
        return 0
    if cmd == "check":
        return check(cfg)
    p.print_help()
    return 2


def check(cfg):
    ok = True

    def say(good, msg):
        nonlocal ok
        ok &= good
        print(("ok   " if good else "FAIL ") + msg)

    wildcard = lambda h: str(h or "").strip().strip("[]").lower() in ("", "0.0.0.0", "::", "*")   # noqa: E731
    host = cfg["listen"].rpartition(":")[0]
    published = os.environ.get("LAB_DASHBOARD_PUBLISHED_ON", "")     # set by deploy/docker-compose.yml to ${LAB_BIND}
    if wildcard(host) and published:
        say(not wildcard(published), f"listen {cfg['listen']} inside a container, published on {published} only (LAN/WireGuard)")
    else:
        say(not wildcard(host), f"listen {cfg['listen']} is a specific address (LAN/WireGuard only, never 0.0.0.0)")
    dirs = sources.spool_dirs(cfg.get("spool"))
    say(bool(dirs), "spool configured")
    for d in dirs:
        say(os.path.isdir(d), f"spool dir {d} exists")
        if os.path.isdir(d):
            bad = []
            for name in sorted(os.listdir(d)):
                if name.startswith("events-") and name.endswith(".jsonl") and not os.access(os.path.join(d, name), os.R_OK):
                    bad.append(name)
            say(not bad, f"spool dir {d}: every events file is readable" + (f" (not: {', '.join(bad[:5])})" if bad else ""))
    tok = cfgmod.token(cfg)
    print(("ok   api token set (" + cfg.get("token_env", "") + ")") if tok else "note no api token: the LAN bind is the only control (fine for a trusted LAN/VPN)")
    xc = cfg.get("xdr") or {}
    if xc.get("base"):
        s = sources.xdr_summary(cfg, int(cfg.get("upstream_timeout", 5)))
        say(True, f"xdr {xc['base']}: " + ("reachable" if s.get("available") else f"NOT reachable ({s.get('error')}) -- the page still loads, host/finding tiles stay empty"))
    for svc in cfg.get("services") or []:
        if not svc.get("health"):
            continue
        h = sources.health_check(svc["health"], int(cfg.get("upstream_timeout", 5)))
        print(f"{'ok  ' if h['up'] else 'down'} service {svc.get('name'):<20} {svc['health']} -> " + (f"{h['status']} {h['ms']}ms" if h["up"] else (h["error"] or "down")))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())

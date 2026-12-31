"""lab-tldr command line. See README.md for every option."""
import argparse
import json
import os
import subprocess
import sys

from . import __version__, config, llama, reduce, usage

COMMANDS = ("run", "wrap", "endpoints", "enable", "disable", "set", "add", "remove", "probe", "config", "stats", "tui")


def _load(args):
    config.load_env_files()
    return config.Config.load(getattr(args, "config", None))


def _err(msg):
    print("lab-tldr: " + msg, file=sys.stderr)
    return 2


def _endpoint_rows(cfg, probes=None):
    rows = []
    for e in cfg.endpoints:
        p = (probes or {}).get(e["name"])
        live = "-" if p is None else (("up n_ctx=%s %dms" % (p["n_ctx"] or "?", p["ms"] or 0)) if p["ok"] else p["state"] + (": " + p["error"] if p["error"] else ""))
        rows.append("%-3s %-9s %-34s ctx %-6d %-11s key %-5s %s" % (
            "ON" if e["enabled"] else "off", e["name"], config.effective_url(e), e["ctx"], "+".join(e["roles"]),
            config.key_state(e) + (":" + e["key_env"] if e["key_env"] else ""), live))
    return rows


def cmd_run(args, cfg):
    if args.file in (None, "-"):
        if sys.stdin.isatty():
            return _err("nothing to read: pass a FILE, or pipe a log into stdin")
        text, name = sys.stdin.buffer.read().decode("utf-8", "replace"), "stdin"
    else:
        try:
            with open(args.file, "rb") as f:
                text = f.read().decode("utf-8", "replace")
        except OSError as e:
            return _err("cannot read %s: %s" % (args.file, e))
        name = os.path.basename(args.file)
    return _emit(args, cfg, text, name)


def cmd_wrap(args, cfg):
    cmd = [c for c in args.command if c != "--"]
    if not cmd:
        return _err("usage: lab-tldr wrap [options] -- COMMAND [ARGS...]")
    try:
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    except OSError as e:
        return _err("cannot run %s: %s" % (cmd[0], e))
    code = _emit(args, cfg, p.stdout.decode("utf-8", "replace"), os.path.basename(cmd[0]))
    print("[exit code %d]" % p.returncode)
    return p.returncode or code


def _emit(args, cfg, text, name):
    if args.use_pct is not None:
        cfg.set_setting("use_pct", args.use_pct)
    if args.max_chunks is not None:
        cfg.set_setting("max_chunks", args.max_chunks)
    if args.max_in is not None:
        cfg.set_setting("max_in", args.max_in)
    force = [x.strip().lower() for x in (args.use or "").split(",") if x.strip()] or None
    for f in force or []:
        try:
            cfg.get(f)
        except KeyError as e:
            return _err(str(e.args[0]))
    log = (lambda m: print("lab-tldr: " + m, file=sys.stderr)) if args.verbose else None
    r = reduce.digest(text, cfg, name=name, words=args.words, force=force, no_llm=args.no_llm, fresh=args.fresh,
                      dry=args.dry_run, log=log)
    if args.json:
        print(json.dumps({k: r[k] for k in ("text", "llm_calls", "mode", "raw_bytes", "out_bytes", "calls", "cached",
                                            "errors", "warnings", "lines")}, indent=2))
    else:
        print(r["text"])
    return 0


def cmd_endpoints(args, cfg):
    probes = {e["name"]: llama.probe(e) for e in cfg.endpoints if e["enabled"] or args.all} if args.probe else None
    print("config: %s%s" % (cfg.path, "" if cfg.loaded_from_file else "  (defaults, not written yet)"))
    print("\n".join(_endpoint_rows(cfg, probes)))
    return 0


def _toggle(args, cfg, on):
    try:
        cfg.update(args.name, enabled=on)
    except (KeyError, ValueError) as e:
        return _err(str(e.args[0]))
    cfg.save()
    print("%s: %s" % (args.name, "ON" if on else "off"))
    return 0


def cmd_set(args, cfg):
    fields = {}
    if args.url is not None:
        fields["url"] = args.url
    if args.ctx is not None:
        fields["ctx"] = args.ctx
    if args.roles is not None:
        fields["roles"] = [r.strip() for r in args.roles.split(",") if r.strip()]
    if args.key_env is not None:
        fields["key_env"] = args.key_env
    if args.model is not None:
        fields["model"] = args.model
    try:
        if fields:
            cfg.update(args.name, **fields)
        for kv in args.setting or []:
            k, _, v = kv.partition("=")
            cfg.set_setting(k.strip(), v.strip())
        if not fields and not args.setting:
            return _err("nothing to set (see lab-tldr set -h)")
    except (KeyError, ValueError) as e:
        return _err(str(e.args[0]))
    cfg.save()
    print("\n".join(_endpoint_rows(cfg)))
    return 0


def cmd_add(args, cfg):
    try:
        cfg.add({"name": args.name, "url": args.url, "ctx": args.ctx, "enabled": args.on,
                 "roles": [r for r in args.roles.split(",") if r], "key_env": args.key_env or "LAB_TLDR_KEY_" + args.name.upper().replace("-", "_")})
    except ValueError as e:
        return _err(str(e))
    cfg.save()
    print("\n".join(_endpoint_rows(cfg)))
    return 0


def cmd_remove(args, cfg):
    try:
        cfg.remove(args.name)
    except KeyError as e:
        return _err(str(e.args[0]))
    cfg.save()
    return 0


def cmd_probe(args, cfg):
    eps = [cfg.get(args.name)] if args.name else cfg.endpoints
    bad = 0
    for e in eps:
        p = llama.probe(e)
        print("%-9s %-34s %s" % (e["name"], config.effective_url(e),
                                 ("up  n_ctx=%s  %dms" % (p["n_ctx"] or "unknown", p["ms"] or 0)) if p["ok"] else "%s  %s" % (p["state"].upper(), p["error"])))
        if p["ok"] and p["n_ctx"] and p["n_ctx"] < e["ctx"]:
            print("          note: server n_ctx %d < configured %d; the smaller value is used" % (p["n_ctx"], e["ctx"]))
        bad += 0 if p["ok"] else 1
    return 1 if bad and args.name else 0


def cmd_config(args, cfg):
    used = config.load_env_files()
    print("config file : %s%s" % (cfg.path, "" if cfg.loaded_from_file else " (not written; defaults)"))
    print("state dir   : %s" % config.home())
    print("env files   : %s" % (", ".join(used) or "none found (.env / $LAB_TLDR_ENV / %s)" % os.path.join(config.home(), ".env")))
    print("settings    : " + "  ".join("%s=%s" % kv for kv in cfg.settings.items()))
    print("\n".join(_endpoint_rows(cfg)))
    return 0


def cmd_stats(args, cfg):
    print("\n".join(usage.summary(args.days)))
    return 0


def cmd_tui(args, cfg):
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        return _err("the TUI needs an interactive terminal (use the other subcommands in scripts)")
    if not _have_curses():
        return _err("the TUI needs curses, which Windows Python lacks: `py -m pip install windows-curses`, "
                    "or use `lab-tldr endpoints|enable|disable|set|probe` instead")
    from . import tui
    return tui.main(cfg)


def _have_curses():
    try:
        import curses  # noqa: F401
        return True
    except ImportError:
        return False


def build_parser():
    ap = argparse.ArgumentParser(prog="lab-tldr", description="Token-bloat reduction for logs: your own llama-servers as tl;dr agents.")
    ap.add_argument("--version", action="version", version="lab-tldr " + __version__)
    ap.add_argument("--config", help="config file (default $LAB_TLDR_HOME/config.json or ~/.config/lab-tldr/config.json)")
    sub = ap.add_subparsers(dest="cmd")

    def runopts(p):
        p.add_argument("--words", type=int, help="max words in the tl;dr (default from settings, 120)")
        p.add_argument("--use", help="force endpoint(s), comma separated, even if disabled (e.g. --use desktop)")
        p.add_argument("--no-llm", action="store_true", help="deterministic output only, never call a model")
        p.add_argument("--fresh", action="store_true", help="ignore the cache")
        p.add_argument("--dry-run", action="store_true", help="show the plan (endpoints, budgets); send nothing")
        p.add_argument("--use-pct", type=float, help="fraction of an endpoint's context one prompt may use (0.1-0.9)")
        p.add_argument("--max-chunks", type=int, help="most map calls per run (1-20)")
        p.add_argument("--max-in", type=int, help="most tokens of log content sent to a model this run (default 6000)")
        p.add_argument("--json", action="store_true", help="machine-readable result")
        p.add_argument("-v", "--verbose", action="store_true", help="log the plan and fallbacks to stderr")

    p = sub.add_parser("run", help="reduce a log file or stdin")
    p.add_argument("file", nargs="?")
    runopts(p)
    p = sub.add_parser("wrap", help="run a command, reduce its combined output, keep its exit code")
    runopts(p)
    p.add_argument("command", nargs=argparse.REMAINDER)
    p = sub.add_parser("endpoints", help="list endpoints")
    p.add_argument("--probe", action="store_true", help="also check them (enabled ones only unless --all)")
    p.add_argument("--all", action="store_true")
    for n in ("enable", "disable"):
        p = sub.add_parser(n, help=n + " an endpoint (e.g. `lab-tldr enable desktop`)")
        p.add_argument("name")
    p = sub.add_parser("set", help="edit an endpoint and/or settings")
    p.add_argument("name")
    p.add_argument("--url")
    p.add_argument("--ctx", type=int)
    p.add_argument("--roles", help="map, reduce or map,reduce")
    p.add_argument("--key-env", help="NAME of the env var holding the API key (the key itself goes in .env)")
    p.add_argument("--model")
    p.add_argument("--setting", action="append", metavar="K=V", help="use_pct|words|llm_threshold|max_in|max_chunks|timeout (repeatable)")
    p = sub.add_parser("add", help="add an endpoint")
    p.add_argument("name")
    p.add_argument("--url", required=True)
    p.add_argument("--ctx", type=int, required=True)
    p.add_argument("--roles", default="map,reduce")
    p.add_argument("--key-env")
    p.add_argument("--on", action="store_true", help="enable it (default: off)")
    p = sub.add_parser("remove", help="remove an endpoint")
    p.add_argument("name")
    p = sub.add_parser("probe", help="check endpoints and read their live n_ctx")
    p.add_argument("name", nargs="?")
    sub.add_parser("config", help="show config path, env files found, settings, endpoints (never keys)")
    p = sub.add_parser("stats", help="usage counts (no content)")
    p.add_argument("--days", type=int, default=7)
    sub.add_parser("tui", help="interactive endpoint editor and runner")
    return ap


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    pre = []
    while argv and argv[0] in ("--config",):                    # allow `--config X cmd`
        pre += argv[:2]
        argv = argv[2:]
    if not argv:
        interactive = sys.stdin.isatty() and sys.stdout.isatty()
        argv = ["tui"] if interactive and _have_curses() else (["endpoints"] if interactive else ["run", "-"])
    elif argv[0] not in COMMANDS and not argv[0].startswith("-"):
        argv = ["run"] + argv                                    # `lab-tldr build.log`
    ap = build_parser()
    args = ap.parse_args(pre + argv)
    if not args.cmd:
        ap.print_help()
        return 2
    try:
        cfg = _load(args)
    except ValueError as e:
        return _err(str(e))
    fn = {"run": cmd_run, "wrap": cmd_wrap, "endpoints": cmd_endpoints, "enable": lambda a, c: _toggle(a, c, True),
          "disable": lambda a, c: _toggle(a, c, False), "set": cmd_set, "add": cmd_add, "remove": cmd_remove,
          "probe": cmd_probe, "config": cmd_config, "stats": cmd_stats, "tui": cmd_tui}[args.cmd]
    try:
        return fn(args, cfg) or 0
    except BrokenPipeError:
        return 0
    except KeyboardInterrupt:
        return 130

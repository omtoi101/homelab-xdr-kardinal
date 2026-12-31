"""cli.py — entry point for ./backup-tui

    backup-tui                     open the TUI
    backup-tui --action restore    open it on one action
    backup-tui --menu              plain-terminal menu (stdlib only; also what you get if Textual is missing)
    backup-tui --list              list actions (no Textual needed)
    backup-tui --print restore mode=--apply classes=core,desktop
                                   print the exact command an action would run (no Textual needed)
"""
from __future__ import annotations

import argparse
import shlex
import sys
from pathlib import Path

from .actions import ActionError, build_argv, needs_confirmation
from .menu import run_menu
from .settings import Catalogue, build as build_catalogue

ROOT = Path(__file__).resolve().parent.parent
INSTALL_HINT = ("For the full-screen UI install Textual:\n"
                "    pip install --user textual        # or: sudo pacman -S python-textual\n"
                "Meanwhile this plain menu offers the same actions.")


def _parse_values(cat: Catalogue, action_id: str, pairs: list[str]) -> dict[str, object]:
    a = cat.by_id[action_id]
    kinds = {o.key: o.kind for o in a.opts}
    out: dict[str, object] = {}
    for p in pairs:
        if "=" not in p:
            raise ActionError(f"expected key=value, got {p!r}")
        k, v = p.split("=", 1)
        if k not in kinds:
            raise ActionError(f"{action_id} has no option {k!r} (options: {', '.join(kinds) or 'none'})")
        kind = kinds[k]
        out[k] = (v.lower() in ("1", "true", "yes", "on")) if kind == "bool" else (tuple(x for x in v.split(",") if x) if kind == "multi" else v)
    return out


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(prog="backup-tui", description="Terminal UI for the backup_computer scripts.")
    ap.add_argument("--root", default=str(ROOT), help="the repo checkout to manage (default: this one)")
    ap.add_argument("--action", help="open on this action id")
    ap.add_argument("--settings", help="a user settings file (default: $BACKUP_TUI_CONFIG or ~/.config/backup-tui/settings.json)")
    ap.add_argument("--check-config", action="store_true",
                    help="validate the settings files, report what was ignored, exit 1 if anything was")
    ap.add_argument("--menu", action="store_true",
                    help="use the plain-terminal menu (stdlib only, no Textual); also works with piped input")
    ap.add_argument("--list", action="store_true", help="list actions and exit")
    ap.add_argument("--print", nargs="+", metavar=("ACTION", "key=value"), help="print an action's command and exit")
    args = ap.parse_args(argv)

    root = Path(args.root)
    if not (root / "config" / "items.conf").is_file():
        print(f"backup-tui: {root} does not look like a backup_computer checkout (no config/items.conf)", file=sys.stderr)
        return 2

    cat = build_catalogue(root, user_path=Path(args.settings).expanduser() if args.settings else None)

    if args.check_config:
        print("settings files read: " + (", ".join(cat.sources) if cat.sources else "none (all defaults)"))
        print(f"actions: {len(cat.actions)}   start: {cat.start}   theme: {cat.theme or '(default)'}")
        for w in cat.warnings:
            print("  ignored: " + w)
        print("settings are clean" if not cat.warnings else f"{len(cat.warnings)} problem(s) found")
        return 1 if cat.warnings else 0
    for w in cat.warnings:                      # never silent: the file is yours, so say what was ignored
        print(f"backup-tui: settings: {w}", file=sys.stderr)

    if args.list:
        for a in cat.actions:
            print(f"{a.id:15} {a.section:15} {a.title}")
        return 0
    if args.print:
        aid, *pairs = args.print
        if aid not in cat.by_id:
            print(f"backup-tui: unknown action {aid!r}. Try --list.", file=sys.stderr)
            return 2
        try:
            vals = _parse_values(cat, aid, pairs)
            cmd = build_argv(cat.by_id[aid], vals, root)
        except ActionError as exc:
            print(f"backup-tui: {exc}", file=sys.stderr)
            return 2
        print(shlex.join(cmd))
        if needs_confirmation(cat.by_id[aid], vals):
            print("# note: the TUI asks for confirmation before running this", file=sys.stderr)
        return 0

    if args.menu:
        return run_menu(str(root), cat)

    # Check for a terminal FIRST: a non-interactive caller should hear about that, not about a missing
    # optional dependency it could never have used anyway.
    if not sys.stdout.isatty() or not sys.stdin.isatty():
        print("backup-tui: needs an interactive terminal (use --list / --print in scripts).", file=sys.stderr)
        return 2
    try:
        from .app import BackupApp
    except ImportError as exc:
        # Textual is optional. Without it the plain menu does the same job, so do not just fail.
        print(f"backup-tui: Textual is not available ({exc}); using the plain menu.\n{INSTALL_HINT}\n", file=sys.stderr)
        return run_menu(str(root), cat)
    BackupApp(root, start=args.action, catalogue=cat).run()
    return 0

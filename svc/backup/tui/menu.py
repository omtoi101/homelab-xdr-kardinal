"""menu.py — the plain-terminal UI. Stdlib only, Python 3.8+, no Textual.

Used when Textual is not installed (a minimal Debian host, a Qubes VM) or with `backup-tui --menu`.
It offers the same actions as the full TUI, through the same catalogue, validation, confirmation rules
and runner, so a value that is refused there is refused here, and a destructive step asks the same
question. Only the presentation differs: numbered menus and line input.

    backup-tui --menu                 interactive; also works with piped input, so it can be scripted

Input and output are injected (`inp`, `out`) so the whole flow is testable without a terminal.
"""
from __future__ import annotations

import asyncio
import shlex
import subprocess
from typing import Any, Callable, Dict, List, Optional

from . import status as status_mod
from .actions import (Action, ActionError, Opt, build_argv, danger_notes, default_values, needs_confirmation,
                      preview, wants_terminal)
from .runner import Job
from .settings import Catalogue, DASHBOARD

QUIT_WORDS = {"q", "quit", "exit"}
BACK_WORDS = {"b", "back", ""}
MAX_SHOWN_LINE = 400


class Menu:
    def __init__(self, root: str, cat: Catalogue, inp: Callable[[str], str] = input,
                 out: Callable[[str], None] = print) -> None:
        self.root = str(root)
        self.cat = cat
        self.inp = inp
        self.out = out
        self.last_exit: Optional[int] = None          # exit code of the last command run from here

    # ---------------------------------------------------------------------- input helpers
    def ask(self, prompt: str) -> Optional[str]:
        """One line of input, stripped. None at end of input (a closed pipe, ctrl+d)."""
        try:
            return self.inp(prompt).strip()
        except EOFError:
            return None

    # ------------------------------------------------------------------------- main menu
    def run(self) -> int:
        self.out(f"backup-tui (plain menu)   {self.root}")
        for w in self.cat.warnings:
            self.out(f"  settings: {w}")
        start = self.cat.by_id.get(self.cat.start)
        if start is not None and self.cat.start != DASHBOARD:
            self.action_screen(start)
        while True:
            order = self.show_main()
            choice = self.ask("\nchoose a number or id (d dashboard, q quit): ")
            if choice is None or choice.lower() in QUIT_WORDS:
                return 0
            if choice.lower() in ("d", "dashboard"):
                self.show_dashboard()
                continue
            if choice == "?":
                self.out("Type a number or an action id to open it. Inside an action: a number edits an option, "
                         "r runs it, b goes back. Nothing runs until you say r; destructive steps ask first.")
                continue
            action = self.pick(choice, order)
            if action is None:
                self.out(f"  no such action: {choice!r}")
                continue
            self.action_screen(action)

    def show_main(self) -> List[Action]:
        self.out("")
        order: List[Action] = []
        for sec in self.cat.sections:
            self.out(f" {sec}")
            for a in self.cat.actions:
                if a.section == sec:
                    order.append(a)
                    self.out(f"  {len(order):>2}) {a.title:<28} ({a.id})")
        return order

    def pick(self, choice: str, order: List[Action]) -> Optional[Action]:
        if choice.isdigit() and 1 <= int(choice) <= len(order):
            return order[int(choice) - 1]
        return self.cat.by_id.get(choice.lower())

    def show_dashboard(self) -> None:
        try:
            st = status_mod.collect(self.root)
            for label, text, level in st.lines():
                self.out(f"  {label:<12} {text}")
        except Exception as exc:                         # a status probe must never take the menu down
            self.out(f"  (dashboard unavailable: {exc})")

    # ----------------------------------------------------------------------- action screen
    def action_screen(self, action: Action) -> None:
        vals: Dict[str, Any] = default_values(action)
        while True:
            self.out("")
            self.out(f"== {action.title}   [{action.id}]")
            self.out(f"   {action.help}")
            for n, o in enumerate(action.opts, 1):
                self.out(f"  {n:>2}) {self.render_opt(o, vals[o.key])}")
            try:
                self.out("   $ " + preview(action, vals, self.root))
                error = ""
            except ActionError as exc:
                error = str(exc)
                self.out(f"   x {error}")
            cmd = self.ask("\n[number] edit   r run   b back   q quit: ")
            if cmd is None or cmd.lower() in QUIT_WORDS:
                raise _Quit()
            low = cmd.lower()
            if low in BACK_WORDS:
                return
            if low in ("r", "run"):
                if error:
                    self.out("   cannot run: fix the problem above first")
                    continue
                self.run_action(action, vals)
            elif cmd.isdigit() and 1 <= int(cmd) <= len(action.opts):
                self.edit(action.opts[int(cmd) - 1], vals)
            else:
                self.out(f"   not a number, r, b or q: {cmd!r}")

    @staticmethod
    def render_opt(o: Opt, v: Any) -> str:
        if o.kind == "bool":
            return f"[{'x' if v else ' '}] {o.label}"
        if o.kind == "choice":
            label = next((lbl for val, lbl in o.choices if val == v), v)
            return f"{o.label}: {label}"
        if o.kind == "multi":
            return f"{o.label}: {', '.join(v) if v else '(none)'}"
        return f"{o.label}: {v or '(empty)'}"

    def edit(self, o: Opt, vals: Dict[str, Any]) -> None:
        if o.kind == "bool":
            vals[o.key] = not vals[o.key]
        elif o.kind == "text":
            hint = f"  ({o.help})" if o.help else ""
            new = self.ask(f"   {o.label}{hint}\n   new value (empty clears): ")
            if new is not None:
                vals[o.key] = new
        elif o.kind == "choice":
            for i, (val, lbl) in enumerate(o.choices, 1):
                self.out(f"     {i}) {lbl}")
            new = self.ask("   choose a number: ")
            if new and new.isdigit() and 1 <= int(new) <= len(o.choices):
                vals[o.key] = o.choices[int(new) - 1][0]
            elif new:
                self.out("   not a valid choice")
        elif o.kind == "multi":
            self.out("   values: " + ", ".join(c[0] for c in o.choices))
            new = self.ask("   comma-separated (empty clears): ")
            if new is not None:
                vals[o.key] = tuple(x.strip() for x in new.split(",") if x.strip())

    # --------------------------------------------------------------------------- running
    def run_action(self, action: Action, vals: Dict[str, Any]) -> None:
        try:
            build_argv(action, vals, self.root)
        except ActionError as exc:
            self.out(f"   cannot run: {exc}")
            return
        if needs_confirmation(action, vals):
            self.out("   This asks for confirmation:")
            self.out("   $ " + preview(action, vals, self.root))
            for note in danger_notes(action, vals):
                self.out(f"   ! {note}")
            answer = self.ask("   type 'yes' to run it (anything else cancels): ")
            if answer is None or answer != "yes":
                self.out("   cancelled: nothing ran")
                return
        argv = build_argv(action, vals, self.root)
        self.out("   $ " + shlex.join(argv))
        if wants_terminal(action, vals):
            try:
                self.last_exit = subprocess.call(argv, cwd=self.root)
            except OSError as exc:
                self.out(f"   could not start: {exc}")
                self.last_exit = 127
            except KeyboardInterrupt:
                self.out("\n   interrupted")
                self.last_exit = 130
            self.out(f"   [exit {self.last_exit}]")
            return
        self.run_captured(argv, action.timeout)

    def run_captured(self, argv: List[str], timeout: Optional[float]) -> None:
        def show(lines: List[str]) -> None:
            for line in lines:
                self.out("   | " + (line if len(line) <= MAX_SHOWN_LINE else line[:MAX_SHOWN_LINE] + " ..."))
        job = Job(argv, self.root, timeout=timeout, on_lines=show)
        try:
            res = asyncio.run(job.run())
        except KeyboardInterrupt:
            # asyncio.run cancelled the task, and the runner's cleanup killed the whole process group
            job.kill_now()
            self.out("\n   ■ interrupted: the command was stopped")
            self.last_exit = 130
            return
        self.last_exit = res.returncode
        self.out("   " + res.summary())


class _Quit(Exception):
    """Raised inside an action screen to leave the whole menu."""


def run_menu(root: str, cat: Catalogue, inp: Callable[[str], str] = input,
             out: Callable[[str], None] = print) -> int:
    menu = Menu(root, cat, inp, out)
    try:
        return menu.run()
    except _Quit:
        return 0
    except KeyboardInterrupt:                             # ctrl+c at a prompt: leave tidily, not with a traceback
        out("")
        return 130

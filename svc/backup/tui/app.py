"""app.py — the Textual front end.

Layout (the lazygit/k9s pattern): a persistent sidebar of actions, the chosen
action's options in the middle, the exact command it will run under that, and a
live log underneath. Every key is in the footer; `?` explains them; ctrl+p
fuzzy-finds any action.

The UI never decides what a command is. `actions.build_argv` does, and the
runner executes it. So what you see in the preview is exactly what runs.
"""
from __future__ import annotations

import asyncio
import shlex
import signal
import time
from collections import deque
import subprocess
from pathlib import Path

from rich.text import Text
from textual import on
from textual.app import App, ComposeResult, SuspendNotSupported
from textual.binding import Binding
from textual.command import DiscoveryHit, Hit, Hits, Provider
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.message import Message
from textual.screen import ModalScreen
from textual.widgets import (Button, Checkbox, ContentSwitcher, Footer, Header, Input, Label, OptionList,
                             RadioButton, RadioSet, RichLog, SelectionList, Static)
from textual.widgets.option_list import Option
from textual.widgets.selection_list import Selection

from . import backups as backups_mod
from . import status as status_mod
from .actions import (Action, ActionError, Opt, build_argv, danger_notes, default_values, needs_confirmation,
                      preview, wants_terminal)
from .runner import Job, JobResult
from .settings import Catalogue, build as build_catalogue

LOG_LINES = 5000
FLUSH_SECONDS = 0.05     # fastest repaint rate for buffered output
FLUSH_MAX = 400          # lines drawn per repaint; anything beyond that is counted, not drawn
DASHBOARD = "dashboard"
HELP = """\
[b]Moving around[/b]
  ↑ ↓ / j k       pick an action in the sidebar
  Tab / Shift+Tab move between the sidebar, the options and the buttons
  Enter           from the sidebar: jump to that action's options

[b]Running[/b]
  r               run the action shown (the command is previewed first)
  Esc             stop the running command (the whole process group)
  l               clear the log
  ctrl+p          find any action by name

[b]Safety[/b]
  • Nothing runs until you press r; destructive steps ask first, with No selected.
  • Dry run is on by default wherever a dry run exists.
  • The log never contains your keys: the scripts redact them, and so do we.
  • Steps that need sudo or a real terminal hand the terminal over, then return here.

[b]Other[/b]
  ?               this help          q / ctrl+q   quit (stops a running command)
"""


class ConfirmScreen(ModalScreen[bool]):
    """Yes/No with No focused, so Enter-mashing cannot approve a destructive step."""

    BINDINGS = [Binding("y", "answer(True)", "Yes"), Binding("n", "answer(False)", "No"),
                Binding("escape", "answer(False)", "Cancel")]

    def __init__(self, command: str, notes: list[str]) -> None:
        super().__init__()
        self.command, self.notes = command, notes

    def compose(self) -> ComposeResult:
        with Vertical(id="dialog"):
            yield Label("Run this?", id="dialog-title")
            yield Static(Text(self.command), id="dialog-cmd")
            for n in self.notes:
                yield Static(Text("⚠ " + n), classes="dialog-note")
            with Horizontal(id="dialog-buttons"):
                yield Button("No", id="no", variant="primary")
                yield Button("Yes, run it", id="yes", variant="error")

    def on_mount(self) -> None:
        self.query_one("#no", Button).focus()

    def action_answer(self, yes: bool) -> None:
        self.dismiss(yes)

    @on(Button.Pressed)
    def _pressed(self, event: Button.Pressed) -> None:
        event.stop()
        self.dismiss(event.button.id == "yes")


class HelpScreen(ModalScreen[None]):
    BINDINGS = [Binding("escape,q,question_mark", "close", "Close")]

    def compose(self) -> ComposeResult:
        with Vertical(id="help"):
            yield Static(HELP, markup=True)
            yield Static("[dim]Esc to close[/dim]", markup=True)

    def action_close(self) -> None:
        self.dismiss(None)


class BackupPicker(Vertical):
    """The backup list for the Restore-from-a-backup action: images in ./backups and snapshots.

    Moving the highlight shows that backup's metadata; Enter (or a click) SELECTS it. The selection is
    what the action's command is built from, and the first row, "no backup", is the safe default."""

    class Changed(Message):
        """The selection changed (so the command preview must be rebuilt)."""

    NONE = "none"

    def __init__(self, id: str) -> None:
        super().__init__(id=id)
        self.records: list[dict] = []
        self._selected = ""

    def compose(self) -> ComposeResult:
        yield OptionList(Option("(no backup selected: list what exists)", id=self.NONE), classes="bk-list")
        yield Static("", classes="bk-meta")
        yield Static("", classes="bk-sel")
        yield Button("Rescan", classes="bk-rescan")

    @property
    def value(self) -> str:
        return self._selected

    def on_mount(self) -> None:
        app = self.app
        recs = getattr(app, "backup_records", None)
        if recs is not None:                         # the scan finished before this widget was built
            self.set_records(recs)

    def set_records(self, recs: list[dict]) -> None:
        """Replace the list (keeps the selection when that backup is still there)."""
        self.records = [r for r in recs if r.get("kind") in ("image", "snapshot") and r.get("path")]
        ol = self.query_one(".bk-list", OptionList)
        ol.clear_options()
        ol.add_option(Option("(no backup selected: list what exists)", id=self.NONE))
        for i, r in enumerate(self.records):
            ol.add_option(Option(Text(backups_mod.row(r)), id=str(i)))
        if self._selected and self._selected not in {r["path"] for r in self.records}:
            self._selected = ""
        self._show_selected()
        if not self.records:
            self.query_one(".bk-meta", Static).update(Text("No backups found. Run Capture (it writes ./backups/backup-*.tar.zst), "
                                                          "or copy an image into ./backups."))

    def select(self, path: str) -> None:
        self._selected = path
        self._show_selected()
        self.post_message(self.Changed())

    def _show_selected(self) -> None:
        self.query_one(".bk-sel", Static).update(Text("selected: " + (self._selected or "(none)"), style="bold"))

    def _rec(self, option_id: str | None) -> dict | None:
        try:
            return self.records[int(option_id)] if option_id not in (None, self.NONE) else None
        except (ValueError, IndexError):
            return None

    @on(OptionList.OptionHighlighted, ".bk-list")
    def _highlight(self, event: OptionList.OptionHighlighted) -> None:
        event.stop()
        r = self._rec(event.option.id)
        self.query_one(".bk-meta", Static).update(Text(backups_mod.detail(r)) if r else Text(""))

    @on(OptionList.OptionSelected, ".bk-list")
    def _chosen(self, event: OptionList.OptionSelected) -> None:
        event.stop()
        r = self._rec(event.option.id)
        self.select(r["path"] if r else "")

    @on(Button.Pressed, ".bk-rescan")
    def _rescan(self, event: Button.Pressed) -> None:
        event.stop()
        app = self.app
        if isinstance(app, BackupApp):
            app.refresh_backups()


class ActionPanel(VerticalScroll):
    """The option widgets for ONE action. All panels are built up front (see BackupApp.compose),
    so switching is just flipping a ContentSwitcher: no mount/unmount, nothing to race."""

    def __init__(self, action: Action) -> None:
        super().__init__(id=f"panel-{action.id}")
        self.action = action

    def wid(self, opt: Opt) -> str:
        return f"{self.action.id}--{opt.key}"

    def compose(self) -> ComposeResult:
        a = self.action
        yield Static(Text(a.title, style="bold"), classes="panel-title")
        yield Static(Text(a.help), classes="panel-help")
        if a.needs_tty:
            yield Static(Text("Uses your real terminal: the TUI steps aside while it runs.", style="italic"),
                         classes="panel-note")
        for o in a.opts:
            klass = "danger" if o.danger else ""
            if o.kind == "bool":
                yield Checkbox(o.label, bool(o.default), id=self.wid(o), classes=klass, tooltip=o.help or None)
            elif o.kind == "text":
                yield Label(o.label, classes=f"opt-label {klass}")
                yield Input(value=str(o.default or ""), placeholder=o.placeholder, id=self.wid(o),
                            tooltip=o.help or None, max_length=4096)
            elif o.kind == "choice":
                yield Label(o.label, classes=f"opt-label {klass}")
                yield RadioSet(*[RadioButton(lbl, value=(val == o.default)) for val, lbl in o.choices], id=self.wid(o))
            elif o.kind == "multi":
                yield Label(o.label, classes="opt-label")
                yield SelectionList[str](*[Selection(lbl, val, val in (o.default or ())) for val, lbl in o.choices], id=self.wid(o))
            elif o.kind == "backup":
                yield Label(o.label + "  (↑↓ to look, Enter to select)", classes="opt-label")
                yield BackupPicker(id=self.wid(o))

    def values(self) -> dict[str, object]:
        out = default_values(self.action)
        for o in self.action.opts:
            w = self.query_one(f"#{self.wid(o)}")
            if o.kind == "bool":
                out[o.key] = bool(w.value)                                   # type: ignore[attr-defined]
            elif o.kind == "text":
                out[o.key] = w.value                                         # type: ignore[attr-defined]
            elif o.kind == "choice":
                idx = w.pressed_index                                        # type: ignore[attr-defined]
                out[o.key] = o.choices[idx][0] if 0 <= idx < len(o.choices) else o.default
            elif o.kind == "multi":
                out[o.key] = tuple(w.selected)                               # type: ignore[attr-defined]
            elif o.kind == "backup":
                out[o.key] = w.value                                         # type: ignore[attr-defined]
        return out


class ActionsProvider(Provider):
    """ctrl+p: fuzzy-find an action by its section or title."""

    async def discover(self) -> Hits:
        app = self.app
        assert isinstance(app, BackupApp)
        for a in app.cat.actions:
            yield DiscoveryHit(f"{a.section}: {a.title}", lambda a=a: app.goto(a.id), help=a.help)

    async def search(self, query: str) -> Hits:
        app = self.app
        assert isinstance(app, BackupApp)
        matcher = self.matcher(query)
        for a in app.cat.actions:
            label = f"{a.section}: {a.title}"
            score = matcher.match(label)
            if score > 0:
                yield Hit(score, matcher.highlight(label), lambda a=a: app.goto(a.id), help=a.help)


# Textual draws the same "X" in a checkbox whether it is on or off and only dims it, so an UNCHECKED
# box looks checked. Here an off box is empty and an on box is a bold green tick; the same for the
# multi-select list. (Matters: one of these boxes writes unredacted secrets.)
try:
    from textual.widgets._toggle_button import ToggleButton
    ToggleButton.BUTTON_INNER = "✔"
except Exception:                                   # private module moved: fall back to Textual's look
    pass

CSS = """
Screen { layout: vertical; }
Checkbox > .toggle--button, RadioButton > .toggle--button { color: $surface; background: $panel; }
Checkbox.-on > .toggle--button { color: $success; text-style: bold; }
RadioButton > .toggle--button { color: $surface; }
RadioButton.-on > .toggle--button { color: $success; }
SelectionList > .selection-list--button { color: $panel; background: $panel; }
SelectionList > .selection-list--button-selected,
SelectionList > .selection-list--button-selected-highlighted { color: $success; text-style: bold; }
#body { height: 1fr; }
#nav { width: 28; min-width: 14; height: 100%; border: round $primary 50%; }
.narrow #nav { width: 16; }
#nav:focus-within { border: round $accent; }
#main { width: 1fr; }
#panels { height: 1fr; min-height: 5; border: round $primary 50%; padding: 0 1; }
#preview { height: auto; padding: 0 1; color: $text; background: $boost; }
#preview.bad { color: $error; }
#bar { height: 3; }
#bar Button { margin-right: 1; }
#status { width: 1fr; content-align: left middle; padding: 0 1; }
#status.ok { color: $success; } #status.bad { color: $error; } #status.run { color: $warning; }
#log { height: 12; min-height: 3; border: round $primary 50%; }
.panel-title { padding-top: 1; }
.panel-help, .panel-note { color: $text-muted; padding-bottom: 1; }
.opt-label { padding-top: 1; color: $text-muted; }
.danger { color: $error; }
RadioSet, SelectionList { height: auto; max-height: 12; }
BackupPicker { height: auto; }
.bk-list { height: 8; border: round $primary 50%; }
.bk-meta { color: $text-muted; padding: 0 1; }
.bk-sel { padding: 0 1; }
#dash { padding: 1; }
ConfirmScreen, HelpScreen { align: center middle; }
#dialog, #help { width: 80%; max-width: 90; height: auto; border: thick $error; background: $surface; padding: 1 2; }
#help { border: thick $accent; }
#dialog-cmd { padding: 1 0; color: $warning; }
.dialog-note { color: $error; }
#dialog-buttons { height: 3; margin-top: 1; }
#dialog-buttons Button { margin-right: 2; }
"""


class BackupApp(App[None]):
    TITLE = "backup_computer"
    CSS = CSS
    COMMANDS = App.COMMANDS | {ActionsProvider}
    BINDINGS = [
        Binding("r", "run", "Run"),
        Binding("escape", "stop", "Stop"),
        Binding("question_mark", "help", "Help"),
        Binding("l", "clear_log", "Clear log"),
        Binding("j", "nav(1)", "Next", show=False),
        Binding("k", "nav(-1)", "Prev", show=False),
        Binding("q,ctrl+q", "quit_app", "Quit"),
    ]

    def __init__(self, root: str | Path, start: str | None = None, catalogue: Catalogue | None = None,
                 backup_dirs: list[str | Path] | None = None) -> None:
        super().__init__()
        self.root = str(Path(root).resolve())
        self.cat = catalogue if catalogue is not None else build_catalogue(self.root)
        # Where to look for images. None = ./backups of the directory the TUI was started in, plus <repo>/backups.
        self.backup_dirs = backup_dirs
        self.backup_records: list[dict] | None = None
        self.start = start if (start in self.cat.by_id or start == DASHBOARD) else self.cat.start
        self.job: Job | None = None
        self.current_id: str = self.start
        self.last_result: JobResult | None = None
        self._nav_ids: list[str] = []
        self._panels: dict[str, ActionPanel] = {}
        # Output is buffered and painted on a timer, so the work per frame is bounded by the
        # buffer size no matter how fast a command prints. Lines beyond it are counted, not kept.
        self._pending: deque[str] = deque(maxlen=LOG_LINES)
        self._skipped = 0

    # ------------------------------------------------------------------ layout
    def compose(self) -> ComposeResult:
        yield Header(show_clock=False)
        with Horizontal(id="body"):
            nav = OptionList(id="nav")
            yield nav
            with Vertical(id="main"):
                with ContentSwitcher(id="panels", initial=f"panel-{self.start}"):
                    with VerticalScroll(id="panel-dashboard"):
                        yield Static("loading…", id="dash")
                    for a in self.cat.actions:
                        panel = ActionPanel(a)
                        self._panels[a.id] = panel
                        yield panel
                yield Static("", id="preview")
                with Horizontal(id="bar"):
                    yield Button("Run  (r)", id="run", variant="success")
                    yield Button("Stop (esc)", id="stop", variant="error", disabled=True)
                    yield Static("ready", id="status")
                yield RichLog(id="log", max_lines=LOG_LINES, wrap=True, markup=False, highlight=False, auto_scroll=True)
        yield Footer()

    def on_mount(self) -> None:
        self.sub_title = self.root
        nav = self.query_one("#nav", OptionList)
        nav.border_title = "Actions"
        opts: list[Option] = [Option("Dashboard", id=DASHBOARD)]
        self._nav_ids = [DASHBOARD]
        for sec in self.cat.sections:
            opts.append(Option(Text(f" {sec}", style="bold dim"), id=f"sec:{sec}", disabled=True))
            for a in self.cat.actions:
                if a.section == sec:
                    opts.append(Option(f"  {a.title}", id=a.id))
                    self._nav_ids.append(a.id)
        nav.add_options(opts)
        self.query_one("#log", RichLog).border_title = "Output"
        self.query_one("#panels", ContentSwitcher).border_title = "Options"
        self.goto(self.start)
        nav.focus()
        self.refresh_dashboard()
        self._apply_settings_feedback()
        self.refresh_backups()
        self.set_timer(FLUSH_SECONDS, self._flush_tick)
        self._install_signal_handlers()

    def _apply_settings_feedback(self) -> None:
        """Apply the theme from settings and tell the user about anything in their settings we ignored."""
        if self.cat.theme:
            try:
                self.theme = self.cat.theme
            except Exception:                          # unknown theme name: say so, keep the default
                self.cat.warnings.append(f"theme {self.cat.theme!r} is not a theme this Textual knows; ignored")
        for w in self.cat.warnings:
            self._log_note("settings: " + w, style="yellow")
        if self.cat.warnings:
            self.notify(f"{len(self.cat.warnings)} problem(s) in your settings were ignored; see the log",
                        severity="warning", title="Settings")

    # SIGTERM (a service manager, `kill`) and SIGHUP (the terminal window was closed) used to just
    # kill the process, leaving the user's terminal stuck in the alternate screen with mouse tracking
    # on and the command still running. Route both through the normal quit path instead.
    def _install_signal_handlers(self) -> None:
        self._signals: list[int] = []
        try:
            loop = asyncio.get_running_loop()
            for sig in (signal.SIGTERM, signal.SIGHUP):
                loop.add_signal_handler(sig, lambda: asyncio.ensure_future(self.action_quit_app()))
                self._signals.append(sig)
        except (NotImplementedError, RuntimeError, ValueError):   # not the main thread / unsupported platform
            pass

    def on_unmount(self) -> None:
        """Last line of defence: however the app ends, do not leave a command running behind it."""
        try:
            loop = asyncio.get_running_loop()
            for sig in getattr(self, "_signals", []):
                loop.remove_signal_handler(sig)
        except (NotImplementedError, RuntimeError, ValueError):
            pass
        if self.job is not None:
            self.job.kill_now()

    def on_resize(self) -> None:
        self.set_class(self.size.width < 80, "narrow")

    # -------------------------------------------------------------- navigation
    def goto(self, action_id: str) -> None:
        if action_id not in self.cat.by_id and action_id != DASHBOARD:
            return
        self.current_id = action_id
        panels, nav = self._w("#panels"), self._w("#nav")
        if panels is None or nav is None:
            return
        panels.current = f"panel-{action_id}"
        try:
            idx = nav.get_option_index(action_id)
            if nav.highlighted != idx:
                nav.highlighted = idx
        except Exception:                                   # unknown id while building: ignore
            pass
        self.update_preview()

    def action_nav(self, delta: int) -> None:
        if self._nav_ids:
            i = self._nav_ids.index(self.current_id) if self.current_id in self._nav_ids else 0
            self.goto(self._nav_ids[(i + delta) % len(self._nav_ids)])

    @on(OptionList.OptionHighlighted, "#nav")
    def _nav_highlight(self, event: OptionList.OptionHighlighted) -> None:
        oid = event.option.id
        if oid and not oid.startswith("sec:"):
            self.current_id = oid
            panels = self._w("#panels")
            if panels is not None:
                panels.current = f"panel-{oid}"
            self.update_preview()

    @on(OptionList.OptionSelected, "#nav")
    def _nav_select(self, event: OptionList.OptionSelected) -> None:
        if event.option.id in self.cat.by_id:
            for w in self._panels[event.option.id].query("Checkbox, Input, RadioSet, SelectionList, BackupPicker OptionList"):
                w.focus()
                break

    # ----------------------------------------------------------------- preview
    @property
    def current_action(self) -> Action | None:
        return self.cat.by_id.get(self.current_id)

    def current_values(self) -> dict[str, object]:
        a = self.current_action
        return self._panels[a.id].values() if a else {}

    def update_preview(self) -> None:
        prev, run = self._w("#preview"), self._w("#run")
        if prev is None or run is None:
            return
        a = self.current_action
        if a is None:
            prev.update("")
            prev.remove_class("bad")
            run.label = "Refresh (r)"
            run.disabled = self.job is not None
            return
        run.label = "Run  (r)"
        try:
            cmd = preview(a, self.current_values(), self.root)
            prev.update(Text("$ " + cmd))
            prev.remove_class("bad")
            run.disabled = self.job is not None
        except ActionError as exc:
            prev.update(Text(f"✘ {exc}"))
            prev.add_class("bad")
            run.disabled = True

    @on(BackupPicker.Changed)
    @on(Checkbox.Changed)
    @on(Input.Changed)
    @on(RadioSet.Changed)
    @on(SelectionList.SelectedChanged)
    def _option_changed(self, event) -> None:
        self.update_preview()

    # ------------------------------------------------------- safe widget access
    def _w(self, selector: str):
        """The widget, or None while the app is starting or shutting down.

        Everything that runs on its own schedule (the dashboard loader, the job's completion, the
        repaint timer) can finish AFTER the screen has been torn down, and `query_one` then raises
        NoMatches inside a worker, which Textual reports as a crash. A user quitting while the
        dashboard loads hit exactly that; under CPU load so did the stress suite."""
        try:
            return self.query_one(selector)
        except Exception:                      # NoMatches, ScreenStackError, ... : nothing to update
            return None

    # ------------------------------------------------------------------ backups
    def refresh_backups(self) -> None:
        self.run_worker(self._load_backups(), group="backups", exclusive=True)

    async def _load_backups(self) -> None:
        recs = await asyncio.to_thread(backups_mod.scan, self.root, self.backup_dirs)
        self.backup_records = recs
        try:
            for panel in self._panels.values():
                for picker in panel.query(BackupPicker):
                    picker.set_records(recs)
        except Exception:                            # not built yet (on_mount applies them) or closing
            pass
        self.update_preview()

    # ---------------------------------------------------------------- dashboard
    def refresh_dashboard(self) -> None:
        self.run_worker(self._load_dashboard(), group="dash", exclusive=True)

    async def _load_dashboard(self) -> None:
        st = await asyncio.to_thread(status_mod.collect, self.root)
        colours = {"ok": "green", "warn": "yellow", "bad": "red", "info": "white"}
        t = Text()
        for label, text, level in st.lines():
            t.append(f"{label:<12}", style="bold")
            t.append(text + "\n", style=colours.get(level, "white"))
        t.append("\nPick an action on the left, or press ctrl+p to search.\n", style="dim")
        dash = self._w("#dash")
        if dash is not None:
            dash.update(t)

    # ---------------------------------------------------------------------- run
    def action_run(self) -> None:
        a = self.current_action
        if a is None:
            self.refresh_dashboard()
            return
        if self.job is not None:
            self.notify("A command is already running. Esc stops it.", severity="warning")
            return
        values = self.current_values()
        try:
            build_argv(a, values, self.root)
        except ActionError as exc:
            self.notify(str(exc), severity="error", title="Cannot run")
            return
        if needs_confirmation(a, values):
            cmd = preview(a, values, self.root)
            self.push_screen(ConfirmScreen(cmd, danger_notes(a, values)),
                             lambda yes, aid=a.id, v=values: self._start(aid, v) if yes else self._log_note("cancelled — nothing ran"))
        else:
            self._start(a.id, values)

    def _start(self, action_id: str, values: dict[str, object]) -> None:
        if self.job is not None:                      # a second confirm landed after the first started
            return
        a = self.cat.by_id[action_id]
        try:
            argv = build_argv(a, values, self.root)
        except ActionError as exc:
            self.notify(str(exc), severity="error")
            return
        if wants_terminal(a, values):
            self._run_on_terminal(argv)
            return
        self.job = Job(argv, self.root, timeout=a.timeout, on_lines=self._on_lines)
        for sel, disabled in (("#stop", False), ("#run", True)):
            btn = self._w(sel)
            if btn is not None:
                btn.disabled = disabled
        self._set_status("running…", "run")
        self._log_note("$ " + shlex.join(argv), style="bold cyan")
        self.run_worker(self._run_job(self.job), group="job", exclusive=True)

    async def _run_job(self, job: Job) -> None:
        try:
            res = await job.run()
        except Exception as exc:                      # the runner should not raise; if it does, say so
            res = JobResult(argv=job.argv, error=f"internal error: {exc!r}")
        self.last_result = res
        self.job = None
        self._flush_log(everything=True)              # the command's last lines come before its summary
        self._log_note(res.summary(), style="green" if res.ok else "red")
        if res.truncated_lines:
            self._log_note(f"({res.truncated_lines} over-long line(s) were shortened)", style="dim")
        self._set_status(res.summary(), "ok" if res.ok else "bad")
        stop = self._w("#stop")
        if stop is not None:
            stop.disabled = True
        self.update_preview()
        if self.current_id == DASHBOARD or (self.current_action and self.current_action.section == "Capture"):
            self.refresh_dashboard()
            self.refresh_backups()                        # a capture just wrote a new image

    def _run_on_terminal(self, argv: list[str]) -> None:
        cmd = shlex.join(argv)
        try:
            with self.suspend():
                print(f"\n$ {cmd}\n", flush=True)
                try:
                    rc = subprocess.call(argv, cwd=self.root)
                except OSError as exc:
                    print(f"could not start: {exc}")
                    rc = 127
                try:
                    input(f"\n[exit {rc}] Press Enter to return to the TUI… ")
                except (EOFError, KeyboardInterrupt):
                    pass
            self._log_note(f"{cmd}  → exit {rc}", style="green" if rc == 0 else "red")
        except SuspendNotSupported:
            self._log_note("This terminal cannot be handed over. Run it yourself:", style="yellow")
            self._log_note("  " + cmd, style="bold")

    def action_stop(self) -> None:
        if self.job is not None:
            self.job.cancel()
            self._set_status("stopping…", "run")

    @on(Button.Pressed, "#run")
    def _run_pressed(self) -> None:
        self.action_run()

    @on(Button.Pressed, "#stop")
    def _stop_pressed(self) -> None:
        self.action_stop()

    # --------------------------------------------------------------------- log
    _STYLES = (("error", "red"), ("fail", "red"), ("✘", "red"), ("warning", "yellow"), ("warn", "yellow"),
               ("skip", "dim"), ("same ", "dim"), ("ok ", "green"), ("✔", "green"))

    def _style_for(self, line: str) -> str:
        low = line.lower()
        for needle, style in self._STYLES:
            if needle in low[:60]:
                return style
        return ""

    def _on_lines(self, lines: list[str]) -> None:
        for l in lines:
            if len(self._pending) == LOG_LINES:
                self._skipped += 1                      # the deque drops its oldest line
            self._pending.append(l)

    def _flush_tick(self) -> None:
        """Paint buffered output, then re-arm. The next tick waits 4x as long as this paint took, so
        a slow terminal or a flooding command makes the UI draw LESS, never freeze."""
        t = time.monotonic()
        try:
            self._flush_log()
        except Exception:                      # never let the repaint timer die: it is the only one
            pass
        took = time.monotonic() - t
        self.set_timer(max(FLUSH_SECONDS, took * 4), self._flush_tick)

    def _flush_log(self, everything: bool = False) -> None:
        """Draw at most FLUSH_MAX of the newest pending lines (all of them when `everything`, used at the
        end of a command so its last output is complete); the rest are counted as skipped."""
        if not self._pending and not self._skipped:
            return
        log = self._w("#log")
        if log is None:
            return
        lines = list(self._pending)
        self._pending.clear()
        if not everything and len(lines) > FLUSH_MAX:
            self._skipped += len(lines) - FLUSH_MAX
            lines = lines[-FLUSH_MAX:]
        if self._skipped:
            log.write(Text(f"… {self._skipped} line(s) scrolled past before they could be drawn", style="dim"))
            self._skipped = 0
        if lines:
            log.write(Text("\n").join(Text(l, style=self._style_for(l)) for l in lines))

    def _log_note(self, text: str, style: str = "") -> None:
        log = self._w("#log")
        if log is not None:
            log.write(Text(text, style=style))

    def _set_status(self, text: str, level: str) -> None:
        s = self._w("#status")
        if s is None:
            return
        s.update(Text(text))
        s.remove_class("ok", "bad", "run")
        s.add_class(level)

    def action_clear_log(self) -> None:
        log = self._w("#log")
        if log is not None:
            log.clear()

    def action_help(self) -> None:
        self.push_screen(HelpScreen())

    async def action_quit_app(self) -> None:
        if self.job is not None:
            self.job.cancel()
            for _ in range(60):                       # up to ~3s for TERM→KILL to land
                if self.job is None:
                    break
                await asyncio.sleep(0.05)
        self.exit()

"""TUI behaviour, driven headlessly through Textual's Pilot against a stub repo."""
from __future__ import annotations

import asyncio
import json
import sys
import tempfile
import time
import unittest
from pathlib import Path

try:
    import textual  # noqa: F401
except ImportError:                                           # pragma: no cover
    raise unittest.SkipTest("textual is not installed (pip install textual)")

sys.path.insert(0, str(Path(__file__).resolve().parent))
from tui_helpers import ROOT, env, log_text, make_root, pids_matching, wait_gone, wait_job, wait_started   # noqa: E402

from textual.widgets import Button, Input, RadioButton, RadioSet, SelectionList   # noqa: E402

from tui import actions as A                                                       # noqa: E402
from tui.app import BackupApp, ConfirmScreen, HelpScreen                           # noqa: E402


class AppCase(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = make_root(self.tmp.name)
        self.stub_log = Path(self.tmp.name) / "calls.log"
        self._env = env(STUB_LOG=str(self.stub_log), STUB_MODE="ok")
        self._env.__enter__()

    def tearDown(self):
        self._env.__exit__(None, None, None)
        self.tmp.cleanup()

    def calls(self) -> list[str]:
        return self.stub_log.read_text().splitlines() if self.stub_log.exists() else []

    def app(self, **kw) -> BackupApp:
        return BackupApp(kw.pop("root", self.root), **kw)

    @staticmethod
    def pick(app, action_id: str, key: str, index: int) -> None:
        """Choose the index-th radio button of a choice option."""
        rs = app.query_one(f"#{action_id}--{key}", RadioSet)
        list(rs.query(RadioButton))[index].value = True


class NavigationTests(AppCase):
    async def test_starts_on_dashboard_with_every_action_listed(self):
        app = self.app()
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause(0.3)
            self.assertEqual(app.current_id, "dashboard")
            nav = app.query_one("#nav")
            ids = [nav.get_option_at_index(i).id for i in range(nav.option_count)]
            for a in A.ACTIONS:
                self.assertIn(a.id, ids)
            self.assertIn("Config dir", str(app.query_one("#dash").render()))

    async def test_j_k_cycle_and_never_land_on_section_headers(self):
        app = self.app()
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause(0.2)
            seen = []
            for _ in range(len(A.ACTIONS) + 3):
                await pilot.press("j")
                seen.append(app.current_id)
                self.assertFalse(app.current_id.startswith("sec:"))
            self.assertEqual(set(seen), {a.id for a in A.ACTIONS} | {"dashboard"})
            await pilot.press("k")
            self.assertIn(app.current_id, {a.id for a in A.ACTIONS} | {"dashboard"})

    async def test_arrow_keys_move_the_selection_and_switch_panels(self):
        app = self.app()
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause(0.2)
            await pilot.press("down", "down")
            await pilot.pause(0.1)
            self.assertNotEqual(app.current_id, "dashboard")
            self.assertEqual(app.query_one("#panels").current, f"panel-{app.current_id}")

    async def test_start_on_a_given_action(self):
        app = self.app(start="restore")
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause(0.2)
            self.assertEqual(app.current_id, "restore")
        app2 = self.app(start="does-not-exist")
        async with app2.run_test(size=(120, 40)) as pilot:
            await pilot.pause(0.2)
            self.assertEqual(app2.current_id, "dashboard")


class PreviewTests(AppCase):
    def prev(self, app) -> str:
        return str(app.query_one("#preview").render())

    async def test_toggling_an_option_changes_the_command(self):
        app = self.app(start="capture")
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause(0.2)
            self.assertIn("--dry-run", self.prev(app))
            app.query_one("#capture--desktop").value = True
            await pilot.pause(0.1)
            self.assertIn("--desktop", self.prev(app))
            app.query_one("#capture--dry").value = False
            await pilot.pause(0.1)
            self.assertNotIn("--dry-run", self.prev(app))

    async def test_invalid_value_blocks_running_and_says_why(self):
        app = self.app(start="restore")
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause(0.2)
            app.query_one("#restore--threshold", Input).value = "5X"
            await pilot.pause(0.1)
            self.assertIn("✘", self.prev(app))
            self.assertTrue(app.query_one("#run", Button).disabled)
            await pilot.press("r")                       # the key must not bypass the button
            await pilot.pause(0.3)
            self.assertEqual(self.calls(), [])
            app.query_one("#restore--threshold", Input).value = "2M"
            await pilot.pause(0.1)
            self.assertFalse(app.query_one("#run", Button).disabled)
            self.assertIn("--threshold 2M", self.prev(app))

    async def test_conflicting_switches_are_flagged(self):
        app = self.app(start="restore")
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause(0.2)
            app.query_one("#restore--replace").value = True
            app.query_one("#restore--only_missing").value = True
            await pilot.pause(0.1)
            self.assertIn("cannot be combined", self.prev(app))
            self.assertTrue(app.query_one("#run", Button).disabled)

    async def test_class_selection_and_radio_choice_reach_the_command(self):
        app = self.app(start="restore")
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause(0.2)
            sl = app.query_one("#restore--classes", SelectionList)
            sl.select("core"); sl.select("desktop")
            self.pick(app, "restore", "mode", 0)
            await pilot.pause(0.1)
            self.assertIn("--class core,desktop", self.prev(app))
            self.assertIn("--list", self.prev(app))

    async def test_text_with_markup_characters_does_not_break_the_preview(self):
        app = self.app(start="restore")
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause(0.2)
            app.query_one("#restore--exclude", Input).value = "[red]x[/red]"
            await pilot.pause(0.1)
            self.assertIn("[red]x[/red]", self.prev(app))


class RunTests(AppCase):
    async def test_run_streams_output_and_reports_success(self):
        app = self.app(start="capture")
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause(0.2)
            await pilot.press("r")
            await wait_job(app, pilot)
            self.assertTrue(app.last_result.ok)
            self.assertIn("ok: capture.sh --dry-run", log_text(app))
            self.assertIn("done in", str(app.query_one("#status").render()))
            self.assertFalse(app.query_one("#run", Button).disabled)
            self.assertTrue(app.query_one("#stop", Button).disabled)

    async def test_failure_is_reported_and_the_app_survives(self):
        app = self.app(start="capture")
        with env(STUB_MODE="fail"):
            async with app.run_test(size=(120, 40)) as pilot:
                await pilot.pause(0.2)
                await pilot.press("r")
                await wait_job(app, pilot)
                self.assertEqual(app.last_result.returncode, 3)
                self.assertIn("exit 3", str(app.query_one("#status").render()))
                self.assertIn("error: boom", log_text(app))
                app.last_result = None
                with env(STUB_MODE="ok"):
                    await pilot.press("r")
                    await wait_job(app, pilot)
                self.assertTrue(app.last_result.ok)           # and it can run again

    async def test_markup_ansi_and_control_text_in_output_is_shown_literally(self):
        app = self.app(start="capture")
        with env(STUB_MODE="markup"):
            async with app.run_test(size=(120, 40)) as pilot:
                await pilot.pause(0.2)
                await pilot.press("r")
                await wait_job(app, pilot)
                txt = log_text(app)
                self.assertIn("[red]x[/red] [/] [bold [link=x]y", txt)
                self.assertIn("[/bold] [on red]", txt)
                self.assertTrue(app.last_result.ok)

    async def test_missing_script_is_a_message_not_a_crash(self):
        (self.root / "capture.sh").unlink()
        app = self.app(start="capture")
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause(0.2)
            await pilot.press("r")
            await wait_job(app, pilot)
            self.assertIn("could not start", str(app.query_one("#status").render()))
            await pilot.press("j", "j")                       # still navigable
            self.assertNotEqual(app.current_id, "capture")

    async def test_double_press_starts_exactly_one_process(self):
        app = self.app(start="capture")
        with env(STUB_MODE="slow", STUB_SLEEP="6003.5"):
            async with app.run_test(size=(120, 40)) as pilot:
                await pilot.pause(0.2)
                await pilot.press("r", "r", "r")
                await wait_started(app, pilot)
                await pilot.press("r", "r")
                await pilot.pause(0.5)
                self.assertEqual(len(self.calls()), 1)
                await pilot.press("escape")
                await wait_job(app, pilot)
            await asyncio.sleep(0.3)
            self.assertEqual(wait_gone("sleep 6003.5"), [])

    async def test_escape_stops_a_running_command_and_its_children(self):
        app = self.app(start="capture")
        with env(STUB_MODE="hold", STUB_SLEEP="6004.5"):
            async with app.run_test(size=(120, 40)) as pilot:
                await pilot.pause(0.2)
                await pilot.press("r")
                await wait_started(app, pilot)
                await pilot.pause(0.4)
                self.assertTrue(pids_matching("sleep 6004.5"))
                self.assertFalse(app.query_one("#stop", Button).disabled)
                t = time.monotonic()
                await pilot.press("escape")
                await wait_job(app, pilot)
                self.assertLess(time.monotonic() - t, 6)
                self.assertTrue(app.last_result.cancelled)
                self.assertIn("cancelled", str(app.query_one("#status").render()))
            await asyncio.sleep(0.3)
            self.assertEqual(wait_gone("sleep 6004.5"), [])

    async def test_stop_button_works_too(self):
        app = self.app(start="capture")
        with env(STUB_MODE="slow", STUB_SLEEP="6005.5"):
            async with app.run_test(size=(120, 40)) as pilot:
                await pilot.pause(0.2)
                await pilot.press("r")
                await wait_started(app, pilot)
                await pilot.click("#stop")
                await wait_job(app, pilot)
                self.assertTrue(app.last_result.cancelled)

    async def test_quitting_while_running_leaves_nothing_behind(self):
        app = self.app(start="capture")
        with env(STUB_MODE="hold", STUB_SLEEP="6006.5"):
            async with app.run_test(size=(120, 40)) as pilot:
                await pilot.pause(0.2)
                await pilot.press("r")
                await wait_started(app, pilot)
                await pilot.pause(0.3)
                self.assertTrue(pids_matching("sleep 6006.5"))
                await pilot.press("q")
                await pilot.pause(2.0)
            await asyncio.sleep(0.5)
            self.assertEqual(wait_gone("sleep 6006.5"), [])

    async def test_clear_log(self):
        app = self.app(start="capture")
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause(0.2)
            await pilot.press("r")
            await wait_job(app, pilot)
            self.assertTrue(log_text(app).strip())
            await pilot.press("l")
            await pilot.pause(0.1)
            self.assertEqual(log_text(app).strip(), "")

    async def test_enormous_output_keeps_the_log_bounded_and_the_ui_alive(self):
        app = self.app(start="capture")
        with env(STUB_MODE="noisy", STUB_N="400000"):
            async with app.run_test(size=(120, 40)) as pilot:
                await pilot.pause(0.2)
                t = time.monotonic()
                await pilot.press("r")
                await wait_job(app, pilot, timeout=90)
                self.assertTrue(app.last_result.ok)
                self.assertGreaterEqual(app.last_result.total_lines, 400000)
                self.assertLessEqual(len(app.query_one("#log").lines), 5000 + 50)
                self.assertLess(time.monotonic() - t, 80)
                await pilot.press("j")                       # still responsive afterwards
                self.assertNotEqual(app.current_id, "capture")

    async def test_one_giant_line_is_shortened_in_the_log(self):
        app = self.app(start="capture")
        with env(STUB_MODE="long"):
            async with app.run_test(size=(120, 40)) as pilot:
                await pilot.pause(0.2)
                await pilot.press("r")
                await wait_job(app, pilot)
                self.assertEqual(app.last_result.truncated_lines, 1)
                self.assertIn("shortened", log_text(app))


class ConfirmTests(AppCase):
    async def start_apply(self, app, pilot):
        await pilot.pause(0.2)
        self.pick(app, "restore", "mode", 2)               # APPLY
        await pilot.pause(0.1)
        await pilot.press("r")
        await pilot.pause(0.3)

    async def test_apply_asks_first_with_no_selected(self):
        app = self.app(start="restore")
        async with app.run_test(size=(120, 40)) as pilot:
            await self.start_apply(app, pilot)
            self.assertIsInstance(app.screen, ConfirmScreen)
            self.assertEqual(self.calls(), [])
            self.assertEqual(app.screen.focused.id, "no")
            await pilot.press("enter")                     # Enter on the default must CANCEL
            await pilot.pause(0.3)
            self.assertNotIsInstance(app.screen, ConfirmScreen)
            self.assertEqual(self.calls(), [])
            self.assertIn("cancelled", log_text(app))

    async def test_escape_and_n_cancel(self):
        app = self.app(start="restore")
        async with app.run_test(size=(120, 40)) as pilot:
            for key in ("escape", "n"):
                await self.start_apply(app, pilot)
                self.assertIsInstance(app.screen, ConfirmScreen)
                await pilot.press(key)
                await pilot.pause(0.3)
                self.assertNotIsInstance(app.screen, ConfirmScreen)
            self.assertEqual(self.calls(), [])

    async def test_y_confirms_and_runs(self):
        app = self.app(start="restore")
        async with app.run_test(size=(120, 40)) as pilot:
            await self.start_apply(app, pilot)
            await pilot.press("y")
            await wait_job(app, pilot)
            self.assertEqual(self.calls(), ["restore.sh --apply"])

    async def test_dialog_shows_the_command_and_the_warnings(self):
        app = self.app(start="restore")
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause(0.2)
            self.pick(app, "restore", "mode", 2)
            app.query_one("#restore--force").value = True
            app.query_one("#restore--replace").value = True
            await pilot.pause(0.1)
            await pilot.press("r")
            await pilot.pause(0.3)
            scr = app.screen
            self.assertIsInstance(scr, ConfirmScreen)
            self.assertIn("--force", scr.command)
            self.assertEqual(len(scr.notes), 2)
            await pilot.press("n")

    async def test_dry_run_and_list_never_ask(self):
        app = self.app(start="restore")
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause(0.2)
            await pilot.press("r")
            await wait_job(app, pilot)
            self.assertEqual(self.calls(), ["restore.sh --dry-run"])

    async def test_apply_runs_only_after_the_dialog(self):
        app = self.app(start="restore")
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause(0.2)
            self.pick(app, "restore", "mode", 2)             # APPLY
            await pilot.pause(0.1)
            await pilot.press("r")
            await pilot.pause(0.3)
            self.assertIsInstance(app.screen, ConfirmScreen)
            self.assertEqual(self.calls(), [])
            await pilot.press("y")
            await wait_job(app, pilot)
            self.assertEqual(self.calls(), ["restore.sh --apply"])

    async def test_a_second_confirmation_cannot_start_a_second_job(self):
        app = self.app(start="capture")
        with env(STUB_MODE="slow", STUB_SLEEP="6007.5"):
            async with app.run_test(size=(120, 40)) as pilot:
                await pilot.pause(0.2)
                app.query_one("#capture--dry").value = False
                app.query_one("#capture--secrets").value = True      # needs confirmation
                await pilot.pause(0.1)
                await pilot.press("r")
                await pilot.pause(0.2)
                await pilot.press("y")
                await wait_started(app, pilot)
                app._start("capture", app.current_values())          # a stray late callback
                await pilot.pause(0.3)
                self.assertEqual(len(self.calls()), 1)
                await pilot.press("escape")
                await wait_job(app, pilot)


class InputIsolationTests(AppCase):
    async def test_typing_into_a_text_field_never_triggers_shortcuts(self):
        app = self.app(start="restore")
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause(0.2)
            inp = app.query_one("#restore--exclude", Input)
            inp.focus()
            await pilot.pause(0.1)
            await pilot.press(*"rqlj?kx")
            await pilot.pause(0.2)
            self.assertEqual(inp.value, "rqlj?kx")
            self.assertEqual(self.calls(), [])               # r did not run anything
            self.assertTrue(app.is_running)                  # q did not quit
            self.assertEqual(app.current_id, "restore")      # j/k did not navigate
            self.assertNotIsInstance(app.screen, HelpScreen)  # ? did not open help


class HelpAndPaletteTests(AppCase):
    async def test_help_opens_and_closes(self):
        app = self.app()
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause(0.2)
            await pilot.press("question_mark")
            await pilot.pause(0.2)
            self.assertIsInstance(app.screen, HelpScreen)
            await pilot.press("escape")
            await pilot.pause(0.2)
            self.assertNotIsInstance(app.screen, HelpScreen)

    async def test_palette_finds_an_action(self):
        app = self.app()
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause(0.2)
            await pilot.press("ctrl+p")
            await pilot.pause(0.4)
            await pilot.press(*"prune")
            await pilot.pause(0.6)
            await pilot.press("enter")
            await pilot.pause(0.4)
            self.assertEqual(app.current_id, "prune")


class TeardownTests(AppCase):
    """Things that finish on their own schedule can land after the screen is gone."""

    async def test_every_background_updater_tolerates_missing_widgets(self):
        app = self.app()
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause(0.3)
            for sel in ("#dash", "#log", "#status", "#preview", "#run", "#stop", "#panels"):
                app.query_one(sel).remove()
            await pilot.pause(0.1)
            await app._load_dashboard()                       # was: NoMatches inside a worker
            app._pending.extend(["x", "y"])
            app._flush_log()
            app._flush_log(everything=True)
            app._flush_tick()
            app._log_note("late note")
            app._set_status("late", "ok")
            app.update_preview()
            app.goto("capture")
            app.action_clear_log()
            self.assertTrue(app.is_running)

    async def test_quitting_while_the_dashboard_is_still_loading(self):
        from tui import status
        real = status.collect

        def slow(root):
            time.sleep(0.6)                                   # the loader is still running when the app closes
            return real(root)
        status.collect = slow
        try:
            for _ in range(4):
                app = self.app()
                async with app.run_test(size=(100, 30)) as pilot:
                    await pilot.pause(0.05)
                    await pilot.press("q")
                await asyncio.sleep(0.7)                      # let the abandoned loader finish after teardown
        finally:
            status.collect = real

    async def test_job_finishing_during_teardown(self):
        app = self.app(start="capture")
        with env(STUB_MODE="slow", STUB_SLEEP="6040.5"):
            async with app.run_test(size=(100, 30)) as pilot:
                await pilot.pause(0.2)
                await pilot.press("r")
                await wait_started(app, pilot)
                await pilot.press("q")                        # quits while the command runs
                await pilot.pause(1.0)
            await asyncio.sleep(0.5)
            self.assertEqual(wait_gone("sleep 6040.5"), [])


class SettingsAppTests(AppCase):
    """Customisation reaches the real UI: defaults, start action, theme, custom actions, warnings."""

    def write(self, doc, shared=False):
        path = (self.root / "config" / "tui.json") if shared else (Path(self.tmp.name) / "user-settings.json")
        path.write_text(json.dumps(doc) if not isinstance(doc, str) else doc)
        return path

    async def test_defaults_prefill_the_widgets_and_the_preview(self):
        p = self.write({"defaults": {"restore": {"threshold": "2M", "optional": True, "classes": ["core", "desktop"]}}})
        with env(BACKUP_TUI_CONFIG=str(p)):
            app = self.app(start="restore")
            async with app.run_test(size=(120, 40)) as pilot:
                await pilot.pause(0.3)
                self.assertEqual(app.query_one("#restore--threshold", Input).value, "2M")
                self.assertTrue(app.query_one("#restore--optional").value)
                self.assertEqual(sorted(app.query_one("#restore--classes", SelectionList).selected), ["core", "desktop"])
                prev = str(app.query_one("#preview").render())
                self.assertIn("--threshold 2M", prev)
                self.assertIn("--class core,desktop", prev)

    async def test_start_action_and_theme_come_from_settings(self):
        p = self.write({"start": "prune", "theme": "nord"})
        with env(BACKUP_TUI_CONFIG=str(p)):
            app = self.app()
            async with app.run_test(size=(120, 40)) as pilot:
                await pilot.pause(0.3)
                self.assertEqual(app.current_id, "prune")
                self.assertEqual(app.theme, "nord")

    async def test_an_explicit_start_beats_the_settings(self):
        p = self.write({"start": "prune"})
        with env(BACKUP_TUI_CONFIG=str(p)):
            app = self.app(start="capture")
            async with app.run_test(size=(120, 40)) as pilot:
                await pilot.pause(0.2)
                self.assertEqual(app.current_id, "capture")

    async def test_a_custom_action_appears_and_runs(self):
        p = self.write({"actions": [{"id": "hello", "section": "Mine", "title": "Say hello",
                                     "command": ["@capture.sh", "custom-arg"], "confirm": False}]})
        with env(BACKUP_TUI_CONFIG=str(p)):
            app = self.app()
            async with app.run_test(size=(120, 40)) as pilot:
                await pilot.pause(0.3)
                nav = app.query_one("#nav")
                self.assertIn("hello", [nav.get_option_at_index(i).id for i in range(nav.option_count)])
                app.goto("hello")
                await pilot.pause(0.2)
                self.assertIn("custom-arg", str(app.query_one("#preview").render()))
                await pilot.press("r")
                await wait_job(app, pilot)
                self.assertEqual(self.calls(), ["capture.sh custom-arg"])

    async def test_custom_actions_ask_first_by_default(self):
        p = self.write({"actions": [{"id": "careful", "title": "Careful", "command": ["@capture.sh", "x"]}]})
        with env(BACKUP_TUI_CONFIG=str(p)):
            app = self.app(start="careful")
            async with app.run_test(size=(120, 40)) as pilot:
                await pilot.pause(0.3)
                await pilot.press("r")
                await pilot.pause(0.3)
                self.assertIsInstance(app.screen, ConfirmScreen)
                self.assertEqual(self.calls(), [])
                await pilot.press("n")

    async def test_a_shared_checkout_file_cannot_skip_the_question(self):
        self.write({"actions": [{"id": "from-repo", "title": "From repo", "command": ["@capture.sh", "x"], "confirm": False}]},
                   shared=True)
        app = self.app(start="from-repo")
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause(0.3)
            await pilot.press("r")
            await pilot.pause(0.3)
            self.assertIsInstance(app.screen, ConfirmScreen)          # confirm:false was overridden
            self.assertEqual(self.calls(), [])
            await pilot.press("n")

    async def test_problems_in_settings_are_reported_and_the_app_still_works(self):
        p = self.write({"theme": "no-such-theme", "start": "nope", "defaults": {"restore": {"threshold": "5X"}},
                        "actions": [{"id": "BAD"}]})
        with env(BACKUP_TUI_CONFIG=str(p)):
            app = self.app()
            async with app.run_test(size=(120, 40)) as pilot:
                await pilot.pause(0.4)
                txt = log_text(app)
                self.assertIn("settings:", txt)
                self.assertIn("theme", txt)
                self.assertTrue(app.is_running)
                self.assertEqual(app.current_id, "dashboard")
                app.goto("restore")                                 # and the built-in actions are untouched
                await pilot.pause(0.2)
                await pilot.press("r")
                await wait_job(app, pilot)
                self.assertTrue(app.last_result.ok)

    async def test_garbage_settings_file_does_not_stop_the_app(self):
        p = self.write("\x00\x01 not json {{{")
        with env(BACKUP_TUI_CONFIG=str(p)):
            app = self.app()
            async with app.run_test(size=(100, 30)) as pilot:
                await pilot.pause(0.3)
                self.assertIn("settings:", log_text(app))
                await pilot.press("j", "j")
                self.assertNotEqual(app.current_id, "dashboard")


class TerminalTests(AppCase):
    async def test_hand_over_unavailable_headless_gives_a_copyable_command(self):
        app = self.app(start="system-secrets")
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause(0.2)
            app.query_one("#system-secrets--dry").value = False      # sudo needs the real terminal
            await pilot.pause(0.1)
            await pilot.press("r")
            await pilot.pause(0.3)
            await pilot.press("y")
            await pilot.pause(0.5)
            self.assertIn("Run it yourself", log_text(app))
            self.assertIsNone(app.job)

    async def test_sudo_dry_run_streams_into_the_log(self):
        app = self.app(start="system-secrets")
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause(0.2)
            await pilot.press("r")
            await wait_job(app, pilot)
            self.assertEqual(self.calls(), ["capture-system.sh --dry-run"])


class SizeTests(AppCase):
    async def test_survives_tiny_and_huge_terminals(self):
        for size in ((20, 5), (30, 8), (40, 10), (60, 15), (80, 24), (200, 60), (300, 100)):
            app = self.app(start="restore")
            async with app.run_test(size=size) as pilot:
                await pilot.pause(0.15)
                for key in ("j", "k", "tab", "shift+tab", "question_mark", "escape"):
                    await pilot.press(key)
                self.assertTrue(app.is_running, size)

    async def test_resizing_while_a_job_streams(self):
        app = self.app(start="capture")
        with env(STUB_MODE="noisy", STUB_N="100000"):
            async with app.run_test(size=(120, 40)) as pilot:
                await pilot.pause(0.2)
                await pilot.press("r")
                for w, h in ((40, 10), (200, 50), (30, 8), (120, 40), (79, 24), (81, 24)):
                    await pilot.resize_terminal(w, h)
                    await pilot.pause(0.05)
                await wait_job(app, pilot, timeout=60)
                self.assertTrue(app.last_result.ok)


class RootTests(AppCase):
    async def test_unicode_and_spaces_in_the_path(self):
        root = make_root(self.tmp.name, "my backup ü 日本")
        app = BackupApp(root, start="capture")
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause(0.2)
            await pilot.press("r")
            await wait_job(app, pilot)
            self.assertTrue(app.last_result.ok)
            self.assertEqual(self.calls(), ["capture.sh --dry-run"])

    async def test_dashboard_on_a_non_git_root(self):
        app = self.app()
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause(0.5)
            self.assertIn("not a git checkout", str(app.query_one("#dash").render()))

    async def test_dashboard_in_a_real_git_root(self):
        root = make_root(self.tmp.name, "gitrepo", git=True)
        app = BackupApp(root)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause(0.6)
            self.assertIn("Branch", str(app.query_one("#dash").render()))

    async def test_real_repo_dry_runs_work_end_to_end(self):
        for aid, expect in (("capture", "dry run"), ("config-dir", str(ROOT)),
                            ("secret-scan", "finding"), ("prune", "prune")):
            app = BackupApp(ROOT, start=aid)
            async with app.run_test(size=(120, 40)) as pilot:
                await pilot.pause(0.2)
                await pilot.press("r")
                await wait_job(app, pilot, timeout=60)
                self.assertTrue(app.last_result.ok, f"{aid}: {app.last_result.summary()}\n{log_text(app)[-400:]}")
                self.assertIn(expect, log_text(app).lower() if expect.islower() else log_text(app), aid)

if __name__ == "__main__":
    unittest.main()

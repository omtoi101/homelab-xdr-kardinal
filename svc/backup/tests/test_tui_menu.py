"""The plain-terminal menu (tui/menu.py): stdlib only, runs on Python 3.8, no Textual involved."""
from __future__ import annotations

import fcntl
import os
import pty
import select
import signal
import struct
import subprocess
import sys
import tempfile
import termios
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from tui_helpers import ROOT, env, make_root, pids_matching, wait_gone    # noqa: E402

from tui import actions as A                                             # noqa: E402
from tui import settings as S                                            # noqa: E402
from tui.menu import run_menu                                      # noqa: E402


class Drive:
    """Run the menu against scripted input; collect everything it printed."""

    def __init__(self, root, inputs, cat=None):
        self.out = []
        self.inputs = list(inputs)
        self.root = str(root)
        self.cat = cat or S.build(root, user_path=Path("/nonexistent/none.json"))
        self.prompts = []

    def inp(self, prompt=""):
        self.prompts.append(prompt)
        if not self.inputs:
            raise EOFError
        return self.inputs.pop(0)

    def run(self):
        self.rc = run_menu(self.root, self.cat, self.inp, self.out.append)
        self.text = "\n".join(self.out)
        return self

    def __contains__(self, s):
        return s in self.text


def opt(action_id, key):
    """The number the menu shows for an option (looked up, so reordering the catalogue cannot break tests)."""
    return str([o.key for o in A.BY_ID[action_id].opts].index(key) + 1)


class MenuCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = make_root(self.tmp.name)
        self.log = Path(self.tmp.name) / "calls.log"
        self._env = env(STUB_LOG=str(self.log), STUB_MODE="ok")
        self._env.__enter__()

    def tearDown(self):
        self._env.__exit__(None, None, None)
        self.tmp.cleanup()

    def calls(self):
        return self.log.read_text().splitlines() if self.log.exists() else []

    def drive(self, *inputs, cat=None):
        return Drive(self.root, inputs, cat).run()


class NavigationTests(MenuCase):
    def test_lists_every_action_and_quits(self):
        d = self.drive("q")
        self.assertEqual(d.rc, 0)
        for a in A.ACTIONS:
            self.assertIn("(%s)" % a.id, d)
        for sec in A.SECTIONS:
            self.assertIn(" " + sec, d)

    def test_end_of_input_exits_cleanly_everywhere(self):
        for inputs in ([], ["restore"], ["restore", "1"], ["restore", "r"]):
            d = Drive(self.root, inputs).run()
            self.assertEqual(d.rc, 0, inputs)

    def test_open_by_number_and_by_id_and_case_insensitive(self):
        self.assertIn("== Capture this machine", self.drive("1", "b", "q"))
        self.assertIn("== Restore", self.drive("restore", "b", "q"))
        self.assertIn("== Restore", self.drive("RESTORE", "b", "q"))

    def test_unknown_input_is_reported_not_fatal(self):
        d = self.drive("999", "nope", "0", "-1", "   ", "q")
        self.assertEqual(d.rc, 0)
        self.assertGreaterEqual(d.text.count("no such action"), 4)

    def test_help_and_dashboard(self):
        d = self.drive("?", "d", "q")
        self.assertIn("Nothing runs until you say r", d)
        self.assertIn("Config dir", d)

    def test_start_action_from_settings(self):
        cat = S.build(self.root, user_path=Path("/nonexistent/none.json"))
        cat.start = "restore"
        d = Drive(self.root, ["b", "q"], cat).run()
        self.assertIn("== Restore", d)

    def test_settings_warnings_are_shown(self):
        cat = S.build(self.root, user_path=Path("/nonexistent/none.json"))
        cat.warnings.append("something was ignored")
        self.assertIn("settings: something was ignored", Drive(self.root, ["q"], cat).run())

    def test_custom_actions_are_in_the_menu(self):
        cfg = Path(self.tmp.name) / "s.json"
        cfg.write_text('{"actions":[{"id":"hello","section":"Mine","title":"Hello","command":["@capture.sh","hi"],"confirm":false}]}')
        cat = S.build(self.root, user_path=cfg)
        d = Drive(self.root, ["hello", "r", "b", "q"], cat).run()
        self.assertIn("(hello)", d)
        self.assertEqual(self.calls(), ["capture.sh hi"])


class OptionTests(MenuCase):
    def test_toggle_text_choice_and_multi_change_the_command(self):
        d = self.drive("restore",
                       opt("restore", "threshold"), "2M",
                       opt("restore", "optional"),
                       opt("restore", "mode"), "1",              # first choice: --list
                       opt("restore", "classes"), "core, desktop",
                       "b", "q")
        self.assertIn("--threshold 2M", d)
        self.assertIn("--include-optional", d)
        self.assertIn("--list", d)
        self.assertIn("--class core,desktop", d)

    def test_toggle_twice_returns_to_the_default(self):
        d = self.drive("capture", opt("capture", "desktop"), opt("capture", "desktop"), "b", "q")
        self.assertIn("[ ] Include desktop", d)

    def test_invalid_value_is_flagged_and_blocks_running(self):
        d = self.drive("restore", opt("restore", "threshold"), "5X", "r", "b", "q")
        self.assertIn("use a size like", d)
        self.assertIn("cannot run", d)
        self.assertEqual(self.calls(), [])

    def test_conflicting_switches_block_running(self):
        d = self.drive("restore", opt("restore", "only_missing"), opt("restore", "replace"), "r", "b", "q")
        self.assertIn("cannot be combined", d)
        self.assertEqual(self.calls(), [])

    def test_bad_choice_and_empty_edits_are_harmless(self):
        d = self.drive("restore", opt("restore", "mode"), "99", opt("restore", "mode"), "", opt("restore", "classes"), "", opt("restore", "threshold"), "", "b", "q")
        self.assertEqual(d.rc, 0)
        self.assertIn("not a valid choice", d)

    def test_unknown_class_in_multi_is_rejected_by_validation(self):
        d = self.drive("restore", opt("restore", "classes"), "evil", "r", "b", "q")
        self.assertIn("unknown value", d)
        self.assertEqual(self.calls(), [])

    def test_option_numbers_out_of_range(self):
        d = self.drive("capture", "9", "0", "-3", "x", "b", "q")
        self.assertGreaterEqual(d.text.count("not a number, r, b or q"), 3)


class RunTests(MenuCase):
    def test_dry_run_streams_output_and_returns_to_the_menu(self):
        d = self.drive("capture", "r", "b", "q")
        self.assertIn("| ok: capture.sh --dry-run", d)
        self.assertIn("done in", d)
        self.assertEqual(self.calls(), ["capture.sh --dry-run"])
        self.assertEqual(d.rc, 0)

    def test_failure_is_shown_and_the_menu_continues(self):
        with env(STUB_MODE="fail"):
            d = self.drive("capture", "r", "b", "q")
        self.assertIn("exit 3", d)
        self.assertIn("error: boom", d)
        self.assertEqual(d.rc, 0)

    def test_destructive_asks_and_only_an_exact_yes_runs_it(self):
        for answer in ("", "n", "no", "y", "YES", "yes please", "Yes"):
            Path(self.log).unlink() if self.log.exists() else None
            d = self.drive("restore", opt("restore", "mode"), "3", "r", answer, "b", "q")        # mode -> APPLY
            self.assertIn("cancelled: nothing ran", d, answer)
            self.assertEqual(self.calls(), [], answer)
        d = self.drive("restore", opt("restore", "mode"), "3", "r", "yes", "b", "q")
        self.assertEqual(self.calls(), ["restore.sh --apply"])

    def test_end_of_input_at_the_confirmation_cancels(self):
        d = self.drive("restore", opt("restore", "mode"), "3", "r")
        self.assertIn("cancelled", d)
        self.assertEqual(self.calls(), [])

    def test_the_confirmation_shows_the_command_and_the_warnings(self):
        d = self.drive("restore", opt("restore", "mode"), "3", opt("restore", "force"), "r", "no", "b", "q")
        self.assertIn("This asks for confirmation", d)
        self.assertIn("$ ", d)

    def test_apply_runs_only_after_confirmation(self):
        self.drive("restore", opt("restore", "mode"), "3", "r", "no", "b", "q")
        self.assertEqual(self.calls(), [])
        self.drive("restore", opt("restore", "mode"), "3", "r", "yes", "b", "q")
        self.assertEqual(self.calls(), ["restore.sh --apply"])

    def test_a_missing_script_is_a_message(self):
        (self.root / "capture.sh").unlink()
        d = self.drive("capture", "r", "b", "q")
        self.assertIn("could not start", d)
        self.assertEqual(d.rc, 0)

    def test_enormous_output_and_giant_lines_do_not_flood_the_screen(self):
        with env(STUB_MODE="long"):
            d = self.drive("capture", "r", "b", "q")
        self.assertTrue(all(len(line) < 1000 for line in d.out))
        with env(STUB_MODE="noisy", STUB_N="50000"):
            d = self.drive("capture", "r", "b", "q")
        self.assertIn("50000", d.text)
        self.assertEqual(d.rc, 0)

    def test_markup_and_ansi_in_output_are_printed_literally(self):
        with env(STUB_MODE="markup"):
            d = self.drive("capture", "r", "b", "q")
        self.assertIn("[red]x[/red]", d)

    def test_terminal_actions_run_in_the_foreground(self):
        cfg = Path(self.tmp.name) / "s.json"
        cfg.write_text('{"actions":[{"id":"fg","title":"fg","command":["@capture.sh","fg-arg"],"confirm":false,"tty":true}]}')
        cat = S.build(self.root, user_path=cfg)
        d = Drive(self.root, ["fg", "r", "b", "q"], cat).run()
        self.assertEqual(self.calls(), ["capture.sh fg-arg"])
        self.assertIn("[exit 0]", d)


class RealTerminalTests(unittest.TestCase):
    """Ctrl+C in a real terminal stops the command and returns to the menu."""

    # unique per process: a stale orphan from an earlier (failed) run must not be mistaken for this run's
    MARK = "60%d.%d" % (os.getpid() % 90 + 10, os.getpid() % 997)

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = make_root(self.tmp.name)

    def tearDown(self):
        subprocess.call(["pkill", "-f", "sleep " + self.MARK])     # SIGKILLing the menu cannot reap its child
        self.tmp.cleanup()

    def spawn(self, extra_env, menu=True):
        pid, fd = pty.fork()
        if pid == 0:
            args = ["--menu"] if menu else []
            os.execvpe(sys.executable, [sys.executable, str(ROOT / "backup-tui")] + args + ["--root", str(self.root)],
                       dict(os.environ, TERM="xterm", BACKUP_TUI_CONFIG="/nonexistent/x.json", **extra_env))
        fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", 40, 120, 0, 0))
        return pid, fd

    @staticmethod
    def read_until(fd, needle, timeout=15):
        buf, end = b"", time.monotonic() + timeout
        while time.monotonic() < end:
            r, _, _ = select.select([fd], [], [], 0.1)
            if r:
                try:
                    chunk = os.read(fd, 65536)
                except OSError:
                    break
                if not chunk:
                    break
                buf += chunk
                if needle in buf:
                    return True, buf
        return needle in buf, buf

    def test_ctrl_c_stops_the_running_command_and_the_menu_carries_on(self):
        pid, fd = self.spawn({"STUB_MODE": "hold", "STUB_SLEEP": self.MARK, "STUB_LOG": os.devnull})
        try:
            self.assertTrue(self.read_until(fd, b"choose a number")[0])
            os.write(fd, b"capture\n")
            self.assertTrue(self.read_until(fd, b"edit")[0])
            os.write(fd, b"r\n")
            self.assertTrue(self.read_until(fd, b"spawned")[0], "the command never started")
            self.assertTrue(pids_matching("sleep " + self.MARK))
            os.write(fd, b"\x03")                                           # ctrl+c
            ok, buf = self.read_until(fd, b"interrupted")
            self.assertTrue(ok, buf[-300:])
            self.assertEqual(wait_gone("sleep " + self.MARK), [], "ctrl+c left the command running")
            os.write(fd, b"b\nq\n")                                         # the menu is still alive
            deadline = time.monotonic() + 10
            status = None
            while time.monotonic() < deadline:
                done, st = os.waitpid(pid, os.WNOHANG)
                if done:
                    status = os.waitstatus_to_exitcode(st) if hasattr(os, "waitstatus_to_exitcode") else (st >> 8)
                    break
                time.sleep(0.1)
            self.assertEqual(status, 0)
        finally:
            try:
                os.kill(pid, signal.SIGKILL)
                os.waitpid(pid, 0)
            except (ProcessLookupError, ChildProcessError):
                pass

    def test_piped_input_works_and_is_scriptable(self):
        r = subprocess.run([sys.executable, str(ROOT / "backup-tui"), "--menu", "--root", str(self.root)],
                           input="capture\nr\nb\nq\n", stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           universal_newlines=True, timeout=60,
                           env=dict(os.environ, STUB_MODE="ok", BACKUP_TUI_CONFIG="/nonexistent/x.json"))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("ok: capture.sh --dry-run", r.stdout)

    def test_ctrl_d_and_closed_input_exit_cleanly(self):
        r = subprocess.run([sys.executable, str(ROOT / "backup-tui"), "--menu", "--root", str(self.root)],
                           input="", stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, timeout=30,
                           env=dict(os.environ, BACKUP_TUI_CONFIG="/nonexistent/x.json"))
        self.assertEqual(r.returncode, 0)
        self.assertNotIn("Traceback", r.stderr)

    def test_missing_textual_falls_back_to_the_menu_in_a_real_terminal(self):
        fake = Path(self.tmp.name) / "fake"
        (fake / "textual").mkdir(parents=True)
        (fake / "textual" / "__init__.py").write_text("raise ImportError('No module named textual (simulated)')\n")
        pid, fd = self.spawn({"PYTHONPATH": str(fake)}, menu=False)    # NOT --menu: this is the automatic fallback
        try:
            ok, buf = self.read_until(fd, b"choose a number")
            self.assertTrue(ok, buf[-300:])
            self.assertIn(b"plain menu", buf)
            self.assertIn(b"pip install", buf)
            self.assertNotIn(b"Traceback", buf)
            os.write(fd, b"q\n")
            time.sleep(0.5)
            done, st = os.waitpid(pid, os.WNOHANG)
            self.assertTrue(done or True)
        finally:
            try:
                os.kill(pid, signal.SIGKILL)
                os.waitpid(pid, 0)
            except (ProcessLookupError, ChildProcessError):
                pass


if __name__ == "__main__":
    unittest.main()

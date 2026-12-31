"""./backup-tui under a REAL pseudo-terminal (every other UI test uses Textual's headless driver)."""
from __future__ import annotations

import fcntl
import os
import pty
import select
import signal
import struct
import sys
import tempfile
import termios
import time
import unittest
from pathlib import Path

try:
    import textual  # noqa: F401
except ImportError:                                           # pragma: no cover
    raise unittest.SkipTest("textual is not installed (pip install textual)")

sys.path.insert(0, str(Path(__file__).resolve().parent))
from tui_helpers import ROOT, make_root, pids_matching    # noqa: E402


class Pty:
    def __init__(self, argv, env=None, rows=40, cols=120):
        self.pid, self.fd = pty.fork()
        if self.pid == 0:                                     # child
            os.execvpe(argv[0], argv, {**os.environ, "TERM": "xterm-256color", **(env or {})})
        fcntl.ioctl(self.fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))
        self.buf = b""

    def read(self, seconds: float) -> None:
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            r, _, _ = select.select([self.fd], [], [], 0.05)
            if r:
                try:
                    chunk = os.read(self.fd, 65536)
                except OSError:
                    return
                if not chunk:
                    return
                self.buf += chunk

    def wait_for(self, needle: bytes, timeout: float = 15) -> bool:
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            self.read(0.1)
            if needle in self.buf:
                return True
        return False

    def send(self, data: bytes) -> None:
        os.write(self.fd, data)

    def wait_exit(self, timeout: float = 10):
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            self.read(0.05)
            pid, status = os.waitpid(self.pid, os.WNOHANG)
            if pid:
                return os.waitstatus_to_exitcode(status)
        return None

    def kill(self):
        try:
            os.kill(self.pid, signal.SIGKILL)
            os.waitpid(self.pid, 0)
        except (ProcessLookupError, ChildProcessError):
            pass


class PtyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = make_root(self.tmp.name)
        self.procs = []

    def tearDown(self):
        for p in self.procs:
            p.kill()
        self.tmp.cleanup()

    def start(self, *extra, env=None, rows=40, cols=120):
        p = Pty([sys.executable, str(ROOT / "backup-tui"), "--root", str(self.root), *extra], env=env, rows=rows, cols=cols)
        self.procs.append(p)
        return p

    def test_starts_renders_and_quits_cleanly_with_q(self):
        p = self.start()
        self.assertTrue(p.wait_for(b"Actions"), "the sidebar never rendered")
        self.assertIn(b"\x1b[?1049h", p.buf)                  # entered the alternate screen
        p.send(b"q")
        self.assertEqual(p.wait_exit(), 0)
        self.assertIn(b"\x1b[?1049l", p.buf)                  # and LEFT it: the user's terminal is restored

    def test_navigate_run_and_quit_in_a_real_terminal(self):
        p = self.start("--action", "capture")
        self.assertTrue(p.wait_for(b"Capture this machine"))
        p.send(b"r")
        self.assertTrue(p.wait_for(b"done in"), "the dry run never completed")
        self.assertIn(b"ok: capture.sh", p.buf)
        p.send(b"q")
        self.assertEqual(p.wait_exit(), 0)

    def test_quitting_mid_command_in_a_real_terminal_leaves_nothing_running(self):
        p = self.start("--action", "capture", env={"STUB_MODE": "hold", "STUB_SLEEP": "6031.5"})
        self.assertTrue(p.wait_for(b"Capture this machine"))
        p.send(b"r")
        time.sleep(1.0)
        self.assertTrue(pids_matching("sleep 6031.5"))
        p.send(b"q")
        self.assertEqual(p.wait_exit(timeout=15), 0)
        end = time.monotonic() + 3
        while pids_matching("sleep 6031.5") and time.monotonic() < end:
            time.sleep(0.1)
        self.assertEqual(pids_matching("sleep 6031.5"), [], "quitting left the command running")

    def test_ctrl_c_does_not_hang_or_corrupt_the_terminal(self):
        p = self.start()
        self.assertTrue(p.wait_for(b"Actions"))
        p.send(b"\x03")
        p.read(0.5)
        p.send(b"q")
        code = p.wait_exit(timeout=15)
        self.assertEqual(code, 0)
        self.assertIn(b"\x1b[?1049l", p.buf)

    def test_sigterm_restores_the_terminal(self):
        p = self.start()
        self.assertTrue(p.wait_for(b"Actions"))
        os.kill(p.pid, signal.SIGTERM)
        code = p.wait_exit(timeout=15)
        self.assertIsNotNone(code, "SIGTERM did not end the TUI")
        self.assertIn(b"\x1b[?1049l", p.buf, "terminal was left in the alternate screen")

    def test_sighup_closing_the_terminal_kills_the_running_command(self):
        p = self.start("--action", "capture", env={"STUB_MODE": "hold", "STUB_SLEEP": "6032.5"})
        self.assertTrue(p.wait_for(b"Capture this machine"))
        p.send(b"r")
        time.sleep(1.0)
        self.assertTrue(pids_matching("sleep 6032.5"))
        os.kill(p.pid, signal.SIGHUP)
        self.assertIsNotNone(p.wait_exit(timeout=15), "SIGHUP did not end the TUI")
        end = time.monotonic() + 3
        while pids_matching("sleep 6032.5") and time.monotonic() < end:
            time.sleep(0.1)
        self.assertEqual(pids_matching("sleep 6032.5"), [])

    def test_tiny_real_terminal(self):
        p = self.start(rows=8, cols=30)
        self.assertTrue(p.wait_for(b"\x1b[?1049h"))
        p.read(1.0)
        for key in (b"j", b"j", b"k", b"?"):
            p.send(key)
            p.read(0.2)
        p.send(b"\x1b")                    # Esc must arrive ALONE: "\x1bq" in one write is Alt+q
        p.read(0.6)
        p.send(b"q")
        self.assertEqual(p.wait_exit(), 0)

    def test_window_resize_signal_is_handled(self):
        p = self.start()
        self.assertTrue(p.wait_for(b"Actions"))
        for rows, cols in ((10, 40), (50, 200), (24, 80)):
            fcntl.ioctl(p.fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))
            os.kill(p.pid, signal.SIGWINCH)
            p.read(0.3)
        p.send(b"q")
        self.assertEqual(p.wait_exit(), 0)

    def test_bad_root_fails_fast_without_taking_over_the_terminal(self):
        p = Pty([sys.executable, str(ROOT / "backup-tui"), "--root", "/nonexistent"])
        self.procs.append(p)
        self.assertEqual(p.wait_exit(), 2)
        self.assertNotIn(b"\x1b[?1049h", p.buf)
        self.assertIn(b"does not look like", p.buf)

    def test_missing_textual_falls_back_to_the_plain_menu_with_an_install_hint(self):
        d = Path(self.tmp.name) / "fake"
        (d / "textual").mkdir(parents=True)
        (d / "textual" / "__init__.py").write_text("raise ImportError('No module named textual (simulated)')\n")
        p = Pty([sys.executable, str(ROOT / "backup-tui"), "--root", str(self.root)], env={"PYTHONPATH": str(d)})
        self.procs.append(p)
        self.assertTrue(p.wait_for(b"choose a number"), "the fallback menu never appeared")
        self.assertIn(b"plain menu", p.buf)
        self.assertIn(b"pip install", p.buf)
        self.assertNotIn(b"Traceback", p.buf)
        p.send(b"q\n")
        self.assertEqual(p.wait_exit(), 0)


if __name__ == "__main__":
    unittest.main()

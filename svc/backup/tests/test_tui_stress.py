"""Stress and edge cases for the TUI: races, fuzzing, leaks, responsiveness under load."""
from __future__ import annotations

import asyncio
import os
import random
import resource
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from tui_helpers import ROOT, env, make_root, pids_matching, wait_gone, wait_job, wait_started   # noqa: E402

from tui import runner                                    # noqa: E402
from tui.runner import Job, run_job                       # noqa: E402

try:
    import textual  # noqa: F401
    HAVE_TEXTUAL = True
except ImportError:                                       # pragma: no cover
    HAVE_TEXTUAL = False

if HAVE_TEXTUAL:
    from textual.widgets import Input
    from tui.app import BackupApp, ConfirmScreen


# Every simulated keypress costs ~0.1-0.2 s (the app repaints 11 option panels), so the defaults keep the suite
# to a few minutes. Raise the scale for a soak: TUI_STRESS_SCALE=3 tests/run.sh tui-stress
SCALE = float(os.environ.get("TUI_STRESS_SCALE", "1"))


def n(base: int) -> int:
    return max(1, int(base * SCALE))


async def key_latency(app, key: str, until, timeout: float = 20.0) -> float:
    """Post a key straight to the app and time how long until its EFFECT is visible.

    `pilot.press` also waits for the whole screen to go idle, which never happens while a command
    floods output, so it measures the harness, not the app. This measures the user-visible delay."""
    from textual import events
    t = time.monotonic()
    app.post_message(events.Key(key, key if len(key) == 1 else None))
    while time.monotonic() - t < timeout:
        if until():
            return time.monotonic() - t
        await asyncio.sleep(0.005)
    raise AssertionError(f"key {key!r} had no effect within {timeout}s under load")


class LoopLag:
    """Heartbeat: how late does a 10 ms timer fire? That is how long the UI was frozen."""

    def __init__(self) -> None:
        self.max_lag = 0.0
        self._task: asyncio.Task | None = None

    async def _beat(self) -> None:
        while True:
            t = time.monotonic()
            await asyncio.sleep(0.01)
            self.max_lag = max(self.max_lag, time.monotonic() - t - 0.01)

    def __enter__(self):
        self._task = asyncio.get_running_loop().create_task(self._beat())
        return self

    def __exit__(self, *a):
        self._task.cancel()


# ------------------------------------------------------------------- runner races
class RunnerRaceTests(unittest.IsolatedAsyncioTestCase):
    async def test_cancel_at_every_moment_of_startup(self):
        random.seed(1)
        for i in range(n(120)):
            job = Job(["bash", "-c", "sleep 7781.7 & sleep 7781.7"], ".")
            task = asyncio.create_task(job.run())
            await asyncio.sleep(random.choice([0, 0, 0.001, 0.005, 0.02, 0.05, 0.1]))
            job.cancel()
            res = await asyncio.wait_for(task, 15)
            self.assertTrue(res.cancelled or res.returncode is not None, i)
        await asyncio.sleep(0.3)
        self.assertEqual(wait_gone("sleep 7781.7"), [], "a cancelled job leaked a process")

    async def test_cancelling_the_awaiting_task_still_kills_the_process(self):
        # what happens at app shutdown: the worker task is cancelled, not job.cancel()
        for _ in range(10):
            job = Job(["bash", "-c", "sleep 7782.7"], ".")
            task = asyncio.create_task(job.run())
            await asyncio.sleep(0.15)
            task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await task
        await asyncio.sleep(0.3)
        self.assertEqual(wait_gone("sleep 7782.7"), [])

    async def test_a_daemon_that_escaped_the_group_cannot_hang_the_job(self):
        t = time.monotonic()
        res = await run_job(["bash", "-c", "setsid sleep 7783.7 & echo done"], ".", on_lines=lambda ls: None, timeout=30)
        self.assertTrue(res.ok)
        self.assertLess(time.monotonic() - t, runner.PIPE_GRACE + 3)
        subprocess = __import__("subprocess")
        subprocess.run(["pkill", "-f", "sleep 7783.7"])              # clean up the deliberately escaped daemon

    async def test_deep_process_tree_is_fully_reaped(self):
        # each of 3 subshells keeps 3 sleepers alive and waits for them: a 3-deep tree, 12 processes
        script = "for i in 1 2 3; do ( for j in 1 2 3; do sleep 7784.7 & done; wait ) & done; wait"
        job = Job(["bash", "-c", script], ".")
        task = asyncio.create_task(job.run())
        await asyncio.sleep(0.6)
        self.assertGreaterEqual(len(pids_matching("sleep 7784.7")), 5)
        job.cancel()
        await asyncio.wait_for(task, 15)
        await asyncio.sleep(0.3)
        self.assertEqual(wait_gone("sleep 7784.7"), [])

    async def test_interpreter_exit_kills_a_running_job(self):
        """A crash in the UI must not leave the command running: the atexit hook kills it."""
        import subprocess as sp
        code = (
            "import asyncio, sys\n"
            f"sys.path.insert(0, {str(ROOT)!r})\n"
            "from tui.runner import Job\n"
            "loop = asyncio.new_event_loop()          # NOT asyncio.run: that would cancel the task and clean up\n"
            "job = Job(['bash', '-c', 'sleep 7795.5 & sleep 7795.5'], '.')\n"
            "loop.create_task(job.run())\n"
            "loop.run_until_complete(asyncio.sleep(0.5))\n"
            "sys.exit(1)                              # the job's task never gets to run its finally\n")
        r = sp.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 1)
        await asyncio.sleep(0.3)
        self.assertEqual(wait_gone("sleep 7795.5"), [], "an abrupt exit left the command running")

    async def test_two_hundred_back_to_back_jobs_leak_nothing(self):
        fds_before = len(os.listdir("/proc/self/fd"))
        for i in range(n(200)):
            res = await run_job(["bash", "-c", f"echo {i}"], ".", on_lines=lambda ls: None)
            self.assertTrue(res.ok)
        await asyncio.sleep(0.2)
        self.assertLessEqual(len(os.listdir("/proc/self/fd")) - fds_before, 5, "file descriptors leaked")

    async def test_interleaved_stdout_stderr_keeps_every_line(self):
        got = []
        await run_job(["bash", "-c", "for i in $(seq 1 5000); do echo out$i; echo err$i >&2; done"], ".", on_lines=got.extend)
        self.assertEqual(len(got), 10000)
        self.assertEqual(len([l for l in got if l.startswith("out")]), 5000)


# ----------------------------------------------------------------------- the app
@unittest.skipUnless(HAVE_TEXTUAL, "textual is not installed")
class AppStressTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = make_root(self.tmp.name)
        self.stub_log = Path(self.tmp.name) / "calls.log"
        self._env = env(STUB_LOG=str(self.stub_log), STUB_MODE="ok")
        self._env.__enter__()

    def tearDown(self):
        self._env.__exit__(None, None, None)
        self.tmp.cleanup()

    async def test_ui_stays_responsive_while_a_command_floods_output(self):
        app = BackupApp(self.root, start="capture")
        with env(STUB_MODE="noisy", STUB_N="500000"):
            async with app.run_test(size=(120, 40)) as pilot:
                await pilot.pause(0.2)
                with LoopLag() as lag:
                    await pilot.press("r")
                    await wait_job(app, pilot, timeout=120)
                self.assertTrue(app.last_result.ok)
                print(f"\n    [stress] max event-loop stall during 500k lines: {lag.max_lag * 1000:.0f} ms")
                self.assertLess(lag.max_lag, 1.0, "the UI froze while output streamed")

    async def test_keys_and_stop_work_while_a_command_floods_forever(self):
        app = BackupApp(self.root, start="capture")
        with env(STUB_MODE="flood", STUB_SLEEP="6020"):          # `yes` never stops by itself
            async with app.run_test(size=(120, 40)) as pilot:
                await pilot.pause(0.2)
                await pilot.press("r")
                await wait_started(app, pilot)
                await pilot.pause(1.0)                                # let the flood build up
                with LoopLag() as lag:
                    lat = [await key_latency(app, "j", lambda want=want: app.current_id == want)
                           for want in ("prune", "system-secrets", "restore")]
                    self.assertIsNotNone(app.job)                     # still flooding while we navigated
                    t = time.monotonic()
                    await key_latency(app, "escape", lambda: app.job is None or app.job._cancel_requested)
                    await wait_job(app, pilot, timeout=30)
                    stop = time.monotonic() - t
                print(f"\n    [stress] mid-flood: key latency max {max(lat) * 1000:.0f} ms, Esc stopped the flood in {stop:.2f}s, "
                      f"worst loop stall {lag.max_lag * 1000:.0f} ms")
                self.assertLess(max(lat), 1.5, "a keypress took over 1.5s to show its effect while output flooded")
                self.assertLess(lag.max_lag, 1.0)
                self.assertTrue(app.last_result.cancelled)
                self.assertLessEqual(len(app.query_one("#log").lines), 5000 + 50)
            await asyncio.sleep(0.4)
            self.assertEqual(wait_gone("flooding output line 6020"), [])

    async def test_start_stop_loop(self):
        app = BackupApp(self.root, start="capture")
        with env(STUB_MODE="slow", STUB_SLEEP="6011.5"):
            async with app.run_test(size=(120, 40)) as pilot:
                await pilot.pause(0.2)
                for i in range(n(20)):
                    app.last_result = None
                    await pilot.press("r")
                    await wait_started(app, pilot)
                    await pilot.press("escape")
                    await wait_job(app, pilot)
                    self.assertTrue(app.last_result.cancelled, i)
                self.assertEqual(len(self.stub_log.read_text().splitlines()), n(20))
            await asyncio.sleep(0.4)
            self.assertEqual(wait_gone("sleep 6011.5"), [])

    async def test_mash_run_and_escape_together(self):
        app = BackupApp(self.root, start="capture")
        with env(STUB_MODE="slow", STUB_SLEEP="6012.5"):
            async with app.run_test(size=(120, 40)) as pilot:
                await pilot.pause(0.2)
                for _ in range(n(10)):
                    await pilot.press("r", "escape", "r", "r", "escape", "escape")
                if app.job is not None:
                    app.job.cancel()
                await pilot.pause(1.0)
                for _ in range(100):
                    if app.job is None:
                        break
                    await pilot.pause(0.1)
                self.assertIsNone(app.job)
            await asyncio.sleep(0.4)
            self.assertEqual(wait_gone("sleep 6012.5"), [])

    async def test_many_navigation_keypresses(self):
        app = BackupApp(self.root)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause(0.2)
            t = time.monotonic()
            for _ in range(n(25)):
                await pilot.press(*(["j", "j", "k", "down", "up", "j"] * 3 + ["k"] * 2))
            self.assertTrue(app.is_running)
            self.assertEqual(app.query_one("#panels").current, f"panel-{app.current_id}")
            print(f"\n    [stress] {n(25) * 20} keypresses in {time.monotonic() - t:.1f}s")

    async def test_key_fuzz(self):
        keys = (list("abcdefghijklmnopqrstuvwxyz0123456789-_/.*? ") + ["tab", "shift+tab", "enter", "escape", "space", "up", "down",
                "left", "right", "home", "end", "pageup", "pagedown", "backspace", "delete", "ctrl+a", "ctrl+e", "ctrl+u", "ctrl+k", "question_mark"])
        for seed in range(1, n(3) + 1):
            rnd = random.Random(seed)
            app = BackupApp(self.root, start=rnd.choice(["capture", "restore", "backups", "tests", "prune"]))
            with env(STUB_MODE="slow", STUB_SLEEP="6013.5"):
                async with app.run_test(size=(rnd.choice([40, 80, 120]), rnd.choice([12, 24, 40]))) as pilot:
                    await pilot.pause(0.15)
                    for step in range(n(120)):
                        key = rnd.choice(keys)
                        if key == "q":                                      # quitting ends the run: tested elsewhere
                            continue
                        await pilot.press(key)
                        if step % 40 == 0:
                            await pilot.resize_terminal(rnd.choice([30, 60, 100, 160]), rnd.choice([8, 20, 40]))
                    self.assertTrue(app.is_running, f"seed {seed}")
                    if app.job is not None:
                        app.job.cancel()
                    for _ in range(100):
                        if app.job is None:
                            break
                        await pilot.pause(0.1)
            await asyncio.sleep(0.3)
            self.assertEqual(wait_gone("sleep 6013.5"), [], f"seed {seed} leaked a process")

    async def test_every_text_field_survives_extreme_values(self):
        app = BackupApp(self.root, start="restore")
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause(0.2)
            nasty = ["", " ", "a" * 4096, "a" * 10000, "ü" * 500, "[bold]", "[/", "\\", "'\"`$(){}|;&<>", "日本語 パターン", "\t", "-", "--force"]
            for inp in app.query(Input):
                for v in nasty:
                    inp.value = v
                    await pilot.pause(0.01)
                    self.assertTrue(app.is_running)
                inp.value = ""
            await pilot.pause(0.1)
            self.assertFalse(app.query_one("#run").disabled)         # recovers once the values are valid again

    async def test_memory_does_not_grow_across_many_runs(self):
        app = BackupApp(self.root, start="capture")
        with env(STUB_MODE="noisy", STUB_N="60000"):
            async with app.run_test(size=(120, 40)) as pilot:
                await pilot.pause(0.2)
                for i in range(3):                                   # warm up caches first
                    app.last_result = None
                    await pilot.press("r"); await wait_job(app, pilot, timeout=60)
                base = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
                for i in range(n(12)):
                    app.last_result = None
                    await pilot.press("r")
                    await wait_job(app, pilot, timeout=60)
                grown = (resource.getrusage(resource.RUSAGE_SELF).ru_maxrss - base) / 1024
                print(f"\n    [stress] peak RSS growth over {n(12)} runs of 60k lines: {grown:.1f} MB")
                self.assertLess(grown, 120, "memory grew across runs: the log is not bounded")

    async def test_confirm_dialog_fuzz_never_runs_without_a_y(self):
        rnd = random.Random(7)
        app = BackupApp(self.root, start="restore")
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause(0.2)
            from textual.widgets import RadioButton, RadioSet
            list(app.query_one("#restore--mode", RadioSet).query(RadioButton))[2].value = True
            await pilot.pause(0.1)
            for _ in range(n(12)):
                await pilot.press("r")
                await pilot.pause(0.05)
                if isinstance(app.screen, ConfirmScreen):
                    for _ in range(rnd.randint(0, 6)):
                        await pilot.press(rnd.choice(["tab", "shift+tab", "left", "right", "up", "down", "space"]))
                    await pilot.press(rnd.choice(["escape", "n"]))
                    await pilot.pause(0.05)
            ran = self.stub_log.read_text() if self.stub_log.exists() else ""
            self.assertEqual(ran, "", "something ran without an explicit yes")


@unittest.skipUnless(HAVE_TEXTUAL, "textual is not installed")
class RealRepoSafetyTests(unittest.IsolatedAsyncioTestCase):
    async def test_the_default_run_of_every_action_is_read_only(self):
        """Each action's DEFAULT options must not modify the repo. Run them all on a real copy and diff the tree."""
        import shutil
        with tempfile.TemporaryDirectory() as d:
            copy = Path(d) / "repo"
            shutil.copytree(ROOT, copy, ignore=shutil.ignore_patterns(".git", "__pycache__", "secrets"))
            def snap():
                out = {}
                for p in sorted(copy.rglob("*")):
                    if p.is_file() and "__pycache__" not in p.parts:
                        out[str(p.relative_to(copy))] = p.stat().st_mtime_ns
                return out
            before = snap()
            from tui.actions import ACTIONS, wants_terminal, default_values
            for a in ACTIONS:
                if a.id == "tests":           # slow
                    continue
                app = BackupApp(copy, start=a.id)
                async with app.run_test(size=(120, 40)) as pilot:
                    await pilot.pause(0.15)
                    await pilot.press("r")
                    if wants_terminal(a, default_values(a)):
                        continue
                    await wait_job(app, pilot, timeout=60)
            after = snap()
            changed = [k for k in after if before.get(k) != after[k]]
            self.assertEqual(changed, [], f"default runs modified the repo: {changed[:5]}")


if __name__ == "__main__":
    unittest.main()

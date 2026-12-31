"""Core TUI layer: actions, CLI, status, runner. No Textual needed; every test is hermetic."""
from __future__ import annotations

import asyncio
import io
import os
import shlex
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
# Hermetic: never read the developer's real ~/.config/backup-tui/settings.json
os.environ["BACKUP_TUI_CONFIG"] = "/nonexistent/backup-tui-tests/settings.json"

from tui import actions as A                      # noqa: E402
from tui import cli, runner, status               # noqa: E402
from tui.runner import Job, run_job               # noqa: E402


def pids_matching(pattern: str) -> list[str]:
    r = subprocess.run(["pgrep", "-f", pattern], capture_output=True, text=True)
    return [p for p in r.stdout.split() if p != str(os.getpid())]


def wait_gone(pattern: str, timeout: float = 5.0) -> list[str]:
    """Pids still matching after waiting up to `timeout` for them to die (a fixed sleep flakes under load)."""
    end = time.monotonic() + timeout
    pids = pids_matching(pattern)
    while pids and time.monotonic() < end:
        time.sleep(0.1)
        pids = pids_matching(pattern)
    return pids


async def collect(argv, cwd=".", **kw):
    got: list[str] = []
    res = await run_job(argv, cwd, on_lines=lambda ls: got.extend(ls), **kw)
    return res, got


# --------------------------------------------------------------------------- actions
class ActionTests(unittest.TestCase):
    def test_every_action_builds_with_defaults(self):
        for a in A.ACTIONS:
            argv = A.build_argv(a, {}, ROOT)
            self.assertTrue(argv and all(isinstance(x, str) and x for x in argv), a.id)
            self.assertTrue(A.preview(a, {}, ROOT))

    def test_every_script_an_action_runs_exists(self):
        for a in A.ACTIONS:
            for part in a.base:
                if part.startswith("@") and part != "@.":
                    self.assertTrue((ROOT / part[1:]).exists(), f"{a.id}: {part}")

    def test_ids_unique_and_sections_cover_all(self):
        ids = [a.id for a in A.ACTIONS]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertEqual(set(A.SECTIONS), {a.section for a in A.ACTIONS})

    def test_defaults_are_the_safe_choice(self):
        self.assertTrue(A.default_values(A.BY_ID["capture"])["dry"])
        self.assertEqual(A.default_values(A.BY_ID["restore"])["mode"], "--dry-run")
        self.assertTrue(A.default_values(A.BY_ID["prune"])["dry"])
        self.assertFalse(A.needs_confirmation(A.BY_ID["restore"], {}))

    def test_restore_command_shapes(self):
        r = A.BY_ID["restore"]
        a = A.build_argv(r, {"mode": "--apply", "classes": ("core", "desktop"), "optional": True,
                             "threshold": "1M", "suffix": "pending", "include": "system/sshd_config"}, ROOT)
        self.assertEqual(a[0], str(ROOT / "restore.sh"))
        self.assertIn("--apply", a)
        self.assertEqual(a[a.index("--class") + 1], "core,desktop")
        self.assertIn("--include-optional", a)
        self.assertEqual(a[a.index("--include") + 1], "system/sshd_config")
        self.assertEqual(a[a.index("--threshold") + 1], "1M")

    def test_injection_is_just_an_argument(self):
        r = A.BY_ID["restore"]
        evil = "x;rm;-rf;~;$(touch;/tmp/pwned)`id`|cat"   # no spaces: spaces separate patterns
        a = A.build_argv(r, {"exclude": evil}, ROOT)
        self.assertEqual(a[a.index("--exclude") + 1], evil)          # one argv element, no shell involved
        a2 = A.build_argv(r, {"exclude": "home/a home/b"}, ROOT)      # spaces separate patterns
        self.assertEqual([x for x in a2 if x.startswith("home/")], ["home/a", "home/b"])
        self.assertFalse(Path("/tmp/pwned").exists())

    def test_rejections(self):
        r = A.BY_ID["restore"]
        bad = [{"threshold": "5X"}, {"threshold": "-1"}, {"threshold": "1 M"}, {"exclude": "--force"}, {"include": "-x"},
               {"suffix": "a/b"}, {"suffix": ""} if False else {"suffix": "x" * 33}, {"snapshot": "-rf"},
               {"mode": "--bogus"}, {"mode": None}, {"classes": ("evil",)}, {"classes": ("core", "../x")},
               {"nope": 1}, {"include": "a\nb"}, {"include": "a\x00b"}, {"include": "a" * 5000},
               {"replace": True, "only_missing": True}]
        for v in bad:
            with self.assertRaises(A.ActionError, msg=str(v)):
                A.build_argv(r, v, ROOT)

    def test_text_edge_values_accepted(self):
        r = A.BY_ID["restore"]
        for v in ({"threshold": "512K"}, {"threshold": "5m"}, {"threshold": "0"}, {"threshold": "2G"},
                  {"suffix": "restore-new"}, {"suffix": "a.b_c-1"}, {"exclude": "   "}, {"exclude": ""},
                  {"snapshot": "/tmp/a b/ü ñ"}, {"include": "home/ü*  home/b?"}):
            A.build_argv(r, v, ROOT)
        a = A.build_argv(r, {"snapshot": "/tmp/a b/ü"}, ROOT)
        self.assertEqual(a[a.index("--snapshot") + 1], "/tmp/a b/ü")
        self.assertNotIn("--exclude", A.build_argv(r, {"exclude": "   "}, ROOT))

    def test_confirmation_matrix(self):
        C = A.needs_confirmation
        B = A.BY_ID
        self.assertTrue(C(B["restore"], {"mode": "--apply"}))
        self.assertFalse(C(B["restore"], {"mode": "--dry-run"}))
        self.assertFalse(C(B["restore"], {"mode": "--list"}))
        self.assertTrue(C(B["restore"], {"replace": True}))
        self.assertTrue(C(B["restore"], {"force": True}))
        self.assertTrue(C(B["capture"], {"secrets": True}))
        self.assertFalse(C(B["capture"], {"desktop": True}))
        self.assertFalse(C(B["prune"], {}))
        self.assertTrue(C(B["prune"], {"dry": False}))
        self.assertTrue(C(B["system-secrets"], {"dry": False}))
        self.assertFalse(C(B["system-secrets"], {}))
        for op, want in (("--info", False), ("--verify", False), ("--list", False), ("--dry-run", False), ("--apply", True)):
            self.assertEqual(C(B["backups"], {"backup": "x.tar.gz", "op": op}), want, op)
        self.assertEqual(A.danger_notes(B["restore"], {"force": True, "replace": True}).__len__(), 2)

    def test_sudo_only_when_not_dry(self):
        s = A.BY_ID["system-secrets"]
        self.assertEqual(A.build_argv(s, {}, ROOT)[0], str(ROOT / "capture-system.sh"))
        self.assertEqual(A.build_argv(s, {"dry": False}, ROOT)[0], "sudo")
        self.assertFalse(A.wants_terminal(s, {}))
        self.assertTrue(A.wants_terminal(s, {"dry": False}))
        self.assertFalse(A.wants_terminal(A.BY_ID["capture"], {}))

    def test_unusual_roots(self):
        for weird in ("/tmp/a b/c", "/tmp/ü ñ/日本", "/tmp/it's", '/tmp/q"uote'):
            a = A.build_argv(A.BY_ID["restore"], {}, weird)
            self.assertEqual(a[0], f"{weird}/restore.sh")
            self.assertEqual(shlex.split(A.preview(A.BY_ID["restore"], {}, weird))[0], "./restore.sh")

    def test_preview_roundtrips_through_a_shell(self):
        for a in A.ACTIONS:
            p = A.preview(a, {}, ROOT)
            self.assertTrue(shlex.split(p))


# ------------------------------------------------------------------------------- CLI
class CliTests(unittest.TestCase):
    def run_cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = cli.main(list(args))
        return rc, out.getvalue(), err.getvalue()

    def test_list(self):
        rc, out, _ = self.run_cli("--list")
        self.assertEqual(rc, 0)
        self.assertEqual(len(out.strip().splitlines()), len(A.ACTIONS))

    def test_print(self):
        rc, out, err = self.run_cli("--print", "restore", "mode=--apply", "classes=core,desktop")
        self.assertEqual(rc, 0)
        self.assertIn("--apply", out)
        self.assertIn("confirmation", err)
        rc, out, _ = self.run_cli("--print", "capture", "dry=false", "desktop=yes")
        self.assertIn("--desktop", out)
        self.assertNotIn("--dry-run", out)

    def test_print_errors(self):
        for args in (("--print", "nope"), ("--print", "restore", "bogus=1"), ("--print", "restore", "nokv"),
                     ("--print", "restore", "replace=1", "only_missing=1"), ("--print", "restore", "threshold=zz")):
            rc, _, err = self.run_cli(*args)
            self.assertEqual(rc, 2, args)
            self.assertIn("backup-tui:", err)

    def test_not_a_checkout(self):
        with tempfile.TemporaryDirectory() as d:
            rc, _, err = self.run_cli("--root", d, "--list")
            self.assertEqual(rc, 2)
            self.assertIn("does not look like", err)

    def test_non_interactive_refuses_the_tui(self):
        r = subprocess.run([sys.executable, str(ROOT / "backup-tui")], capture_output=True, text=True, stdin=subprocess.DEVNULL)
        self.assertEqual(r.returncode, 2)
        self.assertIn("interactive terminal", r.stderr)

    def test_launcher_works_via_symlink_and_other_cwd(self):
        with tempfile.TemporaryDirectory() as d:
            link = Path(d) / "bt"
            link.symlink_to(ROOT / "backup-tui")
            r = subprocess.run([sys.executable, str(link), "--list"], capture_output=True, text=True, cwd="/")
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("restore", r.stdout)

    def test_stale_backup_config_dir_cannot_redirect(self):
        env = {**os.environ, "BACKUP_CONFIG_DIR": "/etc/stale"}
        r = subprocess.run([sys.executable, str(ROOT / "backup-tui"), "--print", "restore"], capture_output=True, text=True, env=env)
        self.assertTrue(r.stdout.startswith(str(ROOT)))


# ----------------------------------------------------------------------------- status
class StatusTests(unittest.TestCase):
    def test_real_repo(self):
        st = status.collect(ROOT)
        self.assertTrue(st.config_dir_ok)
        self.assertIn("core", st.classes)
        self.assertTrue(st.lines())

    def test_empty_and_hostile_dirs(self):
        with tempfile.TemporaryDirectory() as d:
            st = status.collect(d)                                   # not a repo, no manifest
            self.assertFalse(st.is_repo)
            self.assertFalse(st.config_dir_ok)
            self.assertTrue(any(l[2] == "bad" for l in st.lines()))
            (Path(d) / "config").mkdir()
            (Path(d) / "config" / "items.conf").write_bytes(b"\xff\xfe\x00 garbage\n| |\ncore|a|b|c\n#x\n")
            self.assertEqual(status.manifest_classes(Path(d)).get("core"), 1)

    def test_missing_root(self):
        st = status.collect("/nonexistent/dir/xyz")
        self.assertFalse(st.config_dir_ok)
        st.lines()

    def test_secrets_dir_world_readable_is_flagged(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "secrets").mkdir(mode=0o755)
            os.chmod(Path(d) / "secrets", 0o755)
            st = status.collect(d)
            self.assertTrue(st.secrets_present)
            lvl = [l for l in st.lines() if l[0] == "secrets/"][0][2]
            self.assertEqual(lvl, "bad")

    def test_count_files_is_bounded(self):
        with tempfile.TemporaryDirectory() as d:
            for i in range(50):
                (Path(d) / f"f{i}").write_text("x")
            self.assertEqual(status.count_files(Path(d), limit=10), 10)


# ---------------------------------------------------------------------------- runner
class RunnerTests(unittest.IsolatedAsyncioTestCase):
    async def test_output_exit_and_stderr_merge(self):
        res, got = await collect(["bash", "-c", "echo out; echo err >&2; exit 3"])
        self.assertEqual(got, ["out", "err"])
        self.assertEqual(res.returncode, 3)
        self.assertFalse(res.ok)
        self.assertIn("exit 3", res.summary())

    async def test_success_summary(self):
        res, _ = await collect(["true"])
        self.assertTrue(res.ok)
        self.assertIn("done", res.summary())

    async def test_cannot_start(self):
        for argv, cwd in ((["/nonexistent/prog"], "."), (["true"], "/nonexistent/dir"), (["true\x00x"], "."), ([""], ".")):
            res, _ = await collect(argv, cwd)
            self.assertTrue(res.error, argv)
            self.assertIsNone(res.returncode)
            self.assertFalse(res.ok)

    async def test_a_line_is_delivered_while_the_command_is_still_running(self):
        """Print one line, then go quiet for 3 s: the line must reach the caller promptly, not on exit."""
        seen = []
        started = time.monotonic()

        def on_lines(ls):
            seen.extend((time.monotonic() - started, l) for l in ls)
        job = Job(["bash", "-c", "echo first; sleep 3; echo last"], ".", on_lines=on_lines)
        task = asyncio.ensure_future(job.run())
        await asyncio.sleep(1.2)
        self.assertEqual([l for _, l in seen], ["first"], "output was held back until the command ended")
        self.assertLess(seen[0][0], 1.0)
        res = await task
        self.assertEqual([l for _, l in seen], ["first", "last"])
        self.assertTrue(res.ok)

    async def test_stdin_is_closed_so_prompts_cannot_hang(self):
        t = time.monotonic()
        res, got = await collect(["bash", "-c", "read -r x; echo rc=$?"], timeout=10)
        self.assertLess(time.monotonic() - t, 5)
        self.assertEqual(got, ["rc=1"])

    async def test_line_endings_and_partial_lines(self):
        _, got = await collect(["bash", "-c", r"printf 'a\rb\r\nc\n\nd'"])
        self.assertEqual(got, ["a", "b", "c", "", "d"])

    async def test_crlf_split_across_read_chunks(self):
        # the \r is the last byte of one read(), the \n the first of the next
        n = runner.READ_CHUNK
        script = f"head -c {n - 1} /dev/zero | tr '\\0' x; printf '\\r\\nsecond\\n'"
        _, got = await collect(["bash", "-c", script])
        self.assertEqual(len(got), 2)
        self.assertEqual(got[1], "second")

    async def test_invalid_utf8_and_multibyte_split(self):
        res, got = await collect(["bash", "-c", r"printf 'ok\xff\xfe bad\n'; printf '\xe2\x82'; sleep 0.1; printf '\xac euro\n'"])
        self.assertTrue(res.ok)
        self.assertIn("�", got[0])
        self.assertIn("€ euro", got[1])

    async def test_one_enormous_line_is_capped(self):
        res, got = await collect(["bash", "-c", "head -c 5000000 /dev/zero | tr '\\0' y; echo; echo after"])
        self.assertTrue(res.ok)
        self.assertEqual(len(got), 2)
        self.assertLessEqual(len(got[0]), runner.MAX_LINE + 40)
        self.assertIn("truncated", got[0])
        self.assertEqual(got[1], "after")
        self.assertEqual(res.truncated_lines, 1)

    async def test_nul_bytes_and_ansi_do_not_break_it(self):
        res, got = await collect(["bash", "-c", r"printf 'a\x00b\n\x1b[31mred\x1b[0m\n'"])
        self.assertTrue(res.ok)
        self.assertEqual(len(got), 2)

    async def test_many_lines_fast_and_tail_bounded(self):
        t = time.monotonic()
        n = [0]
        res = await run_job(["seq", "1", "1000000"], ".", on_lines=lambda ls: n.__setitem__(0, n[0] + len(ls)))
        self.assertEqual(n[0], 1_000_000)
        self.assertEqual(res.total_lines, 1_000_000)
        self.assertLess(time.monotonic() - t, 30)
        self.assertLessEqual(len(res.tail), runner.TAIL_KEEP * 2)

    async def test_hundred_mb_of_output(self):
        t = time.monotonic()
        res = await run_job(["bash", "-c", "head -c 100000000 /dev/zero | tr '\\0' x | fold -w 100"], ".", on_lines=lambda ls: None, timeout=120)
        self.assertTrue(res.ok)
        self.assertGreater(res.total_lines, 900_000)
        self.assertLess(time.monotonic() - t, 60)

    async def test_slow_consumer_applies_backpressure_not_loss(self):
        n = [0]

        async def slow(ls):
            n[0] += len(ls)
            await asyncio.sleep(0.01)
        res = await run_job(["seq", "1", "20000"], ".", on_lines=slow)
        self.assertEqual(n[0], 20000)
        self.assertTrue(res.ok)

    async def test_a_failing_callback_is_survivable(self):
        calls = [0]

        def boom(ls):
            calls[0] += 1
            raise RuntimeError("ui exploded")
        # lots of output after the first failure: if the pipe were not drained the command would block forever
        res = await run_job(["bash", "-c", "echo x; seq 1 300000; echo y"], ".", on_lines=boom, timeout=30)
        self.assertTrue(res.ok)                          # the COMMAND succeeded
        self.assertIn("ui exploded", res.handler_error)  # and the display failure is reported, not hidden
        self.assertIn("output display failed", res.summary())
        self.assertEqual(calls[0], 1)                    # the broken handler is not called again
        self.assertGreater(res.total_lines, 300000)

    async def test_cancel_kills_the_whole_group(self):
        marker = "sleep 7771.31"
        job = Job(["bash", "-c", f"{marker} & {marker} & ( {marker} ) & wait"], ".")
        task = asyncio.create_task(job.run())
        await asyncio.sleep(0.5)
        self.assertGreaterEqual(len(pids_matching(marker)), 3)
        job.cancel()
        res = await asyncio.wait_for(task, 10)
        self.assertTrue(res.cancelled)
        self.assertIn("cancelled", res.summary())
        await asyncio.sleep(0.2)
        self.assertEqual(pids_matching(marker), [])

    async def test_sigterm_ignoring_process_is_killed(self):
        job = Job(["bash", "-c", "trap '' TERM; sleep 7772.31; echo unreachable"], ".")
        task = asyncio.create_task(job.run())
        await asyncio.sleep(0.4)
        t = time.monotonic()
        job.cancel()
        res = await asyncio.wait_for(task, 15)
        self.assertTrue(res.cancelled)
        self.assertLess(time.monotonic() - t, runner.TERM_GRACE + 3)
        await asyncio.sleep(0.2)
        self.assertEqual(wait_gone("sleep 7772.31"), [])

    async def test_timeout(self):
        t = time.monotonic()
        res, _ = await collect(["bash", "-c", "sleep 7773.31"], timeout=0.5)
        self.assertTrue(res.timed_out)
        self.assertIn("timed out", res.summary())
        self.assertLess(time.monotonic() - t, 6)
        self.assertEqual(wait_gone("sleep 7773.31"), [])

    async def test_background_child_holding_the_pipe_cannot_hang_the_job(self):
        t = time.monotonic()
        res, got = await collect(["bash", "-c", "sleep 7774.31 & echo done"], timeout=20)
        self.assertTrue(res.ok)
        self.assertEqual(got, ["done"])
        self.assertLess(time.monotonic() - t, 5)
        await asyncio.sleep(0.2)
        self.assertEqual(wait_gone("sleep 7774.31"), [])

    async def test_cancel_edge_cases(self):
        job = Job(["true"], ".")
        job.cancel(); job.cancel()                      # before start, twice
        res = await job.run()
        self.assertIsNotNone(res)                        # a pre-cancelled job still terminates cleanly
        job2 = Job(["true"], ".")
        res2 = await job2.run()
        job2.cancel()                                    # after finish
        self.assertTrue(res2.ok)

    async def test_fifty_jobs_in_parallel(self):
        results = await asyncio.gather(*[collect(["bash", "-c", f"echo job{i}; sleep 0.05; echo end{i}"]) for i in range(50)])
        for i, (res, got) in enumerate(results):
            self.assertTrue(res.ok)
            self.assertEqual(got, [f"job{i}", f"end{i}"])

    async def test_env_is_plain_and_overridable(self):
        _, got = await collect(["bash", "-c", "echo $NO_COLOR $TERM $FOO"], env={"FOO": "bar"})
        self.assertEqual(got, ["1 dumb bar"])


if __name__ == "__main__":
    unittest.main()

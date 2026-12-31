"""The Backups screen: listing images/snapshots, showing metadata, selecting one, and the commands built from it."""
from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from tui_helpers import ROOT, env, log_text, make_image, make_root, wait_job   # noqa: E402

from tui import actions as A          # noqa: E402
from tui import backups as B          # noqa: E402


class LogicTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = make_root(self.tmp.name)
        self.bk = Path(self.tmp.name) / "backups"
        self.new = make_image(self.bk, ts="20261105T080000Z", kind="gz")
        self.old = make_image(self.bk, host="pc", user="bob", ts="20260101T000000Z", kind="xz", checksum=False)

    def tearDown(self):
        self.tmp.cleanup()

    def test_scan_lists_images_with_metadata_and_the_checkout_snapshot(self):
        recs = B.scan(self.root, [self.bk])
        self.assertEqual([r["kind"] for r in recs], ["image", "image", "snapshot"])
        new = next(r for r in recs if r["path"] == str(self.new))
        self.assertEqual((new["host"], new["user"], new["created"], new["meta"]), ("laptop1", "sam", "2026-11-05T08:00:00Z", "embedded"))
        self.assertEqual(new["checksum"], "present")
        self.assertEqual(new["size"], self.new.stat().st_size)
        self.assertEqual(next(r for r in recs if r["path"] == str(self.old))["checksum"], "missing")
        self.assertEqual(recs[-1]["name"], "this checkout")

    def test_snapshots_dir_is_listed(self):
        snap = Path(self.root) / "snapshots" / "pve-20260301"
        (snap / "config").mkdir(parents=True)
        (snap / "home").mkdir()
        (snap / "config" / "items.conf").write_text("core | .bashrc | shell/bashrc | plain\n")
        (snap / "home" / "x").write_text("PATH=/home/carol/bin\n")
        recs = B.scan(self.root, [self.bk])
        s = next(r for r in recs if r["name"] == "pve-20260301")
        self.assertEqual((s["kind"], s["user"], s["home"]), ("snapshot", "carol", "/home/carol"))

    def test_unreadable_image_is_still_listed_with_a_reason(self):
        bad = self.bk / "backup-x-y-20260202T000000Z.tar.gz"
        bad.write_bytes(b"not an archive")
        r = next(r for r in B.scan(self.root, [self.bk]) if r["path"] == str(bad))
        self.assertTrue(r["note"])
        self.assertEqual((r["host"], r["user"]), ("x", "y"))       # from the file name
        self.assertEqual(r["meta"], "filename")
        self.assertIn("problem", B.detail(r))

    def test_other_files_in_backups_are_ignored(self):
        (self.bk / "notes.txt").write_text("x")
        self.assertEqual(len([r for r in B.scan(self.root, [self.bk]) if r["kind"] == "image"]), 2)

    def test_missing_dir_is_fine(self):
        self.assertEqual([r["kind"] for r in B.scan(self.root, [self.bk / "nope"])], ["snapshot"])

    def test_row_and_detail_show_host_user_date_size(self):
        r = B.scan(self.root, [self.bk])[0]
        row = B.row(r)
        for needle in ("sam@laptop1", "2026-11-05 08:00Z", r["name"]):
            self.assertIn(needle, row)
        d = B.detail(r)
        for needle in ("host", "laptop1", "user", "/home/sam", "secrets", "excluded", "sha256"):
            self.assertIn(needle, d)

    def test_default_dirs_are_cwd_backups_and_repo_backups(self):
        ds = B.default_dirs("/tmp/some-repo", "/tmp/elsewhere")
        self.assertEqual([str(d) for d in ds], ["/tmp/elsewhere/backups", "/tmp/some-repo/backups"])
        self.assertEqual(len(B.default_dirs("/tmp/x", "/tmp/x")), 1)


class ActionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.img = make_image(Path(self.tmp.name) / "backups")
        self.a = A.BY_ID["backups"]

    def tearDown(self):
        self.tmp.cleanup()

    def argv(self, **v):
        argv = A.build_argv(self.a, v, ROOT)
        return [Path(argv[0]).name] + argv[1:]

    def test_nothing_selected_only_lists_backups(self):
        self.assertEqual(self.argv(), ["restore.sh", "--list-backups"])
        self.assertFalse(A.needs_confirmation(self.a, {"op": "--apply"}))      # nothing to apply

    def test_image_selected_inspect_is_the_default(self):
        self.assertEqual(self.argv(backup=str(self.img)), ["restore.sh", "--image", str(self.img), "--info"])
        self.assertEqual(self.argv(backup=str(self.img), op="--verify")[-1], "--verify")

    def test_user_and_map_become_flags(self):
        v = self.argv(backup=str(self.img), op="--dry-run", user="newbie", map="/home/sam=/home/newbie sam=newbie")
        self.assertEqual(v, ["restore.sh", "--image", str(self.img), "--dry-run", "--user", "newbie",
                             "--map", "/home/sam=/home/newbie", "--map", "sam=newbie"])

    def test_snapshot_directory_uses_snapshot_flag(self):
        v = self.argv(backup=self.tmp.name, op="--list")
        self.assertEqual(v[1:3], ["--snapshot", self.tmp.name])
        with self.assertRaises(A.ActionError):
            A.build_argv(self.a, {"backup": self.tmp.name, "op": "--verify"}, ROOT)

    def test_apply_needs_confirmation_when_a_backup_is_picked(self):
        self.assertTrue(A.needs_confirmation(self.a, {"backup": str(self.img), "op": "--apply"}))
        self.assertFalse(A.needs_confirmation(self.a, {"backup": str(self.img), "op": "--dry-run"}))
        self.assertTrue(A.needs_confirmation(self.a, {"backup": str(self.img), "replace": True}))

    def test_bad_values_are_refused(self):
        for bad in ({"backup": "/no/such/file.tar.gz"}, {"backup": "-rf"}, {"backup": str(self.img), "user": "bad name"},
                    {"backup": str(self.img), "user": "a;b"}, {"backup": str(self.img), "map": "sam"},
                    {"backup": str(self.img), "map": "/a=b"}, {"backup": str(self.img), "map": "/a b=/c"},
                    {"backup": str(self.img), "no_remap": True, "user": "x"}, {"backup": "x\ny"}):
            with self.assertRaises(A.ActionError, msg=str(bad)):
                A.build_argv(self.a, bad, ROOT)

    def test_capture_has_image_options(self):
        c = A.BY_ID["capture"]
        self.assertEqual(A.build_argv(c, {}, ROOT)[1:], ["--dry-run"])         # defaults unchanged
        v = A.build_argv(c, {"no_image": True, "compress": "xz", "image_dir": "out"}, ROOT)
        self.assertEqual(v[1:], ["--dry-run", "--no-image", "--compress", "xz", "--image-dir", "out"])
        with self.assertRaises(A.ActionError):
            A.build_argv(c, {"compress": "bzip2"}, ROOT)

    def test_print_via_cli(self):
        import io
        from contextlib import redirect_stdout
        from tui import cli
        out = io.StringIO()
        with redirect_stdout(out):
            rc = cli.main(["--print", "backups", f"backup={self.img}", "op=--verify"])
        self.assertEqual(rc, 0)
        self.assertIn(f"--image {self.img} --verify", out.getvalue())


try:
    import textual  # noqa: F401
except ImportError:                                           # pragma: no cover
    textual = None

if textual is not None:
    from textual.widgets import Button, RadioButton, RadioSet   # noqa: E402
    from tui.app import BackupApp, BackupPicker, ConfirmScreen  # noqa: E402

    class ScreenTests(unittest.IsolatedAsyncioTestCase):
        def setUp(self):
            self.tmp = tempfile.TemporaryDirectory()
            self.root = make_root(self.tmp.name)
            self.bk = Path(self.tmp.name) / "backups"
            self.new = make_image(self.bk, ts="20261105T080000Z")
            self.old = make_image(self.bk, host="pc", user="bob", ts="20260101T000000Z", kind="xz")
            self.stub_log = Path(self.tmp.name) / "calls.log"
            self._env = env(STUB_LOG=str(self.stub_log), STUB_MODE="ok")
            self._env.__enter__()

        def tearDown(self):
            self._env.__exit__(None, None, None)
            self.tmp.cleanup()

        def calls(self):
            return self.stub_log.read_text().splitlines() if self.stub_log.exists() else []

        def app(self):
            return BackupApp(self.root, start="backups", backup_dirs=[self.bk])

        @staticmethod
        def prev(app) -> str:
            return str(app.query_one("#preview").render())

        @staticmethod
        async def choose(app, pilot, index):
            """Highlight row `index` (0 = 'no backup') and press Enter on it."""
            ol = app.query_one("#backups--backup .bk-list")
            ol.focus()
            await pilot.pause(0.1)
            ol.highlighted = index
            await pilot.pause(0.1)
            ol.action_select()
            await pilot.pause(0.2)

        async def test_lists_backups_newest_first_with_a_none_row(self):
            app = self.app()
            async with app.run_test(size=(140, 50)) as pilot:
                await pilot.pause(0.5)
                picker = app.query_one(BackupPicker)
                self.assertEqual([r["path"] for r in picker.records][:2], [str(self.new), str(self.old)])
                self.assertEqual(picker.query_one(".bk-list").option_count, 1 + len(picker.records))
                self.assertEqual(self.prev(app).strip().split()[-1], "--list-backups")

        async def test_highlight_shows_metadata_but_does_not_select(self):
            app = self.app()
            async with app.run_test(size=(140, 50)) as pilot:
                await pilot.pause(0.5)
                ol = app.query_one(".bk-list")
                ol.focus()
                ol.highlighted = 1
                await pilot.pause(0.2)
                meta = str(app.query_one(".bk-meta").render())
                for needle in ("laptop1", "sam", "/home/sam", "2026-11-05 08:00Z", "excluded", "present"):
                    self.assertIn(needle, meta)
                self.assertEqual(app.query_one(BackupPicker).value, "")
                self.assertNotIn("--image", self.prev(app))

        async def test_select_then_inspect_runs_restore_with_the_image(self):
            app = self.app()
            async with app.run_test(size=(140, 50)) as pilot:
                await pilot.pause(0.5)
                await self.choose(app, pilot, 1)
                self.assertEqual(app.query_one(BackupPicker).value, str(self.new))
                self.assertIn(f"--image {self.new} --info", self.prev(app))
                await pilot.press("r")
                await wait_job(app, pilot)
                self.assertEqual(self.calls(), [f"restore.sh --image {self.new} --info"])

        async def test_select_other_backup_and_verify(self):
            app = self.app()
            async with app.run_test(size=(140, 50)) as pilot:
                await pilot.pause(0.5)
                await self.choose(app, pilot, 2)
                rs = app.query_one("#backups--op", RadioSet)
                list(rs.query(RadioButton))[1].value = True          # verify
                await pilot.pause(0.1)
                await pilot.press("r")
                await wait_job(app, pilot)
                self.assertEqual(self.calls(), [f"restore.sh --image {self.old} --verify"])

        async def test_user_override_flows_into_the_dry_run_command(self):
            app = self.app()
            async with app.run_test(size=(140, 50)) as pilot:
                await pilot.pause(0.5)
                await self.choose(app, pilot, 1)
                list(app.query_one("#backups--op", RadioSet).query(RadioButton))[3].value = True   # dry run
                app.query_one("#backups--user").value = "newbie"
                await pilot.pause(0.1)
                self.assertIn("--user newbie", self.prev(app))
                self.assertIn("--dry-run", self.prev(app))
                await pilot.press("r")                              # a dry run needs no confirmation
                await wait_job(app, pilot)
                self.assertEqual(self.calls(), [f"restore.sh --image {self.new} --dry-run --user newbie"])

        async def test_apply_is_confirmed_first_and_cancelled_by_enter(self):
            app = self.app()
            async with app.run_test(size=(140, 50)) as pilot:
                await pilot.pause(0.5)
                await self.choose(app, pilot, 1)
                list(app.query_one("#backups--op", RadioSet).query(RadioButton))[4].value = True   # APPLY
                await pilot.pause(0.1)
                await pilot.press("r")
                await pilot.pause(0.3)
                self.assertIsInstance(app.screen, ConfirmScreen)
                self.assertEqual(app.screen.focused.id, "no")
                await pilot.press("enter")
                await pilot.pause(0.3)
                self.assertEqual(self.calls(), [])

        async def test_deselecting_returns_to_listing(self):
            app = self.app()
            async with app.run_test(size=(140, 50)) as pilot:
                await pilot.pause(0.5)
                await self.choose(app, pilot, 1)
                await self.choose(app, pilot, 0)
                self.assertEqual(app.query_one(BackupPicker).value, "")
                self.assertIn("--list-backups", self.prev(app))

        async def test_rescan_picks_up_a_new_image(self):
            app = self.app()
            async with app.run_test(size=(140, 50)) as pilot:
                await pilot.pause(0.5)
                n = len(app.query_one(BackupPicker).records)
                make_image(self.bk, host="x", user="y", ts="20261201T000000Z")
                app.query_one(".bk-rescan", Button).press()
                await pilot.pause(0.8)
                self.assertEqual(len(app.query_one(BackupPicker).records), n + 1)

        async def test_selection_survives_rescan_and_is_dropped_when_the_image_goes(self):
            app = self.app()
            async with app.run_test(size=(140, 50)) as pilot:
                await pilot.pause(0.5)
                await self.choose(app, pilot, 1)
                app.refresh_backups()
                await pilot.pause(0.6)
                self.assertEqual(app.query_one(BackupPicker).value, str(self.new))
                self.new.unlink()
                app.refresh_backups()
                await pilot.pause(0.6)
                self.assertEqual(app.query_one(BackupPicker).value, "")

        async def test_empty_dir_says_what_to_do(self):
            import shutil
            empty = make_root(self.tmp.name, "empty")
            for d in ("home", "system"):                     # not a snapshot, so nothing to list
                shutil.rmtree(empty / d)
            app = BackupApp(empty, start="backups", backup_dirs=[Path(self.tmp.name) / "none"])
            async with app.run_test(size=(140, 50)) as pilot:
                await pilot.pause(0.5)
                self.assertIn("Run Capture", str(app.query_one(".bk-meta").render()))


if __name__ == "__main__":
    unittest.main()

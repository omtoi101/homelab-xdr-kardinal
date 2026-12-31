"""Customisation (tui/settings.py): precedence, validation, hostile input. Stdlib only; runs on Python 3.8."""
from __future__ import annotations

import io
import json
import os
import random
import stat
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
# Hermetic: never read the developer's real ~/.config/backup-tui/settings.json
os.environ["BACKUP_TUI_CONFIG"] = "/nonexistent/backup-tui-tests/settings.json"

from tui import actions as A          # noqa: E402
from tui import cli, settings as S    # noqa: E402


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / "repo"
        (self.root / "config").mkdir(parents=True)
        (self.root / "config" / "items.conf").write_text("core | a | b | plain\n")
        self.user = Path(self.tmp.name) / "user.json"

    def tearDown(self):
        self.tmp.cleanup()

    def shared(self, doc):
        (self.root / "config" / "tui.json").write_text(doc if isinstance(doc, str) else json.dumps(doc))

    def usr(self, doc):
        self.user.write_text(doc if isinstance(doc, str) else json.dumps(doc))

    def build(self):
        return S.build(self.root, user_path=self.user)


class DefaultsTests(Base):
    def test_no_files_means_the_builtin_catalogue_untouched(self):
        c = self.build()
        self.assertEqual(c.actions, A.ACTIONS)
        self.assertEqual((c.start, c.theme, c.warnings, c.sources), ("dashboard", None, [], []))

    def test_env_var_and_xdg_decide_the_user_path(self):
        self.assertEqual(S.user_config_path({"BACKUP_TUI_CONFIG": "/x/y.json"}), Path("/x/y.json"))
        self.assertEqual(S.user_config_path({"XDG_CONFIG_HOME": "/cfg"}), Path("/cfg/backup-tui/settings.json"))
        self.assertTrue(str(S.user_config_path({})).endswith(".config/backup-tui/settings.json"))
        self.assertEqual(S.user_config_path({"BACKUP_TUI_CONFIG": "/x.json", "XDG_CONFIG_HOME": "/c"}), Path("/x.json"))

    def test_the_tests_are_hermetic(self):
        self.assertTrue(str(S.user_config_path()).startswith("/nonexistent/"))


class PrecedenceTests(Base):
    def test_user_overrides_shared_per_option_and_keeps_the_rest(self):
        self.shared({"defaults": {"restore": {"threshold": "1M", "optional": True}}, "start": "capture", "theme": "nord"})
        self.usr({"defaults": {"restore": {"threshold": "9M"}}, "theme": "dracula"})
        c = self.build()
        v = A.default_values(c.by_id["restore"])
        self.assertEqual((v["threshold"], v["optional"]), ("9M", True))
        self.assertEqual((c.start, c.theme), ("capture", "dracula"))
        self.assertEqual(len(c.sources), 2)

    def test_defaults_reach_the_built_command(self):
        self.usr({"defaults": {"restore": {"threshold": "2M", "classes": ["core", "desktop"], "mode": "--list"},
                               "capture": {"compress": "xz", "no_image": True}}})
        c = self.build()
        argv = A.build_argv(c.by_id["restore"], {}, self.root)
        self.assertIn("--list", argv)
        self.assertEqual(argv[argv.index("--class") + 1], "core,desktop")
        self.assertEqual(argv[argv.index("--threshold") + 1], "2M")
        d = A.build_argv(c.by_id["capture"], {}, self.root)
        self.assertEqual(d[d.index("--compress") + 1], "xz")
        self.assertIn("--no-image", d)

    def test_a_default_can_be_overridden_by_the_user_in_the_ui(self):
        self.usr({"defaults": {"restore": {"threshold": "2M"}}})
        c = self.build()
        argv = A.build_argv(c.by_id["restore"], {"threshold": "7M"}, self.root)
        self.assertEqual(argv[argv.index("--threshold") + 1], "7M")


class DefaultsValidationTests(Base):
    def assert_ignored(self, defaults, needle):
        self.usr({"defaults": defaults})
        c = self.build()
        self.assertEqual(c.actions, A.ACTIONS, "an invalid default must not change the catalogue")
        self.assertTrue(any(needle in w for w in c.warnings), c.warnings)

    def test_wrong_types_and_values_are_ignored_with_a_warning(self):
        self.assert_ignored({"capture": {"desktop": "yes"}}, "true or false")
        self.assert_ignored({"restore": {"threshold": 5}}, "string")
        self.assert_ignored({"restore": {"mode": "--bogus"}}, "one of")
        self.assert_ignored({"restore": {"classes": ["evil"]}}, "list drawn from")
        self.assert_ignored({"restore": {"classes": "core"}}, "list drawn from")
        self.assert_ignored({"restore": {"nope": 1}}, "no option")
        self.assert_ignored({"nope": {"x": 1}}, "unknown action")
        self.assert_ignored({"restore": []}, "must be an object")
        self.assert_ignored([], "defaults")

    def test_defaults_that_would_build_an_invalid_command_are_dropped(self):
        # each value is individually a string, but the combination cannot build: validation is not bypassed
        self.usr({"defaults": {"restore": {"threshold": "5X"}}})
        c = self.build()
        self.assertEqual(c.by_id["restore"], A.BY_ID["restore"])
        self.assertTrue(any("do not build a valid command" in w for w in c.warnings), c.warnings)
        self.usr({"defaults": {"restore": {"replace": True, "only_missing": True}}})
        self.assertTrue(any("cannot be combined" in w for w in self.build().warnings))
        self.usr({"defaults": {"restore": {"exclude": "--force"}}})
        self.assertTrue(any("may not start with" in w for w in self.build().warnings))

    def test_one_bad_default_does_not_discard_the_good_ones(self):
        self.usr({"defaults": {"restore": {"threshold": "2M", "optional": "nope"}}})
        c = self.build()
        self.assertEqual(A.default_values(c.by_id["restore"])["threshold"], "2M")
        self.assertFalse(A.default_values(c.by_id["restore"])["optional"])


class CustomActionTests(Base):
    ACT = {"id": "sync-nas", "section": "Mine", "title": "Sync", "help": "h",
           "command": ["rsync", "-a", "@home/", "/mnt/nas/"]}

    def test_a_custom_action_is_built_and_appears(self):
        self.usr({"actions": [self.ACT]})
        c = self.build()
        a = c.by_id["sync-nas"]
        self.assertEqual((a.section, a.title), ("Mine", "Sync"))
        self.assertIn("Mine", c.sections)
        self.assertEqual(c.actions[-1].id, "sync-nas")
        argv = A.build_argv(a, {}, self.root)
        self.assertEqual(argv, ["rsync", "-a", str(self.root) + "/home/", "/mnt/nas/"])   # trailing slash kept
        self.assertTrue(A.preview(a, {}, self.root))

    def test_user_actions_confirm_by_default_and_can_opt_out(self):
        self.usr({"actions": [self.ACT, dict(self.ACT, id="quiet", confirm=False)]})
        c = self.build()
        self.assertTrue(A.needs_confirmation(c.by_id["sync-nas"], {}))
        self.assertFalse(A.needs_confirmation(c.by_id["quiet"], {}))

    def test_actions_from_the_shared_file_always_confirm(self):
        """A checkout you cloned must not be able to run something without you saying yes."""
        self.shared({"actions": [dict(self.ACT, id="from-repo", confirm=False)]})
        c = self.build()
        self.assertTrue(A.needs_confirmation(c.by_id["from-repo"], {}))

    def test_tty_and_timeout(self):
        self.usr({"actions": [dict(self.ACT, tty=True, timeout=30)]})
        a = self.build().by_id["sync-nas"]
        self.assertTrue(A.wants_terminal(a, {}))
        self.assertEqual(a.timeout, 30.0)

    def test_invalid_actions_are_skipped_not_fatal(self):
        bad = [
            {"id": "Bad ID", "title": "t", "command": ["true"]}, {"id": "x" * 60, "title": "t", "command": ["true"]},
            {"id": "ok-id", "command": ["true"]}, {"id": "ok-id", "title": "t"}, {"id": "ok-id", "title": "t", "command": []},
            {"id": "ok-id", "title": "t", "command": ["a", ""]}, {"id": "ok-id", "title": "t", "command": "rsync -a x y"},
            {"id": "ok-id", "title": "t", "command": ["a", 5]}, {"id": "ok-id", "title": "t", "command": ["a\x00b"]},
            {"id": "restore", "title": "t", "command": ["true"]}, {"id": "dashboard", "title": "t", "command": ["true"]},
            "string", 5, None, [], {"id": 7, "title": "t", "command": ["true"]},
            {"id": "ok-id", "title": "t\nu", "command": ["true"]},
        ]
        self.usr({"actions": bad})
        c = self.build()
        self.assertEqual(c.actions, A.ACTIONS)
        self.assertGreaterEqual(len(c.warnings), len(bad) - 1)

    def test_bad_optional_fields_fall_back_with_a_warning(self):
        self.usr({"actions": [dict(self.ACT, timeout=0, confirm="yes", tty="no", section=5, help=7)]})
        c = self.build()
        a = c.by_id["sync-nas"]
        self.assertIsNone(a.timeout)
        self.assertTrue(A.needs_confirmation(a, {}))          # fails safe: asks
        self.assertFalse(A.wants_terminal(a, {}))
        self.assertEqual(a.section, "Custom")
        self.assertGreaterEqual(len(c.warnings), 4)
        for t in (True, 1e9, "9"):
            self.usr({"actions": [dict(self.ACT, timeout=t)]})
            self.assertIsNone(self.build().by_id["sync-nas"].timeout, t)

    def test_duplicates_and_the_cap(self):
        self.shared({"actions": [self.ACT]})
        self.usr({"actions": [self.ACT, dict(self.ACT, id="b")]})
        c = self.build()
        self.assertEqual([a.id for a in c.actions if a.id in ("sync-nas", "b")], ["sync-nas", "b"])
        self.assertTrue(any("already taken" in w for w in c.warnings))
        (self.root / "config" / "tui.json").unlink()          # the cap is per file: isolate it
        many = [dict(self.ACT, id="a%d" % i) for i in range(S.MAX_CUSTOM_ACTIONS + 25)]
        self.usr({"actions": many})
        c = self.build()
        self.assertEqual(len(c.actions), len(A.ACTIONS) + S.MAX_CUSTOM_ACTIONS)
        self.assertTrue(any("only the first" in w for w in c.warnings))

    def test_no_shell_ever(self):
        evil = "x; rm -rf ~ $(touch /tmp/pwned) `id` | cat"
        self.usr({"actions": [dict(self.ACT, command=["echo", evil])]})
        argv = A.build_argv(self.build().by_id["sync-nas"], {}, self.root)
        self.assertEqual(argv, ["echo", evil])               # one argument; nothing interprets it
        self.assertFalse(Path("/tmp/pwned").exists())


class StartThemeTests(Base):
    def test_start_must_name_a_real_action(self):
        self.usr({"start": "restore"})
        self.assertEqual(self.build().start, "restore")
        self.usr({"start": "dashboard"})
        self.assertEqual(self.build().start, "dashboard")
        self.usr({"start": "nope"})
        c = self.build()
        self.assertEqual(c.start, "dashboard")
        self.assertTrue(any("unknown action" in w for w in c.warnings))

    def test_start_can_name_a_custom_action(self):
        self.usr({"start": "mine", "actions": [{"id": "mine", "title": "t", "command": ["true"]}]})
        self.assertEqual(self.build().start, "mine")

    def test_theme_names(self):
        for good in ("nord", "textual-dark", "Solarized_Light", "a.b"):
            self.usr({"theme": good})
            self.assertEqual(self.build().theme, good)
        for bad in ("", " ", "../x", "a b", "x" * 80, 5, ["nord"], "nord;rm"):
            self.usr({"theme": bad})
            c = self.build()
            self.assertIsNone(c.theme, bad)
            self.assertTrue(c.warnings, bad)


class HostileFileTests(Base):
    def test_every_kind_of_broken_file_warns_and_never_raises(self):
        cases = {
            "binary": b"\xff\xfe\x00{{{", "empty": b"", "list": b"[1,2]", "string": b'"hi"', "null": b"null",
            "truncated": b'{"actions": [{"id": "a"', "deep": b"[" * 6000, "bigint": b'{"start": ' + b"9" * 5000 + b"}",
            "big": b"x" * (S.MAX_FILE_BYTES + 10), "bom": b'\xef\xbb\xbf{"start": "restore"}',
        }
        for name, raw in cases.items():
            self.user.write_bytes(raw)
            c = self.build()                                 # must not raise
            self.assertEqual(c.actions, A.ACTIONS, name)
            if name != "bom":
                self.assertTrue(c.warnings or name == "empty", name)

    def test_a_directory_or_missing_file_is_silently_absent(self):
        self.user.mkdir()
        c = self.build()
        self.assertEqual((c.warnings, c.sources), ([], []))

    @unittest.skipIf(os.geteuid() == 0, "root can read anything")
    def test_unreadable_file(self):
        self.usr({"start": "restore"})
        os.chmod(self.user, 0)
        try:
            c = self.build()
            self.assertTrue(any("cannot read" in w for w in c.warnings))
        finally:
            os.chmod(self.user, stat.S_IRUSR | stat.S_IWUSR)

    def test_a_symlink_loop_does_not_hang_or_raise(self):
        a, b = Path(self.tmp.name) / "a", Path(self.tmp.name) / "b"
        a.symlink_to(b)
        b.symlink_to(a)
        c = S.build(self.root, user_path=a)
        self.assertEqual(c.actions, A.ACTIONS)

    def test_fuzz_random_json_never_raises(self):
        rnd = random.Random(1234)

        def val(depth=0):
            kinds = ["int", "str", "bool", "null", "list", "obj", "float"]
            k = rnd.choice(kinds if depth < 4 else kinds[:4])
            if k == "int":
                return rnd.choice([0, -1, 1, 2 ** 70, 10 ** 400 if False else 99])
            if k == "float":
                return rnd.choice([0.5, 1e308, -0.0])
            if k == "str":
                return rnd.choice(["", " ", "restore", "dashboard", "x" * 5000, "a\nb", "\x00", "../..", "nord", "--force", "@", "[bold]"])
            if k == "bool":
                return rnd.choice([True, False])
            if k == "null":
                return None
            if k == "list":
                return [val(depth + 1) for _ in range(rnd.randint(0, 4))]
            keys = ["id", "title", "command", "section", "help", "confirm", "tty", "timeout", "start", "theme", "defaults",
                    "actions", "restore", "capture", "prune", "threshold", "classes", "mode", "host", "x"]
            return {rnd.choice(keys): val(depth + 1) for _ in range(rnd.randint(0, 5))}

        for n in range(400):
            doc = {rnd.choice(["start", "theme", "defaults", "actions", "x"]): val() for _ in range(rnd.randint(0, 4))}
            self.usr(json.dumps(doc))
            c = self.build()                                 # the assertion IS that this never raises
            self.assertEqual(set(c.by_id), {a.id for a in c.actions})
            for a in c.actions:                              # whatever survived must still build a command
                A.build_argv(a, {}, self.root)


class CliTests(Base):
    def run_cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = cli.main(["--root", str(self.root)] + list(args))
        return rc, out.getvalue(), err.getvalue()

    def test_check_config_clean_and_dirty(self):
        rc, out, _ = self.run_cli("--settings", str(self.user), "--check-config")
        self.assertEqual(rc, 0)
        self.assertIn("none (all defaults)", out)
        self.usr({"start": "nope", "surprise": 1})
        rc, out, _ = self.run_cli("--settings", str(self.user), "--check-config")
        self.assertEqual(rc, 1)
        self.assertIn("ignored:", out)
        self.assertIn("problem(s) found", out)

    def test_list_and_print_include_custom_actions(self):
        self.usr({"defaults": {"restore": {"threshold": "3M"}},
                  "actions": [{"id": "mine", "title": "Mine", "command": ["echo", "@home/"]}]})
        rc, out, _ = self.run_cli("--settings", str(self.user), "--list")
        self.assertIn("mine", out)
        rc, out, err = self.run_cli("--settings", str(self.user), "--print", "mine")
        self.assertEqual(out.split()[0], "echo")
        self.assertIn("confirmation", err)                   # custom actions confirm by default
        rc, out, _ = self.run_cli("--settings", str(self.user), "--print", "restore")
        self.assertIn("--threshold 3M", out)

    def test_warnings_are_never_silent_on_normal_use(self):
        self.usr("{not json")
        rc, out, err = self.run_cli("--settings", str(self.user), "--list")
        self.assertEqual(rc, 0)                              # a broken settings file never blocks the tool
        self.assertIn("settings:", err)
        self.assertIn("restore", out)

    def test_settings_env_var_is_honoured_by_the_launcher(self):
        self.usr({"actions": [{"id": "viaenv", "title": "t", "command": ["true"]}]})
        env = dict(os.environ, BACKUP_TUI_CONFIG=str(self.user))
        r = subprocess.run([sys.executable, str(ROOT / "backup-tui"), "--root", str(self.root), "--list"],
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, env=env)
        self.assertIn("viaenv", r.stdout)


class ExampleFileTests(unittest.TestCase):
    def test_the_shipped_example_is_clean_and_complete(self):
        ex = ROOT / "config" / "tui.example.json"
        self.assertTrue(ex.is_file(), "config/tui.example.json is the documented starting point")
        c = S.build(ROOT, user_path=ex)
        self.assertEqual(c.warnings, [], c.warnings)
        self.assertEqual(c.sources, [str(ex)])
        self.assertTrue(any(a.id not in {b.id for b in A.ACTIONS} for a in c.actions), "example shows a custom action")


if __name__ == "__main__":
    unittest.main()

"""Opt-in lab.event/1 events (lib/emit_event.py + lab_event_arm). Stdlib only; runs on Python 3.8."""
from __future__ import annotations

import datetime as dt
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EMIT = ROOT / "lib" / "emit_event.py"
SCHEMA = json.loads((ROOT / "tests" / "fixtures" / "event.schema.json").read_text())   # copy of lab main contracts/


def validate(doc, schema, path="$"):
    """Just enough JSON Schema for lab.event/1: type, required, properties, const, enum, pattern."""
    errs = []
    t = schema.get("type")
    if t == "object" and not isinstance(doc, dict):
        return ["%s: not an object" % path]
    if t == "string" and not isinstance(doc, str):
        return ["%s: not a string" % path]
    if "const" in schema and doc != schema["const"]:
        errs.append("%s: must be %r" % (path, schema["const"]))
    if "enum" in schema and doc not in schema["enum"]:
        errs.append("%s: %r not in %s" % (path, doc, schema["enum"]))
    if "pattern" in schema and isinstance(doc, str) and not re.search(schema["pattern"], doc):
        errs.append("%s: %r does not match %s" % (path, doc, schema["pattern"]))
    if isinstance(doc, dict):
        for k in schema.get("required", []):
            if k not in doc:
                errs.append("%s: missing %s" % (path, k))
        for k, sub in schema.get("properties", {}).items():
            if k in doc:
                errs += validate(doc[k], sub, "%s.%s" % (path, k))
    return errs


def run_emit(spool, *args, env=None):
    e = dict(os.environ)
    e.pop("LAB_SPOOL", None)
    if spool is not None:
        e["LAB_SPOOL"] = str(spool)
    e.update(env or {})
    return subprocess.run([sys.executable, str(EMIT)] + list(args), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          universal_newlines=True, env=e, timeout=30)


def events(spool):
    out = []
    for f in sorted(Path(spool).glob("events-*.jsonl")):
        out += [json.loads(l) for l in f.read_text().splitlines() if l.strip()]
    return out


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.spool = Path(self.tmp.name) / "spool"

    def tearDown(self):
        self.tmp.cleanup()


class EmitterTests(Base):
    def test_a_completed_event_matches_the_lab_contract(self):
        r = run_emit(self.spool, "backup.completed", "--subject", "capture", "files=193", "skipped=4")
        self.assertEqual((r.returncode, r.stderr), (0, ""))
        (ev,) = events(self.spool)
        self.assertEqual(validate(ev, SCHEMA), [], ev)
        self.assertEqual((ev["source"], ev["type"], ev["severity"], ev["subject"]), ("backup", "backup.completed", "INFO", "capture"))
        self.assertEqual(ev["data"], {"files": 193, "skipped": 4})
        self.assertRegex(ev["id"], r"^[0-9a-f]{16}$")

    def test_a_failed_event_is_medium_severity(self):
        run_emit(self.spool, "backup.failed", "exit_code=1")
        (ev,) = events(self.spool)
        self.assertEqual((ev["type"], ev["severity"]), ("backup.failed", "MED"))
        self.assertEqual(validate(ev, SCHEMA), [])

    def test_file_is_dated_and_events_append(self):
        for _ in range(3):
            run_emit(self.spool, "backup.completed")
        files = list(self.spool.glob("events-*.jsonl"))
        self.assertEqual(len(files), 1)
        self.assertRegex(files[0].name, r"^events-\d{8}\.jsonl$")
        self.assertEqual(files[0].name, "events-%s.jsonl" % dt.datetime.now(dt.timezone.utc).strftime("%Y%m%d"))
        self.assertEqual(len(events(self.spool)), 3)

    def test_opt_in_nothing_happens_without_lab_spool(self):
        r = run_emit(None, "backup.completed", "files=1")
        self.assertEqual((r.returncode, r.stdout, r.stderr), (0, "", ""))
        self.assertFalse(self.spool.exists())
        r = run_emit("", "backup.completed")
        self.assertEqual(r.returncode, 0)

    def test_only_the_two_backup_types_are_accepted(self):
        for bad in ("backup.bogus", "finding.opened", "", "backup.completed; rm -rf ~"):
            r = run_emit(self.spool, bad)
            self.assertEqual(r.returncode, 2, bad)
        self.assertFalse(self.spool.exists())
        self.assertEqual(run_emit(self.spool).returncode, 2)

    def test_data_is_counts_and_status_only(self):
        r = run_emit(self.spool, "backup.completed",
                     "files=12", "note=hello", "path=/home/admin/.ssh/id_rsa", "win=C:\\Users\\x", "Bad=1", "9x=1", "k=",
                     "=v", "x y=1", "long=" + "a" * 500, "ctl=a\x07b\x1b[31m")
        self.assertEqual(r.returncode, 0)
        (ev,) = events(self.spool)
        self.assertEqual(ev["data"]["files"], 12)
        self.assertEqual(ev["data"]["note"], "hello")
        for banned in ("path", "win", "Bad", "9x", "k", "x y", "long"):
            self.assertNotIn(banned, ev["data"], banned)
        self.assertNotIn("/", json.dumps(ev["data"]))                       # nothing path-shaped gets through
        self.assertNotIn("\x07", json.dumps(ev))
        self.assertEqual(validate(ev, SCHEMA), [])

    def test_key_cap(self):
        run_emit(self.spool, "backup.completed", *["k%s=1" % ("a" * i) for i in range(60)])
        (ev,) = events(self.spool)
        self.assertLessEqual(len(ev["data"]), 20)

    def test_an_unwritable_spool_warns_but_exits_zero(self):
        r = run_emit("/proc/definitely/not/writable", "backup.completed")
        self.assertEqual(r.returncode, 0)
        self.assertIn("could not write", r.stderr)
        self.assertNotIn("Traceback", r.stderr)
        f = Path(self.tmp.name) / "afile"
        f.write_text("x")
        r = run_emit(f / "sub", "backup.completed")                          # a file where a directory is needed
        self.assertEqual(r.returncode, 0)
        self.assertIn("could not write", r.stderr)

    def test_concurrent_writers_never_interleave(self):
        procs = [subprocess.Popen([sys.executable, str(EMIT), "backup.completed", "--subject", "s%d" % i, "n=%d" % i],
                                  env=dict(os.environ, LAB_SPOOL=str(self.spool)), stdout=subprocess.DEVNULL,
                                  stderr=subprocess.DEVNULL) for i in range(40)]
        for p in procs:
            p.wait(timeout=60)
        evs = events(self.spool)                                             # every line must still be valid JSON
        self.assertEqual(len(evs), 40)
        self.assertEqual(sorted(e["data"]["n"] for e in evs), list(range(40)))
        self.assertEqual(len({e["id"] for e in evs}), 40)                    # and the ids are distinct

    @unittest.skipUnless(os.geteuid() == 0, "needs root to chown")
    def test_under_sudo_the_file_is_handed_to_the_invoking_user(self):
        run_emit(self.spool, "backup.completed", env={"SUDO_UID": "65534", "SUDO_GID": "65534"})
        (f,) = self.spool.glob("events-*.jsonl")
        self.assertEqual(f.stat().st_uid, 65534)

    def test_runs_on_the_oldest_supported_python_syntax(self):
        import ast
        ast.parse(EMIT.read_text(), feature_version=(3, 8))


class ScriptIntegrationTests(Base):
    """The real scripts, in a scratch copy and scratch HOME, with LAB_SPOOL set."""

    def setUp(self):
        super().setUp()
        self.repo = Path(self.tmp.name) / "repo"
        self.home = Path(self.tmp.name) / "home"
        self.repo.mkdir()
        self.home.mkdir()
        for name in ("capture.sh", "restore.sh", "capture-system.sh"):
            shutil.copy(ROOT / name, self.repo / name)
        shutil.copytree(ROOT / "lib", self.repo / "lib")
        shutil.copytree(ROOT / "config", self.repo / "config")
        (self.repo / "home" / "shell").mkdir(parents=True)
        (self.repo / "home" / "shell" / "bashrc").write_text("export A=1\n")
        (self.home / ".bashrc").write_text("export A=1\n")
        for p in self.repo.glob("*.sh"):
            p.chmod(0o755)

    def sh(self, script, *args, spool=True, extra_env=None):
        env = dict(os.environ, HOME=str(self.home), NO_COLOR="1")
        env.pop("LAB_SPOOL", None)
        if spool:
            env["LAB_SPOOL"] = str(self.spool)
        env.update(extra_env or {})
        return subprocess.run([str(self.repo / script)] + list(args), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              universal_newlines=True, env=env, cwd=str(self.repo), timeout=120)

    def test_a_real_capture_emits_completed_with_counts_and_no_paths(self):
        r = self.sh("capture.sh", "--out", str(self.repo))
        self.assertEqual(r.returncode, 0, r.stderr)
        (ev,) = events(self.spool)
        self.assertEqual(validate(ev, SCHEMA), [], ev)
        self.assertEqual((ev["type"], ev["subject"]), ("backup.completed", "capture"))
        for k in ("files", "redacted", "secret", "skipped", "bytes", "exit_code"):
            self.assertIn(k, ev["data"], k)
        self.assertEqual(ev["data"]["exit_code"], 0)
        blob = json.dumps(ev)
        self.assertNotIn(str(self.tmp.name), blob)                           # no path leaks, ever
        self.assertNotIn(str(self.home), blob)

    def test_dry_runs_list_and_help_emit_nothing(self):
        for args in (["--dry-run"], ["--list"], ["--help"], ["--config-dir"], ["--prune", "--dry-run"]):
            self.sh("capture.sh", "--out", str(self.repo), *args)
        self.assertEqual(events(self.spool) if self.spool.exists() else [], [])

    def test_a_failing_run_emits_failed_with_the_exit_code(self):
        r = self.sh("capture.sh", "--out", "/proc/nope")
        self.assertNotEqual(r.returncode, 0)
        (ev,) = events(self.spool)
        self.assertEqual(ev["type"], "backup.failed")
        self.assertEqual(ev["data"]["exit_code"], r.returncode)
        self.assertEqual(ev["severity"], "MED")

    def test_without_lab_spool_the_scripts_behave_exactly_as_before(self):
        r = self.sh("capture.sh", "--out", str(self.repo), spool=False)
        self.assertEqual(r.returncode, 0)
        self.assertFalse(self.spool.exists())
        self.assertNotIn("emit_event", r.stderr)

    def test_an_unwritable_spool_cannot_fail_the_backup(self):
        r = self.sh("capture.sh", "--out", str(self.repo), extra_env={"LAB_SPOOL": "/proc/nope"})
        self.assertEqual(r.returncode, 0)
        self.assertIn("could not write", r.stderr)

    def test_restore_apply_emits_completed_but_dry_run_does_not(self):
        self.sh("restore.sh", "--dry-run", "--class", "core")
        self.sh("restore.sh", "--list")
        self.assertFalse(self.spool.exists())
        target = Path(self.tmp.name) / "target-home"
        target.mkdir()
        r = self.sh("restore.sh", "--apply", "--class", "core", extra_env={"HOME": str(target)})
        self.assertEqual(r.returncode, 0, r.stderr)
        (ev,) = events(self.spool)
        self.assertEqual((ev["type"], ev["subject"]), ("backup.completed", "restore"))
        self.assertIn("create", ev["data"])
        self.assertEqual(validate(ev, SCHEMA), [])

    def test_restore_that_dies_emits_failed(self):
        r = self.sh("restore.sh", "--apply", "--snapshot", "/nonexistent")
        self.assertNotEqual(r.returncode, 0)                                # dies before arming: no event
        self.assertFalse(self.spool.exists())
        r = self.sh("restore.sh", "--apply", "--class", "core", extra_env={"HOME": "/proc/nope"})
        self.assertNotEqual(r.returncode, 0)
        evs = events(self.spool)
        self.assertEqual([e["type"] for e in evs], ["backup.failed"])

    def test_sigterm_is_reported_as_failed(self):
        slow = self.repo / "slow.sh"
        slow.write_text('#!/usr/bin/env bash\nsource "$(dirname "$0")/lib/common.sh"\nlab_event_arm capture N_X\nN_X=7\nsleep 30 &\nwait\n')
        slow.chmod(0o755)
        env = dict(os.environ, LAB_SPOOL=str(self.spool))
        p = subprocess.Popen([str(slow)], env=env, cwd=str(self.repo), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        import time
        time.sleep(1.0)
        p.terminate()
        p.wait(timeout=20)
        subprocess.call(["pkill", "-f", "sleep 30"])
        (ev,) = events(self.spool)
        self.assertEqual((ev["type"], ev["data"]["exit_code"], ev["data"]["x"]), ("backup.failed", 143, 7))

    @unittest.skipUnless(os.geteuid() == 0, "capture-system.sh needs root")
    def test_capture_system_emits_when_it_really_runs(self):
        src = Path(self.tmp.name) / "src"
        src.write_text("KEY\n")
        (self.repo / "config" / "items.conf").write_text("systemsecret | %s | system/k | plain\n" % src)
        r = self.sh("capture-system.sh", "--out", str(self.repo))
        self.assertEqual(r.returncode, 0, r.stderr)
        (ev,) = events(self.spool)
        self.assertEqual((ev["type"], ev["subject"]), ("backup.completed", "capture-system"))
        self.assertEqual(ev["data"]["ok"], 1)
        self.assertNotIn(str(src), json.dumps(ev))


if __name__ == "__main__":
    unittest.main()

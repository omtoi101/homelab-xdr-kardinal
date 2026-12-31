"""Cross-service checks: the services only meet through contracts/, so prove each real producer meets them."""
import json, os, re, subprocess, sys, tempfile, unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "bridge"))
import labbridge as lb  # noqa: E402

FX = ROOT / "tests" / "fixtures"
CLI = [sys.executable, "-I", str(ROOT / "bridge" / "labbridge.py")]
SVC = ROOT / "svc"
EMIT = ROOT / "svc" / "backup" / "lib" / "emit_event.py"


def run(*args, env=None):
    r = subprocess.run(CLI + [str(a) for a in args], capture_output=True, text=True, env={**os.environ, **(env or {})})
    assert r.returncode == 0, r.stderr
    return [json.loads(l) for l in r.stdout.splitlines() if l.strip()]


def emit(spool, typ, *kv):
    r = subprocess.run([sys.executable, str(EMIT), typ, *kv], env={**os.environ, "LAB_SPOOL": spool}, capture_output=True, text=True)
    assert r.returncode == 0, r.stderr


class BackupToAudit(unittest.TestCase):
    """svc/backup emits events -> bridge turns them into audit findings (contract #7), end to end."""

    def test_stale_failed_and_never(self):
        with tempfile.TemporaryDirectory() as sp:
            emit(sp, "backup.completed", "--subject", "capture", "files=3")
            docs = run("backup", sp, "--expect", "ghost")
            by = {d["host"]: d for d in docs}
            self.assertEqual(by["ghost"]["findings"][0]["severity"], "MED")        # never ran
            self.assertEqual([d for d in docs if d["host"] != "ghost"][0]["findings"], [])  # fresh, fine
            future = run("backup", sp, "--now", "2099-01-01T00:00:00Z")
            self.assertTrue(any("stale" in f["text"] for d in future for f in d["findings"]))
            emit(sp, "backup.failed", "--subject", "capture")
            host = [d for d in run("backup", sp) if d["host"] != "ghost"][0]
            self.assertTrue(any("failed" in f["text"] for f in host["findings"]))

    def test_ignores_garbage_in_spool(self):
        with tempfile.TemporaryDirectory() as sp:
            Path(sp, "events-20260101.jsonl").write_text("garbage\n{\"schema\":\"lab.event/1\"}\n")
            self.assertEqual(run("backup", sp), [])


class NucleiToAudit(unittest.TestCase):
    def test_hosts_and_severity(self):
        docs = {d["host"]: d for d in run("nuclei", FX / "nuclei.example.jsonl")}
        self.assertEqual(set(docs), {"192.168.1.10", "192.168.1.20"})
        self.assertEqual(docs["192.168.1.20"]["findings"][0]["severity"], "HIGH")
        self.assertEqual(docs["192.168.1.10"]["findings"][0]["severity"], "MED")

    def test_feeds_actions_and_events(self):
        with tempfile.TemporaryDirectory() as t:
            f = Path(t, "a.json"); f.write_text("\n".join(json.dumps(d) for d in run("nuclei", FX / "nuclei.example.jsonl")))
            acts = run("actions", f)
            self.assertTrue(acts and all(a["tier"] <= 2 for a in acts))


class WatchlistToCveIntel(unittest.TestCase):
    """bridge watchlist output must load in cve-intel's own WatchlistFile model and make its matcher report `watched`."""

    def test_generated_entries_load_and_match(self):
        try:
            import yaml  # noqa: F401
            import pydantic  # noqa: F401
            import pydantic_settings  # noqa: F401
        except ImportError:
            self.skipTest("cve-intel requirements not installed (runs in the cve-intel CI job)")
        sys.path.insert(0, str(SVC / "cve-intel"))
        try:
            from app.config import WatchlistFile
            from app.processing.watchlist import from_config, match
        finally:
            sys.path.pop(0)
        out = subprocess.run(CLI + ["watchlist", str(FX / "audit-sample.json"), str(FX / "audit-windows.json"), "--multiplier", "1.0"], capture_output=True, text=True, check=True).stdout
        import yaml
        wl = WatchlistFile.model_validate(yaml.safe_load(out))            # extra="forbid": any unknown key fails here
        shipped = WatchlistFile.model_validate(yaml.safe_load((SVC / "cve-intel" / "config" / "watchlist.yaml").read_text()))
        merged = WatchlistFile(entries=list(shipped.entries) + list(wl.entries))
        entries = from_config(merged)
        self.assertIn("windows", {e.name for e in wl.entries})
        r = match(from_config(wl), products=["llama.cpp"])
        self.assertTrue(r.matched, "a generated entry at multiplier 1.0 must still count as watched")
        self.assertTrue(match(entries, products=["runc"]).matched)


class Status(unittest.TestCase):
    def test_status_counts(self):
        with tempfile.TemporaryDirectory() as sp:
            emit(sp, "backup.completed")
            r = subprocess.run(CLI + ["status", "--spool", sp], capture_output=True, text=True)
            self.assertIn("backup.completed", r.stdout)


def git_files(*args):
    """`git ls-files` lines, or None outside a git checkout or without a git binary (a tarball on a bare box)."""
    try:
        r = subprocess.run(["git", "-C", str(ROOT), "ls-files", *args], capture_output=True)
    except OSError:
        return None
    return r.stdout.decode("utf-8", "replace") if r.returncode == 0 else None


class Layout(unittest.TestCase):
    def test_every_service_present(self):
        for s in ("xdr/audit", "tldr", "gateway", "cve-intel", "backup", "backup/claude", "dashboard", "xdr", "admin", "hermes-omni", "mcp", "cardinal", "t3code", "homepage"):
            self.assertTrue((SVC / s).is_dir(), f"svc/{s} missing")

    def test_no_stray_top_level_service_dirs(self):
        for s in ("audit", "tldr", "gateway", "cve-intel", "backup", "claude-backup", "dashboard", "xdr", "admin"):
            self.assertFalse((ROOT / s).exists(), f"{s}/ must live under svc/")

    def test_every_service_has_tests_or_readme(self):
        for d in sorted((ROOT / "svc").iterdir()):
            if d.is_dir():
                self.assertTrue((d / "README.md").exists() or any(d.glob("*/README.md")), d.name)

    def test_no_case_colliding_paths(self):
        """README.md + readme.md in one dir breaks checkouts on Windows (desktop) and macOS."""
        out = git_files()
        if out is None:
            self.skipTest("not a git checkout (or no git binary)")
        seen = {}
        for f in out.splitlines():
            self.assertNotIn(f.lower(), seen, f"{f} collides with {seen.get(f.lower())} on case-insensitive filesystems")
            seen[f.lower()] = f

    def test_no_windows_hostile_names(self):
        out = git_files()
        if out is None:
            self.skipTest("not a git checkout (or no git binary)")
        bad = [f for f in out.splitlines() if re.search(r'[<>:"|?*\\]', f) or any(p.rstrip(". ") != p for p in f.split("/"))]
        self.assertEqual(bad, [], "paths that cannot be checked out on Windows")

    def test_no_secrets_or_big_files(self):
        """What is committed under svc/: build output a developer creates (node_modules after `npm ci`, a venv) is
        gitignored and must not fail this. Outside a git checkout, fall back to a walk that skips those dirs."""
        out = git_files("-z", "--cached", "--others", "--exclude-standard", "svc")
        if out is not None:
            files = [ROOT / f for f in out.split("\0") if f]
        else:
            skip = {".git", "node_modules", ".venv", "venv", "dist", "__pycache__"}
            files = [p for p in (ROOT / "svc").rglob("*") if not skip & set(p.parts)]
        for p in files:
            if p.is_file():
                self.assertLess(p.stat().st_size, 5_000_000, p)
                self.assertNotEqual(p.name, ".env")


class ContractCopies(unittest.TestCase):
    """Services may vendor a copy of a schema for their own tests; a copy must never drift from contracts/."""

    def test_nothing_personal_is_tracked(self):
        """scripts/release-check.sh: no private file, credential, foreign address or mail address in the tree."""
        r = subprocess.run(["bash", str(ROOT / "scripts/release-check.sh")], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_vendored_schemas_match(self):
        copies = [p for p in SVC.rglob("*.schema.json") if "node_modules" not in p.parts]
        for p in copies:
            canon = ROOT / "contracts" / p.name
            if canon.exists():
                self.assertEqual(json.loads(p.read_text()), json.loads(canon.read_text()), f"{p.relative_to(ROOT)} drifted from contracts/{p.name}")


class Producers(unittest.TestCase):
    def test_backup_events_meet_the_event_contract(self):
        emit = SVC / "backup" / "lib" / "emit_event.py"
        with tempfile.TemporaryDirectory() as spool:
            for typ in ("backup.completed", "backup.failed"):
                r = subprocess.run([sys.executable, "-I", str(emit), typ, "--subject", "capture", "files=3"], capture_output=True, text=True, env={**os.environ, "LAB_SPOOL": spool})
                self.assertEqual(r.returncode, 0, r.stderr)
            lines = [json.loads(l) for f in Path(spool).glob("*.jsonl") for l in f.read_text().splitlines()]
        self.assertEqual({e["type"] for e in lines}, {"backup.completed", "backup.failed"})
        for e in lines:
            self.assertEqual(lb.validate(e, lb.load_schema("event")), [])
            self.assertEqual(e["source"], "backup")

    def test_audit_fixture_flows_through_every_bridge_command(self):
        fx = ROOT / "tests" / "fixtures" / "audit-sample.json"
        cli = [sys.executable, "-I", str(ROOT / "bridge" / "labbridge.py")]
        for args in (["watchlist", str(fx)], ["packet", str(fx)], ["actions", str(fx)], ["events", str(fx), str(fx)]):
            r = subprocess.run(cli + args, capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, f"{args[0]}: {r.stderr}")


def _load(name, path):
    """Import one service's package by file path (a test may read two services side by side; services never do)."""
    import importlib.util
    spec = importlib.util.spec_from_file_location(name, path, submodule_search_locations=[str(Path(path).parent)])
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


class AdminPanelSettings(unittest.TestCase):
    """svc/admin writes override files that labxdr and the dashboard read. Its schema must stay inside what each
    service accepts (key allowlist, bounds, choices, defaults), and what it writes must load with nothing ignored."""

    @classmethod
    def setUpClass(cls):
        for p in (SVC / "admin", SVC / "xdr", SVC / "dashboard"):
            sys.path.insert(0, str(p))
        from admin import config as acfg, schema as aschema, store as astore
        from labxdr import config as xcfg
        from dashboard import config as dcfg
        cls.acfg, cls.schema, cls.store, cls.x, cls.d = acfg, aschema, astore, xcfg, dcfg

    def test_every_panel_key_is_overridable_by_its_service(self):
        xkeys = {s["key"] for s in self.schema.SETTINGS["labxdr"]}
        dkeys = {s["key"] for s in self.schema.SETTINGS["dashboard"]}
        self.assertEqual(xkeys - self.x.OVERRIDABLE, set())
        self.assertEqual(dkeys - set(self.d.OVERRIDABLE), set())
        for gate in ("approval.require_from_tier", "approval.console", "approval.console_password_from_tier", "cardinal.enabled", "cardinal.inbox", "chat.reaction_approvals", "chat.discord.approvers", "chat.slack.approvers",
                     "bridge", "listen", "data_dir", "triage.base", "triage.providers", "triage.key_env", "backup.url", "backup.htpasswd"):
            self.assertNotIn(gate, self.x.OVERRIDABLE, gate)
            self.assertNotIn(gate, xkeys, gate)

    def test_defaults_bounds_and_choices_agree(self):
        for s in self.schema.SETTINGS["labxdr"]:
            self.assertEqual(s["default"], self.x._get(self.x.DEFAULTS, s["key"]), s["key"])
            if s["type"] in ("int", "float"):
                lo, hi = self.x.BOUNDS[s["key"]]
                self.assertTrue(lo <= s["min"] and s["max"] <= hi, (s["key"], (s["min"], s["max"]), (lo, hi)))
                for v in (s["min"], s["max"], s["default"]):
                    self.assertEqual(self.x.check_value(s["key"], v), "", (s["key"], v))
            elif s["type"] == "choice":
                self.assertEqual(set(s["choices"]) - set(self.x.CHOICES[s["key"]]), set())
            elif s["type"] == "order":          # every name the panel offers is one labxdr accepts, and has a provider
                self.assertEqual(set(s["choices"]) - set(self.x.AI_PROVIDERS), set())
                self.assertEqual(set(s["choices"]) - set(self.x.DEFAULTS["triage"]["providers"]), set())
        nums = {k: (lo, hi) for k, _, lo, hi in self.d.NUMBERS}
        for s in self.schema.SETTINGS["dashboard"]:
            if s["type"] == "int":
                lo, hi = nums[s["key"]]
                self.assertTrue(lo <= s["min"] and s["max"] <= hi, s["key"])
                self.assertEqual(s["default"], self.d.DEFAULTS[s["key"]], s["key"])

    def test_backup_path_rules_agree_everywhere(self):
        """The sync folders and exclude patterns are checked by the console, by labxdr, and on the host by the agent
        (which also refuses credential stores): the three must agree, or a saved setting would never apply."""
        from labxdr import backup as xb
        agent = _load("labagent_for_rules", SVC / "xdr" / "agent" / "labagent.py")
        self.assertEqual(tuple(self.schema.SYNC_DENY), tuple(xb.DENY))
        self.assertEqual(tuple(agent.BACKUP_DENY), tuple(xb.DENY))
        self.assertEqual(agent.BACKUP_PATTERN_RE.pattern, xb.PATTERN_RE.pattern)
        self.assertEqual(self.schema.PATTERN_RE.pattern, xb.PATTERN_RE.pattern)
        for p in ("Documents", "Projects/notes", "My Files", ".config/i3", ".ssh", ".ssh/x", ".config", ".config/gh", "../x", "/abs",
                  "a//b", ".", "", "x\ny", ".local/share/keyrings", ".local", "Music (old)"):
            self.assertEqual(bool(self.schema.path_error(p)), bool(xb.path_error(p)), p)
            self.assertEqual(bool(xb.path_error(p)), agent.backup_options("sync", {"paths": [p]})[0] is None, p)
        for p in ("*.iso", "/Videos", "node_modules", "*~", "a/../b", "x;rm", "$HOME"):
            self.assertEqual(bool(self.schema.pattern_error(p)), bool(xb.pattern_error(p)), p)
        for mode, o in (("sync", {"paths": ["Documents"], "exclude": ["*.tmp"], "max_mb": 10}), ("full", {"exclude": ["/Videos"], "keep": [1, 2, 3]}),
                        ("full", {"paths": ["Documents"]}), ("sync", {}), ("claude", {"keep": [0, 0, 0]}), ("sync", {"paths": ["x"], "max_mb": True})):
            self.assertEqual(xb.backup_options(mode, o), agent.backup_options(mode, o), (mode, o))
            if xb.backup_options(mode, o)[0] is not None:
                self.assertEqual(xb.options_sha(xb.backup_options(mode, o)[0]), agent.options_sha(agent.backup_options(mode, o)[0]))

    def test_what_the_panel_writes_loads_with_nothing_ignored(self):
        values = {"int": lambda s: s["max"], "float": lambda s: s["min"], "bool": lambda s: True, "choice": lambda s: s["choices"][-1],
                  "text": lambda s: "123" if "channel_id" in s["key"] else "abc", "verbs": lambda s: ["service.stop"],
                  "order": lambda s: list(reversed(s["choices"])),
                  "tiles": lambda s: [{"name": "Grafana", "kind": "grafana", "health": "http://grafana:3000/api/health", "url": "http://192.168.1.10:3000"}],
                  "backup_hosts": lambda s: {"gpu1": {"claude": True, "full": False, "desktop": True}, "laptop1": {"desktop": True, "sync": "hourly"}},
                  "paths": lambda s: ["Documents", "Projects/notes"], "patterns": lambda s: ["*.iso", "/Videos", "node_modules"]}
        with tempfile.TemporaryDirectory() as t:
            cfg = self.acfg.merge(self.acfg.DEFAULTS, {"state_dir": os.path.join(t, "state"), "overrides_dir": t})
            st = self.store.Store(cfg)
            for target, mod, env in (("labxdr", self.x, "LABXDR_CONFIG_OVERRIDE"), ("dashboard", self.d, "LAB_DASHBOARD_CONFIG_OVERRIDE")):
                flat = {s["key"]: values[s["type"]](s) for s in self.schema.SETTINGS[target]}
                clean, errors = self.schema.validate(target, flat)
                self.assertEqual(errors, {}, target)
                st.save(target, clean, "test")
                old = os.environ.get(env)
                os.environ[env] = st.override_path(target)
                try:
                    loaded = mod.load(os.path.join(t, "absent.json"))
                finally:
                    os.environ.pop(env) if old is None else os.environ.__setitem__(env, old)
                self.assertTrue(loaded["_override"]["ok"], target)
                self.assertEqual(loaded["_override"]["ignored"], [], target)
                self.assertEqual(sorted(loaded["_override"]["applied"]), sorted(flat), target)


if __name__ == "__main__":
    unittest.main()


class CardinalToXdr(unittest.TestCase):
    """svc/cardinal writes an outbox of proposals that labxdr reads. What the cardinal may propose must be exactly what
    labxdr accepts from it (verbs, tiers, playbooks), inside lab.action/1, and its entries must pass labxdr's checks."""

    @classmethod
    def setUpClass(cls):
        for p in (SVC / "cardinal", SVC / "xdr"):
            sys.path.insert(0, str(p))
        from cardinal import actions as cact
        from labxdr import pipeline as xp
        cls.c, cls.x = cact, xp

    def test_menus_agree(self):
        self.assertEqual(self.c.TIER, self.x.CARDINAL_VERBS)
        self.assertEqual(sorted(self.x.CARDINAL_PLAYBOOKS), ["sshd.dropin", "win.firewall.restrict"])
        enum = set(json.loads((ROOT / "contracts" / "action.schema.json").read_text())["properties"]["verb"]["enum"])
        self.assertLessEqual(set(self.c.TIER), enum, "only lab.action/1 verbs")
        for v in self.c.TIER:
            self.assertNotIn(v, ("notify", "host.isolate", "ip.block"))

    def test_the_guardrails_are_one_file(self):
        for copy in (SVC / "xdr" / "labxdr" / "guard.py", SVC / "admin" / "admin" / "guard.py"):
            self.assertEqual((SVC / "cardinal" / "cardinal" / "guard.py").read_bytes(), copy.read_bytes(), f"copy svc/cardinal/cardinal/guard.py to {copy}")

    def test_the_guardrails_cover_the_agents_own(self):
        """What an agent refuses anyway is refused earlier; the modes the guard allows are for paths the agent may touch."""
        import fnmatch
        sys.path.insert(0, str(SVC / "xdr" / "agent"))
        import labagent
        from cardinal import guard
        for u in labagent.DEFAULT_POLICY["protected_units"]:
            self.assertTrue(guard.refuse("service.stop", {"unit": u}), u)
        for path in ("/etc/shadow", "/etc/gshadow", "/etc/sudoers.d/x", "/root/.ssh", "/root/.ssh/id_rsa", "/home/u/.ssh", "/home/u/.ssh/id_rsa", "/home/u/.env",
                     "/home/u/a/.env", "/home/u/x.json", "/opt/a/.env", "/srv/a/b/.env"):
            self.assertTrue(any(fnmatch.fnmatchcase(path, g) for g in labagent.DEFAULT_POLICY["chmod_paths"]), path)
            modes = next(m for rx, m in guard.MODES if rx.match(path))
            self.assertEqual(guard.refuse("file.chmod", {"path": path, "mode": modes[0]}), "", path)
            self.assertTrue(guard.refuse("file.chmod", {"path": path, "mode": "000"}), path)

    def test_a_console_request_passes_labxdr(self):
        clean, tier, why = self.c.check("container.restart", {"container": "web"}, "gpu1", "Debian")
        self.assertEqual(why, "")
        entry = self.c.request("gpu1", "container.restart", clean, tier, "it hangs", "sam", "0123456789ab")
        self.assertEqual(self.x.Controller._cardinal_bad(entry, {"gpu1": "Debian"}), "")
        self.assertIn("does not match", self.x.Controller._cardinal_bad(dict(entry, request="0123456789ac"), {"gpu1": "Debian"}))

    def test_an_outbox_entry_passes_labxdr(self):
        case = {"id": "c" * 12, "severity": "MED", "text": "sshd PasswordAuthentication is enabled", "fix": "set it to no"}
        for verb, args, os_name in (("config.change", {"playbook": "sshd.dropin", "set": "PasswordAuthentication no"}, "Debian"),
                                    ("config.change", {"playbook": "win.firewall.restrict", "port": 8080, "remote": ["192.168.1.10"]}, "Windows 11"),
                                    ("file.chmod", {"path": "/etc/shadow", "mode": "640"}, "Debian"), ("container.stop", {"container": "x"}, "")):
            clean, tier, why = self.c.check(verb, args, "gpu1", os_name)
            self.assertEqual(why, "", verb)
            entry = self.c.proposal(case, "gpu1", verb, clean, tier, "because", {"finding_id": "f1", "key": "audit"})
            self.assertEqual(self.x.Controller._cardinal_bad(entry, {"gpu1": os_name}), "", verb)
            bad = dict(entry, args=dict(clean, extra=1))
            self.assertIn("does not match", self.x.Controller._cardinal_bad(bad, {"gpu1": os_name}), "args changed after the id was made")

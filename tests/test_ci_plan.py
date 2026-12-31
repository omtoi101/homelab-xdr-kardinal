"""scripts/ci_plan.py: a job may be left out only when nothing it tests changed; any doubt runs everything."""
import contextlib, io, os, re, sys, unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import ci_plan as cp  # noqa: E402


def on(*files):
    p = cp.plan(list(files))
    return {j for j in cp.JOBS if p[j]}


class Plan(unittest.TestCase):
    def test_unknown_change_runs_everything(self):
        for files in (None, []):
            p = cp.plan(files)
            self.assertTrue(all(p[j] for j in cp.JOBS) and p["suites"] and p["services"])

    def test_the_workflow_and_the_runner_run_everything(self):
        for f in (".github/workflows/ci.yml", "tests/run_tests.sh", "scripts/ci_plan.py"):
            self.assertEqual(on(f), set(cp.JOBS), f)

    def test_docs_run_the_document_checks_only(self):
        p = cp.plan(["README.md", "docs/ROADMAP.md", "svc/xdr/README.md"])
        self.assertEqual((p["suites"], p["services"], on("README.md")), (True, False, set()))
        for f in ("docs/TELEMETRY.md", "svc/tldr/README.md", "svc/hermes-omni/seed/SOUL.md", "bridge/labbridge.py"):
            self.assertTrue(cp.plan(["README.md", f])["services"], f + " is read by a service suite")

    def test_a_service_runs_what_tests_it(self):
        self.assertEqual(on("svc/admin/admin/server.py"), {"stack", "py38", "console"})
        self.assertEqual(on("svc/xdr/audit/lab-audit.sh"), {"stack", "e2e", "py38", "windows"})
        self.assertEqual(on("svc/cve-intel/frontend/src/App.tsx"), {"cve", "e2e", "frontend", "stack"})
        self.assertLessEqual({"cve", "e2e", "py38", "windows"}, on("contracts/event.schema.json"))
        self.assertIn("stack", on("deploy/smoke.sh"))

    def test_every_job_is_wired_into_the_workflow(self):
        yml = (ROOT / ".github/workflows/ci.yml").read_text()
        self.assertEqual(set(re.findall(r"needs\.plan\.outputs\.(\w+)", yml)), set(cp.JOBS) | {"suites", "services"})
        self.assertEqual(set(re.findall(r"^      (\w+): \$\{\{ steps\.plan\.outputs\.\1 \}\}", yml, re.M)), set(cp.JOBS) | {"suites", "services"})


class AlreadyTested(unittest.TestCase):
    def ask(self, merged="2026-01-01T00:00:00Z", tree="T", passed=1):
        def get(path):
            if path.endswith("/pulls"):
                return [{"number": 7, "merged_at": merged, "head": {"sha": "H"}}]
            return {"tree": {"sha": tree}} if path.startswith("git/") else {"total_count": passed}
        return cp.already_tested("S", "T", get)

    def test_only_the_same_files_after_a_pass(self):
        self.assertEqual(self.ask(), 7)
        self.assertIsNone(self.ask(tree="other"), "main moved on: the merge result was never tested")
        self.assertIsNone(self.ask(passed=0)); self.assertIsNone(self.ask(merged=None))
        self.assertIsNone(cp.already_tested("S", "T", lambda p: []), "a direct push")

    def run_main(self, attempt="1", event="push", **patches):
        out = io.StringIO()
        env = {"GITHUB_EVENT_NAME": event, "GITHUB_SHA": "S", "GITHUB_RUN_ATTEMPT": attempt, "BEFORE": "", "GITHUB_OUTPUT": ""}
        with mock.patch.dict(os.environ, env), mock.patch.object(cp, "git", return_value="T"), \
                mock.patch.multiple(cp, **patches), contextlib.redirect_stdout(out):
            cp.main([])
        return out.getvalue()

    def test_main_skips_a_tested_merge_but_never_on_doubt(self):
        self.assertIn("suites=false", self.run_main(already_tested=lambda *a: 7))
        self.assertNotIn("=false", self.run_main(attempt="2", already_tested=lambda *a: 7), "a re-run is a person asking")
        self.assertNotIn("=false", self.run_main(already_tested=mock.Mock(side_effect=OSError("api down"))))
        self.assertNotIn("=false", self.run_main(event="workflow_dispatch", already_tested=None))
        self.assertNotIn("=false", self.run_main(event="pull_request", changed=mock.Mock(side_effect=OSError("no git"))))


if __name__ == "__main__":
    unittest.main()

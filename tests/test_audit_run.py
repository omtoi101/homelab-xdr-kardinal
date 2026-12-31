"""scripts/lab-audit-run.sh summary: tl;dr per host via gpu1/pve (mock llama-servers with hard n_ctx and keys from .env),
pve fallback, deterministic mode, run-to-run diff, scan cross-check, compact SUMMARY.md. Linux/bash only."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "svc" / "tldr" / "tests"))
from mock_llama import Mock  # noqa: E402

SCRIPT = ROOT / "scripts" / "lab-audit-run.sh"
FIX = ROOT / "tests" / "fixtures"


@unittest.skipUnless(shutil.which("bash") and os.name != "nt", "needs bash")
class AuditRun(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="lab-audit-run-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.answer = lambda rec: "fix first: litellm 1.82.8; %d HIGH seen" % rec["prompt"].count("error: HIGH")
        self.gpu1 = Mock(16000, key="kn", answer=self.answer)
        self.pve = Mock(80128, key="kp", answer=self.answer)
        self.addCleanup(self.gpu1.stop)
        self.addCleanup(self.pve.stop)
        self.home = self.tmp / "home"
        (self.home / ".config" / "lab-tldr").mkdir(parents=True)
        (self.home / ".config" / "lab-tldr" / ".env").write_text("LAB_TLDR_KEY_GPU1=kn\nLAB_TLDR_KEY_PVE=kp\n")
        self.data = self.tmp / "data"
        old, new = self.data / "runs" / "20261120-1000", self.data / "runs" / "20261127-1000"
        old.mkdir(parents=True)
        new.mkdir(parents=True)
        sample = json.loads((FIX / "audit-sample.json").read_text())
        (old / "admin-lab-audit-homeserver-20261120-1000.json").write_text(json.dumps(sample))
        resolved = sample["findings"][0]["id"]
        sample["findings"] = sample["findings"][1:]
        (new / "admin-lab-audit-homeserver-20261127-1000.json").write_text(json.dumps(sample))
        # a big report: far over gpu1's prompt budget; the tl;dr must still fit (max_in caps what is sent)
        (new / "admin-lab-audit-homeserver-20261127-1000.md").write_text(
            "\n".join("ERROR unit-%d failed with code %d" % (i, i % 97) for i in range(5000)))
        shutil.copy(FIX / "masscan.example.json", new / "masscan.json")
        self.run_dir, self.resolved = new, resolved
        cfg = self.home / ".config" / "lab" / "tldr-audit.json"
        for name, ctx in (("gpu1", "14000"), ("pve", "80000")):
            subprocess.run([sys.executable, str(ROOT / "svc" / "tldr" / "lab-tldr"), "--config", str(cfg), "add", name, "--on",
                            "--url", "http://127.0.0.1:9", "--ctx", ctx], env=self.env(), check=True, capture_output=True)
        subprocess.run([sys.executable, str(ROOT / "svc" / "tldr" / "lab-tldr"), "--config", str(cfg), "set", "pve",
                        "--setting", "llm_threshold=150"], env=self.env(), check=True, capture_output=True)

    def env(self, **kw):
        e = dict(os.environ, HOME=str(self.home), LAB_DIR=str(ROOT), LAB_DATA=str(self.data),
                 LAB_TLDR_HOME=str(self.tmp / "tldr-state"), LAB_TLDR_URL_GPU1=self.gpu1.url, LAB_TLDR_URL_PVE=self.pve.url)
        e.pop("LAB_TLDR_ENV", None)
        e.update(kw)
        return e

    def summary(self, **kw):
        r = subprocess.run(["bash", str(SCRIPT), "summary"], env=self.env(**kw), capture_output=True, text=True, timeout=120)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        return (self.run_dir / "SUMMARY.md").read_text()

    def test_gpu1_writes_tldr_and_prompts_fit(self):
        s = self.summary()
        self.assertIn("single:gpu1", s)
        self.assertIn("fix first: litellm", s)
        self.assertEqual(len(self.pve.records), 0, "pve must stay idle while gpu1 is up")
        for rec in self.gpu1.records:
            self.assertLessEqual(rec["prompt_tokens"] + rec["max_tokens"], 16000)
            self.assertEqual(rec["auth"], "Bearer kn")
        self.assertIn("error: HIGH", self.gpu1.records[-1]["prompt"], "findings must reach the model")
        self.assertLess(len(s), 6000, "SUMMARY.md must stay compact")

    def test_pve_takes_over_when_gpu1_is_down(self):
        s = self.summary(LAB_TLDR_URL_GPU1="http://127.0.0.1:9")
        self.assertIn("single:pve", s)
        self.assertEqual(self.pve.records[-1]["auth"], "Bearer kp")

    def test_det_mode_no_calls_and_diff_scan(self):
        s = self.summary(LAB_TLDR="det")
        self.assertEqual(len(self.gpu1.records) + len(self.pve.records), 0)
        self.assertIn("| admin-homeserver |", s)
        self.assertIn("Scan vs audit", s)
        ev = [json.loads(x) for x in (self.run_dir / "events.jsonl").read_text().splitlines() if x.strip()]
        self.assertTrue(any(e["type"] == "finding.resolved" and e["subject"] == self.resolved for e in ev))
        self.assertTrue(list((self.data / "spool").glob("events-*.jsonl")), "events must also reach the spool")


if __name__ == "__main__":
    unittest.main()

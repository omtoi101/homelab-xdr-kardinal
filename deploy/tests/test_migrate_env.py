"""migrate-env.py: an old .env (per-provider AI keys, LAB_PORT_CVE, cve-intel's login hash, a hand-added variable)
becomes the current layout with every value kept, the keys in LAB_AI_KEYS, and nothing secret printed."""
import importlib.util, os, stat, subprocess, sys, tempfile, unittest
from pathlib import Path

D = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("migrate_env", D / "migrate-env.py")
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)

OLD = """LAB_BIND=192.168.1.20
GRAFANA_ADMIN_PASSWORD=pa=ss#word
COMPOSE_PROFILES=admin,cve,gateway
LABXDR_READ_TOKEN=tok-read
LABXDR_AI_OMNIROUTE_KEY=sk-omni-123
LABXDR_AI_BRAIN_KEY=
LABXDR_TRIAGE_KEY=
ADMIN_PASSWORD_HASH=$2b$12$hash
LAB_PORT_CVE=8081
COMPOSE_FILE=docker-compose.yml:docker-compose.cifs.yml
LAB_BIND=192.168.1.20
"""


class Migrate(unittest.TestCase):
    def test_old_env(self):
        t = Path(tempfile.mkdtemp())
        env = t / ".env"; env.write_text(OLD); os.chmod(env, 0o600)
        r = subprocess.run([sys.executable, "-I", str(D / "migrate-env.py"), "--env", str(env), "--example", str(D / ".env.example"),
                            "--backup-dir", str(t / "secrets")], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        for secret in ("sk-omni-123", "pa=ss", "tok-read", "$2b$12"):
            self.assertNotIn(secret, r.stdout + r.stderr)
        vals, order = m.read_env(env)
        self.assertEqual(vals["LAB_BIND"], "192.168.1.20")
        self.assertEqual(vals["GRAFANA_ADMIN_PASSWORD"], "pa=ss#word", "values with = and # are kept as they were")
        self.assertEqual(vals["LAB_AI_KEYS"], "omniroute=sk-omni-123")
        self.assertEqual(vals["LAB_AI_ENDPOINTS"], "omniroute=http://omniroute:20128/v1|t2-brain,claude", "a new variable gets the example's default")
        for gone in ("LABXDR_AI_OMNIROUTE_KEY", "LABXDR_AI_BRAIN_KEY", "LABXDR_TRIAGE_KEY", "ADMIN_PASSWORD_HASH", "LAB_PORT_CVE"):
            self.assertNotIn(gone, vals)
        self.assertEqual(vals["COMPOSE_FILE"], "docker-compose.yml:docker-compose.cifs.yml", "an unknown variable is kept")
        self.assertEqual(order[-1], "COMPOSE_FILE")
        self.assertEqual(stat.S_IMODE(os.stat(env).st_mode), 0o600)
        bak = list((t / "secrets").iterdir())
        self.assertEqual(len(bak), 1); self.assertEqual(bak[0].read_text(), OLD); self.assertEqual(stat.S_IMODE(os.stat(bak[0]).st_mode), 0o600)
        ex = [l.split("=", 1)[0] for l in (D / ".env.example").read_text().splitlines() if m.LINE.match(l)]
        self.assertEqual(order[:len(ex)], ex, "the example's order")
        r = subprocess.run([sys.executable, "-I", str(D / "migrate-env.py"), "--env", str(env), "--example", str(D / ".env.example"),
                            "--backup-dir", str(t / "secrets"), "--dry-run"], capture_output=True, text=True)
        self.assertNotIn("LAB_AI_KEYS", r.stdout, "a second run has nothing to move")


if __name__ == "__main__":
    unittest.main(verbosity=1)

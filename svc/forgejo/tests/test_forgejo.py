"""svc/forgejo: the compose service's hardening and secrets, lab-forgejo's account set-up; with Docker (and the image
already pulled, or LAB_FORGEJO_LIVE=1), the real Forgejo once on a throwaway volume and a loopback port."""
import base64
import json
import os
import re
import shutil
import socket
import subprocess
import tempfile
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

SVC = Path(__file__).resolve().parent.parent
ROOT = SVC.parent.parent
COMPOSE = (ROOT / "deploy" / "docker-compose.yml").read_text()
BLOCK = COMPOSE.split("\n  forgejo:\n", 1)[1].split("\nnetworks:", 1)[0]
IMAGE = "codeberg.org/forgejo/forgejo:" + re.search(r"FORGEJO_TAG:-([^}]+)\}", BLOCK).group(1) + "-rootless"


class Static(unittest.TestCase):
    def test_hardened_and_login_only(self):
        for line in ('profiles: [git, full]', 'read_only: true', 'cap_drop: [ALL]', 'no-new-privileges:true',
                     'FORGEJO__service__DISABLE_REGISTRATION: "true"', 'FORGEJO__service__REQUIRE_SIGNIN_VIEW: "true"',
                     'FORGEJO__server__DISABLE_SSH: "true"', 'FORGEJO__security__INSTALL_LOCK: "true"',
                     'FORGEJO__repository__DEFAULT_PRIVATE: private'):
            self.assertIn(line, BLOCK, line)
        self.assertIn('ports: ["${LAB_UI_BIND:-${LAB_BIND:-127.0.0.1}}:${LAB_PORT_FORGEJO:-3001}:3000"]', BLOCK, "one port, on LAB_BIND (LAB_UI_BIND behind Caddy)")
        self.assertNotIn("2222", BLOCK.split("ports:", 1)[1].split("\n", 1)[0], "no SSH port published")
        self.assertNotIn("docker.sock", BLOCK)

    def test_secrets_one_file_each_and_never_literal(self):
        mounts = re.findall(r"- \$\{LAB_SECRETS_DIR:-\./secrets\}/(\w+):(/run/secrets/\w+):ro", BLOCK)
        self.assertEqual(sorted(m[0] for m in mounts), ["forgejo_admin_password", "forgejo_t3code_password"])
        self.assertIn("FORGEJO__security__SECRET_KEY: ${FORGEJO_SECRET_KEY:-}", BLOCK)
        gen = (ROOT / "deploy" / "gen-secrets.sh").read_text()
        for name in ("forgejo_admin_password", "forgejo_t3code_password", "FORGEJO_SECRET_KEY"):
            self.assertIn(name, gen, name)

    def test_script_prints_no_secret_and_needs_a_key(self):
        s = (SVC / "lab-forgejo").read_text()
        for key in (None, "", "short"):   # refuses before it starts anything, and says what to run
            env = {"PATH": os.environ["PATH"]}
            if key is not None:
                env["FORGEJO__security__SECRET_KEY"] = key
            r = subprocess.run(["sh", str(SVC / "lab-forgejo")], env=env, capture_output=True, text=True, timeout=10)
            self.assertEqual(r.returncode, 1, (key, r.stderr))
            self.assertIn("run deploy/gen-secrets.sh", r.stdout, key)
        for line in s.splitlines():
            if re.search(r"\b(say|echo)\b", line):
                self.assertNotRegex(line, r"\$(admin_pw|bot_pw)|\$\{(admin_pw|bot_pw)\}", line)
        self.assertIn("unset admin_pw bot_pw", s)
        self.assertNotIn("set -e\n", s.replace("set -eu", ""), "a failed set-up step must not stop Forgejo")
        self.assertIn('"permission":"write"', s)
        self.assertNotIn('"permission":"admin"', s)
        self.assertNotIn('"permission":"owner"', s)


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def have_image():
    if not shutil.which("docker"):
        return False
    if os.environ.get("LAB_FORGEJO_LIVE") == "1":
        return True
    return subprocess.run(["docker", "image", "inspect", IMAGE], capture_output=True).returncode == 0


@unittest.skipUnless(have_image(), "Docker or the Forgejo image is not here (LAB_FORGEJO_LIVE=1 pulls it)")
class Live(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.t = tempfile.mkdtemp()
        os.chmod(cls.t, 0o755)
        cls.admin_pw, cls.bot_pw = "admin-pw-" + os.urandom(8).hex(), "bot-pw-" + os.urandom(8).hex()
        for name, val in (("forgejo_admin_password", cls.admin_pw), ("forgejo_t3code_password", cls.bot_pw)):
            Path(cls.t, name).write_text(val + "\n")
            os.chmod(os.path.join(cls.t, name), 0o644)
        cls.port = free_port()
        cls.name = "lab-forgejo-test-%d" % os.getpid()
        cls.vol = cls.name
        r = subprocess.run(["docker", "run", "-d", "--name", cls.name, "-p", "127.0.0.1:%d:3000" % cls.port,
                            "-v", cls.vol + ":/var/lib/gitea", "--read-only", "--tmpfs", "/tmp:mode=1777",
                            "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true",
                            "-v", "%s:/opt/lab/lab-forgejo:ro" % (SVC / "lab-forgejo"),
                            "-v", "%s/forgejo_admin_password:/run/secrets/forgejo_admin_password:ro" % cls.t,
                            "-v", "%s/forgejo_t3code_password:/run/secrets/forgejo_t3code_password:ro" % cls.t,
                            "-e", "FORGEJO__security__SECRET_KEY=" + os.urandom(32).hex(),
                            "-e", "FORGEJO__security__INSTALL_LOCK=true", "-e", "FORGEJO__database__DB_TYPE=sqlite3",
                            "-e", "FORGEJO__service__DISABLE_REGISTRATION=true", "-e", "FORGEJO__service__REQUIRE_SIGNIN_VIEW=true",
                            "-e", "FORGEJO__server__DISABLE_SSH=true", "-e", "FORGEJO__server__START_SSH_SERVER=false",
                            "-e", "FORGEJO__server__ROOT_URL=http://127.0.0.1:%d/" % cls.port,
                            IMAGE, "/bin/sh", "/opt/lab/lab-forgejo"], capture_output=True, text=True)
        assert r.returncode == 0, r.stderr
        deadline = time.time() + 180
        while time.time() < deadline:
            if "[lab-forgejo] ready" in cls.logs():
                break
            time.sleep(2)

    @classmethod
    def tearDownClass(cls):
        subprocess.run(["docker", "rm", "-f", cls.name], capture_output=True)
        subprocess.run(["docker", "volume", "rm", "-f", cls.vol], capture_output=True)
        shutil.rmtree(cls.t, ignore_errors=True)

    @classmethod
    def logs(cls):
        r = subprocess.run(["docker", "logs", cls.name], capture_output=True, text=True)
        return r.stdout + r.stderr

    def api(self, path, user=None, pw=None, method="GET", body=None):
        req = urllib.request.Request("http://127.0.0.1:%d/api/v1%s" % (self.port, path), method=method,
                                     data=json.dumps(body).encode() if body is not None else None)
        req.add_header("Content-Type", "application/json")
        if user:
            req.add_header("Authorization", "Basic " + base64.b64encode(("%s:%s" % (user, pw)).encode()).decode())
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                return r.status, json.loads(r.read() or b"null")
        except urllib.error.HTTPError as e:
            return e.code, None

    def test_accounts_org_team_and_lockdown(self):
        logs = self.logs()
        self.assertIn("[lab-forgejo] ready: admin labadmin, bot t3code in lab/agents", logs)
        for pw in (self.admin_pw, self.bot_pw):
            self.assertNotIn(pw, logs, "no password in the logs")
        code, me = self.api("/user", "labadmin", self.admin_pw)
        self.assertEqual((code, me["is_admin"]), (200, True))
        code, me = self.api("/user", "t3code", self.bot_pw)
        self.assertEqual((code, me["is_admin"]), (200, False), "the bot is no admin")
        code, teams = self.api("/user/teams", "t3code", self.bot_pw)
        self.assertEqual([(t["name"], t["permission"], t["organization"]["username"]) for t in teams], [("agents", "write", "lab")])
        self.assertEqual(self.api("/user", "labadmin", "wrong")[0], 401)
        self.assertEqual(self.api("/repos/search")[0] in (401, 403), True, "nothing without a login")
        code, made = self.api("/users/t3code/tokens", "t3code", self.bot_pw, "POST",
                              {"name": "t", "scopes": ["write:repository", "write:issue", "write:user", "write:organization", "read:misc"]})
        self.assertEqual(code, 201, "T3 Code's token scopes are accepted")
        tok = made["sha1"]
        req = urllib.request.Request("http://127.0.0.1:%d/api/v1/orgs/lab/repos" % self.port, method="POST",
                                     data=json.dumps({"name": "demo", "private": True, "auto_init": True}).encode())
        req.add_header("Content-Type", "application/json")
        req.add_header("Authorization", "token " + tok)
        with urllib.request.urlopen(req, timeout=10) as r:
            code, repo = r.status, json.loads(r.read())
        self.assertEqual(code, 201, "with T3 Code's token scopes, the bot may create repositories in lab")
        code, _ = self.api("/orgs/lab/teams", "t3code", self.bot_pw, "POST", {"name": "x", "permission": "admin"})
        self.assertIn(code, (403, 401), "but it cannot change the organisation's teams")
        self.assertTrue(repo["private"])

    def test_restart_is_idempotent(self):
        subprocess.run(["docker", "restart", self.name], capture_output=True, check=True)
        deadline = time.time() + 120
        while time.time() < deadline and self.logs().count("[lab-forgejo] ready") < 2:
            time.sleep(2)
        logs = self.logs()
        self.assertEqual(logs.count("[lab-forgejo] ready"), 2)
        self.assertEqual(logs.count("made the admin account"), 1, "accounts are made once")
        self.assertEqual(logs.count("made the organisation"), 1)


if __name__ == "__main__":
    unittest.main(verbosity=1)

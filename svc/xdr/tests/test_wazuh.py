"""Wazuh agent health (docs/WAZUH.md).

1. labagent's wazuh_status over the real state-file format (Linux and Windows, BOM, missing file, unreadable dir,
   service state, package version), its identity (id, name, manager) and never the key in client.keys;
2. the controller's Health: stopped / cut off / pending / missing-where-expected, raised only after N polls, cleared
   after N good ones, unknown polls change nothing;
3. end to end over HTTP: an agent reports a stopped Wazuh agent three times -> activity, _wazuh.json finding, metrics,
   findings API; it recovers -> cleared.
"""
import json, os, sys, tempfile, time, unittest, urllib.request
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
XDR, ROOT = HERE.parent, HERE.parent.parent.parent
for p in (XDR, XDR / "agent", ROOT / "bridge", HERE):
    sys.path.insert(0, str(p))
import labagent  # noqa: E402
from labxdr import wazuh as wz  # noqa: E402
from test_xdr import Lab  # noqa: E402

STATE = """# State file for wazuh-agentd
# THIS FILE WILL BE DELETED WHEN THE AGENT IS STOPPED
status='{status}'
last_keepalive='{ka}'
last_ack='{ack}'
msg_count='4242'
msg_sent='4242'
msg_buffer='0'
buffer_enabled='true'
"""


def tool_for(answers):
    calls = []

    def tool(cmd, timeout=10):
        calls.append(cmd)
        return answers.get(cmd[0])
    tool.calls = calls
    return tool


class AgentSide(unittest.TestCase):
    def setUp(self):
        self.r = tempfile.mkdtemp(prefix="wz-")
        self.now = time.time()

    def state(self, status="connected", ack_ago=20, path="var/ossec/var/run/wazuh-agentd.state", bom=False):
        t = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(self.now - ack_ago))
        p = Path(self.r, path); p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(("﻿" if bom else "") + STATE.format(status=status, ka=t, ack=t), encoding="utf-8")
        Path(self.r, "var/ossec/etc").mkdir(parents=True, exist_ok=True)
        Path(self.r, "var/ossec/etc/client.keys").write_text("001 gpu1 any SECRETKEY\n")

    def test_linux_connected_disconnected_stopped(self):
        self.state("connected", 20)
        t = tool_for({"dpkg-query": "4.14.10-1", "systemctl": "active\n"})
        w = labagent.wazuh_status(t, self.r, False, self.now)
        self.assertEqual(w, {"installed": True, "running": True, "status": "connected", "last_ack_s": 20, "version": "4.14.10-1",
                             "id": "001", "name": "gpu1", "manager": None})
        self.assertNotIn("SECRETKEY", json.dumps(w))
        Path(self.r, "var/ossec/etc/ossec.conf").write_text("<ossec_config><client><server>\n  <address> 192.168.1.20 </address>\n"
                                                           "</server></client></ossec_config>\n")
        self.assertEqual(labagent.wazuh_status(t, self.r, False, self.now)["manager"], "192.168.1.20")
        Path(self.r, "var/ossec/etc/ossec.conf").write_text("<address>MANAGER_IP</address>")     # the package's placeholder
        self.assertIsNone(labagent.wazuh_status(t, self.r, False, self.now)["manager"])
        self.state("disconnected", 3600)
        self.assertEqual(labagent.wazuh_status(t, self.r, False, self.now)["status"], "disconnected")
        os.remove(Path(self.r, "var/ossec/var/run/wazuh-agentd.state"))
        w = labagent.wazuh_status(tool_for({"dpkg-query": "4.14.10-1", "systemctl": "inactive\n"}), self.r, False, self.now)
        self.assertEqual((w["running"], w["status"]), (False, None))
        w = labagent.wazuh_status(tool_for({"dpkg-query": "4.14.10-1"}), self.r, False, self.now)
        self.assertIs(w["running"], False, "no systemctl answer, readable dir, no state file: stopped")

    def test_not_installed_and_unreadable(self):
        w = labagent.wazuh_status(tool_for({}), self.r, False, self.now)
        self.assertEqual(w, {"installed": False, "running": None, "status": None, "last_ack_s": None, "version": None,
                             "id": None, "name": None, "manager": None})
        if os.geteuid() != 0:          # root reads anything: the unreadable case only exists for a non-root agent
            self.state()
            run = Path(self.r, "var/ossec/var/run"); os.chmod(run, 0)
            try:
                w = labagent.wazuh_status(tool_for({"dpkg-query": "4.14.10-1", "systemctl": "active\n"}), self.r, False, self.now)
                self.assertEqual((w["installed"], w["running"], w["status"]), (True, True, None), "unknown, not down")
            finally:
                os.chmod(run, 0o755)

    def test_windows(self):
        base = Path(self.r, "ossec-agent"); base.mkdir()
        self.state("connected", 5, path="ossec-agent/wazuh-agent.state", bom=True)
        (base / "VERSION").write_text("v4.14.10\n")
        (base / "client.keys").write_text("# keys\n007 desktop-old-name any 0123456789abcdef\n")
        (base / "ossec.conf").write_text("<address>192.168.1.20</address>")
        w = labagent.wazuh_status(tool_for({"sc": "SERVICE_NAME: WazuhSvc\n        STATE              : 4  RUNNING\n"}), self.r, True, self.now)
        self.assertEqual(w, {"installed": True, "running": True, "status": "connected", "last_ack_s": 5, "version": "4.14.10",
                             "id": "007", "name": "desktop-old-name", "manager": "192.168.1.20"})


class Controller(unittest.TestCase):
    def setUp(self):
        self.H = wz.Health({"wazuh": {"polls": 3}})
        self.ok = {"installed": True, "running": True, "status": "connected", "last_ack_s": 10, "version": "4.14.10"}

    def run_polls(self, hs, w, n):
        out = []
        for _ in range(n):
            out.append(self.H.update("gpu1", hs, wz.clean(w) if w is not None else None))
        return out

    def test_raise_after_n_polls_clear_after_n(self):
        hs = {}
        stopped = dict(self.ok, running=False, status=None)
        r = self.run_polls(hs, stopped, 3)
        self.assertEqual([x[0] is not None for x in r], [False, False, True], "raised on the third poll")
        self.assertEqual(wz.Health.findings("gpu1", r[-1][2])[0]["severity"], "MED")
        self.assertIn("T1562.001", r[-1][2]["text"])
        self.assertEqual(self.run_polls(hs, None, 5)[-1][2]["key"], "stopped", "polls that say nothing change nothing")
        r = self.run_polls(hs, self.ok, 3)
        self.assertEqual([x[1] is not None for x in r], [False, False, True], "cleared after three good polls")
        self.assertIsNone(r[-1][2])
        r = self.run_polls(hs, stopped, 2) + self.run_polls(hs, self.ok, 1) + self.run_polls(hs, stopped, 2)
        self.assertTrue(all(x[0] is None for x in r), "a restart (2 bad, 1 good, 2 bad) does not flap")

    def test_each_problem(self):
        cases = [(dict(self.ok, status="disconnected"), "cut_off", "MED"), (dict(self.ok, last_ack_s=3600), "cut_off", "MED"),
                 (dict(self.ok, status="pending"), "pending", "LOW"), (self.ok, None, None),
                 (dict(self.ok, status=None, last_ack_s=None), None, None)]           # running, state unreadable: fine
        for w, key, sev in cases:
            p = wz.problem(self.H.cfg, "gpu1", wz.clean(w))
            self.assertEqual((p[0], p[1]) if p else (None, None), (key, sev), w)
        missing = wz.clean({"installed": False})
        self.assertIsNone(wz.problem(self.H.cfg, "gpu1", missing), "not expected anywhere by default")
        self.assertEqual(wz.problem(dict(self.H.cfg, expect_on=["gpu1", "pve"]), "gpu1", missing)[0], "missing")

    def test_clean_bounds_input(self):
        c = wz.clean({"installed": 1, "running": "yes", "status": "pwned", "last_ack_s": -5, "version": "4.14<script>",
                      "id": "12a", "name": "Bad Name!", "manager": "x" * 300})
        self.assertEqual(c, {"installed": True, "running": None, "status": None, "last_ack_s": None, "version": "4.14script",
                             "id": None, "name": None, "manager": None})
        c = wz.clean({"installed": True, "id": "003", "name": "desktop-old-name", "manager": "192.168.1.20"})
        self.assertEqual((c["id"], c["name"], c["manager"]), ("003", "desktop-old-name", "192.168.1.20"))
        self.assertIsNone(wz.clean("x"))


class EndToEnd(unittest.TestCase):
    def setUp(self):
        self.lab = Lab(backend="console", triage_on=False)
        self.addCleanup(self.lab.close)

    def test_stopped_agent_becomes_a_finding_then_clears(self):
        L = self.lab
        state = {"w": {"installed": True, "running": False, "status": None, "last_ack_s": None, "version": "4.14.10-1"}}
        L.agent.cfg["wazuh"] = True
        with mock.patch.object(labagent, "wazuh_status", lambda *a, **k: dict(state["w"])):
            for _ in range(3):
                L.agent.poll()
            doc = json.loads(Path(L.ctl.store.dir, "reports", "homeserver", "_wazuh.json").read_text())
            self.assertEqual([(f["area"], f["severity"]) for f in doc["findings"]], [("wazuh", "MED")])
            self.assertIn("wazuh", {f["area"] for f in L.ctl.findings("homeserver")["homeserver"]})
            self.assertIn("not running", " ".join(a["msg"] for a in L.ctl.activity.tail(50) if a["kind"] == "wazuh"))
            req = urllib.request.Request(L.url + "/metrics", headers={"Authorization": "Bearer metrics-tok"})
            m = urllib.request.urlopen(req, timeout=10).read().decode()
            self.assertIn('lab_wazuh_agent_running{host="homeserver"} 0', m)
            self.assertIn('lab_wazuh_agent_installed{host="homeserver"} 1', m)
            state["w"] = {"installed": True, "running": True, "status": "connected", "last_ack_s": 12, "version": "4.14.10-1"}
            for _ in range(3):
                L.agent.poll()
            doc = json.loads(Path(L.ctl.store.dir, "reports", "homeserver", "_wazuh.json").read_text())
            self.assertEqual(doc["findings"], [])
            self.assertIn("healthy again", " ".join(a["msg"] for a in L.ctl.activity.tail(50) if a["kind"] == "wazuh"))

    def test_the_reported_identity_correlates_wazuh_alerts_with_the_host(self):
        """A Wazuh agent enrolled as 'desktop-old-name' on homeserver: once labagent reports it, Wazuh's alerts for 'desktop-old-name'
        are homeserver's, the console's summary shows the pair, and a silent poll keeps it."""
        L = self.lab
        L.agent.cfg["wazuh"] = True
        w = {"installed": True, "running": True, "status": "connected", "last_ack_s": 5, "version": "4.14.10-1",
             "id": "003", "name": "desktop-old-name", "manager": "192.168.1.50"}
        L.ctl.wazuh_alerts.cfg["aliases"] = {}
        L.ctl.wazuh_alerts.cfg["agent_manager"] = "192.168.1.20"
        self.assertIsNone(L.ctl.wazuh_alerts.host_of("desktop-old-name", {"homeserver"}), "unknown before the report")
        with mock.patch.object(labagent, "wazuh_status", lambda *a, **k: dict(w)):
            L.agent.poll()
        w = L.ctl.summary()["hosts"]["homeserver"]["wazuh"]
        self.assertEqual({k: w[k] for k in ("id", "name", "manager")}, {"id": "003", "name": "desktop-old-name", "manager": "192.168.1.50"})
        self.assertTrue(w["installed"]); self.assertNotIn("key", w)
        with L.ctl.store.lock:
            L.ctl.wazuh_alerts.learned = L.ctl.wazuh_identities()
        self.assertEqual(L.ctl.wazuh_alerts.host_of("desktop-old-name", {"homeserver"}), "homeserver")
        msgs = " ".join(a["msg"] for a in L.ctl.activity.tail(50) if a["kind"] == "wazuh")
        self.assertIn("Wazuh agent 003 'desktop-old-name' is this host's", msgs)
        self.assertIn("not the lab's manager 192.168.1.20", msgs)
        with L.ctl.store.lock:                              # a poll that says nothing about Wazuh keeps the pair
            L.ctl._wazuh_identity("homeserver", L.ctl.store.state["hosts"]["homeserver"], None)
            L.ctl.store.state["hosts"]["other"] = {"wazuh_agent": {"id": "009", "name": "desktop-old-name", "manager": None}}
            self.assertNotIn("desktop-old-name", L.ctl.wazuh_identities(), "a name two hosts claim maps to neither")


class Enrollment(unittest.TestCase):
    def test_enroll_hands_the_installer_the_manager_and_its_version(self):
        from labxdr import wazuh_alerts as wa
        self.assertIsNone(wa.enrollment({"wazuh": {}}), "Wazuh not set up: no Wazuh step")
        fake = mock.Mock(); fake.version.return_value = "4.14.10"
        e = wa.enrollment({"wazuh": {"manager_url": "https://192.168.1.20:55000"}}, client=fake)
        self.assertEqual(e, {"manager": "192.168.1.20", "version": "4.14.10"})
        fake.version.side_effect = wa.WazuhError("down")
        self.assertEqual(wa.enrollment({"wazuh": {"manager_url": "https://m:55000", "agent_manager": "10.0.0.5"}}, client=fake),
                         {"manager": "10.0.0.5"}, "the manager down: no version, the installer then refuses to guess")
        e = wa.enrollment({"wazuh": {"agent_manager": "10.0.0.5", "agent_version": "4.14.9"}})
        self.assertEqual(e, {"manager": "10.0.0.5", "version": "4.14.9"})
        self.assertNotIn("password", json.dumps(e))


if __name__ == "__main__":
    unittest.main(verbosity=1)

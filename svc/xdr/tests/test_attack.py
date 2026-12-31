"""ATT&CK across sources (docs/WAZUH.md): the technique table, chains in order inside the window, the view,
and end to end: a runtime detection plus Wazuh alerts on one host become one HIGH chain finding that clears."""
import json, sys, time, unittest, urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
XDR, ROOT = HERE.parent, HERE.parent.parent.parent
for p in (XDR, XDR / "agent", ROOT / "bridge", HERE):
    sys.path.insert(0, str(p))
from labxdr import attack as am  # noqa: E402

T0 = 1764700000.0


class Table(unittest.TestCase):
    def setUp(self):
        self.a, self.st = am.Attack({}), {}

    def test_record_view_prune(self):
        self.assertTrue(self.a.record(self.st, "gpu1", ["T1110", "bad; id", "T1053.003"], "wazuh", T0, "r1"))
        self.a.record(self.st, "gpu1", ["T1110"], "xdr", T0 + 5, "r2")
        r = self.st["gpu1"]["T1110"]
        self.assertEqual((r["count"], r["sources"], r["first"], r["last"]), (2, ["wazuh", "xdr"], T0, T0 + 5))
        self.assertNotIn("bad; id", self.st["gpu1"])
        v = self.a.view(self.st, T0 + 10)
        self.assertEqual([(x["technique"], x["stage"]) for x in v], [("T1110", "access"), ("T1053.003", "persistence")])
        self.a.prune(self.st, T0 + 31 * 86400)
        self.assertEqual(self.st, {})

    def test_chain_needs_every_stage_in_order_inside_the_window(self):
        a, st = self.a, self.st
        a.record(st, "h", ["T1105"], "xdr", T0)
        a.record(st, "h", ["T1053.003"], "wazuh", T0 + 300)
        self.assertIsNone(a.chain(st, "h", T0 + 400), "two stages are not a chain")
        a.record(st, "h", ["T1071"], "xdr", T0 + 600)
        f = a.findings("h", st, T0 + 700)
        self.assertEqual(len(f), 1)
        self.assertEqual((f[0]["severity"], f[0]["area"], f[0]["technique"], f[0]["sources"]), ("HIGH", "attack", ["T1105", "T1053.003", "T1071"], ["wazuh", "xdr"]))
        self.assertIn("T1105 (running code) -> T1053.003 (staying) -> T1071", f[0]["text"])
        self.assertEqual(a.findings("h", st, T0 + 4000), [], "the window passed: cleared")
        st2 = {}
        a.record(st2, "h", ["T1071"], "xdr", T0)                     # impact first, then the rest: not the story
        a.record(st2, "h", ["T1543.002"], "xdr", T0 + 60)
        a.record(st2, "h", ["T1110"], "wazuh", T0 + 120)
        self.assertIsNone(a.chain(st2, "h", T0 + 200))
        st3 = {}
        a.record(st3, "h", ["T1110", "T1053.003", "T1071"], "wazuh", T0)     # one batch, one time: not an ordered story
        self.assertIsNone(a.chain(st3, "h", T0 + 10))

    def test_merge_needs_both_sources_close_together(self):
        a, st = self.a, {}
        a.record(st, "h", ["T1110"], "xdr", T0)
        a.record(st, "h", ["T1110"], "wazuh", T0 + 300)
        a.record(st, "h", ["T1053.003"], "xdr", T0)
        a.record(st, "h", ["T1053.003"], "wazuh", T0 + 3600)
        self.assertEqual(a.merged(st, "h"), {"T1110"}, "within 10 min: one story; an hour apart: two")


class EndToEnd(unittest.TestCase):
    def setUp(self):
        from test_xdr import Lab
        self.lab = Lab(backend="console", triage_on=False)
        self.addCleanup(self.lab.close)

    def test_detection_and_wazuh_alerts_make_a_chain_finding(self):
        ctl = self.lab.ctl
        now = time.time()
        with ctl.store.lock:
            ctl._techniques("homeserver", ["T1105"], "xdr", ref="exec.oneliner", now=now - 900)
            ctl._techniques("homeserver", ["T1053.003"], "wazuh", now=now - 600)
            self.assertFalse(Path(ctl.store.dir, "reports", "homeserver", "_attack.json").exists())
            ctl._techniques("homeserver", ["T1071"], "xdr", now=now - 60)
        doc = json.loads(Path(ctl.store.dir, "reports", "homeserver", "_attack.json").read_text())
        self.assertEqual(doc["findings"][0]["technique"], ["T1105", "T1053.003", "T1071"])
        self.assertTrue(any(f["area"] == "attack" for f in ctl.findings("homeserver")["homeserver"]))
        self.assertTrue(any(a["kind"] == "attack" and a["severity"] == "HIGH" for a in ctl.activity.tail(50)))
        req = urllib.request.Request(self.lab.url + "/api/v1/attack", headers={"Authorization": "Bearer read-tok"})
        v = json.loads(urllib.request.urlopen(req, timeout=10).read())
        self.assertEqual({r["technique"] for r in v["techniques"]}, {"T1105", "T1053.003", "T1071"})
        with self.assertRaises(urllib.error.HTTPError):
            urllib.request.urlopen(self.lab.url + "/api/v1/attack", timeout=10)
        ctl.attack_tick(now + 3 * 3600)
        self.assertEqual(json.loads(Path(ctl.store.dir, "reports", "homeserver", "_attack.json").read_text())["findings"], [], "cleared after the window")
        ctl.run_cycle("test")

    def test_merged_technique_is_one_finding_naming_both(self):
        from labxdr import wazuh_alerts as wa
        from test_wazuh_alerts import FakeClient, alert, cfg
        ctl = self.lab.ctl
        self.lab.agent.poll()
        now = time.time()
        ts = time.strftime("%Y-%m-%dT%H:%M:%S.000+0000", time.gmtime(now - 60))
        with ctl.store.lock:
            hs = ctl.store.state["hosts"]["homeserver"]
            hs.setdefault("rt", {})["active"] = {"persist.sshkey|x": {"kind": "persist.sshkey", "severity": "MED", "service": "host", "svc_kind": "host",
                                                                      "text": "SSH access: 1 SSH key(s) added", "fix": "remove it"}}
            ctl._techniques("homeserver", ["T1098.004"], "xdr", now=now - 120)
        ctl.wazuh_alerts = wa.Alerts(cfg(aliases={"gpu1": "homeserver"}),
                                     FakeClient([alert(1, rule="5902", level=10, desc="New SSH key", mitre=("T1098.004",), ts=ts),
                                                 alert(2, rule="5712", level=10, ts=ts)]))
        ctl.poll_wazuh_alerts(now)
        rt = json.loads(Path(ctl.store.dir, "reports", "homeserver", "_runtime.json").read_text())["findings"]
        self.assertEqual(rt[0]["sources"], ["xdr", "wazuh"]); self.assertIn("Wazuh saw it too: rule 5902", rt[0]["text"])
        wz = json.loads(Path(ctl.store.dir, "reports", "homeserver", "_wazuh_alerts.json").read_text())["findings"]
        self.assertEqual([f["text"].split(":")[0] for f in wz], ["Wazuh rule 5712 (level 10)"], "the merged rule is told once, by the XDR's finding")


if __name__ == "__main__":
    unittest.main(verbosity=1)

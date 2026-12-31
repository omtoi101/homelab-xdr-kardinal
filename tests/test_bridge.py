import copy, json, os, subprocess, sys, tempfile, unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "bridge"))
import labbridge as lb  # noqa: E402

FX = ROOT / "tests" / "fixtures"
CLI = [sys.executable, "-I", str(ROOT / "bridge" / "labbridge.py")]


def run(*args, env=None):
    r = subprocess.run(CLI + [str(a) for a in args], capture_output=True, text=True, env={**os.environ, **(env or {})})
    assert r.returncode == 0, r.stderr
    return r.stdout


def lines(out):
    return [json.loads(l) for l in out.splitlines() if l.strip()]


class Contracts(unittest.TestCase):
    def test_audit_sample_is_valid(self):
        self.assertEqual(run("validate", FX / "audit-sample.json", "audit").strip(), "ok")

    def test_validator_rejects_bad_docs(self):
        d = json.loads((FX / "audit-sample.json").read_text())
        d["findings"][0]["severity"] = "CRITICAL"
        del d["host"]
        errs = lb.validate(d, lb.load_schema("audit"))
        self.assertTrue(any("severity" in e for e in errs) and any("host" in e for e in errs))

    def test_action_schema_has_no_tier_3(self):
        a = {"schema": "lab.action/1", "id": "0123456789ab", "created": "x", "host": "h", "verb": "notify", "tier": 3, "requires_approval": True, "status": "proposed", "rationale": "r"}
        self.assertTrue(lb.validate(a, lb.load_schema("action")))


class Flows(unittest.TestCase):
    def test_watchlist_from_inventory(self):
        out = run("watchlist", FX / "audit-sample.json")
        self.assertIn("entries:", out)
        self.assertIn('name: "docker engine"', out)
        self.assertIn('"27.3.1"', out)
        self.assertIn('"runc"', out)                      # alias table applied
        self.assertIn("seen on: homeserver", out)

    def test_cve_correlates_to_hosts(self):
        docs = lines(run("cve", "--input", FX / "cve-page.example.json", "--audit", FX / "audit-sample.json"))
        self.assertEqual([d["host"] for d in docs], ["homeserver"])
        texts = " ".join(f["text"] for f in docs[0]["findings"])
        self.assertIn("runc container escape", texts)
        self.assertIn("LiteLLM proxy auth bypass", texts)
        self.assertNotIn("Unrelated CMS", texts)
        self.assertEqual(sorted({f["severity"] for f in docs[0]["findings"]}), ["HIGH"])
        for d in docs:
            self.assertFalse(lb.validate(d, lb.load_schema("audit")))

    def test_scan_cross_checks_listeners(self):
        docs = lines(run("scan", FX / "masscan.example.json", FX / "audit-sample.json"))
        by = {f["text"].split(" ")[0] + f["severity"]: f for f in docs[0]["findings"]}
        texts = " | ".join(f"{f['severity']} {f['text']}" for f in docs[0]["findings"])
        self.assertIn("HIGH Redis port 6379", texts)                       # sensitive and open
        self.assertIn("port 4533 is open from outside but the audit did not see it", texts)
        self.assertIn("port 4000 is bound to all interfaces per the audit but not reachable", texts)
        self.assertEqual(docs[0]["host"], "homeserver")                     # mapped by IP

    def test_events_diff(self):
        old = json.loads((FX / "audit-sample.json").read_text())
        new = copy.deepcopy(old)
        gone = new["findings"].pop(0)
        new["findings"].append({"id": "aaaaaaaaaaaa", "severity": "HIGH", "area": "x", "text": "new problem"})
        with tempfile.TemporaryDirectory() as t:
            p, n = Path(t) / "p.json", Path(t) / "n.json"
            p.write_text(json.dumps(old)); n.write_text(json.dumps(new))
            ev = lines(run("events", p, n))
        kinds = sorted((e["type"], e["subject"]) for e in ev)
        self.assertEqual(kinds, sorted([("finding.opened", "aaaaaaaaaaaa"), ("finding.resolved", gone["id"])]))
        for e in ev:
            self.assertFalse(lb.validate(e, lb.load_schema("event")))

    def test_events_to_spool(self):
        with tempfile.TemporaryDirectory() as t:
            run("events", FX / "audit-sample.json", FX / "audit-sample.json", "--spool", env={"LAB_SPOOL": t})   # no change -> no events
            self.assertEqual(list(Path(t).glob("*.jsonl")), [])

    def test_packet_is_compact(self):
        out = run("packet", FX / "audit-sample.json", "--max", "5")
        self.assertIn("HOST homeserver", out)
        self.assertLess(len(out), 1500)

    def test_actions_follow_tier_policy(self):
        acts = lines(run("actions", FX / "audit-sample.json"))
        self.assertTrue(acts)
        for a in acts:
            self.assertFalse(lb.validate(a, lb.load_schema("action")))
            self.assertEqual(a["requires_approval"], a["tier"] >= 2)
            self.assertEqual(a["status"], "proposed")
        by_verb = {a["verb"] for a in acts}
        self.assertIn("file.chmod", by_verb)
        chmod = next(a for a in acts if a["verb"] == "file.chmod")
        self.assertEqual(chmod["tier"], 1)
        self.assertEqual(chmod["args"]["mode"], "600")
        self.assertTrue(chmod["rollback"].startswith("chmod "))
        self.assertTrue(all(a["tier"] == 2 for a in acts if a["verb"] in ("config.change", "host.update.security")))


class RealWorldFormats(unittest.TestCase):
    """Regression tests: inputs exactly as the upstream tools write them (see docs/ARCHITECTURE.md 'Formats')."""

    def setUp(self):
        self.t = tempfile.TemporaryDirectory(); self.d = Path(self.t.name)

    def tearDown(self):
        self.t.cleanup()

    def w(self, name, text):
        f = self.d / name; f.write_text(text); return f

    # masscan out-json.c: one record per port, ",\n" separators; older builds leave a trailing comma
    MASSCAN = ('[\n{   "ip": "192.168.1.10",   "timestamp": "1785604781", "ports": [ {"port": 22, "proto": "tcp", "status": "open", "reason": "syn-ack", "ttl": 64} ] }\n'
               ',\n{   "ip": "192.168.1.10",   "timestamp": "1785604781", "ports": [ {"port": 6379, "proto": "tcp", "status": "open", "reason": "syn-ack", "ttl": 64} ] }\n'
               ',\n{   "ip": "192.168.1.10",   "timestamp": "1785604782", "ports": [ {"port": 4533, "proto": "tcp", "service": {"name": "http", "banner": "x"} } ] }\n,\n]\n')

    def test_masscan_per_port_records_are_one_host(self):
        docs = lines(run("scan", self.w("m.json", self.MASSCAN), FX / "audit-sample.json"))
        self.assertEqual([d["host"] for d in docs], ["homeserver"])               # not three docs for one IP
        texts = " | ".join(f["text"] for f in docs[0]["findings"])
        self.assertIn("Redis port 6379", texts)
        self.assertIn("port 4533 is open from outside", texts)                    # banner record counts as open
        self.assertNotIn("port 22 is bound to all interfaces", texts)            # 22 IS reachable: no false 'firewalled'
        self.assertIn("port 4000 is bound to all interfaces", texts)
        self.assertEqual(docs[0]["facts"]["open_ports"], "22,4533,6379")

    def test_masscan_list_format(self):
        docs = lines(run("scan", self.w("m.list", "#masscan\nopen tcp 6379 192.168.1.10 1785604781\nopen tcp 22 192.168.1.10 1785604781\n# end\n"), FX / "audit-sample.json"))
        self.assertEqual(docs[0]["facts"]["open_ports"], "22,6379")

    def test_masscan_udp_does_not_match_tcp_listener(self):
        docs = lines(run("scan", self.w("u.json", '[{"ip":"192.168.1.10","ports":[{"port":20128,"proto":"udp","status":"open"}]}]'), FX / "audit-sample.json"))
        self.assertTrue(any("20128 is open from outside but the audit did not see it" in f["text"] for f in docs[0]["findings"]))

    def test_nuclei_json_export_array_and_ip_mapping(self):
        arr = json.dumps([{"template-id": "redis-unauth", "info": {"name": "Redis unauth", "severity": "high"}, "host": "192.168.1.10", "port": "6379", "ip": "192.168.1.10", "matched-at": "192.168.1.10:6379"}], indent=2)
        docs = lines(run("nuclei", self.w("n.json", arr), "--audit", FX / "audit-sample.json"))
        self.assertEqual([d["host"] for d in docs], ["homeserver"])
        self.assertEqual(docs[0]["findings"][0]["severity"], "HIGH")

    def test_llama_open_endpoint_gets_a_remedy_not_just_notify(self):
        doc = {"schema": "lab.audit/1", "tool": "t", "collected_at": "2026-11-26T00:00:00Z", "host": "gpu1",
               "findings": [{"id": "0123456789ab", "severity": "MED", "area": "llama", "text": "llama endpoint gpu1 (http://192.168.1.20:8080) answers WITHOUT an API key from this host"},
                            {"id": "0123456789ac", "severity": "HIGH", "area": "perms", "text": "SSH private key /home/o/.ssh/id_ed25519 has mode 644"},
                            {"id": "0123456789ad", "severity": "HIGH", "area": "ssh", "text": "sshd allows root login with a password (PermitRootLogin yes)"}]}
        acts = {a["finding_id"]: a for a in lines(run("actions", self.w("a.json", json.dumps(doc))))}
        self.assertEqual(acts["0123456789ab"]["verb"], "config.change")
        self.assertEqual(acts["0123456789ac"]["args"], {"path": "/home/o/.ssh/id_ed25519", "mode": "600"})
        self.assertEqual(acts["0123456789ac"]["rollback"], "chmod 644 /home/o/.ssh/id_ed25519")
        self.assertEqual(acts["0123456789ad"]["args"]["set"], "PermitRootLogin prohibit-password")
        self.assertTrue(all(a["requires_approval"] == (a["tier"] >= 2) for a in acts.values()))

    def test_wazuh_findings_become_proposals_with_existing_verbs_only(self):
        """Part A phase 3: brute force and rootcheck tell a human; an SCA sshd failure corroborates the audit's own
        sshd.dropin proposal instead of asking twice, and proposes it when Wazuh alone saw it."""
        audit = {"schema": "lab.audit/1", "tool": "lab-audit", "collected_at": "2026-12-03T00:00:00Z", "host": "gpu1",
                 "findings": [{"id": "a00000000001", "severity": "HIGH", "area": "ssh", "text": "sshd allows root login with a password (PermitRootLogin yes)"}]}
        wz = {"schema": "lab.audit/1", "tool": "wazuh", "collected_at": "2026-12-03T00:00:00Z", "host": "gpu1", "findings": [
            {"id": "b00000000001", "severity": "MED", "area": "wazuh", "text": "Wazuh rule 5712 (level 10): sshd: brute force trying to get access to the system. [T1110]: 4 hit(s)",
             "technique": ["T1110"], "groups": ["syslog", "sshd", "authentication_failures"], "sources": ["wazuh"]},
            {"id": "b00000000002", "severity": "MED", "area": "wazuh", "text": "Wazuh rule 510 (level 10): Host-based anomaly detection event (rootcheck).: 1 hit(s)",
             "groups": ["ossec", "rootcheck"], "sources": ["wazuh"]},
            {"id": "b00000000003", "severity": "LOW", "area": "wazuh", "text": "Wazuh rule 19007 (level 7): CIS Debian: Ensure SSH PermitRootLogin is disabled.: 1 hit(s)",
             "groups": ["sca"], "sources": ["wazuh"]},
            {"id": "b00000000004", "severity": "LOW", "area": "wazuh", "text": "Wazuh rule 19008 (level 7): CIS Debian: Ensure SSH PasswordAuthentication is disabled.: 1 hit(s)",
             "groups": ["sca"], "sources": ["wazuh"]}]}
        self.assertEqual(run("validate", self.w("wz.json", json.dumps(wz)), "audit").strip(), "ok", "technique/sources/groups are in lab.audit/1")
        acts = {a["finding_id"]: a for a in lines(run("actions", self.w("au.json", json.dumps(audit)), self.w("wz.json", json.dumps(wz))))}
        self.assertEqual((acts["b00000000001"]["verb"], acts["b00000000001"]["tier"]), ("notify", 0))
        self.assertIn("brute force", acts["b00000000001"]["rationale"])
        self.assertIn("rootkit", acts["b00000000002"]["rationale"])
        self.assertNotIn("b00000000003", acts, "the audit already proposes PermitRootLogin: no second request")
        self.assertIn("Wazuh's SCA check agrees", acts["a00000000001"]["rationale"])
        self.assertEqual((acts["b00000000004"]["verb"], acts["b00000000004"]["args"]["playbook"], acts["b00000000004"]["args"]["set"]),
                         ("config.change", "sshd.dropin", "PasswordAuthentication no"), "Wazuh alone saw it: the existing playbook, approval needed")
        self.assertTrue(acts["b00000000004"]["requires_approval"])
        self.assertEqual({a["verb"] for a in acts.values()} - {"notify", "config.change"}, set(), "no new verb")
        bad = copy.deepcopy(wz); bad["findings"][0]["technique"] = ["T1110; rm -rf"]
        self.assertTrue(lb.validate(bad, lb.load_schema("audit")), "a malformed technique id is refused")

    def test_backup_accepts_any_contract_valid_timestamp(self):
        sp = self.d / "sp"; sp.mkdir()
        (sp / "events-20261126.jsonl").write_text(json.dumps({"schema": "lab.event/1", "id": "0" * 16, "ts": "2026-11-26T10:00:00.123+00:00", "source": "backup", "type": "backup.completed", "host": "laptop1"}) + "\n")
        r = subprocess.run(CLI + ["backup", str(sp), "--now", "2026-11-27T00:00:00Z"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn("Deprecat", r.stderr)
        self.assertEqual(json.loads(r.stdout)["findings"], [])

    def test_parse_ts_forms(self):
        want = lb.parse_ts("2026-11-26T10:00:00Z")
        for form in ("2026-11-26T10:00:00", "2026-11-26T10:00:00.1Z", "2026-11-26T10:00:00.123456789+00:00", "2026-11-26T11:00:00+01:00",
                     "2026-11-26T05:00:00-0500", "2026-11-26T10:00:00,5Z"):
            self.assertEqual(lb.parse_ts(form).replace(microsecond=0), want, form)
        with self.assertRaises(ValueError):
            lb.parse_ts("yesterday")

    def test_missing_input_is_a_clear_error(self):
        r = subprocess.run(CLI + ["packet", str(self.d / "nope.json")], capture_output=True, text=True)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("no such file", r.stderr)
        self.assertNotIn("Traceback", r.stderr)

    def test_cve_finding_id_survives_an_upgrade(self):
        a = json.loads((FX / "audit-sample.json").read_text())
        b = copy.deepcopy(a)
        for s in b["software"]:
            if s["name"] == "docker engine":
                s["version"] = "27.4.0"                     # still inside the affected range (< 27.5.0)
        ids = lambda doc: {f["id"] for d in lines(run("cve", "--input", FX / "cve-page.example.json", "--audit", self.w("x.json", json.dumps(doc)))) for f in d["findings"]}
        self.assertEqual(ids(a), ids(b))
        for s in b["software"]:
            if s["name"] == "docker engine":
                s["version"] = "27.9.9"                     # out of it: the finding resolves
        self.assertLess(len(ids(b)), len(ids(a)))

    def test_windows_report_with_bom_is_read(self):
        """lab-audit.ps1 under Windows PowerShell 5.1 (Set-Content -Encoding UTF8) wrote a BOM; json.loads rejects it."""
        doc = json.loads((FX / "audit-windows.json").read_text())
        f = self.d / "win.json"; f.write_bytes(b"\xef\xbb\xbf" + json.dumps(doc, indent=2).encode())
        self.assertIn("HOST desktop", run("packet", f))
        self.assertEqual(run("validate", f, "audit").strip(), "ok")
        wl = run("watchlist", f)
        self.assertIn('name: "windows"', wl); self.assertIn('"10.0.26200"', wl); self.assertIn('"llama.cpp"', wl)

    def test_windows_listeners_feed_scan(self):
        scan = self.w("m.json", '[{"ip":"192.168.1.40","ports":[{"port":8080,"proto":"tcp","status":"open"}]},{"ip":"192.168.1.40","ports":[{"port":3389,"proto":"tcp","status":"open"}]}]')
        docs = lines(run("scan", scan, FX / "audit-windows.json"))
        self.assertEqual([d["host"] for d in docs], ["desktop"])
        texts = " | ".join(f["text"] for f in docs[0]["findings"])
        self.assertNotIn("8080 is open from outside but the audit did not see it", texts)   # listed by the ps1
        self.assertIn("port 3389 is open from outside but the audit did not see it", texts)

    def test_cve_correlates_on_matched_watchlist_before_enrichment(self):
        page = {"items": [{"display_id": "CVE-2026-90002", "title": "RPC flaw", "vendor": None, "product": None, "matched_watchlist": "llama.cpp", "tier": "P0", "priority_score": 67, "cvss_score": 9.6},
                          {"display_id": "CVE-2026-90009", "title": "escape", "vendor": None, "product": None, "matched_watchlist": "Docker", "tier": "P1", "priority_score": 70, "cvss_score": 8.6}]}
        docs = {d["host"]: d for d in lines(run("cve", "--input", self.w("p.json", json.dumps(page)), "--audit", FX / "audit-sample.json", FX / "audit-windows.json"))}
        self.assertTrue(any("CVE-2026-90002" in f["text"] for f in docs["desktop"]["findings"]))      # llama.cpp on the Windows host
        self.assertTrue(any("CVE-2026-90009" in f["text"] for f in docs["homeserver"]["findings"]))    # shipped entry "Docker" -> docker engine

    def test_cve_does_not_claim_unrelated_products(self):
        """Regression (gpu1, 2026-12-01): 61 'affects this host' findings, most wrong: a vendor alone (NVIDIA), a bare
        generic word (kernel, ssh), a role-named container image (portainer/agent) matched advisories for other products."""
        audit = {"schema": "lab.audit/1", "tool": "t", "collected_at": "2026-12-01T00:00:00Z", "host": "gpu1", "findings": [],
                 "software": [{"kind": "os", "name": "linux kernel", "version": "6.12.115", "source": "uname"},
                              {"kind": "product", "name": "openssh", "version": "10.0p2", "source": "ssh"},
                              {"kind": "product", "name": "nvidia gpu display driver", "version": "580", "source": "nvidia-smi"},
                              {"kind": "application", "name": "agent", "version": "2.27.9", "source": "docker-image:portainer/agent:2.27.9"}]}
        item = lambda cid, **kw: {"display_id": cid, "title": "", "vendor": None, "product": None, "matched_watchlist": None,
                                  "tier": "P1", "priority_score": 60, "cvss_score": 9.0, **kw}
        page = {"items": [item("CVE-2016-3309", vendor="Microsoft", product="Kernel", title="Microsoft Windows Kernel Privilege Escalation"),
                          item("CVE-2021-40119", vendor="Cisco", product="SSH", title="Cisco Policy Suite Static SSH Keys"),
                          item("CVE-2026-90010", vendor="NVIDIA", product="Triton Inference Server"),
                          item("CVE-2026-90011", vendor="Zabbix", product="agent", matched_watchlist="agent"),
                          item("CVE-2026-90012", title="CVE-2026-90012: use-after-free in ksmbd", vendor="Linux", product="Linux", matched_watchlist="Linux kernel"),
                          item("CVE-2026-90013", vendor="Portainer", product="agent", matched_watchlist="portainer agent")]}
        docs = lines(run("cve", "--input", self.w("p.json", json.dumps(page)), "--audit", self.w("a.json", json.dumps(audit))))
        texts = [f["text"] for d in docs for f in d["findings"]]
        self.assertEqual(sorted(t.split()[0] for t in texts), ["CVE-2026-90012", "CVE-2026-90013"], texts)
        self.assertTrue(any(t.startswith("CVE-2026-90012 use-after-free") for t in texts), "the id is not repeated")
        self.assertTrue(all("details: CVE-" in f["fix"] for d in docs for f in d["findings"]))
        wl = run("watchlist", self.w("a.json", json.dumps(audit)))
        self.assertIn('name: "portainer agent"', wl); self.assertNotIn('"kernel"', wl); self.assertNotIn('"nvidia"', wl)

    def test_cve_findings_become_one_decision_per_software(self):
        fs = [{"id": f"{i:012x}", "severity": sev, "area": "cve", "text": f"{cid} affects {sw} on this host (tier P1)", "fix": f"details: {cid}"}
              for i, (sev, cid, sw) in enumerate([("MED", "CVE-2026-1", "node.js 22.23.5"), ("HIGH", "CVE-2026-2", "node.js 22.23.5"),
                                                  ("HIGH", "CVE-2026-3", "linux kernel 6.12.115"), ("LOW", "CVE-2026-4", "openssl 3.5.9")])]
        doc = {"schema": "lab.audit/1", "tool": "labbridge cve", "collected_at": "2026-12-01T00:00:00Z", "host": "gpu1", "findings": fs}
        acts = lines(run("actions", self.w("c.json", json.dumps(doc))))
        self.assertEqual(sorted(a["args"]["software"] for a in acts), ["linux kernel 6.12.115", "node.js 22.23.5"])   # LOW is not asked
        node = next(a for a in acts if a["args"]["software"].startswith("node"))
        self.assertEqual((node["verb"], node["tier"], node["requires_approval"], node["finding_id"]), ("notify", 0, False, fs[1]["id"]))
        self.assertIn("upgrade node.js", node["rationale"]); self.assertIn("CVE-2026-1", node["rationale"])

    def test_cve_compares_the_host_version_with_the_ranges(self):
        """A CVE fixed in the host's version line is not a finding; one without range data is shown one level lower and
        says so. Regression: every kernel CVE 'affected' 6.12.115, including those fixed in 6.12.101."""
        audit = {"schema": "lab.audit/1", "tool": "t", "collected_at": "2026-12-01T00:00:00Z", "host": "gpu1", "findings": [],
                 "software": [{"kind": "os", "name": "linux kernel", "version": "6.12.115+deb13.1", "source": "uname"},
                              {"kind": "product", "name": "openssh", "version": "10.0p2", "source": "ssh"}]}
        k = lambda lo, hi: {"product": "linux_kernel", "version_start_including": lo, "version_end_excluding": hi}
        item = lambda cid, rows, wl="Linux kernel", tier="P1": {"display_id": cid, "title": "", "matched_watchlist": wl, "tier": tier,
                                                                "priority_score": 60, "cvss_score": 9.0, "affected_products": rows}
        page = {"items": [item("CVE-2026-1", [k("5.15", "6.1.184"), k("6.7", "6.12.101"), k("6.13", "6.18.42")]),     # fixed in 6.12.101
                          item("CVE-2026-2", [k("6.7", "6.12.120")]),                                                # still open on 6.12.115
                          item("CVE-2026-3", []),                                                                    # no range data
                          item("CVE-2024-6387", [{"product": "openssh", "version_start_including": "8.5p1", "version_end_excluding": "9.8p1"}], wl="OpenSSH")]}
        docs = lines(run("cve", "--input", self.w("p.json", json.dumps(page)), "--audit", self.w("a.json", json.dumps(audit))))
        got = {f["text"].split()[0]: f for d in docs for f in d["findings"]}
        self.assertEqual(sorted(got), ["CVE-2026-2", "CVE-2026-3"])
        self.assertEqual(got["CVE-2026-2"]["severity"], "HIGH")
        self.assertEqual(got["CVE-2026-3"]["severity"], "MED"); self.assertIn("version not checked", got["CVE-2026-3"]["text"])
        self.assertEqual([lb.vkey(v) for v in ("6.12.115+deb13.1", "10.0p2", "v22.23.5")], [(6, 12, 115), (10, 0, "p", 2), (22, 23, 5)])
        # a build tag never compares with a numeric range: unknown (shown, "version not checked"), never "fixed"
        self.assertIsNone(lb.version_verdict("b7000", [{"product": "llama.cpp", "version_start_including": "1.0"}], {"llama.cpp"}))
        self.assertIs(lb.version_verdict("b7000", [{"product": "llama.cpp", "version_end_excluding": "b7100"}], {"llama.cpp"}), True)
        self.assertIs(lb.version_verdict("b7000", [{"product": "llama.cpp", "fixed_version": "b6000"}], {"llama.cpp"}), False)

    def test_events_never_carry_paths(self):
        cases = {"/home/admin/omniroute/.env is readable by group/other (mode 644)": ".../.env is readable by group/other (mode 644)",
                 "chmod 600 /home/admin/.ssh/id_ed25519": "chmod 600 .../id_ed25519",
                 "log C:\\Users\\sam\\llama\\server.log has OOM": "log ...\\server.log has OOM",
                 "~/.ssh mode is 755 (want 700)": "~/.ssh mode is 755 (want 700)",
                 "llama endpoint gpu1 (http://192.168.1.20:8080/v1) answers": "llama endpoint gpu1 (http://192.168.1.20:8080/v1) answers",
                 "Redis (port 6379) listens on ALL interfaces": "Redis (port 6379) listens on ALL interfaces"}
        for raw, want in cases.items():
            self.assertEqual(lb.scrub(raw), want)
        old = json.loads((FX / "audit-sample.json").read_text()); new = copy.deepcopy(old); new["findings"] = []
        p, n = self.w("p.json", json.dumps(old)), self.w("n.json", json.dumps(new))
        for e in lines(run("events", p, n)):
            self.assertNotRegex(json.dumps(e["data"]), r"/home/|/srv/|[A-Za-z]:\\\\Users")

    def test_validate_jsonl(self):
        e = {"schema": "lab.event/1", "id": "a" * 16, "ts": "2026-11-26T00:00:00Z", "source": "bridge", "type": "alert.raised"}
        self.assertIn("ok (2 documents)", run("validate", self.w("e.jsonl", json.dumps(e) + "\n" + json.dumps(e) + "\n"), "event"))

    def test_events_merge_several_sources_per_host(self):
        a = json.loads((FX / "audit-sample.json").read_text())
        scan = {"schema": "lab.audit/1", "tool": "labbridge scan", "collected_at": a["collected_at"], "host": "homeserver", "findings": [{"id": "bbbbbbbbbbbb", "severity": "HIGH", "area": "pentest", "text": "x"}]}
        prev = self.w("p.json", json.dumps([a, scan])); new = self.w("n.json", json.dumps([a]))
        ev = lines(run("events", prev, new))
        self.assertEqual([(e["type"], e["subject"]) for e in ev], [("finding.resolved", "bbbbbbbbbbbb")])

    def test_cve_pages_through_live_api_with_bearer(self):
        import http.server, threading
        seen = []
        items = [{"display_id": f"CVE-2026-{i:04d}", "title": "runc escape", "product": "docker engine", "tier": "P0", "priority_score": 90, "cvss_score": 9.0} for i in range(5)]

        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                from urllib.parse import urlparse, parse_qs
                q = parse_qs(urlparse(self.path).query); seen.append((self.headers.get("Authorization"), q))
                if self.headers.get("Authorization") != "Bearer tok":
                    self.send_response(401); self.end_headers(); return
                off, lim = int(q["offset"][0]), int(q["limit"][0])
                body = json.dumps({"items": items[off:off + lim], "total": 5, "limit": lim, "offset": off, "has_more": off + lim < 5}).encode()
                self.send_response(200); self.send_header("Content-Type", "application/json"); self.end_headers(); self.wfile.write(body)

            def log_message(self, *a):
                pass
        srv = http.server.HTTPServer(("127.0.0.1", 0), H); threading.Thread(target=srv.serve_forever, daemon=True).start()
        base = f"http://127.0.0.1:{srv.server_address[1]}"
        try:
            docs = lines(run("cve", "--base", base, "--limit", "2", "--audit", FX / "audit-sample.json", env={"CVE_INTEL_TOKEN": "tok"}))
            self.assertEqual(len(docs[0]["findings"]), 5)                       # all three pages read; one finding per CVE per host
            self.assertEqual(len({f["id"] for f in docs[0]["findings"]}), 5)
            self.assertEqual(seen[0][1]["watched"], ["true"])
            r = subprocess.run(CLI + ["cve", "--base", base], capture_output=True, text=True, env={k: v for k, v in os.environ.items() if k != "CVE_INTEL_TOKEN"})
            self.assertNotEqual(r.returncode, 0); self.assertIn("HTTP 401", r.stderr); self.assertNotIn("Traceback", r.stderr)
        finally:
            srv.shutdown(); srv.server_close()
        r = subprocess.run(CLI + ["cve", "--base", "http://127.0.0.1:1"], capture_output=True, text=True)
        self.assertIn("cannot reach", r.stderr); self.assertNotIn("Traceback", r.stderr)


if __name__ == "__main__":
    unittest.main()

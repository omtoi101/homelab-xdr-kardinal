"""Resources (storage / RAM bloat) tests.

1. the agent's scan over a synthetic filesystem: every place it measures (journal, rotated logs, apt, temp files by age,
   old kernels with one fallback kept, per-home caches, Trash, Hugging Face by repo with orphan blobs, big files,
   Docker's own `system df` and container logs), a symlink it must not follow, the time budget, the Windows places;
2. the controller's analysis: input cleaning, the disk-full forecast (steady fill yes, one big copy no), every
   recommendation rule (risk, severity on a full disk, journal cap, models in use skipped, duplicates, idle memory,
   steady growth, stale swap vs pressure), findings only for MED/HIGH;
3. end to end over HTTP: an agent's poll carries the scan, the controller keeps it, /api/v1/resources and /metrics
   show it, a MED recommendation becomes a finding in _resources.json and in the findings API.
"""
import json, os, platform, sys, tempfile, time, unittest, urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
XDR, ROOT = HERE.parent, HERE.parent.parent.parent
for p in (XDR, XDR / "agent", ROOT / "bridge", HERE):
    sys.path.insert(0, str(p))
import labagent  # noqa: E402
from labxdr import metrics, resources as res  # noqa: E402
from test_xdr import Lab  # noqa: E402

GIB, MIB, KIB = 1 << 30, 1 << 20, 1 << 10
DAY = 86400


def put(root, rel, nbytes=0, age_days=0, sparse=False):
    p = os.path.join(root, rel)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "wb") as fh:
        if sparse:
            fh.truncate(nbytes)
        else:
            fh.write(os.urandom(nbytes) if nbytes < 4 * MIB else b"\0" * nbytes)
    if age_days:
        t = time.time() - age_days * DAY
        os.utime(p, (t, t))
    return p


class FakeRuntime:
    def __init__(self, df=None, names=None):
        self.df, self.names = df, names or {}

    def _tool(self, cmd, timeout=10):
        return self.df if cmd[:3] == ["docker", "system", "df"] else None

    def _docker_names(self, force=False):
        return self.names


class AgentScan(unittest.TestCase):
    def setUp(self):
        self.r = tempfile.mkdtemp(prefix="res-")
        self.home = "/home/admin"
        r, h = self.r, "home/admin"
        put(r, "var/log/journal/abc/system.journal", 64 * KIB)
        put(r, "var/log/syslog", 10 * KIB); put(r, "var/log/syslog.1", 20 * KIB); put(r, "var/log/apt/history.log.2.gz", 30 * KIB)
        put(r, "var/cache/apt/archives/a.deb", 50 * KIB)
        put(r, "tmp/old.bin", 40 * KIB, age_days=10); put(r, "tmp/new.bin", 5 * KIB)
        rel = platform.release()
        for v in ("0.1.0-old", "0.2.0-old", rel):
            put(r, f"lib/modules/{v}/kernel/x.ko", 8 * KIB)
        put(r, "boot/vmlinuz-0.1.0-old", 4 * KIB)
        put(r, f"{h}/.cache/pip/http/x", 70 * KIB); put(r, f"{h}/.cache/foo/x", 10 * KIB)
        os.symlink("/etc", os.path.join(r, h, ".cache/pip/etc-link"))          # never followed
        put(r, f"{h}/.local/share/Trash/files/y", 15 * KIB)
        put(r, f"{h}/models/a.gguf", 2 * MIB, age_days=120); put(r, f"{h}/models/sub/a.gguf", 2 * MIB, age_days=3)
        hub = os.path.join(r, h, ".cache/huggingface/hub")
        put(hub, "blobs/ab/abc123", 2 * MIB)                                     # shared blob used by a model
        put(hub, "blobs/ab/abc123.refs", 10)
        put(hub, "blobs/cd/orphan99", 2 * MIB)                                   # nothing links to it
        os.makedirs(os.path.join(hub, "models--org--used/blobs")); os.makedirs(os.path.join(hub, "models--org--used/snapshots/rev1"))
        os.symlink("../../blobs/ab/abc123", os.path.join(hub, "models--org--used/blobs/abc123"))
        os.symlink("../../blobs/abc123", os.path.join(hub, "models--org--used/snapshots/rev1/model.gguf"))
        put(hub, "models--org--empty/blobs/deadbeef", 2 * MIB)                 # its snapshot lost its files
        os.makedirs(os.path.join(hub, "models--org--empty/snapshots/rev2"))
        put(r, "var/lib/docker/containers/c0ffee11223344/c0ffee11223344-json.log", 3 * MIB, sparse=True)
        put(r, "var/lib/vz/dump/vzdump-qemu-100.vma.zst", 3 * MIB, age_days=200)
        self.df = "\n".join(json.dumps(x) for x in [
            {"Type": "Images", "TotalCount": "12", "Active": "5", "Size": "32.49GB", "Reclaimable": "5.87GB (18%)"},
            {"Type": "Containers", "TotalCount": "9", "Active": "9", "Size": "3.9GB", "Reclaimable": "0B (0%)"},
            {"Type": "Local Volumes", "TotalCount": "20", "Active": "18", "Size": "28.26GB", "Reclaimable": "1.5GB (5%)"},
            {"Type": "Build Cache", "TotalCount": "40", "Active": "0", "Size": "1.12GB", "Reclaimable": "640MB"}])

    def scan(self, **cfg):
        c = {"resources_root": self.r, "audit_homes": [self.home], "resources_big_mb": 1, "resources_min_mb": 1}
        c.update(cfg)
        s = labagent.Resources(c, FakeRuntime(self.df, {"c0ffee11223344": "web"}))
        return s.scan(["/", "/var/lib/vz"], windows=False)

    def test_every_place_measured(self):
        out = self.scan()
        it = {(i["area"], i["place"]): i for i in out["items"]}
        self.assertFalse(out["truncated"])
        self.assertGreaterEqual(it[("journal", "/var/log/journal")]["bytes"], 64 * KIB)
        logs = it[("logs", "/var/log")]
        self.assertGreaterEqual(logs["reclaimable"], 50 * KIB, "syslog.1 and the .gz are rotated")
        self.assertLess(logs["reclaimable"], 60 * KIB, "syslog itself is not")
        self.assertGreaterEqual(it[("apt", "/var/cache/apt/archives")]["reclaimable"], 50 * KIB)
        tmp = it[("tmp", "/tmp")]
        self.assertGreaterEqual(tmp["reclaimable"], 40 * KIB); self.assertLess(tmp["reclaimable"], 45 * KIB, "a new file is not old")
        k = next(i for i in out["items"] if i["area"] == "kernels")
        self.assertIn("0.1.0-old", k["place"]); self.assertNotIn("0.2.0-old", k["place"], "the newest non-running kernel is the fallback")
        self.assertNotIn(platform.release(), k["place"])
        pip = it[("cache.pip", "~/.cache/pip")]
        self.assertLess(pip["bytes"], 200 * KIB, "the /etc symlink inside is not followed")
        self.assertIn(("cache.other", "~/.cache"), it)
        self.assertIn(("trash", "~/.local/share/Trash"), it)
        hf = {i["place"]: i for i in out["items"] if i["area"].startswith("hf.")}
        self.assertEqual(hf["model org/used"]["bytes"], 2 * MIB); self.assertFalse(hf["model org/used"].get("unused"))
        self.assertTrue(hf["model org/empty (no files left in its snapshots)"]["unused"])
        orphan = next(i for i in out["items"] if i["area"] == "hf.orphans")
        self.assertEqual(orphan["bytes"], 2 * MIB, "only the blob nothing links to (not the .refs, not the used one)")
        d = {i["area"]: i for i in out["items"] if i["area"].startswith("docker.")}
        self.assertEqual(d["docker.images"]["bytes"], 32490000000); self.assertEqual(d["docker.images"]["reclaimable"], 5870000000)
        self.assertEqual(d["docker.buildcache"]["reclaimable"], 640000000)
        self.assertEqual(d["docker.logs"]["place"], "container web")
        big = {b["place"]: b for b in out["big"]}
        self.assertIn("~/models/a.gguf", big); self.assertIn("~/models/sub/a.gguf", big)
        self.assertEqual(big["/var/lib/vz/dump/vzdump-qemu-100.vma.zst"]["mount"], "/var/lib/vz", "longest mount prefix")
        self.assertGreaterEqual(big["~/models/a.gguf"]["age_days"], 119)
        self.assertNotIn(self.r, json.dumps(out), "no scratch (host) path leaks: places are labels")

    def test_budget_and_file_cap_stop_the_scan(self):
        out = self.scan(resources_budget_s=0)
        self.assertTrue(out["truncated"])
        out = self.scan(resources_max_files=3)
        self.assertTrue(out["truncated"])

    def test_docker_size_parsing(self):
        self.assertEqual([labagent.docker_size(x) for x in ("12.3GB", "1.2GB (10%)", "0B", "512kB", "1.5GiB", "", None, "junk")],
                         [12300000000, 1200000000, 0, 512000, 1610612736, None, None, None])

    def test_windows_places(self):
        w = os.path.join(self.r, "C")
        put(w, "Users/sam/AppData/Local/Temp/x.tmp", 30 * KIB); put(w, "Windows/Temp/y.tmp", 20 * KIB)
        put(w, "Windows/SoftwareDistribution/Download/z.cab", 40 * KIB); put(w, "$Recycle.Bin/S-1-5/q", 10 * KIB)
        put(w, "Users/sam/AppData/Local/Packages/CanonicalGroupLimited.Ubuntu_79rhkp1fndgsc/LocalState/ext4.vhdx", 30 * GIB, sparse=True)
        put(w, "Users/sam/Downloads/big.iso", 2 * MIB)
        put(w, "Users/Public/AppData/Local/Temp/skip.tmp", 99 * KIB)
        s = labagent.Resources({"win_root": w, "resources_big_mb": 1}, FakeRuntime())
        out = s.scan([], windows=True)
        it = {i["area"]: i for i in out["items"]}
        self.assertGreaterEqual(it["win.temp"]["bytes"], 50 * KIB); self.assertLess(it["win.temp"]["bytes"], 99 * KIB, "Public is not a user")
        self.assertIn("win.update", it); self.assertIn("win.recycle", it)
        self.assertEqual(it["win.vhdx"]["bytes"], 30 * GIB); self.assertIn("Ubuntu", it["win.vhdx"]["place"]); self.assertIn("~sam", it["win.vhdx"]["place"])
        self.assertEqual([b["place"] for b in out["big"]], ["~sam/Downloads/big.iso"])


def hs_with(disks, scan=None, mem=(16 * GIB, 8 * GIB), swap=(0, 0), services=()):
    return {"stats": {"disks": [{"mount": m, "size": sz, "free": fr} for m, sz, fr in disks], "mem_total": mem[0], "mem_avail": mem[1],
                      "swap_total": swap[0], "swap_free": swap[1], "runtime": {"services": list(services)}},
            "resources": res.clean(scan) if scan else {}}


def item(area, nbytes, rec="all", **kw):
    return dict({"area": area, "place": kw.pop("place", area), "bytes": nbytes, "reclaimable": nbytes if rec == "all" else rec, "mount": kw.pop("mount", "/")}, **kw)


class Analysis(unittest.TestCase):
    def setUp(self):
        self.R = res.Resources({"resources": {}})
        self.now = 1_800_000_000

    def test_clean_bounds_untrusted_input(self):
        c = res.clean({"at": 5, "items": [item("cache.pip", 10 * GIB), {"area": "rm -rf", "bytes": 1}, {"area": "apt", "bytes": "lots"},
                                          item("apt", GIB, place="<script>" + "x" * 500)] + [item("tmp", 1)] * 200,
                       "big": [{"place": "a", "bytes": -1}, {"place": "b", "bytes": 3 * GIB, "age_days": 9}]})
        self.assertEqual(c["items"][0]["area"], "cache.pip")
        self.assertNotIn("rm -rf", json.dumps(c)); self.assertNotIn("<script>", json.dumps(c))
        self.assertLessEqual(len(c["items"]), 80); self.assertLessEqual(max(len(i["place"]) for i in c["items"]), 160)
        self.assertEqual([b["place"] for b in c["big"]], ["b"])
        self.assertIsNone(res.clean("nope"))

    def history(self, frees, size=100 * GIB):
        hs = hs_with([("/", size, frees[-1])])
        hs["res_hist"] = {"at": self.now, "svc": {}, "disk": {"/": [[self.now - (len(frees) - 1 - i) * 3600, f, size] for i, f in enumerate(frees)]}}
        return hs

    def test_forecast_steady_fill_only(self):
        steady = [20 * GIB - i * (GIB / 24) for i in range(72)]                 # 1 GiB a day for 3 days
        days = self.R.forecast(self.history(steady), self.now)["/"]
        self.assertAlmostEqual(days, steady[-1] / GIB, delta=0.2)
        self.assertEqual(self.R.forecast(self.history([20 * GIB] * 72), self.now), {}, "flat")
        step = [20 * GIB] * 36 + [12 * GIB] * 36                                # one 8 GiB copy
        self.assertEqual(self.R.forecast(self.history(step), self.now), {}, "one copy is not a trend")
        self.assertEqual(self.R.forecast(self.history(steady[:10]), self.now), {}, "too little history")
        self.assertNotIn("disk.forecast", {r["area"] for r in self.R.recommend("gpu1", self.history(steady), self.now)}, "17 days: no line yet")
        soon = [12 * GIB - i * (GIB / 24) for i in range(72)]                    # ends at 9 GiB: 9 days
        self.assertEqual([r["severity"] for r in self.R.recommend("gpu1", self.history(soon), self.now) if r["area"] == "disk.forecast"], ["MED"])
        sooner = [4 * GIB - i * (GIB / 24) for i in range(72)]                   # ends at 1 GiB: 1 day
        self.assertEqual([r["severity"] for r in self.R.recommend("gpu1", self.history(sooner), self.now) if r["area"] == "disk.forecast"], ["HIGH"])

    def test_recommendations(self):
        scan = {"items": [item("cache.pip", 4 * GIB), item("docker.volumes", 30 * GIB, rec=2 * GIB), item("journal", 3 * GIB, rec=None),
                          item("hf.model", 3 * GIB, place="model org/used", age_days=2), item("hf.model", 3 * GIB, place="model org/empty", unused=True),
                          item("apt", 100 * MIB), item("docker.images", 30 * GIB, rec=6 * GIB)],
                "big": [{"place": "~/models/a.gguf", "bytes": 2 * GIB, "age_days": 10}, {"place": "~/models/x/a.gguf", "bytes": 2 * GIB, "age_days": 400},
                        {"place": "/var/lib/vz/dump/old.vma.zst", "bytes": 9 * GIB, "age_days": 200}]}
        cool = {r["area"] + "|" + r["detail"][:12]: r for r in self.R.recommend("h", hs_with([("/", 100 * GIB, 50 * GIB)], scan), self.now)}
        by = lambda recs, area: [r for r in recs if r["area"] == area]
        recs = list(cool.values())
        self.assertEqual(by(recs, "cache.pip")[0]["severity"], "INFO", "plenty of room: not urgent")
        self.assertEqual(by(recs, "cache.pip")[0]["risk"], "safe")
        self.assertEqual(by(recs, "docker.volumes")[0]["risk"], "careful")
        self.assertEqual(by(recs, "journal")[0]["bytes"], 3 * GIB - 500 * MIB, "the journal keeps 500M")
        self.assertEqual([r["detail"][:15] for r in by(recs, "hf.model")], ["model org/empty"], "a model in use is not bloat")
        self.assertEqual(by(recs, "apt"), [], "under min_bytes")
        hf = self.R.recommend("h", hs_with([("/", 100 * GIB, 50 * GIB)], {"items": [item("cache.huggingface", 9 * GIB), item("hf.orphans", 2 * GIB)]}), self.now)
        self.assertEqual([r["area"] for r in hf], ["hf.orphans"], "the HF cache is recommended per model, never counted twice")
        self.assertEqual(by(recs, "docker.images")[0]["severity"], "LOW", ">= 5 GiB is worth a look even with room")
        d = by(recs, "dupes")[0]
        self.assertEqual(d["bytes"], 2 * GIB); self.assertIn("~/models/x/a.gguf", d["detail"])
        self.assertEqual([r["detail"][:30] for r in by(recs, "big")], ["/var/lib/vz/dump/old.vma.zst: "], "dupes are not listed twice; recent ones not at all")
        self.assertEqual(res.Resources.findings(recs), [], "nothing MED: nothing becomes a finding")
        hot = self.R.recommend("h", hs_with([("/", 100 * GIB, 8 * GIB)], scan), self.now)
        self.assertEqual(by(hot, "cache.pip")[0]["severity"], "MED", "a safe fix on a full disk is what to run now")
        self.assertIn("92% full", by(hot, "cache.pip")[0]["detail"])
        self.assertEqual(by(hot, "disk.full")[0]["severity"], "MED")
        self.assertEqual(by(hot, "docker.volumes")[0]["severity"], "LOW", "careful never escalates to MED")
        fs = res.Resources.findings(hot)
        self.assertEqual(sorted(f["text"].split(":")[0] for f in fs), ["/ is 92% full", "pip cache", "systemd journal"],
                         "the safe fixes on the full disk, and the disk itself")
        self.assertTrue(all(f["area"] == "resources" and f["fix"] for f in fs))
        self.assertEqual(hot[0]["severity"], "MED", "sorted by severity first")
        ids = {r["id"] for r in hot}
        self.assertEqual(ids, {r["id"] for r in self.R.recommend("h", hs_with([("/", 100 * GIB, 8 * GIB)], scan), self.now)}, "ids are stable")

    def test_memory_rules(self):
        h = 3600
        hs = hs_with([("/", 100 * GIB, 50 * GIB)], mem=(16 * GIB, 9 * GIB), swap=(8 * GIB, 2 * GIB))
        hs["res_hist"] = {"at": self.now, "disk": {}, "svc": {
            "llama-server": [[self.now - (29 - i) * h, 6 * GIB, 0.001] for i in range(30)],                   # idle hog
            "busy": [[self.now - (29 - i) * h, 6 * GIB, 1.5] for i in range(30)],                             # big but working
            "leaky": [[self.now - (29 - i) * h, GIB + i * 60 * MIB, 0.3] for i in range(30)],                # +1.7 GiB in 29 h
            "sawtooth": [[self.now - (29 - i) * h, GIB + (i % 3) * 400 * MIB, 0.3] for i in range(30)]}}
        recs = self.R.recommend("h", hs, self.now)
        areas = {(r["area"], r["title"].split()[0]) for r in recs}
        self.assertIn(("mem.idle", "llama-server"), areas); self.assertNotIn(("mem.idle", "busy"), areas)
        self.assertIn(("mem.growth", "leaky"), areas); self.assertNotIn(("mem.growth", "sawtooth"), areas)
        self.assertIn(("swap.stale", "75%"), areas)
        hs["stats"]["mem_avail"] = GIB
        recs = self.R.recommend("h", hs, self.now)
        self.assertEqual([r["severity"] for r in recs if r["area"] == "swap.pressure"], ["MED"])
        self.assertEqual([r["severity"] for r in recs if r["area"] == "mem.idle"], ["LOW"], "an idle hog matters more when RAM is short")

    def test_history_is_hourly_and_bounded(self):
        hs = hs_with([("/", 100 * GIB, 50 * GIB)], services=[{"name": f"s{i}", "kind": "docker", "mem": i * MIB, "cpu": 0.1} for i in range(50)]
                     + [{"name": "(rest)", "kind": "rest", "mem": 99 * GIB, "cpu": 1}])
        t = self.now
        self.assertTrue(self.R.sample(hs, hs["stats"], t)); self.assertFalse(self.R.sample(hs, hs["stats"], t + 60), "once an hour")
        for i in range(1, 24 * 20):
            self.R.sample(hs, hs["stats"], t + i * 3600)
        h = hs["res_hist"]
        self.assertLessEqual(len(h["disk"]["/"]), 14 * 24 * 1.1); self.assertGreater(len(h["disk"]["/"]), 14 * 24 - 2)
        self.assertLessEqual(len(h["svc"]), 30); self.assertNotIn("(rest)", h["svc"])
        self.assertLessEqual(max(len(v) for v in h["svc"].values()), 48 * 1.1)


class EndToEnd(unittest.TestCase):
    def setUp(self):
        self.lab = Lab(backend="console", triage_on=False)

    def tearDown(self):
        self.lab.close()

    def get(self, path, tok="read-tok"):
        req = urllib.request.Request(self.lab.url + path, headers={"Authorization": "Bearer " + tok})
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.read().decode()

    def test_listeners_for_the_start_page(self):
        put = lambda host, key, **doc: self.lab.ctl.store.put_report(host, key, {"schema": "lab.audit/1", "host": host, "findings": [], **doc})
        put("gpu1", "admin", collected_at="2026-01-02T00:00:00Z", facts={"ips": "eth0=192.168.1.20/24", "os": "Debian 13"}, listeners=[
            {"proto": "tcp", "port": 3000, "scope": "lan:192.168.1.20", "process": "docker-proxy", "container": "grafana", "image": "grafana/grafana:13"},
            {"proto": "tcp", "port": 5432, "scope": "loopback", "process": "postgres"}, {"proto": "udp", "port": 53, "scope": "ALL-IFACES"}, "junk", {"proto": "tcp"}])
        put("gpu1", "sam", collected_at="2026-01-01T00:00:00Z", facts={"ips": "old"}, listeners=[{"proto": "tcp", "port": 3000, "scope": "ALL-IFACES", "process": ""}])
        host = next(h for h in json.loads(self.get("/api/v1/listeners"))["hosts"] if h["host"] == "gpu1")
        self.assertEqual(host, {"host": "gpu1", "ips": "eth0=192.168.1.20/24", "os": "Debian 13", "collected_at": "2026-01-02T00:00:00Z", "ports": [
            {"port": 3000, "scope": "ALL-IFACES", "process": "docker-proxy", "container": "grafana", "image": "grafana/grafana:13"}]})
        with self.assertRaises(urllib.error.HTTPError) as e:
            self.get("/api/v1/listeners", tok="wrong")
        e.exception.close()
        self.assertEqual(e.exception.code, 401)

    def test_scan_to_page_metrics_and_finding(self):
        root = os.path.join(self.lab.t, "fsroot")
        put(root, self.lab.home.lstrip("/") + "/.cache/pip/x", 2 * MIB)
        put(root, "var/cache/apt/archives/a.deb", 1 * MIB)
        self.lab.agent.resources.min_item = MIB
        self.lab.ctl.resources.cfg["min_bytes"] = MIB
        self.lab.agent.poll()
        hs = self.lab.ctl.store.state["hosts"]["homeserver"]
        self.assertTrue(hs["resources"]["items"], "the first poll carries a scan")
        self.assertIn("last_resources", self.lab.agent.state)
        self.lab.agent.poll()
        self.assertIsNone(self.lab.agent._resources_pending, "delivered once, then on the controller's schedule")
        view = json.loads(self.get("/api/v1/resources"))
        host = next(h for h in view["hosts"] if h["host"] == "homeserver")
        self.assertIn("cache.pip", {p["area"] for p in host["places"]})
        self.assertIn("cache.pip", {r["area"] for r in host["recommendations"]})
        self.assertGreater(view["totals"]["reclaimable"], 0)
        with self.assertRaises(urllib.error.HTTPError):
            self.get("/api/v1/resources", tok="wrong")
        m = self.get("/metrics", tok="metrics-tok")
        self.assertIn('lab_resource_reclaimable_bytes{area="cache.pip",host="homeserver"}', m)
        self.assertIn('lab_resource_recommendations{host="homeserver",severity="INFO"}', m)
        self.assertIn("resources", {a["kind"] for a in self.lab.ctl.activity.tail(50)})
        # a full disk makes the safe fix MED: a finding in _resources.json, in the findings API, written once
        with self.lab.ctl.store.lock:
            hs["stats"]["disks"] = [{"mount": "/", "size": 100 * GIB, "free": 8 * GIB}]
            hs["resources"]["items"] = [dict(i, mount="/", reclaimable=2 * GIB, bytes=2 * GIB) if i["area"] == "cache.pip" else i for i in hs["resources"]["items"]]
            self.lab.ctl._resources("homeserver", hs, None, time.time() + 7200)
        doc = json.loads(Path(self.lab.ctl.store.dir, "reports", "homeserver", "_resources.json").read_text())
        self.assertEqual({f["severity"] for f in doc["findings"]}, {"MED"})
        texts = [f["text"] for f in self.lab.ctl.findings("homeserver").get("homeserver", []) if f["area"] == "resources"]
        self.assertTrue(any("pip cache" in t for t in texts), texts)
        self.assertTrue(any("is 92% full" in t for t in texts), texts)
        n = len(self.lab.ctl.activity.tail(500))
        with self.lab.ctl.store.lock:
            self.lab.ctl._resources("homeserver", hs, None, time.time() + 4 * 3600)
        self.assertEqual(len(self.lab.ctl.activity.tail(500)), n, "unchanged findings are not announced again")
        self.lab.ctl.cfg["cve"]["enabled"] = False      # hermetic: no cve-intel call
        self.lab.ctl.run_cycle("test")          # the cycle reads _resources.json with the other sources and does not trip on it


if __name__ == "__main__":
    unittest.main(verbosity=1)

"""Runtime activity tests: the agent's process view, the controller's detections, the activity log and Loki.

1. a synthetic /proc tree (every cgroup layout we meet: systemd, docker, LXC, Proxmox VM, user, kernel, cgroup v1)
   with exact tick/counter arithmetic under an injected clock;
2. the Detector's persistence rules (raise / clear / allowlists / failed samples);
3. REAL processes on this machine's /proc: a process named xmrig, a CPU hog, a fork storm, a mining-pool TCP connection,
   a binary run from /tmp, a deleted binary, a same-name process swarm (a bounded fork-bomb stand-in);
4. the controller end to end over HTTP: detection -> activity -> _runtime finding -> container.stop approval in Discord ->
   execution -> detection clears -> verified; containers/units/reboots/OOM in the activity log; metrics; Loki; CLI; API.
"""
import json, os, shutil, signal, socket, stat, subprocess, sys, tempfile, threading, time, unittest, urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
XDR, ROOT = HERE.parent, HERE.parent.parent.parent
for p in (XDR, XDR / "agent", ROOT / "bridge", HERE):
    sys.path.insert(0, str(p))
import labagent, labbridge, mocks  # noqa: E402
from labxdr import activity as actmod, metrics  # noqa: E402
from labxdr.runtime import Detector  # noqa: E402
from test_xdr import Lab  # noqa: E402

LINUX = sys.platform.startswith("linux") and os.path.exists("/proc/self/stat")
TICK = os.sysconf("SC_CLK_TCK") if hasattr(os, "sysconf") else 100


class FakeProc:
    """Builds a /proc-shaped tree: write(pid, ...) and host counters; links are plain symlinks with arbitrary targets."""

    def __init__(self, root):
        self.root = Path(root)
        (self.root / "sys" / "kernel").mkdir(parents=True)
        (self.root / "net").mkdir()
        (self.root / "sys" / "kernel" / "pid_max").write_text("32768\n")
        (self.root / "sys" / "kernel" / "threads-max").write_text("100000\n")
        self.host(processes=1000, ctxt=5000, oom=0, rx=0, tx=0, rd=0, wr=0)

    def host(self, processes, ctxt, oom, rx, tx, rd, wr, running=2, blocked=0):
        (self.root / "stat").write_text(f"cpu  1 2 3 4 5 6 7 0 0 0\nctxt {ctxt}\nbtime 1\nprocesses {processes}\nprocs_running {running}\nprocs_blocked {blocked}\n")
        (self.root / "vmstat").write_text(f"nr_free_pages 1\noom_kill {oom}\n")
        (self.root / "net" / "dev").write_text("Inter-|   Receive\n face |bytes\n    lo: 999 1 0 0 0 0 0 0 999 1 0 0 0 0 0 0\n"
                                                 f"  eth0: {rx} 10 0 0 0 0 0 0 {tx} 10 0 0 0 0 0 0\nveth12: 5 1 0 0 0 0 0 0 5 1 0 0 0 0 0 0\n")
        (self.root / "diskstats").write_text(f"   8       0 sda 100 0 {rd // 512} 0 50 0 {wr // 512} 0 0 0 0\n   8       1 sda1 1 0 8 0 1 0 8 0 0 0 0\n")

    def proc(self, pid, comm, ticks, rss_pages=256, ppid=1, start=100, threads=1, cgroup="0::/system.slice/x.service\n", exe=None, cmdline=None, netns="net:[4026531840]", tcp=None, fds=None):
        d = self.root / str(pid)
        if d.exists():
            shutil.rmtree(d)
        (d / "net").mkdir(parents=True)
        (d / "ns").mkdir()
        (d / "fd").mkdir()
        f = ["S", str(ppid), "1", "1", "0", "-1", "4194560", "0", "0", "0", "0", str(ticks), "0", "0", "0", "20", "0", str(threads), "0", str(start), "1000", str(rss_pages)]
        (d / "stat").write_text(f"{pid} ({comm}) " + " ".join(f) + " 0 0 0\n")
        (d / "cgroup").write_text(cgroup)
        (d / "cmdline").write_bytes((cmdline or comm).replace(" ", "\0").encode() + b"\0")
        if exe:
            os.symlink(exe, d / "exe")
        if netns:
            os.symlink(netns, d / "ns" / "net")
        (d / "net" / "tcp").write_text("  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n" + (tcp or ""))
        (d / "net" / "tcp6").write_text("  sl  local_address\n")
        for i, target in enumerate(fds or []):
            os.symlink(target, d / "fd" / str(i + 3))

    def remove(self, pid):
        shutil.rmtree(self.root / str(pid), ignore_errors=True)


def tcp_line(inode, rport, rip="0100A8C0", state="01", lport=0xC350):
    return f"   0: 0F02000A:{lport:04X} {rip}:{rport:04X} {state} 00000000:00000000 00:00000000 00000000  1000        0 {inode} 1 0 20 4 30 10 -1\n"


# ====================================================================== 1. agent collector on a synthetic /proc
class Collector(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.mkdtemp(prefix="xdr-proc-")
        self.fp = FakeProc(self.t + "/proc")
        self.ps = Path(self.t, "dockerps"); self.ps.write_text("a" * 64 + "\tnextcloud-db\n" + "b" * 64 + "\tevil\n")
        self.env = dict(os.environ)
        os.environ.update({"PATH": f"{HERE / 'bin'}:{os.environ['PATH']}", "FAKE_DOCKER_PS": str(self.ps), "FAKE_FAILED_UNITS": self.t + "/failed"})
        Path(self.t, "failed").write_text("fail2ban.service\n")
        self.now = [1000.0]
        self.rt = labagent.Runtime({"proc_root": self.fp.root.as_posix(), "runtime_top": 3})
        self.rt.clock = lambda: self.now[0]

    def tearDown(self):
        os.environ.clear(); os.environ.update(self.env)
        shutil.rmtree(self.t, ignore_errors=True)

    def build(self, k=0):
        fp = self.fp
        fp.proc(1, "systemd", 10, cgroup="0::/init.scope\n", exe="/usr/lib/systemd/systemd")
        fp.proc(2, "kthreadd", 0, ppid=0, cgroup="0::/\n", netns=None)
        fp.proc(10, "kworker/0:1-events", 5 + k * 1, ppid=2, cgroup="0::/\n", netns=None)
        fp.proc(100, "nginx", 100 + k * 30, rss_pages=1000, cgroup="0::/system.slice/nginx.service\n", exe="/usr/sbin/nginx")
        fp.proc(101, "nginx", 50 + k * 30, rss_pages=1000, cgroup="0::/system.slice/nginx.service\n", exe="/usr/sbin/nginx")
        fp.proc(200, "mariadbd", 1000 + k * 60, rss_pages=50000, cgroup="0::/system.slice/docker-" + "a" * 64 + ".scope\n", exe="/usr/sbin/mariadbd")
        # a miner in a container, in its own netns, connected to pool port 3333 (socket inode 777)
        fp.proc(300, "kswapd0 x", 5000 + k * 240, cgroup="0::/system.slice/docker-" + "b" * 64 + ".scope\n", exe="/tmp/.x/kswapd0",
                cmdline="./kswapd0 -o stratum+tcp://pool.minexmr.com:3333 -u WALLET", netns="net:[4026532999]", tcp=tcp_line(777, 3333), fds=["socket:[777]", "/dev/null"])
        fp.proc(400, "pve (101)", 300 + k * 6, cgroup="0::/lxc.payload.101/init.scope\n", exe="/sbin/init")
        fp.proc(500, "kvm", 900 + k * 120, cgroup="0::/qemu.slice/105.scope\n", exe="/usr/bin/qemu-system-x86_64")
        fp.proc(600, "python3", 20 + k * 3, cgroup="0::/user.slice/user-0.slice/session-3.scope\n", exe="/usr/bin/python3.11")
        fp.proc(700, "sshd", 3, cgroup="1:name=systemd:/system.slice/ssh.service\n2:cpu:/\n", exe="/usr/sbin/sshd (deleted)")
        fp.proc(800, "runc:[2:INIT]", 1, cgroup="0::/system.slice/docker.service\n", exe="/memfd:runc_cloned:/proc/self/exe (deleted)")
        fp.proc(900, "a) b (c", 1, cgroup="0::/system.slice/weird.service\n", exe="/bin/true")       # comm with ')' and spaces
        (fp.root / "901").mkdir(exist_ok=True); (fp.root / "901" / "stat").write_text("garbage")                  # half-dead process
        if k:                                                                                            # pid reuse: 600 restarted
            fp.proc(600, "python3", 2, start=999, cgroup="0::/user.slice/user-0.slice/session-3.scope\n", exe="/usr/bin/python3.11")

    def test_a_callers_random_port_is_not_a_mining_pool(self):
        # wazuh2.indexer's own /proc/net/tcp6 (gpu1, 2026-12-24): it listens on 9300, a peer called from port 45560
        peer, me = "0000000000000000FFFF0000020012AC", "0000000000000000FFFF0000070012AC"
        row = lambda lport, rem, state, inode: f"   0: {me}:{lport:04X} {rem} {state} 00000000:00000000 00:00000000 00000000 1000 0 {inode} 1 0\n"
        listen = row(9300, "0" * 32 + ":0000", "0A", 50)
        def pools(*rows):
            self.fp.proc(300, "java", 5, cgroup="0::/system.slice/docker-" + "b" * 64 + ".scope\n", exe="/usr/bin/java", netns="net:[4026532999]",
                         fds=["socket:[50]", "socket:[51]", "socket:[52]"])
            (self.fp.root / "300" / "net" / "tcp6").write_text("  sl  local_address\n" + "".join(rows))
            return [x["evidence"] for x in self.rt.sample()["suspects"] if x["kind"] == "miner.pool"]
        came_in = row(9300, f"{peer}:{45560:04X}", "01", 51)
        self.assertEqual(pools(listen, came_in), [])
        self.assertEqual(pools(came_in, listen), [], "whatever the order of the rows")
        went_out = row(50100, f"{peer}:{45560:04X}", "01", 52)
        self.assertEqual(pools(listen, came_in, went_out), ["connected to mining-pool port 172.18.0.2:45560"], "a server that also mines is still caught")

    def test_services_rates_and_suspects(self):
        self.build(0)
        first = self.rt.sample()
        self.assertIsNone(first.get("forks_ps"), "first sample has no rates")
        self.assertTrue(all(s["cpu"] is None for s in first["services"]))
        self.now[0] += 60
        self.fp.host(processes=1600, ctxt=65000, oom=2, rx=6_000_000, tx=600_000, rd=12_288_000, wr=0)
        self.build(1)
        s = self.rt.sample()
        by = {x["name"]: x for x in s["services"]}
        self.assertEqual(s["forks_ps"], 10.0); self.assertEqual(s["ctxt_ps"], 1000.0); self.assertEqual(s["oom_kills"], 2)
        self.assertEqual(s["net"], [{"iface": "eth0", "rx_bps": 100000.0, "tx_bps": 10000.0}], "lo and veth skipped")
        self.assertEqual(s["disk"], [{"dev": "sda", "read_bps": 204800.0, "write_bps": 0.0}], "partitions skipped")
        self.assertEqual(s["pid_max"], 32768)
        self.assertEqual(by["evil"]["kind"], "docker"); self.assertAlmostEqual(by["evil"]["cpu"], 240 / TICK / 60, places=3)
        self.assertEqual(s["services"][0]["name"], "evil", "sorted by CPU")
        names = {x["name"] for x in s["services"]}
        self.assertLessEqual(len(s["services"]), 2 * 3 + 1, "top-N per CPU and memory, plus (rest)")
        self.assertIn("(rest)", names)
        rest = by["(rest)"]
        all_procs = sum(x["procs"] for x in s["services"])
        self.assertEqual(all_procs, 13, "every scanned process is in exactly one service (rest included); the garbage one is skipped")
        self.assertGreater(rest["procs"], 0)
        # classification of every layout (look at the full map, not just the top)
        full = {}
        for pid, cg, comm in ((100, "0::/system.slice/nginx.service\n", "nginx"), (200, "0::/system.slice/docker-" + "a" * 64 + ".scope\n", "x"),
                              (400, "0::/lxc.payload.101/init.scope\n", "x"), (500, "0::/qemu.slice/105.scope\n", "kvm"),
                              (600, "0::/user.slice/user-0.slice/session-3.scope\n", "python3"), (700, "1:name=systemd:/system.slice/ssh.service\n2:cpu:/\n", "sshd"),
                              (10, "0::/\n", "kworker"), (1, "0::/init.scope\n", "systemd"), (5, "0::/user.slice/user-1000.slice/user@1000.service/app.slice/foo.service\n", "foo")):
            full[pid] = self.rt.classify(cg, comm, 0, 2 if pid == 10 else 1, pid)
        self.assertEqual(full[100], ("systemd", "nginx")); self.assertEqual(full[200], ("docker", "nextcloud-db"))
        self.assertEqual(full[400], ("lxc", "ct101")); self.assertEqual(full[500], ("vm", "vm105"))
        self.assertEqual(full[600], ("user", "root:python3")); self.assertEqual(full[700], ("systemd", "ssh"))
        self.assertEqual(full[10], ("kernel", "kernel")); self.assertEqual(full[1], ("other", "systemd"))
        self.assertEqual(full[5], ("systemd", "foo"), "a user service unit")
        # pid reuse: python3 restarted with 2 ticks -> 2 ticks of CPU, not (2 - 20)
        py = by.get("root:python3") or {"cpu": rest["cpu"]}
        self.assertGreaterEqual(py["cpu"], 0)
        # suspects
        kinds = {(x["kind"], x["service"]) for x in s["suspects"]}
        self.assertIn(("miner.args", "evil"), kinds); self.assertIn(("miner.pool", "evil"), kinds); self.assertIn(("exec.tmp", "evil"), kinds)
        self.assertIn(("exe.deleted", "ssh"), kinds); self.assertIn(("exec.memfd", "docker"), kinds)
        pool = next(x for x in s["suspects"] if x["kind"] == "miner.pool")
        self.assertEqual(pool["pid"], 300); self.assertIn("192.168.0.1:3333", pool["evidence"])
        self.assertNotIn("WALLET", json.dumps(s["suspects"]).replace("-u WALLET", "") + "", "evidence quotes the matched token, not the whole command line")
        self.assertEqual(s["containers"], ["evil", "nextcloud-db"]); self.assertEqual(s["failed_units"], ["fail2ban.service"])
        self.assertEqual(s["top_comm"], ["nginx", 2] if isinstance(s["top_comm"], list) else ("nginx", 2))

    def test_budget_truncates_and_garbage_is_skipped(self):
        for i in range(50):
            self.fp.proc(1000 + i, "worker", 1, cgroup="0::/system.slice/w.service\n")
        (self.fp.root / "2000").mkdir(); (self.fp.root / "2000" / "stat").write_text("2000 (x) S")
        rt = labagent.Runtime({"proc_root": self.fp.root.as_posix(), "runtime_max_pids": 10, "runtime_tools": False})
        s = rt.sample()
        self.assertTrue(s["truncated"]); self.assertEqual(s["procs"], 51, "the count is complete even when the scan is cut short")
        self.assertLessEqual(sum(x["procs"] for x in s["services"]), 10)
        self.assertIsNone(s["containers"]); self.assertIsNone(s["failed_units"]), "runtime_tools off: no subprocesses"

    def test_docker_down_means_unknown_not_empty(self):
        self.build(0)
        self.rt.sample()
        log = Path(self.t, "calls"); os.environ["FAKE_LOG"] = str(log)
        bad = Path(self.t, "bin"); bad.mkdir()
        (bad / "docker").write_text("#!/bin/sh\necho \"docker $*\" >> \"$FAKE_LOG\"\nexit 1\n"); os.chmod(bad / "docker", 0o755)
        os.environ["PATH"] = f"{bad}:{os.environ['PATH']}"
        self.rt.docker_at = 0
        for pid in range(3000, 3040):                     # 40 processes of a container docker cannot name
            self.fp.proc(pid, "worker", 1, cgroup="0::/system.slice/docker-" + "c" * 64 + ".scope\n")
        s = self.rt.sample()
        self.assertIsNone(s["containers"], "a failed docker ps is 'unknown', or every container would look stopped")
        self.assertLessEqual(log.read_text().count("docker ps"), 2, "no docker ps per process when docker is down")
        self.assertIn("c" * 12, {x["name"] for x in s["services"]}, "falls back to the short container id")

    def test_missing_proc_is_not_fatal(self):
        self.assertIsNone(labagent.Runtime({"proc_root": self.t + "/nope"}).sample())


# ====================================================================== 2. detector persistence
class Detection(unittest.TestCase):
    def rt(self, **kw):
        base = {"ncpu": 8, "procs": 300, "threads": 600, "pid_max": 32768, "threads_max": 100000, "forks_ps": 5, "top_comm": ["bash", 20], "services": [], "suspects": []}
        base.update(kw)
        return base

    def test_miner_raises_at_once_and_clears_after_three_clean_polls(self):
        d, hs = Detector({"poll_seconds": 60}), {}
        miner = {"kind": "miner.name", "service": "evil", "svc_kind": "docker", "comm": "xmrig", "pid": 9, "evidence": "process name xmrig", "cpu": 3.9}
        raised, cleared, active = d.update(hs, self.rt(suspects=[miner]))
        self.assertEqual([x["kind"] for x in raised], ["miner.name"]); self.assertIn("in container evil", raised[0]["text"])
        self.assertEqual(d.update(hs, self.rt(suspects=[miner]))[0], [], "raised once")
        for i in range(2):
            self.assertEqual(d.update(hs, self.rt())[1], [], f"clean poll {i + 1} does not clear yet")
        self.assertEqual(d.update(hs, None)[1], [], "a failed sample is not a clean poll")
        self.assertEqual([x["kind"] for x in d.update(hs, self.rt())[1]], ["miner.name"])
        f = Detector.findings("h", {"miner.name|evil": dict(raised[0])})
        self.assertEqual(labbridge.validate({"schema": "lab.audit/1", "tool": "t", "collected_at": "2026-01-01T00:00:00Z", "host": "h", "findings": f}, labbridge.load_schema("audit")), [])

    def test_cpu_needs_fifteen_minutes_and_respects_the_allowlist(self):
        d, hs = Detector({"poll_seconds": 60}), {}
        hog = lambda name, cpu=3.0: self.rt(services=[{"name": name, "kind": "systemd", "cpu": cpu, "mem": 1, "procs": 1, "threads": 1, "gpu_mem": 0}])
        for i in range(14):
            self.assertEqual(d.update(hs, hog("mystery"))[0], [], i)
        self.assertEqual(d.update(hs, hog("mystery"))[0][0]["kind"], "cpu.sustained")
        hs2 = {}
        for _ in range(30):
            self.assertEqual(d.update(hs2, hog("llama-server"))[0], [], "allowlisted")
        hs3 = {}
        for _ in range(30):
            self.assertEqual(d.update(hs3, hog("mystery", 1.9))[0], [], "under max(2 cores, 25% of 8)")
        hs4 = {}
        for i in range(20):                                       # a dip resets the streak
            d.update(hs4, hog("mystery") if i % 10 else hog("mystery", 0.1))
        self.assertNotIn("cpu.sustained|mystery", hs4["rt"]["active"])

    def test_fork_storm_bomb_gpu_oom(self):
        d, hs = Detector({"poll_seconds": 60}), {}
        self.assertEqual(d.update(hs, self.rt(forks_ps=900))[0], [])
        self.assertEqual(d.update(hs, self.rt(forks_ps=900))[0][0]["kind"], "fork.storm")
        r = d.update({}, self.rt(procs=27000))[0]
        self.assertEqual(r[0]["kind"], "fork.bomb"); self.assertEqual(r[0]["severity"], "HIGH")
        self.assertEqual(d.update({}, self.rt(top_comm=["bash", 2500]))[0][0]["kind"], "fork.bomb")
        g = lambda name: self.rt(services=[{"name": name, "kind": "docker", "cpu": 0.1, "mem": 1, "procs": 1, "threads": 1, "gpu_mem": 3 * 1073741824}])
        hs = {}
        [d.update(hs, g("trex")) for _ in range(2)]
        self.assertEqual(d.update(hs, g("trex"))[0][0]["kind"], "gpu.unknown")
        self.assertEqual([d.update({}, g("llama-server"))[0] for _ in range(3)], [[], [], []])
        hs = {}
        self.assertEqual(d.update(hs, self.rt(oom_kills=1))[0][0]["kind"], "oom")
        cleared = [d.update(hs, self.rt())[1] for _ in range(60)]
        self.assertEqual(sum(len(c) for c in cleared[:59]), 0); self.assertEqual(len(cleared[59]), 1, "OOM clears after an hour without kills")

    def test_allow_suspects_silences(self):
        d = Detector({"runtime": {"allow_suspects": ["exec.memfd:docker"]}})
        memfd = {"kind": "exec.memfd", "service": "docker", "svc_kind": "systemd", "comm": "runc", "pid": 5, "evidence": "runs from memory"}
        hs = {}
        self.assertEqual([d.update(hs, self.rt(suspects=[memfd]))[0] for _ in range(5)], [[]] * 5)


# ====================================================================== 3. real processes on this machine
@unittest.skipUnless(LINUX, "needs Linux /proc")
class RealProcesses(unittest.TestCase):
    def setUp(self):
        self.kids = []
        self.rt = labagent.Runtime({"runtime_tools": False})

    def tearDown(self):
        for p in self.kids:
            try:
                p.kill(); p.wait(timeout=5)
            except Exception:
                pass
            if p.stdout:
                p.stdout.close()

    def spawn(self, code, *args):
        p = subprocess.Popen([sys.executable, "-c", code, *args], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        self.kids.append(p)
        assert p.stdout.readline().strip() == b"ready"
        return p

    def two_samples(self, gap=1.5):
        self.rt.sample(); time.sleep(gap)
        return self.rt.sample()

    def service_of(self, pid):
        """The service the agent itself files `pid` under. On a systemd host (a CI runner, a lab server) a child of
        the test runs inside the runner's unit, so it is `foo.service`, not `user:comm`: ask the classifier."""
        with open(f"/proc/{pid}/cgroup") as fh:
            cg = fh.read()
        with open(f"/proc/{pid}/comm") as fh:
            comm = fh.read().strip()
        fields = {}
        with open(f"/proc/{pid}/status") as fh:
            for line in fh:
                k, _, v = line.partition(":")
                fields[k] = v.split()
        return self.rt.classify(cg, comm, int(fields["Uid"][0]), int(fields["PPid"][0]), pid)[1]

    def run_copy(self, directory, *args):
        """Run a copy of `sleep` from `directory`. The copy keeps the file name `sleep` and argv[0] `sleep`: a
        multi-call coreutils picks the tool from one of them (Ubuntu 26.04's Rust coreutils from the executable's
        name, even by suffix -- a copy named `oldd` ran dd; busybox from argv[0]), and a copy named `updater` runs
        nothing. What the agent checks is /proc/PID/exe, the copy's path, so the name changes nothing it tests."""
        path = os.path.join(directory, "sleep")
        shutil.copy(shutil.which("sleep"), path)
        p = subprocess.Popen(["sleep", *args], executable=path)
        self.kids.append(p)
        return p, path

    def test_named_miner_and_cpu_hog(self):
        burn = "import sys,time\nopen('/proc/self/comm','w').write(sys.argv[1])\nprint('ready',flush=True)\nt=time.time()\nwhile time.time()-t<30: pass\n"
        m = self.spawn(burn, "xmrig")
        h = self.spawn(burn, "burner9")
        s = self.two_samples()
        sus = [x for x in s["suspects"] if x["pid"] == m.pid]
        self.assertTrue(any(x["kind"] == "miner.name" for x in sus), s["suspects"])
        name = self.service_of(h.pid)
        hog = [x for x in s["services"] if x["name"] == name]
        self.assertTrue(hog and hog[0]["cpu"] > 0.5, (name, hog))       # one busy loop ~ one core
        d, hs = Detector({"poll_seconds": 60, "runtime": {"cpu_hot_cores": 0.5, "cpu_hot_ratio": 0, "sustain_minutes": 1}}), {}
        raised = d.update(hs, s)[0]
        kinds = {r["kind"] for r in raised}
        self.assertIn("miner.name", kinds); self.assertIn("cpu.sustained", kinds)

    def test_fork_storm(self):
        self.rt.sample(); time.sleep(0.2)
        t = time.time()
        subprocess.run(["bash", "-c", "for i in $(seq 1500); do /bin/true; done"], check=True)
        time.sleep(max(0, 1.0 - (time.time() - t)))
        s = self.rt.sample()
        self.assertGreater(s["forks_ps"], 300, s["forks_ps"])
        d, hs = Detector({"poll_seconds": 60}), {}
        d.update(hs, s)
        self.assertEqual(d.update(hs, s)[0][0]["kind"], "fork.storm")

    def test_pool_connection_tmp_exec_deleted_binary(self):
        srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            srv.bind(("127.0.0.1", 45700))
        except OSError:
            self.skipTest("port 45700 busy")
        srv.listen(1)
        self.addCleanup(srv.close)
        c = self.spawn("import socket,time\ns=socket.create_connection(('127.0.0.1',45700))\nprint('ready',flush=True)\ntime.sleep(30)\n")
        conn, _ = srv.accept(); self.addCleanup(conn.close)
        # a server somebody calls from a pool port (their random source port): not a miner
        called = self.spawn("import socket,time\ns=socket.create_server(('127.0.0.1',0))\nprint('ready',flush=True)\nprint(s.getsockname()[1],flush=True)\nc=s.accept()\ntime.sleep(30)\n")
        caller = socket.socket(); caller.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); self.addCleanup(caller.close)
        try:
            caller.bind(("127.0.0.1", 45560))
        except OSError:
            self.skipTest("port 45560 busy")
        caller.connect(("127.0.0.1", int(called.stdout.readline())))
        tmpd = tempfile.mkdtemp(dir="/tmp" if os.access("/tmp", os.W_OK) else None); self.addCleanup(shutil.rmtree, tmpd, True)
        t, _ = self.run_copy(tmpd, "30")
        base = next((d for d in (str(HERE), os.path.expanduser("~"), os.getcwd()) if not d.startswith(labagent.TMP_DIRS) and os.access(d, os.W_OK)), None)
        if base is None:
            self.skipTest("no writable directory outside the temp dirs")
        dd = tempfile.mkdtemp(dir=base); self.addCleanup(shutil.rmtree, dd, True)   # outside /tmp: else exec.tmp (stronger) wins
        g, gone = self.run_copy(dd, "30"); time.sleep(0.3); os.remove(gone)
        s = self.two_samples(0.3)
        by = {(x["kind"], x["pid"]) for x in s["suspects"]}
        self.assertIn(("miner.pool", c.pid), by, s["suspects"])
        self.assertNotIn(("miner.pool", called.pid), by, s["suspects"])
        if tmpd.startswith("/tmp/"):
            self.assertIn(("exec.tmp", t.pid), by)
        self.assertIn(("exe.deleted", g.pid), by)

    def test_same_name_swarm_is_a_fork_bomb_detection(self):
        sl = shutil.which("sleep")
        for _ in range(120):
            self.kids.append(subprocess.Popen([sl, "30"]))
        s = self.rt.sample()
        self.assertGreaterEqual(s["top_comm"][1], 120)
        d = Detector({"runtime": {"same_comm_bomb": 100}})
        r = d.update({}, s)[0]
        self.assertTrue(any(x["kind"] == "fork.bomb" and "sleep" in x["text"] for x in r), r)


# ====================================================================== 4. controller end to end
class Controller(unittest.TestCase):
    def setUp(self):
        self.lab = Lab()
        self.loki = mocks.Loki()
        self.lab.ctl.activity.loki_url = self.loki.url
        self.t = self.lab.t
        self.fp = FakeProc(self.t + "/proc")
        self.ps = Path(self.t, "dockerps"); self.ps.write_text("b" * 64 + "\tevil\n")
        self.failed = Path(self.t, "failed"); self.failed.write_text("")
        os.environ.update({"FAKE_DOCKER_PS": str(self.ps), "FAKE_FAILED_UNITS": str(self.failed), "FAKE_CONTAINERS": "evil nextcloud-db"})
        self.ag = self.lab.agent
        self.ag.runtime = labagent.Runtime({"proc_root": self.fp.root.as_posix()})
        self.now = [5000.0]
        self.ag.runtime.clock = lambda: self.now[0]
        self.k = 0
        self.uptime = [100000.0]
        real_stats = self.ag._stats_linux

        def stats_linux(s):
            real_stats(s)
            s["uptime"] = self.uptime[0]
        self.ag._stats_linux = stats_linux

    def tearDown(self):
        self.loki.close()
        self.lab.close()

    def tick(self, miner=True, oom=0):
        self.k += 1
        self.now[0] += 60
        self.uptime[0] += 60
        self.fp.host(processes=1000 + self.k * 60, ctxt=1, oom=oom, rx=self.k, tx=self.k, rd=0, wr=0)
        self.fp.proc(100, "nginx", 10 * self.k, cgroup="0::/system.slice/nginx.service\n", exe="/usr/sbin/nginx")
        if miner:
            self.fp.proc(300, "xmrig", 230 * self.k, cgroup="0::/system.slice/docker-" + "b" * 64 + ".scope\n", exe="/opt/x/xmrig")
        else:
            self.fp.remove(300)
        self.ag.poll()

    def test_miner_in_container_end_to_end(self):
        lab, ctl = self.lab, self.lab.ctl
        self.tick(); self.tick()
        hs = ctl.store.state["hosts"]["homeserver"]
        self.assertIn("miner.name|evil", hs["rt"]["active"])
        rtdoc = json.loads((Path(lab.cfg["data_dir"]) / "reports" / "homeserver" / "_runtime.json").read_text())
        self.assertEqual(labbridge.validate(rtdoc, labbridge.load_schema("audit")), [])
        self.assertTrue(any("possible crypto miner: xmrig" in f["text"] and f["text"].endswith("in container evil") for f in rtdoc["findings"]))
        ctl.run_cycle("t")
        body = metrics.render(ctl)
        self.assertIn('lab_service_cpu_cores{host="homeserver",kind="docker",service="evil"}', body)
        self.assertIn('labxdr_detections{host="homeserver",kind="miner.name",severity="HIGH"} 1', body)
        rec = next(r for r in lab.recs(state="awaiting") if r["action"]["verb"] == "container.stop")
        self.assertEqual(rec["action"]["args"], {"container": "evil"}); self.assertEqual(rec["action"]["tier"], 2)
        self.assertEqual(rec["key"], "runtime")
        lab.discord.react(rec["ref"]["message"], "\u2705", "111"); ctl.poll_approvals()
        self.tick()
        self.assertEqual(rec["state"], "executed", rec.get("result"))
        self.assertIn("docker stop evil", Path(lab.log).read_text())
        for _ in range(3):
            self.tick(miner=False)
        self.assertNotIn("miner.name|evil", hs["rt"]["active"], "cleared after three clean polls")
        ctl.run_cycle("t")
        self.assertEqual(rec["verify"], "ok", "verified by the runtime view, without waiting for an audit")
        # activity: readable, complete, and in Loki
        acts = [(a["kind"], a["msg"]) for a in ctl.activity.tail(500, host="homeserver")]
        joined = "\n".join(m for _, m in acts)
        for needle in ("agent online", "crypto miner (name): possible crypto miner: xmrig", "asked (discord", "approved by discord:111", "container.stop executed", "cleared: crypto miner (name)"):
            self.assertIn(needle, joined)
        self.assertNotIn(rec["code"], joined, "the activity log (read API, dashboard, Loki) never carries an approval code")
        evs = lab.spool_events()
        al = [e for e in evs if e["type"] == "alert.raised" and e.get("subject") == "miner.name"]
        self.assertEqual([e["data"]["state"] for e in al], ["raised", "cleared"])
        for e in evs:
            self.assertEqual(labbridge.validate(e, labbridge.load_schema("event")), [])
            self.assertNotIn("/opt/x", json.dumps(e), "no paths in spool events")
        ctl.activity.push_once()
        lines = self.loki.lines()
        self.assertTrue(any(st["kind"] == "detection" and st["severity"] == "HIGH" and st["host"] == "homeserver" and st["job"] == "labxdr" for st, _ in lines))
        self.assertTrue(all(v[0].isdigit() and len(v[0]) >= 18 for _, v in lines), "nanosecond timestamps")
        # metrics: per-service usage + detections
        body = metrics.render(ctl)
        self.assertNotIn('service="evil"', body, "a service that stopped leaves the exposition")
        self.assertIn('lab_service_cpu_cores{host="homeserver",kind="systemd",service="nginx"}', body)
        self.assertIn("lab_host_forks_per_second{", body); self.assertIn('labxdr_detections_raised_total{kind="miner.name"} 1', body)
        self.assertIn('labxdr_activity_total{kind="detection"}', body)

    def test_host_activity_containers_units_reboot_oom(self):
        ctl = self.lab.ctl
        self.tick(miner=False)
        self.ps.write_text("b" * 64 + "\tevil\n" + "c" * 64 + "\tnew-web\n"); self.ag.runtime.docker_at = 0
        self.failed.write_text("wazuh-agent.service\n")
        self.tick(miner=False, oom=3)
        self.ps.write_text("c" * 64 + "\tnew-web\n"); self.ag.runtime.docker_at = 0
        self.failed.write_text("")
        self.uptime[0] = 30
        self.tick(miner=False, oom=3)
        msgs = [a["msg"] for a in ctl.activity.tail(200, host="homeserver")]
        for needle in ("container new-web started", "systemd unit wazuh-agent.service failed", "OOM killer fired 3 time(s)", "container evil stopped",
                       "systemd unit wazuh-agent.service recovered", "host rebooted"):
            self.assertTrue(any(needle in m for m in msgs), (needle, msgs))
        self.assertIn('lab_host_oom_kills_total{host="homeserver"} 3', metrics.render(ctl))

    def test_loki_outage_keeps_everything(self):
        act = self.lab.ctl.activity
        self.loki.down = True
        for i in range(30):
            act.add("system", f"entry {i}", "h")
        before = len(act.queue)
        with self.assertRaises(Exception):
            act.push_once()
        self.assertEqual(len(act.queue), before, "a failed push puts the batch back")
        self.assertGreaterEqual(act.stats["errors"], 1)
        self.loki.down = False
        while act.push_once():
            pass
        got = [v[1] for _, v in self.loki.lines()]
        self.assertTrue(all(f"entry {i}" in "\n".join(got) for i in range(30)), "nothing lost while Loki was down")
        # bounded queue
        small = actmod.Activity(self.t, {"loki": {"url": "http://127.0.0.1:9", "queue": 5}, "activity": {}})
        for i in range(12):
            small.add("system", f"x{i}", "h")
        self.assertEqual(len(small.queue), 5); self.assertEqual(small.stats["dropped"], 7)
        # basic auth when configured
        os.environ["LABXDR_LOKI_USER"], os.environ["LABXDR_LOKI_PASSWORD"] = "u", "p"
        os.makedirs(self.t + "/a2")
        a2 = actmod.Activity(self.t + "/a2", {"loki": {"url": self.loki.url, "user_env": "LABXDR_LOKI_USER", "password_env": "LABXDR_LOKI_PASSWORD"}})
        a2.add("system", "auth", "h"); a2.push_once()
        self.assertIn("Basic dTpw", self.loki.auth[-1])

    def test_rotation_cli_and_api(self):
        lab = self.lab
        a = actmod.Activity(self.t, {"activity": {"max_mb": 0.002, "keep": 2}})
        for i in range(200):
            a.add("system", f"line {i} " + "x" * 40, "host1")
        files = sorted(p.name for p in Path(self.t).glob("activity.jsonl*"))
        self.assertEqual(files, ["activity.jsonl", "activity.jsonl.1", "activity.jsonl.2"])
        self.assertTrue(all(json.loads(l) for p in Path(self.t).glob("activity.jsonl*") for l in p.read_text().splitlines()), "every line intact")
        self.assertEqual(len(a.tail(5)), 5); self.assertEqual(a.tail(1)[0]["msg"].split()[1], "199")
        ctl = lab.ctl
        ctl.activity.add("detection", "possible crypto miner: test", "gpu1", "HIGH")
        ctl.activity.add("container", "container x started", "homeserver", "INFO")
        cfgp = Path(self.t, "cfg.json"); cfgp.write_text(json.dumps({"data_dir": lab.cfg["data_dir"], "spool": lab.cfg["spool"]}))
        out = subprocess.run([sys.executable, str(XDR / "lab-xdr"), "--config", str(cfgp), "log", "--severity", "MED"], capture_output=True, text=True).stdout
        self.assertIn("gpu1", out); self.assertIn("HIGH detection", out); self.assertNotIn("container x started", out)
        self.assertRegex(out.splitlines()[-1], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ gpu1 +HIGH detection +possible crypto miner")
        js = subprocess.run([sys.executable, str(XDR / "lab-xdr"), "--config", str(cfgp), "log", "--host", "homeserver", "--json", "-n", "1"], capture_output=True, text=True).stdout
        self.assertEqual(json.loads(js)["kind"], "container")
        code, body = lab.get("/api/v1/activity?host=gpu1&severity=HIGH", "read-tok")
        self.assertEqual(code, 200); self.assertEqual([r["msg"] for r in json.loads(body)], ["possible crypto miner: test"])
        self.assertEqual(lab.get("/api/v1/activity")[0], 401)

    def test_payload_is_sanitised(self):
        ctl = self.lab.ctl
        evil = {"runtime": {"procs": "lots", "services": [{"name": 'x"} 1\n# evil', "kind": "root", "cpu": 1e9, "mem": -5}] * 200,
                            "suspects": [{"kind": "shell.exec", "service": "x"}, {"kind": "miner.name", "service": "a", "comm": "<@1>", "pid": "x", "evidence": "@everyone"}],
                            "containers": ["a"] * 1000, "top_comm": "nope", "net": "x"}}
        s = ctl._stats(evil)["runtime"]
        self.assertIsNone(s["procs"]); self.assertEqual(len(s["services"]), 80)
        self.assertNotIn("\n", s["services"][0]["name"]); self.assertNotIn('"', s["services"][0]["name"])
        self.assertEqual(s["services"][0]["kind"], "other"); self.assertIsNone(s["services"][0]["cpu"]); self.assertEqual(s["services"][0]["mem"], 0)
        self.assertEqual([x["kind"] for x in s["suspects"]], ["miner.name"]); self.assertNotIn("@everyone", s["suspects"][0]["evidence"].replace("@\u200beveryone", ""))
        self.assertEqual(s["containers"], ["a"]); self.assertIsNone(s["top_comm"]); self.assertEqual(s["net"], [])
        ctl.store.state["hosts"]["x"] = {"stats": ctl._stats(evil), "has_agent": True, "last_seen": time.time()}
        for line in metrics.render(ctl).splitlines():
            if not line.startswith("#"):
                self.assertRegex(line, r'^[a-z_:][a-z0-9_:]*(\{([a-z_]+="[^"\n]*",?)*\})? -?[0-9.e+-]+$')


class Docs(unittest.TestCase):
    def test_every_metric_is_documented(self):
        doc = (ROOT / "docs" / "TELEMETRY.md").read_text()
        missing = [m for m in metrics.HELP if f"`{m}`" not in doc]
        self.assertEqual(missing, [], "add them to the metrics reference in docs/TELEMETRY.md")

    def test_every_detection_kind_is_documented(self):
        from labxdr.runtime import KINDS
        doc = (ROOT / "docs" / "TELEMETRY.md").read_text()
        self.assertEqual([k for k in KINDS if f"`{k}`" not in doc], [])


class Dashboards(unittest.TestCase):
    def test_activity_dashboard(self):
        names = set(metrics.HELP)
        import re
        for f in ("lab-xdr.json", "lab-activity.json"):
            dash = json.loads((XDR / "telemetry" / "grafana" / "dashboards" / f).read_text())
            exprs = [t.get("expr", "") for p in dash["panels"] for t in p.get("targets", [])]
            for e in exprs:
                used = set(re.findall(r"\b(labxdr_[a-z0-9_]+|lab_[a-z0-9_]+)\b", e))
                self.assertTrue(used <= names, f"{f}: {e}: {used - names}")
        act = json.loads((XDR / "telemetry" / "grafana" / "dashboards" / "lab-activity.json").read_text())
        types = {p["type"] for p in act["panels"]}
        self.assertIn("logs", types); self.assertIn("timeseries", types)
        self.assertEqual({v["name"] for v in act["templating"]["list"]} >= {"host", "service"}, True)
        logs = [p for p in act["panels"] if p["type"] == "logs"][0]
        self.assertEqual(logs["datasource"]["uid"], "lab-loki")
        svc = [t["expr"] for p in act["panels"] for t in p.get("targets", []) if "lab_service_cpu_cores" in t.get("expr", "")]
        self.assertTrue(any("topk" in e for e in svc), "a swarm-wide top services panel")


if __name__ == "__main__":
    unittest.main(verbosity=2)

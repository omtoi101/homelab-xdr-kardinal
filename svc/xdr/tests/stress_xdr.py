"""Stress + fuzz for svc/xdr, over real HTTP. LAB_STRESS=N scales the fleet (default 1 -> 40 agents).

1. fleet: N agents poll/report/execute in parallel threads while cycles and an approver run concurrently; every host
   has a real .env (mode 644) the loop must fix exactly once and then verify.
2. replay storm: one captured signed request sent 200x concurrently -> exactly one accepted.
3. fuzz: thousands of malformed requests (headers, bodies, signed garbage, odd types) -> never a 5xx, server stays up.
4. size: a 20 000-finding report is accepted, a 9 MB body is refused with 413; metrics for the fleet render fast.
5. ledger: 12 processes append at once (the CLI beside the service) -> one intact chain, no false tamper alarm.
Afterwards: ledger chain intact, every spool line meets lab.event/1 with a unique id, every action doc meets lab.action/1.
"""
import json, os, random, shutil, stat, sys, tempfile, threading, time, urllib.error, urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
XDR, ROOT = HERE.parent, HERE.parent.parent.parent
for p in (XDR, XDR / "agent", ROOT / "bridge", HERE):
    sys.path.insert(0, str(p))
import labagent, labbridge  # noqa: E402
from labxdr import config, crypto, metrics  # noqa: E402
from labxdr.pipeline import Controller  # noqa: E402
from labxdr.server import serve  # noqa: E402

SCALE = max(1, int(os.environ.get("LAB_STRESS", "1")))
N = 40 * SCALE
fails = []


def check(cond, msg):
    if not cond:
        fails.append(msg)
        print("FAIL", msg, flush=True)


def _ledger_writer(d, k, n):
    """One process appending n ledger records (a CLI command beside the service); exit 3 on a false tamper alarm."""
    from labxdr.store import Store
    s, raised = Store(d, None), []
    s.on_ledger_tamper = lambda: raised.append(1)
    for i in range(n):
        s.ledger("stress.append", w=k, i=i)
    sys.exit(3 if raised else 0)


def ledger_processes(procs=12, each=60):
    import multiprocessing as mp
    from labxdr.store import Store
    d = tempfile.mkdtemp(prefix="xdr-ledger-")
    t1 = time.time()
    # spawn on every Python: writers start together, as under 3.14's forkserver default (where CI found a race that
    # fork's staggered starts hid: an unlocked observe paired an old offset with a newer hash -> false tamper alarm)
    ctx = mp.get_context("spawn")
    ps = [ctx.Process(target=_ledger_writer, args=(d, k, each)) for k in range(procs)]
    for p in ps:
        p.start()
    for p in ps:
        p.join(120)
    codes = sorted({p.exitcode for p in ps}, key=str)
    ok, n, bad = Store(d, None).verify_ledger()
    check(codes == [0], f"ledger: a writer failed or raised a false tamper alarm (exit codes {codes})")
    check(ok and n == procs * each, f"ledger: {procs}x{each} concurrent appends -> intact={ok}, {n} records, bad line {bad}")
    print(f"ledger: {procs} processes x {each} appends in {time.time() - t1:.1f}s -> {n} records, chain intact={ok}")
    shutil.rmtree(d, ignore_errors=True)


def main():
    ledger_processes()
    t = os.path.realpath(tempfile.mkdtemp(prefix="xdr-stress-"))
    for k in ("FAKE_SSHD_DROPIN", "FAKE_APT_STATE", "FAKE_INJECT"):
        os.environ.pop(k, None)
    os.environ["LABXDR_METRICS_TOKEN"] = ""
    cfg = config.merge(config.DEFAULTS, {"listen": "127.0.0.1:0", "data_dir": f"{t}/data", "spool": f"{t}/spool", "cycle_minutes": 600,
                                         "approval": {"max_requests_per_cycle": 10 * N}, "chat": {"backend": "console", "console": {"file": f"{t}/chat.log"}}})
    ctl = Controller(cfg)
    stop = threading.Event()
    threading.Thread(target=serve, args=(ctl, stop, False, False), daemon=True).start()
    while not getattr(ctl, "httpd", None):
        time.sleep(0.01)
    url = f"http://127.0.0.1:{ctl.httpd.server_address[1]}"
    t0 = time.time()

    # ------------------------------------------------------------ 1. fleet
    agents, envs = [], []
    for i in range(N):
        host = f"host{i:03d}"
        home = f"{t}/homes/{host}"
        os.makedirs(f"{home}/app")
        env = f"{home}/app/.env"; Path(env).write_text("K=v\n"); os.chmod(env, 0o644); envs.append(env)
        d = f"{t}/agents/{host}"; os.makedirs(d)
        Path(d, "policy.json").write_text(json.dumps({"chmod_paths": [f"{t}/homes/*/app/.env"], "allow_verbs": ["file.chmod"]}))
        Path(d, "agent.json").write_text(json.dumps({"controller": url, "host": host, "secret": ctl.store.enroll(host), "state_dir": f"{d}/state",
                                                     "audit_script": str(HERE / "fake-audit.sh"), "audit_homes": [home]}))
        os.chmod(f"{d}/agent.json", 0o600)
        agents.append(labagent.Agent(f"{d}/agent.json"))
    ctl.reload_agents()
    lat, errors, lock = [], [], threading.Lock()
    done = threading.Event()

    deadline = time.time() + 240

    def agent_loop(ag, env):
        while time.time() < deadline:
            s = time.time()
            try:
                ag.poll()
            except Exception as e:
                with lock:
                    errors.append(f"{ag.host}: {e}")
            with lock:
                lat.append(time.time() - s)
            rec = [r for r in ctl.store.state["actions"].values() if r["action"]["host"] == ag.host and r["action"]["verb"] == "file.chmod"]
            if stat.S_IMODE(os.stat(env).st_mode) == 0o600 and rec and rec[0].get("verify") == "ok":
                return
            if done.is_set():
                return
            time.sleep(random.uniform(0.05, 0.3))

    def cycler():
        while not done.is_set():
            try:
                ctl.run_cycle("stress")
            except Exception as e:
                errors.append(f"cycle: {type(e).__name__}: {e}")
            time.sleep(0.2)

    def approver():                         # a human tapping ✅ on everything
        while not done.is_set():
            with ctl.store.lock:
                for r in ctl.store.state["actions"].values():
                    if r["state"] == "awaiting":
                        ctl._approve(r, "stress", "approver")
            time.sleep(0.1)

    bg = [threading.Thread(target=cycler, daemon=True), threading.Thread(target=approver, daemon=True)]
    for b in bg:
        b.start()
    ths = [threading.Thread(target=agent_loop, args=(a, e)) for a, e in zip(agents, envs)]
    for th in ths:
        th.start()
    for th in ths:
        th.join(timeout=240)
    done.set()
    for b in bg:
        b.join(timeout=30)
    ctl.run_cycle("stress-final")          # the service keeps cycling; one more pass settles the last verifications
    fleet_s = time.time() - t0
    fixed = sum(stat.S_IMODE(os.stat(e).st_mode) == 0o600 for e in envs)
    check(fixed == N, f"fleet: {fixed}/{N} .env files fixed")
    execd = ctl.store.state.get("exec", {}).get("file.chmod|executed", 0)
    check(execd == N, f"fleet: each fix executed exactly once ({execd} executions for {N} hosts)")
    verified = sum(1 for r in ctl.store.state["actions"].values() if r["action"]["verb"] == "file.chmod" and r.get("verify") == "ok")
    check(verified == N, f"fleet: {verified}/{N} fixes verified by re-audit")
    if verified != N or fixed != N:
        for r in [r for r in ctl.store.state["actions"].values() if r["action"]["verb"] == "file.chmod" and r.get("verify") != "ok"][:5]:
            hs = ctl.store.state["hosts"].get(r["action"]["host"], {})
            print("  stuck:", r["action"]["host"], r["state"], r.get("verify"), r.get("result"), "last_audit", hs.get("last_audit"), "executed_at", r.get("executed_at"), r["history"][-4:])
    check(not errors, f"fleet: {len(errors)} errors, first: {errors[:2]}")
    lat.sort()
    p95 = lat[int(len(lat) * 0.95)] if lat else 0
    print(f"fleet: {N} agents, {len(lat)} polls in {fleet_s:.1f}s, p95 poll {p95 * 1000:.0f} ms (includes the audit subprocess when due)")

    # ------------------------------------------------------------ 2. replay storm
    sec = ctl.store.secret_of("host000")
    body = b'{"agent_version":"x"}'; ts, nonce = int(time.time()), "fe" * 8
    hdr = {"Content-Type": "application/json", "X-Lab-Host": "host000", "X-Lab-Ts": str(ts), "X-Lab-Nonce": nonce,
           "X-Lab-Sig": crypto.sign(sec, "POST", "/api/v1/agent/poll", ts, nonce, body)}
    codes, cl = [], threading.Lock()

    def shoot():
        try:
            with urllib.request.urlopen(urllib.request.Request(url + "/api/v1/agent/poll", data=body, headers=hdr, method="POST"), timeout=10) as r:
                c = r.status
        except urllib.error.HTTPError as e:
            c = e.code; e.close()
        except OSError:
            c = -1
        with cl:
            codes.append(c)
    th = [threading.Thread(target=shoot) for _ in range(200)]
    [x.start() for x in th]; [x.join() for x in th]
    check(codes.count(200) == 1 and codes.count(401) == 199, f"replay storm: {codes.count(200)} accepted, {codes.count(401)} refused, other {sorted(set(codes) - {200, 401})}")

    # ------------------------------------------------------------ 3. fuzz
    rnd = random.Random(7)
    paths = ["/api/v1/agent/poll", "/api/v1/agent/report", "/api/v1/agent/result", "/metrics", "/healthz", "/api/v1/summary", "/x", "/api/v1/agent/../../etc", "/" + "a" * 3000]
    ag0 = agents[0]
    bad5xx = 0
    junk = [b"", b"{", b"[]", b"null", b'"x"', b"{\"key\": 5, \"doc\": []}", b'{"job_id": null, "status": "executed"}', b'{"stats": [1,2], "capabilities": "all"}',
            b'{"key": "admin", "doc": {"schema": "lab.audit/1", "findings": "x"}}', b'{"status": "rolled_back", "job_id": "' + b"0" * 16 + b'"}', bytes(rnd.getrandbits(8) for _ in range(500))]
    for i in range(3000 * SCALE):
        p = rnd.choice(paths)
        b = rnd.choice(junk)
        h = {"Content-Type": rnd.choice(["application/json", "text/plain", ""])}
        mode = rnd.randrange(5)
        if mode == 0:        # correctly signed garbage
            ts_, n_ = int(time.time()), os.urandom(8).hex()
            h.update({"X-Lab-Host": ag0.host, "X-Lab-Ts": str(ts_), "X-Lab-Nonce": n_, "X-Lab-Sig": crypto.sign(ag0.secret, "POST", p, ts_, n_, b)})
        elif mode == 1:
            h.update({"X-Lab-Host": rnd.choice(["", "host001", "../x", "A" * 500]), "X-Lab-Ts": rnd.choice(["", "1", "-5", "9" * 30, "abc"]), "X-Lab-Nonce": rnd.choice(["", "zz", "a" * 16]), "X-Lab-Sig": "0" * rnd.choice([0, 63, 64])})
        elif mode == 2:
            h["Content-Length"] = rnd.choice(["-1", "abc", "99999999999"])
        method = rnd.choice(["POST", "POST", "GET", "PUT", "DELETE"])
        try:
            req = urllib.request.Request(url + p, data=b if method in ("POST", "PUT") else None, headers={k: v for k, v in h.items() if v != ""}, method=method)
            with urllib.request.urlopen(req, timeout=10) as r:
                c = r.status
        except urllib.error.HTTPError as e:
            c = e.code; e.close()
        except (OSError, ValueError):
            c = 0
        if c >= 500:
            bad5xx += 1
    check(bad5xx == 0, f"fuzz: {bad5xx} responses were 5xx")
    with urllib.request.urlopen(url + "/healthz", timeout=5) as r:
        check(r.status == 200, "fuzz: server down afterwards")

    # ------------------------------------------------------------ 4. size
    big = {"schema": "lab.audit/1", "tool": "t", "collected_at": "2026-01-01T00:00:00Z", "host": "host001",
           "findings": [{"id": f"{i:012x}", "severity": "LOW", "area": "perms", "text": f"synthetic finding number {i} " + "x" * 80, "fix": ""} for i in range(20000)]}
    r = agents[1].call("/api/v1/agent/report", {"key": "big", "doc": big}, timeout=120)
    check(r.get("ok"), f"size: 20k-finding report refused: {r}")
    t1 = time.time(); ctl.run_cycle("stress-big"); cyc = time.time() - t1
    check(cyc < 60, f"size: cycle with a 20k-finding host took {cyc:.1f}s")
    huge = b'{"key":"x","doc":"' + b"a" * (9 * 1024 * 1024) + b'"}'
    ts_, n_ = int(time.time()), os.urandom(8).hex()
    try:
        urllib.request.urlopen(urllib.request.Request(url + "/api/v1/agent/report", data=huge, method="POST", headers={"X-Lab-Host": "host001", "X-Lab-Ts": str(ts_), "X-Lab-Nonce": n_,
                               "X-Lab-Sig": crypto.sign(ctl.store.secret_of("host001"), "POST", "/api/v1/agent/report", ts_, n_, huge)}), timeout=30)
        check(False, "size: 9 MB body accepted")
    except urllib.error.HTTPError as e:
        e.close()
        check(e.code == 413, f"size: 9 MB body answered {e.code}")
    except OSError:
        pass                                    # server closed the connection without reading 9 MB: also a refusal
    t1 = time.time(); body = metrics.render(ctl); mt = time.time() - t1
    check(mt < 5 and body.count("lab_host_up{") == N, f"metrics: {body.count('lab_host_up{')} hosts in {mt:.2f}s")

    # ------------------------------------------------------------ 5. runtime telemetry at fleet scale (services, detections, activity, Loki)
    import mocks
    loki = mocks.Loki()
    import datetime as _dt
    with ctl.activity.lock:                                            # atomically: entries from here on must all reach Loki
        ctl.activity.loki_url = loki.url
        since = _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")
    miners = {a.host for a in agents[::7]}
    t1 = time.time()

    def runtime_payload(ag, rnd, miner):
        svcs = [{"name": f"svc{j}", "kind": "systemd" if j % 3 else "docker", "cpu": (j % 5) * 0.01 + rnd * 0.001, "mem": j * 1048576, "procs": 1 + j % 4,
                 "threads": 2, "gpu_mem": 0} for j in range(60)]
        sus = [{"kind": "miner.pool", "service": "svc9", "svc_kind": "docker", "comm": "kswapd0", "pid": 4242, "evidence": "connected to mining-pool port 10.0.0.9:3333", "cpu": 3.8}] if miner else []
        return {"agent_version": "1.1", "os": "Linux", "capabilities": {}, "stats": {"mem_total": 8e9, "mem_avail": 4e9, "uptime": 1000 + rnd * 60, "runtime": {
            "procs": 300, "threads": 900, "ncpu": 8, "pid_max": 32768, "forks_ps": 4.0, "services": svcs, "suspects": sus, "top_comm": ["bash", 10],
            "net": [{"iface": "eth0", "rx_bps": 1e5, "tx_bps": 1e4}], "disk": [{"dev": "sda", "read_bps": 1.0, "write_bps": 2.0}],
            "containers": [f"c{rnd % 3}"], "failed_units": []}}}

    errs5 = []

    def runtime_loop(ag):
        for rnd in range(6):
            try:
                ag.call("/api/v1/agent/poll", runtime_payload(ag, rnd, ag.host in miners and rnd < 3))
            except Exception as e:
                errs5.append(f"{ag.host}: {e}")
    loki.down = True                                  # Loki is down when the storm starts and comes back after 1.5 s
    threading.Timer(1.5, lambda: setattr(loki, "down", False)).start()
    pusher_stop = threading.Event()
    pusher = threading.Thread(target=ctl.activity.run_pusher, args=(pusher_stop, 0.2), daemon=True)
    pusher.start()
    th = [threading.Thread(target=runtime_loop, args=(a,)) for a in agents]
    [x.start() for x in th]; [x.join() for x in th]
    time.sleep(2.0)                                   # past the outage: the pusher must drain the backlog by itself
    pusher_stop.set(); pusher.join(timeout=30)
    while ctl.activity.queue:
        ctl.activity.push_once()
    check(not errs5, f"runtime: {len(errs5)} poll errors, first {errs5[:2]}")
    raised = {h for h, hs in ctl.store.state["hosts"].items() if any(k.startswith("miner.pool") for k in (hs.get("rt") or {}).get("active", {}))}
    det_acts = [r for r in ctl.activity.tail(100000, kind="detection", since=since) if "crypto miner" in r["msg"] and not r["msg"].startswith("cleared")]
    check({r["host"] for r in det_acts} == miners, f"runtime: detections on {len({r['host'] for r in det_acts})} hosts, expected the {len(miners)} miners")
    check(not raised, f"runtime: {len(raised)} miner detections still active after 3 clean polls")
    t2 = time.time(); body = metrics.render(ctl); mt = time.time() - t2
    nsvc = body.count("lab_service_cpu_cores{")
    check(nsvc >= N * 60 and mt < 10, f"runtime: {nsvc} service series rendered in {mt:.2f}s ({len(body) // 1024} KB)")
    lines = Path(cfg["data_dir"], "activity.jsonl").read_text().splitlines()
    bad = sum(1 for l in lines if not l.startswith("{") or not l.endswith("}"))
    check(bad == 0, f"activity: {bad} torn lines under concurrency")
    got = {v[1] for _, v in loki.lines()}
    missing = [r for r in ctl.activity.tail(100000, since=since) if f"[{r['severity']}] {r['kind']}: {r['msg']}" not in got]
    check(not missing and ctl.activity.stats["dropped"] == 0, f"loki: {len(missing)} lines missing after the outage, {ctl.activity.stats['dropped']} dropped")
    check(ctl.activity.stats["errors"] >= 1, "loki: the outage was never hit (test did not exercise retry)")
    loki.close()
    print(f"runtime: {N} hosts x 60 services x 6 polls in {time.time() - t1:.1f}s; metrics {len(body) // 1024} KB in {mt * 1000:.0f} ms; "
          f"{len(lines)} activity lines; loki got {len(loki.lines())} lines, {ctl.activity.stats['errors']} failed pushes during the outage")

    # ------------------------------------------------------------ invariants
    ok, n, bad = ctl.store.verify_ledger()
    check(ok, f"ledger chain broken at line {bad}")
    ev_schema, act_schema = labbridge.load_schema("event"), labbridge.load_schema("action")
    ids, nev = set(), 0
    for f in Path(cfg["spool"]).glob("events-*.jsonl"):
        for line in f.read_text().splitlines():
            e = json.loads(line); nev += 1
            check(not labbridge.validate(e, ev_schema), f"spool: invalid event {e}")
            check(e["id"] not in ids, f"spool: duplicate id {e['id']}")
            ids.add(e["id"])
    for r in ctl.store.state["actions"].values():
        check(not labbridge.validate(ctl.store.action_doc(r), act_schema), f"invalid action doc {r['action']['id']}")
    print(f"invariants: ledger {n} records intact, {nev} spool events valid and unique, {len(ctl.store.state['actions'])} action docs valid")
    stop.set()
    shutil.rmtree(t, ignore_errors=True)
    print(f"stress {'PASSED' if not fails else 'FAILED (%d)' % len(fails)} in {time.time() - t0:.1f}s")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())

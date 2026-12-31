#!/usr/bin/env python3
"""Stress / robustness checks for the lab glue. Stdlib only.

    python3 tests/e2e/stress.py              # moderate (CI, ~1 min)
    LAB_STRESS=5 python3 tests/e2e/stress.py # 5x the volume

1. Concurrent producers: backup emitters run as many parallel processes appending
   to ONE spool file. Every line must be whole, valid lab.event/1, and none may be lost.
2. Fleet scale: N hosts x M findings through events (with churn), actions and packet, within a time budget.
3. Scanner scale: masscan -oJ (one record per port, trailing comma) and nuclei JSONL with junk lines.
4. Spool scale: a large spool with corrupt lines through status/backup.
5. Fuzz: truncated / mangled documents into every bridge command; a clean error is fine, a traceback is not.
"""
import json
import os
import random
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "bridge"))
import labbridge as lb  # noqa: E402

K = max(1, int(os.environ.get("LAB_STRESS", "1")))
PY = sys.executable
BRIDGE = [PY, "-I", str(ROOT / "bridge" / "labbridge.py")]
rnd = random.Random(1234)
FAILS = []


def check(name, ok, detail=""):
    print(("ok   " if ok else "FAIL ") + name + (f"  ({detail})" if detail else ""))
    if not ok:
        FAILS.append(name)


def bridge(*args, timeout=300):
    t = time.time()
    r = subprocess.run(BRIDGE + [str(a) for a in args], capture_output=True, text=True, timeout=timeout)
    return r, time.time() - t


# ---------------------------------------------------------------- 1. concurrent producers
def producers(tmp):
    spool = Path(tmp, "spool"); spool.mkdir()
    env = {**os.environ, "LAB_SPOOL": str(spool)}
    per, procs = 10 * K, 12
    bk = ["bash", "-c", f"for i in $(seq {per}); do {PY} -I {ROOT}/svc/backup/lib/emit_event.py backup.completed files=$i; done"]
    jobs = [bk] * procs
    t = time.time()
    with ThreadPoolExecutor(max_workers=len(jobs)) as ex:
        rcs = list(ex.map(lambda c: subprocess.run(c, env=env, capture_output=True).returncode, jobs))
    lines = [l for f in spool.glob("events-*.jsonl") for l in f.read_text().splitlines()]
    bad = [l for l in lines if lb.validate(json.loads(l), lb.load_schema("event"))] if all(l.startswith("{") and l.endswith("}") for l in lines) else ["torn line"]
    want = per * len(jobs)
    check("concurrent producers: no torn/invalid lines, none lost", not any(rcs) and not bad and len(lines) == want,
          f"{len(lines)}/{want} events from {len(jobs)} processes in {time.time() - t:.1f}s")
    ids = [json.loads(l)["id"] for l in lines]
    check("concurrent producers: event ids unique", len(set(ids)) == len(ids), f"{len(ids) - len(set(ids))} duplicate(s)")
    r, dt_ = bridge("status", "--spool", spool)
    check("status over concurrent spool", r.returncode == 0 and f"{want} event(s)" in r.stdout, f"{dt_:.2f}s")


# ---------------------------------------------------------------- 2. fleet scale
AREAS = ["perms", "docker", "ssh", "llama", "updates", "network", "config", "gpu", "secrets"]
TEXTS = {"perms": "/home/u/.env{} is readable by group/other (mode 644)", "docker": "container c{} mounts docker.sock (= root on the host)",
         "ssh": "sshd PasswordAuthentication is enabled {}", "llama": "llama endpoint e{} answers WITHOUT an API key from this host",
         "updates": "{} pending security package updates", "network": "Redis (port 6379) listens on ALL interfaces {}",
         "config": "/srv/{}/.env: REQUIRE_API_KEY=false", "gpu": "GPU {} is thermally throttling", "secrets": "/home/u/{}.env holds 2 secret-valued variables"}


def fleet(n_hosts, n_find):
    docs = []
    for i in range(n_hosts):
        host = f"host{i:04d}"
        fs = []
        for j in range(n_find):
            a = AREAS[j % len(AREAS)]
            txt = TEXTS[a].format(j)
            fs.append({"id": lb.h(host, a, txt), "severity": rnd.choice(["HIGH", "MED", "LOW", "INFO"]), "area": a, "text": txt, "fix": "x"})
        docs.append({"schema": "lab.audit/1", "tool": "stress", "collected_at": "2026-11-26T00:00:00Z", "host": host,
                     "facts": {"ips": f"eth0=10.{i // 250}.{i % 250}.1/24", "role": "stress"},
                     "software": [{"kind": "product", "name": "openssl", "version": "3.0.13"}],
                     "listeners": [{"proto": "tcp", "port": 22, "scope": "ALL-IFACES"}, {"proto": "tcp", "port": 8080, "scope": "loopback"}],
                     "findings": fs})
    return docs


def fleet_scale(tmp):
    n_hosts, n_find = 60 * K, 150
    prev = fleet(n_hosts, n_find)
    new = json.loads(json.dumps(prev))
    churn = 0
    for d in new:
        d["collected_at"] = "2026-11-27T00:00:00Z"
        for _ in range(n_find // 10):
            d["findings"].pop(rnd.randrange(len(d["findings"]))); churn += 1
    p, n = Path(tmp, "prev"), Path(tmp, "new"); p.mkdir(); n.mkdir()
    for d in prev:
        Path(p, d["host"] + ".json").write_text(json.dumps(d))
    for d in new:
        Path(n, d["host"] + ".json").write_text(json.dumps(d))
    r, t = bridge("events", p, n)
    ev = [json.loads(l) for l in r.stdout.splitlines()]
    check("events at fleet scale", r.returncode == 0 and len(ev) == churn and all(e["type"] == "finding.resolved" for e in ev),
          f"{n_hosts} hosts x {n_find} findings, {len(ev)}/{churn} resolved in {t:.1f}s")
    check("events within budget", t < 30 * K, f"{t:.1f}s")
    r, t = bridge("actions", n)
    acts = [json.loads(l) for l in r.stdout.splitlines()]
    ok = r.returncode == 0 and acts and all(a["tier"] <= 2 and a["requires_approval"] == (a["tier"] >= 2) and a["status"] == "proposed" for a in acts)
    check("actions at fleet scale obey the tier policy", ok, f"{len(acts)} proposals in {t:.1f}s")
    r, t = bridge("packet", n, "--max", "12")
    per_host = len(r.stdout) / max(1, n_hosts)
    check("packet stays ~1 KB per host at scale", r.returncode == 0 and per_host < 2200, f"{per_host:.0f} B/host in {t:.1f}s")
    r, t = bridge("watchlist", n)
    check("watchlist merges a fleet", r.returncode == 0 and r.stdout.count("- name:") == 1, f"{t:.1f}s")
    return n


# ---------------------------------------------------------------- 3. scanner scale
def scanners(tmp, audits):
    n_ip, ports = 60 * K, 300
    recs = [f'{{   "ip": "10.{i // 250}.{i % 250}.1",   "timestamp": "1785604781", "ports": [ {{"port": {p}, "proto": "tcp", "status": "open", "reason": "syn-ack", "ttl": 64}} ] }}'
            for i in range(n_ip) for p in range(1, ports + 1)]
    m = Path(tmp, "masscan.json"); m.write_text("[\n" + "\n,\n".join(recs) + "\n,\n]\n")
    r, t = bridge("scan", m, audits)
    docs = [json.loads(l) for l in r.stdout.splitlines()]
    check("masscan at scale groups per IP", r.returncode == 0 and len(docs) == n_ip and all(d["host"].startswith("host") for d in docs),
          f"{len(recs)} records -> {len(docs)} host docs in {t:.1f}s")
    lines = []
    for i in range(20000 * K):
        if i % 50 == 0:
            lines.append("[INF] not json at all")
        lines.append(json.dumps({"template-id": f"t{i % 97}", "info": {"name": f"n{i % 97}", "severity": rnd.choice(["critical", "high", "medium", "low", "info", "weird"])},
                                 "host": f"10.0.{i % 250}.1", "port": "80", "ip": f"10.0.{i % 250}.1", "matched-at": f"http://10.0.{i % 250}.1/p{i}"}))
    nf = Path(tmp, "nuclei.jsonl"); nf.write_text("\n".join(lines) + "\n{truncated")
    r, t = bridge("nuclei", nf, "--audit", audits)
    docs = [json.loads(l) for l in r.stdout.splitlines()]
    bad = [d for d in docs if lb.validate(d, lb.load_schema("audit"))]
    check("nuclei at scale with junk lines", r.returncode == 0 and docs and not bad, f"{len(lines)} lines -> {len(docs)} hosts in {t:.1f}s")


# ---------------------------------------------------------------- 4. spool scale
def spool_scale(tmp):
    sp = Path(tmp, "bigspool"); sp.mkdir()
    n = 50000 * K
    with open(sp / "events-20261126.jsonl", "w") as f:
        for i in range(n):
            if i % 100 == 0:
                f.write("{corrupt\n")
            f.write(json.dumps({"schema": "lab.event/1", "id": f"{i:016x}", "ts": f"2026-11-{1 + i % 26:02d}T00:00:00Z", "source": "backup",
                                "type": "backup.completed" if i % 9 else "backup.failed", "host": f"h{i % 40}"}) + "\n")
    r, t = bridge("status", "--spool", sp)
    check("status over a large spool skips corrupt lines", r.returncode == 0 and f"{n} event(s)" in r.stdout, f"{n} events in {t:.1f}s")
    r, t = bridge("backup", sp, "--now", "2026-11-27T00:00:00Z")
    check("backup over a large spool", r.returncode == 0 and len(r.stdout.splitlines()) == 40, f"{t:.1f}s")


# ---------------------------------------------------------------- 5. fuzz
def fuzz(tmp):
    good = (ROOT / "tests/fixtures/audit-sample.json").read_text()
    cmds = [["watchlist"], ["packet"], ["actions"], ["events", str(ROOT / "tests/fixtures/audit-sample.json")], ["scan", None], ["nuclei"], ["validate", None, "audit"]]
    crashes = []
    variants = [good[:n] for n in range(0, len(good), max(1, len(good) // 40))] + ["", "null", "[]", "{}", "﻿" + good, good.replace('"findings"', '"findingz"'),
                good.replace('"HIGH"', '"CRITICAL"'), '{"schema":"lab.audit/1"}', '[{"ip":"1.2.3.4"}]', '{"ports":[{"port":"x"}]}', "\x00\xff garbage"]
    for i, v in enumerate(variants):
        f = Path(tmp, f"fz{i}.json"); f.write_text(v, errors="replace")
        for c in cmds:
            args = [a if a is not None else str(f) for a in c]
            if c[0] in ("watchlist", "packet", "actions", "nuclei"):
                args.append(str(f))
            elif c[0] == "events":
                args.append(str(f))
            elif c[0] == "scan":
                args = ["scan", str(f), str(ROOT / "tests/fixtures/audit-sample.json")]
            r = subprocess.run(BRIDGE + args, capture_output=True, text=True, timeout=60)
            if "Traceback" in r.stderr:
                crashes.append((c[0], i, r.stderr.strip().splitlines()[-1]))
    check("fuzz: no tracebacks from malformed input", not crashes, f"{len(variants) * len(cmds)} runs" + (f"; first: {crashes[0]}" if crashes else ""))


def main():
    t0 = time.time()
    with tempfile.TemporaryDirectory() as tmp:
        producers(tmp)
        audits = fleet_scale(tmp)
        scanners(tmp, audits)
        spool_scale(tmp)
        fuzz(tmp)
    print(f"\nstress (LAB_STRESS={K}) finished in {time.time() - t0:.0f}s: {len(FAILS)} failure(s)")
    sys.exit(1 if FAILS else 0)


if __name__ == "__main__":
    main()

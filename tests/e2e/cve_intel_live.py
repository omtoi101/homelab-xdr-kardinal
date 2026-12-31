#!/usr/bin/env python3
"""Live cve-intel <-> bridge round trip (interactions #1 and #2), driven by scripts/e2e.sh.

    python3 tests/e2e/cve_intel_live.py OUTDIR AUDIT.json...

1. `bridge watchlist` turns the audit inventories into watchlist entries, merged into cve-intel's
   shipped watchlist exactly as an operator would (config/watchlist.yaml, seeded at startup).
2. Three advisories go through cve-intel's REAL pipeline (normalise, watchlist match, score, tier):
   one for software every host runs, one for llama.cpp (watched ONLY because of the bridge's entries),
   one for software nobody runs.
3. cve-intel's REAL API is served by uvicorn with API_TOKEN set; `bridge cve --base` reads it with the
   bearer token, without the token (must be refused) and correlates the matches back to hosts.
Writes OUTDIR/cve.json (lab.audit/1 docs) for the next pipeline steps. Exits non-zero on any mismatch.
Needs: pip install -r svc/cve-intel/requirements.txt. Touches nothing outside a temp dir; no network.
"""
import asyncio
import json
import os
import secrets
import socket
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CVE = ROOT / "svc" / "cve-intel"
BRIDGE = [sys.executable, "-I", str(ROOT / "bridge" / "labbridge.py")]
TOKEN = secrets.token_hex(24)


DEBUG = []


def fail(msg):
    print(f"FAIL cve-intel live: {msg}", file=sys.stderr)
    for line in DEBUG:
        print("     " + line, file=sys.stderr)
    sys.exit(1)


def advisory(cve_id, vendor, product, title, score, vector):
    return {"cveMetadata": {"cveId": cve_id, "state": "PUBLISHED", "datePublished": "2026-11-20T00:00:00.000Z"},
            "containers": {"cna": {"title": title, "descriptions": [{"lang": "en", "value": title + ". Allows remote code execution without authentication."}],
                                   "metrics": [{"cvssV3_1": {"baseScore": score, "baseSeverity": "CRITICAL", "vectorString": vector}}],
                                   "affected": [{"vendor": vendor, "product": product, "versions": [{"version": "1.0", "status": "affected"}]}]}}}


def free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p


async def main(out, audits):
    import bcrypt
    os.environ.update({"API_TOKEN": TOKEN, "SECRET_KEY": secrets.token_hex(32), "DISCORD_DRY_RUN": "true",
                       "ADMIN_PASSWORD_HASH": bcrypt.hashpw(b"e2e-only", bcrypt.gensalt(rounds=4)).decode()})
    for k in ("GITHUB_TOKEN", "GH_TOKEN", "NVD_API_KEY"):
        os.environ.pop(k, None)
    sys.path.insert(0, str(CVE))
    import uvicorn
    import yaml
    from app.api import create_app
    from app.collectors.types import RawRecord
    from app.config import WatchlistFile, load_config
    from app.database.storage import Database
    from app.processing.pipeline import Pipeline

    # 1. bridge watchlist -> merged into the shipped watchlist (cve-intel validates it with extra="forbid")
    wl = subprocess.run(BRIDGE + ["watchlist", *audits, "--multiplier", "1.0"], capture_output=True, text=True)
    if wl.returncode:
        fail("bridge watchlist: " + wl.stderr)
    generated = WatchlistFile.model_validate(yaml.safe_load(wl.stdout))
    loaded = load_config(CVE / "config" / "config.yaml")
    loaded.watchlist.entries.extend(generated.entries)

    with tempfile.TemporaryDirectory() as tmp:
        db = Database(Path(tmp) / "cve-intel.db", wal_mode=loaded.config.database.wal_mode)
        await db.connect(); await db.initialize()
        pipe = Pipeline(loaded, db, workers=1)
        await pipe.start()
        net = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"
        cases = [("CVE-2026-90001", "openssl", "openssl", "OpenSSL heap overflow in TLS handshake", 9.8, net),
                 ("CVE-2026-90002", "ggml-org", "llama.cpp", "llama.cpp server RPC deserialisation flaw", 9.6, net),
                 ("CVE-2026-90003", "acme", "acme widget cms", "Acme Widget CMS template injection", 9.1, net)]
        outcomes = {}
        for cid, vendor, product, title, score, vec in cases:
            o = await pipe.ingest(RawRecord(source_id="cvelist", external_id=cid, payload=advisory(cid, vendor, product, title, score, vec), cve_ids=[cid]), "cvelist")
            outcomes[cid] = o
        await pipe.stop()

        # 3. real API, real auth
        app = create_app(loaded, db)
        port = free_port()
        server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning", lifespan="off"))
        task = asyncio.create_task(server.serve())
        for _ in range(100):
            if server.started:
                break
            await asyncio.sleep(0.05)
        base = f"http://127.0.0.1:{port}"
        env_tok = {**os.environ, "CVE_INTEL_TOKEN": TOKEN}
        env_none = {k: v for k, v in os.environ.items() if k != "CVE_INTEL_TOKEN"}
        def raw(q):
            import urllib.request
            req = urllib.request.Request(f"{base}/api/vulnerabilities?{q}", headers={"Authorization": "Bearer " + TOKEN})
            with urllib.request.urlopen(req, timeout=10) as resp:
                return [(i["display_id"], i.get("tier"), i.get("priority_score"), "mw=" + str(i.get("matched_watchlist")), "vendor=" + str(i.get("vendor")), "product=" + str(i.get("product"))) for i in json.load(resp)["items"]]
        try:
            all_rows = await asyncio.to_thread(raw, "limit=50")
            watched_rows = await asyncio.to_thread(raw, "limit=50&watched=true")
            denied = await asyncio.to_thread(subprocess.run, BRIDGE + ["cve", "--base", base], capture_output=True, text=True, env=env_none)
            r = await asyncio.to_thread(subprocess.run, BRIDGE + ["cve", "--base", base, "--min-priority", "0", "--audit", *audits], capture_output=True, text=True, env=env_tok)
        finally:
            server.should_exit = True
            await task
            await db.close()

    DEBUG.extend([f"api all: {all_rows}", f"api watched=true: {watched_rows}", "bridge stderr: " + r.stderr.strip()])
    if denied.returncode == 0 or "HTTP 401" not in denied.stderr:
        fail(f"bridge cve without a token must be refused (rc={denied.returncode}, {denied.stderr.strip()})")
    if r.returncode:
        fail("bridge cve: " + r.stderr)
    docs = [json.loads(l) for l in r.stdout.splitlines() if l.strip()]
    found = {(d["host"], f["text"].split()[0]) for d in docs for f in d["findings"]}
    hosts = {json.loads(Path(a).read_text(encoding="utf-8-sig"))["host"] for a in audits}
    ssl_hosts = {h for h, c in found if c == "CVE-2026-90001"}
    llama_hosts = {h for h, c in found if c == "CVE-2026-90002"}
    if not ssl_hosts:
        fail(f"openssl CVE matched no host (found {sorted(found)})")
    if not llama_hosts:
        fail(f"llama.cpp CVE (watched only via bridge watchlist) matched no host; found {sorted(found)}")
    if any(c == "CVE-2026-90003" for _, c in found):
        fail("an advisory for software nobody runs was attributed to a host")
    Path(out, "cve.json").write_text("\n".join(json.dumps(d, sort_keys=True) for d in docs) + "\n")
    print(f"ok   cve-intel live: {len(docs)} host doc(s); openssl -> {sorted(ssl_hosts)}, llama.cpp -> {sorted(llama_hosts)}; "
          f"unauthenticated read refused; hosts audited {sorted(hosts)}")


if __name__ == "__main__":
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    asyncio.run(main(sys.argv[1], sys.argv[2:]))

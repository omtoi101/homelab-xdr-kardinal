#!/usr/bin/env python3
"""Check what lab-audit.ps1 wrote on a real Windows host (CI: windows-latest). Stdlib only.

    python tests/e2e/check_windows_audit.py OUTDIR

The sidecar must: exist next to the report, have NO UTF-8 BOM (Windows PowerShell 5.1's Set-Content adds one and
json.loads rejects it), meet lab.audit/1, carry a software inventory (incl. the OS) and listeners (so the desktop
feeds bridge watchlist -> cve-intel and bridge scan), use a lower-case host like Linux `hostname`, and flow through
every bridge command. The report must be redacted the same way (no raw key-shaped strings).
"""
import glob
import json
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
BRIDGE = [sys.executable, "-I", os.path.join(ROOT, "bridge", "labbridge.py")]
fails = []


def check(name, ok, detail=""):
    print(("ok   " if ok else "FAIL ") + name + (f"  ({detail})" if detail else ""))
    if not ok:
        fails.append(name)


def main(out):
    js = sorted(glob.glob(os.path.join(out, "lab-audit-*.json")))
    md = sorted(glob.glob(os.path.join(out, "lab-audit-*.md")))
    check("report + sidecar written", bool(js and md), out)
    if not js:
        sys.exit(1)
    raw = open(js[0], "rb").read()
    check("sidecar has no UTF-8 BOM", not raw.startswith(b"\xef\xbb\xbf"))
    doc = json.loads(raw.decode("utf-8-sig"))
    r = subprocess.run(BRIDGE + ["validate", js[0], "audit"], capture_output=True, text=True)
    check("lab.audit/1 contract", r.returncode == 0, (r.stdout + r.stderr).strip()[-200:])
    check("host is lower-case", doc["host"] == doc["host"].lower(), doc["host"])
    names = {s["name"] for s in doc.get("software", [])}
    check("software inventory includes the OS", "windows" in names, ", ".join(sorted(names)))
    check("listeners present and well-formed", bool(doc.get("listeners")) and all(l["proto"] in ("tcp", "udp") and l["port"] >= 1 for l in doc["listeners"]),
          f"{len(doc.get('listeners', []))} listener(s)")
    ids = [f["id"] for f in doc["findings"]]
    check("finding ids unique 12-hex", len(set(ids)) == len(ids) and all(re.fullmatch(r"[0-9a-f]{12}", i) for i in ids), f"{len(ids)} finding(s)")
    text = open(md[0], encoding="utf-8-sig", errors="replace").read()
    check("report redacted (no raw sk-/ghp_ tokens)", not re.search(r"\bsk-[A-Za-z0-9]{20,}|\bghp_[A-Za-z0-9]{20,}", text))
    m = re.search(r"llama log search: \d+ file\(s\) in ([\d.,]+)s", text)
    secs = float(m.group(1).replace(",", ".")) if m else None
    check("llama log search is bounded (< 20 s)", secs is not None and secs < 20, f"{secs}s" if secs is not None else "line missing")
    for cmd in (["watchlist", js[0]], ["packet", js[0]], ["actions", js[0]], ["events", js[0], js[0]]):
        r = subprocess.run(BRIDGE + cmd, capture_output=True, text=True)
        check(f"bridge {cmd[0]} accepts it", r.returncode == 0 and "Traceback" not in r.stderr, r.stderr.strip()[-200:])
    r = subprocess.run(BRIDGE + ["watchlist", js[0]], capture_output=True, text=True)
    check("watchlist carries the Windows build", '"windows"' in r.stdout and re.search(r'"10\.0\.\d+', r.stdout) is not None)
    print(f"{len(fails)} failure(s)")
    sys.exit(1 if fails else 0)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    main(sys.argv[1])

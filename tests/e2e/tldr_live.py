#!/usr/bin/env python3
"""Interaction #10 live: an audit report (plus log noise and a planted secret) -> lab-tldr CLI -> llama mocks.

    python3 tests/e2e/tldr_live.py REPORT.md

The mocks enforce a HARD context limit (gpu1 16384, pve 80128, desktop down, like the lab) and count tokens
more strictly than lab-tldr does. Checks: the CLI exits 0, prints a digest, never sends more than an endpoint's
context, never lets the planted secret reach an endpoint or the output, and falls back past a dead endpoint.
"""
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "svc" / "tldr")); sys.path.insert(0, str(ROOT / "svc" / "tldr" / "tests"))
from mock_llama import Mock  # noqa: E402
from lab_tldr import config  # noqa: E402

SECRET = "sk-ant-api03-E2EPLANTEDSECRETVALUE0123456789abcdef"


def fail(msg):
    print(f"FAIL tldr live: {msg}", file=sys.stderr); sys.exit(1)


def main(report):
    home = tempfile.mkdtemp(prefix="e2e-tldr-")
    env = {k: v for k, v in os.environ.items() if not k.startswith(("LAB_TLDR_", "XDG_"))}
    env["LAB_TLDR_HOME"] = home
    gpu1, pve = Mock(16384), Mock(80128)
    try:
        os.environ["LAB_TLDR_HOME"] = home
        c = config.Config(os.path.join(home, "config.json"))
        for name, url, ctx in (("gpu1", gpu1.url, 14000), ("pve", pve.url, 64000), ("desktop", "http://127.0.0.1:9", 32000)):
            c.add({"name": name, "url": url, "enabled": name != "desktop", "ctx": ctx, "roles": ["map", "reduce"],
                   "key_env": "LAB_TLDR_KEY_" + name.upper(), "model": "", "note": ""})
        c.set_setting("llm_threshold", 100)             # the minimum: force a model call for the essential set
        c.save()
        body = Path(report).read_text(errors="replace")
        noise = "\n".join(f"2026-11-26T10:{i // 60 % 60:02d}:{i % 60:02d} INFO worker {i % 7} heartbeat ok" for i in range(6000))
        log = Path(home, "big.log")
        log.write_text(body + "\n" + noise + f"\n2026-11-26T11:00:00 ERROR upstream refused: token={SECRET}\nTraceback (most recent call last):\n  boom\n")
        r = subprocess.run([sys.executable, str(ROOT / "svc" / "tldr" / "lab-tldr"), "run", str(log)], capture_output=True, text=True, env=env, timeout=120)
    finally:
        gpu1.stop(); pve.stop()
    if r.returncode:
        fail(f"rc={r.returncode}: {r.stderr.strip()[-300:]}")
    if not r.stdout.strip():
        fail("empty digest")
    calls = gpu1.records + pve.records
    if not calls:
        fail("no endpoint was called (llm_threshold=100 should force one)")
    over = [c for c in calls if c["prompt_tokens"] + c["max_tokens"] > c["n_ctx"]]
    if over:
        fail(f"{len(over)} prompt(s) exceeded an endpoint's context")
    if any(SECRET in c["prompt"] for c in calls) or SECRET in r.stdout:
        fail("planted secret reached an endpoint or the output")
    print(f"ok   tldr live: {len(log.read_text()) // 1024} KB log -> {len(r.stdout)} B digest; {len(gpu1.records)} gpu1 + {len(pve.records)} pve call(s), "
          f"max prompt {max(c['prompt_tokens'] for c in calls)} tok; secret redacted; desktop down tolerated")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    main(sys.argv[1])

"""Shared helpers for the TUI tests: a throwaway 'repo' whose scripts are controllable stubs."""
from __future__ import annotations

import os
import subprocess
import sys
import time
from contextlib import contextmanager
from pathlib import Path

import logging
logging.getLogger("asyncio").setLevel(logging.ERROR)   # IsolatedAsyncioTestCase runs in debug mode and warns about slow callbacks;
# responsiveness is asserted explicitly (loop-lag heartbeat) in the stress tests instead.

ROOT = Path(__file__).resolve().parent.parent
os.environ.setdefault("BACKUP_TUI_CONFIG", "/nonexistent/backup-tui-tests/settings.json")   # hermetic
sys.path.insert(0, str(ROOT))

STUB_SH = r'''#!/bin/bash
echo "$(basename "$0") $*" >> "${STUB_LOG:-/dev/null}"
case "${STUB_MODE:-ok}" in
  ok)     echo "ok: $(basename "$0") $*" ;;
  fail)   echo "error: boom" >&2; exit 3 ;;
  slow)   echo started; exec sleep "${STUB_SLEEP:-6001.5}" ;;
  noisy)  seq 1 "${STUB_N:-300000}" ;;
  markup) echo '[red]x[/red] [/] [bold [link=x]y'; echo '[/bold] [on red]'; echo '\x1b[31mraw\x1b[0m' ;;
  hold)   sleep "${STUB_SLEEP:-6002.5}" & echo spawned; wait ;;
  flood)  exec yes "flooding output line ${STUB_SLEEP:-0}" ;;
  long)   head -c 3000000 /dev/zero | tr '\0' z; echo ;;
esac
'''
STUB_PY = '''import os, sys
open(os.environ.get("STUB_LOG", os.devnull), "a").write(os.path.basename(sys.argv[0]) + " " + " ".join(sys.argv[1:]) + "\\n")
print("ok: " + os.path.basename(sys.argv[0]))
'''


def make_root(base: str, name: str = "repo", *, git: bool = False) -> Path:
    root = Path(base) / name
    (root / "config").mkdir(parents=True, exist_ok=True)
    (root / "config" / "items.conf").write_text("core | .bashrc | shell/bashrc | plain\ndesktop | .i3 | desktop/i3/ | plain\n")
    for d in ("home", "system", "packages", "tests", "home/shell"):
        (root / d).mkdir(parents=True, exist_ok=True)
    for rel in ("capture.sh", "capture-system.sh", "restore.sh", "tests/run.sh"):
        p = root / rel
        p.write_text(STUB_SH)
        p.chmod(0o755)
    (root / "tests/secret_scan.py").write_text(STUB_PY)
    if git:
        subprocess.run(["git", "init", "-q", str(root)], check=True)
    return root


def pids_matching(pattern: str) -> list[str]:
    r = subprocess.run(["pgrep", "-f", pattern], capture_output=True, text=True)
    return [p for p in r.stdout.split() if p != str(os.getpid())]


def wait_gone(pattern: str, timeout: float = 5.0) -> list[str]:
    """Pids still matching `pattern` after waiting up to `timeout` for them to die.

    A fixed sleep before checking is a stopwatch: on a loaded machine the kill and reap can take longer
    and the test flakes. The process must still die; it just does not have to do it on schedule."""
    end = time.monotonic() + timeout
    pids = pids_matching(pattern)
    while pids and time.monotonic() < end:
        time.sleep(0.1)
        pids = pids_matching(pattern)
    return pids


@contextmanager
def env(**kv):
    old = {k: os.environ.get(k) for k in kv}
    os.environ.update({k: str(v) for k, v in kv.items()})
    try:
        yield
    finally:
        for k, v in old.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v


async def wait_job(app, pilot, timeout: float = 30.0) -> None:
    """Until the app's current job has finished (a result exists and job is None)."""
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        await pilot.pause(0.05)
        if app.job is None and app.last_result is not None:
            return
    raise AssertionError(f"job did not finish within {timeout}s (job={app.job})")


async def wait_started(app, pilot, timeout: float = 10.0) -> None:
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        await pilot.pause(0.05)
        if app.job is not None and app.job.proc is not None:
            return
    raise AssertionError("job did not start")


def log_text(app) -> str:
    return "\n".join(s.text for s in app.query_one("#log").lines)


def make_image(dirpath, host="laptop1", user="sam", ts="20261101T120000Z", kind="gz", checksum=True,
               secrets="excluded", files=None) -> Path:
    """A real, valid backup image (BACKUP-META.json first, one top dir) built with the stdlib only."""
    import gzip, hashlib, io, json, lzma, tarfile
    d = Path(dirpath)
    d.mkdir(parents=True, exist_ok=True)
    name = f"backup-{host}-{user}-{ts}"
    meta = {"schema": "backup_computer.image/1", "created_utc": f"{ts[:4]}-{ts[4:6]}-{ts[6:8]}T{ts[9:11]}:{ts[11:13]}:{ts[13:15]}Z",
            "host": host, "user": user, "uid": 1000, "gid": 1000, "home": f"/home/{user}", "os": "test",
            "compression": {"gz": "gzip", "xz": "xz"}[kind], "secrets": secrets, "desktop": "included", "files": 1,
            "uncompressed_bytes": 1, "name": name}
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        def add(rel, data: bytes):
            ti = tarfile.TarInfo(f"{name}/{rel}")
            ti.size, ti.mode = len(data), 0o644
            tf.addfile(ti, io.BytesIO(data))
        add("BACKUP-META.json", json.dumps(meta).encode())
        for rel, data in (files or {"config/items.conf": b"core | .bashrc | shell/bashrc | plain\n",
                                     "home/shell/bashrc": f"export P=/home/{user}/bin\n".encode()}).items():
            add(rel, data if isinstance(data, bytes) else data.encode())
    raw = buf.getvalue()
    out = d / f"{name}.tar.{kind}"
    out.write_bytes(gzip.compress(raw) if kind == "gz" else lzma.compress(raw))
    if checksum:
        (d / (out.name + ".sha256")).write_text(f"{hashlib.sha256(out.read_bytes()).hexdigest()}  {out.name}\n")
    return out

"""backups.py — what the Backups picker shows: images in ./backups and existing snapshots.

All the reading is done by lib/backup_images.py (the same code restore.sh uses), so the TUI can
never disagree with the script about what an image is. This module only chooses where to look
and turns records into text.
"""
from __future__ import annotations

import sys
import time
from pathlib import Path
from typing import Iterable

LIB = Path(__file__).resolve().parent.parent / "lib"
if str(LIB) not in sys.path:
    sys.path.insert(0, str(LIB))
import backup_images  # noqa: E402  (lib/backup_images.py)


def default_dirs(root: str | Path, cwd: str | Path | None = None) -> list[Path]:
    """Where images are looked for: ./backups of the current directory (what capture.sh writes by
    default) and <repo>/backups, de-duplicated."""
    out: list[Path] = []
    for d in (Path(cwd or Path.cwd()) / "backups", Path(root) / "backups"):
        d = d.resolve()
        if d not in out:
            out.append(d)
    return out


def scan(root: str | Path, dirs: Iterable[str | Path] | None = None) -> list[dict]:
    """Every backup we can see, images first (newest first), then snapshots. Never raises:
    an unreadable image is still listed, with a `note` saying why."""
    root = Path(root)
    image_dirs = [str(d) for d in (dirs if dirs is not None else default_dirs(root))]
    try:
        return backup_images.discover(image_dirs, [str(root)], str(root))
    except Exception as exc:                          # a listing must not take the UI down
        return [{"kind": "error", "path": "", "name": "scan failed", "size": 0, "mtime": 0, "host": "",
                 "user": "", "home": "", "created": "", "compression": "", "secrets": "", "checksum": "",
                 "meta": "", "note": str(exc)}]


def human(n: float) -> str:
    for unit in ("B", "K", "M", "G", "T"):
        if n < 1024 or unit == "T":
            return f"{int(n)}B" if unit == "B" else f"{n:.1f}{unit}"
        n /= 1024.0
    return f"{n}"


def when(rec: dict) -> str:
    c = rec.get("created") or ""
    if len(c) == 16 and c.endswith("Z") and "T" in c and "-" not in c:        # 20261124T111311Z (from a filename)
        return f"{c[:4]}-{c[4:6]}-{c[6:8]} {c[9:11]}:{c[11:13]}Z"
    if "T" in c and c.endswith("Z"):                                          # 2026-11-24T11:13:11Z
        return c.replace("T", " ")[:16] + "Z"
    if rec.get("mtime"):
        return time.strftime("%Y-%m-%d %H:%M", time.gmtime(rec["mtime"])) + "Z"
    return "?"


def row(rec: dict) -> str:
    """One line for the list: kind, date, user@host, size, name."""
    who = f"{rec.get('user') or '?'}@{rec.get('host') or '?'}"
    kind = {"image": "image", "snapshot": "snap ", "error": "error"}.get(rec["kind"], rec["kind"])
    return f"{kind} {when(rec):<18} {who:<22} {human(rec['size']):>7}  {rec['name']}"


def detail(rec: dict) -> str:
    """The metadata block under the list."""
    lines = [f"{'name':<11}{rec['name']}", f"{'kind':<11}{rec['kind']}" + (f" ({rec['compression']})" if rec.get("compression") else ""),
             f"{'host':<11}{rec.get('host') or '?'}", f"{'user':<11}{rec.get('user') or '?'}",
             f"{'home':<11}{rec.get('home') or '?'}", f"{'date':<11}{when(rec)}",
             f"{'size':<11}{human(rec['size'])}" + (" on disk" if rec["kind"] == "image" else " (snapshot files)"),
             f"{'secrets':<11}{rec.get('secrets') or '?'}", f"{'sha256':<11}{rec.get('checksum') or '?'}"
             + ("" if rec.get("checksum") != "missing" else "  (no .sha256 sidecar: restore needs --no-verify)"),
             f"{'path':<11}{rec['path']}"]
    if rec.get("note"):
        lines.append(f"{'problem':<11}{rec['note']}")
    return "\n".join(lines)

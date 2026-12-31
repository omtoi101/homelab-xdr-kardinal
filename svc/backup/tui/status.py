"""status.py — the facts the dashboard shows. Plain functions, no UI, every call bounded.

Each helper swallows its own errors and returns a placeholder: a dashboard that
crashes because `git` is missing or the repo is not a checkout is worse than one
that says "unknown".
"""
from __future__ import annotations

import os
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

TOOLS = ("git", "python3", "shellcheck", "docker", "rsync", "ssh", "sudo", "claude", "pacman")
GIT_TIMEOUT = 3


def _git(root: Path, *args: str) -> str | None:
    try:
        r = subprocess.run(["git", "-C", str(root), *args], capture_output=True, text=True,
                           timeout=GIT_TIMEOUT, stdin=subprocess.DEVNULL, errors="replace")
    except (OSError, subprocess.SubprocessError):
        return None
    return r.stdout.strip() if r.returncode == 0 else None


def count_files(path: Path, limit: int = 100_000) -> int:
    """Files under `path`, bounded so a pathological tree cannot stall the UI."""
    n = 0
    try:
        for _, _, files in os.walk(path):
            n += len(files)
            if n >= limit:
                return limit
    except OSError:
        return 0
    return n


def manifest_classes(root: Path) -> dict[str, int]:
    """{class: item count} from config/items.conf; {} when the manifest is missing or unreadable."""
    out: dict[str, int] = {}
    try:
        for line in (root / "config" / "items.conf").read_text(errors="replace").splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "|" not in line:
                continue
            cls = line.split("|", 1)[0].strip()
            if cls.isidentifier():
                out[cls] = out.get(cls, 0) + 1
    except OSError:
        return {}
    return out


@dataclass
class Status:
    root: str
    is_repo: bool = False
    branch: str = "?"
    dirty: int | None = None
    last_commit: str = ""
    snapshot_files: dict[str, int] = field(default_factory=dict)
    classes: dict[str, int] = field(default_factory=dict)
    secrets_present: bool = False
    secrets_mode: str = ""
    secrets_ignored: bool | None = None
    tools: dict[str, bool] = field(default_factory=dict)
    config_dir_ok: bool = False

    def lines(self) -> list[tuple[str, str, str]]:
        """(label, text, level) where level is ok | warn | bad | info — the UI colours by level."""
        out: list[tuple[str, str, str]] = []
        out.append(("Config dir", self.root, "ok" if self.config_dir_ok else "bad"))
        if self.is_repo:
            d = "clean" if self.dirty == 0 else (f"{self.dirty} changed file(s)" if self.dirty is not None else "?")
            out.append(("Branch", f"{self.branch}  ({d})", "ok" if self.dirty == 0 else "warn"))
            if self.last_commit:
                out.append(("Last commit", self.last_commit, "info"))
        else:
            out.append(("Git", "not a git checkout", "warn"))
        if self.snapshot_files:
            out.append(("Snapshot", "  ".join(f"{k}/ {v}" for k, v in self.snapshot_files.items()) + "  files", "info"))
        if self.classes:
            out.append(("Manifest", "  ".join(f"{k} {v}" for k, v in self.classes.items()), "info"))
        else:
            out.append(("Manifest", "config/items.conf missing or empty", "bad"))
        if self.secrets_present:
            lvl = "ok" if self.secrets_ignored is not False and self.secrets_mode in ("700", "") else "bad"
            note = "gitignored" if self.secrets_ignored else ("NOT gitignored!" if self.secrets_ignored is False else "ignore status unknown")
            out.append(("secrets/", f"present · mode {self.secrets_mode or '?'} · {note} — never commit it", lvl))
        else:
            out.append(("secrets/", "not captured (run Capture with the secrets option)", "info"))
        missing = [t for t, ok in self.tools.items() if not ok]
        out.append(("Tools", ("missing: " + ", ".join(missing)) if missing else "all present", "warn" if missing else "ok"))
        return out


def collect(root: str | Path) -> Status:
    root = Path(root)
    st = Status(root=str(root))
    st.config_dir_ok = (root / "config" / "items.conf").is_file()
    st.tools = {t: shutil.which(t) is not None for t in TOOLS}
    st.classes = manifest_classes(root)
    for d in ("home", "system", "packages"):
        if (root / d).is_dir():
            st.snapshot_files[d] = count_files(root / d)
    sec = root / "secrets"
    if sec.is_dir():
        st.secrets_present = True
        try:
            st.secrets_mode = format(sec.stat().st_mode & 0o777, "o")
        except OSError:
            pass
    if shutil.which("git") and _git(root, "rev-parse", "--is-inside-work-tree") == "true":
        st.is_repo = True
        st.branch = _git(root, "rev-parse", "--abbrev-ref", "HEAD") or "?"
        porc = _git(root, "status", "--porcelain")
        st.dirty = None if porc is None else len([l for l in porc.splitlines() if l.strip()])
        st.last_commit = _git(root, "log", "-1", "--format=%h %s (%cr)") or ""
        if st.secrets_present:
            try:
                r = subprocess.run(["git", "-C", str(root), "check-ignore", "-q", "secrets/x"],
                                   timeout=GIT_TIMEOUT, stdin=subprocess.DEVNULL)
                st.secrets_ignored = r.returncode == 0
            except (OSError, subprocess.SubprocessError):
                st.secrets_ignored = None
    return st

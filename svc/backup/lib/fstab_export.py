#!/usr/bin/env python3
"""fstab_export.py — emit the network-filesystem mount line(s) from an fstab with
credentials stripped, so a desktop-sync client can install the same mount and never
carry a password across the sync.

Usage:
    fstab_export.py <fstab> [match-regex]

Selects every line whose filesystem type is cifs/nfs/nfs4/smbfs (or, when a
match-regex is given, every line it matches). For CIFS it drops any inline
username=/password=/user=/pass=/credentials= option and points credentials= at a
standard root-owned file the client writes by hand (fileserver-mount.sh). Prints a
short banner and the sanitised line(s); prints nothing and exits 0 when there is
nothing to export, so the caller can simply discard an empty result.
"""

from __future__ import annotations

import re
import sys

NET_FS = {"cifs", "smbfs", "nfs", "nfs4"}
CRED_OPT_NAMES = {"username", "user", "password", "pass", "credentials", "cred", "domain"}
CREDS_PATH = "/etc/lab/fileserver.smbcreds"

BANNER = (
    "# [lab-desktop] fileserver mount(s), exported from the source host with credentials stripped.\n"
    "# Install on this client as root (the lab agent never does — it has no root):\n"
    "#   sudo bash /opt/labagent/backup/fileserver-mount.sh\n"
    "# That writes " + CREDS_PATH + " (0600) from a prompt and adds the line(s) below to /etc/fstab.\n"
)


def _sanitise_options(fstype: str, options: str) -> str:
    kept = [o for o in options.split(",")
            if o and o.split("=", 1)[0].lower() not in CRED_OPT_NAMES]
    if fstype in ("cifs", "smbfs"):
        kept.append(f"credentials={CREDS_PATH}")
    return ",".join(kept) if kept else "defaults"


def export(fstab_text: str, match: str | None) -> str:
    pat = re.compile(match) if match else None
    lines: list[str] = []
    for raw in fstab_text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        fields = line.split()
        if len(fields) < 4:
            continue
        spec, mountpoint, fstype, options = fields[0], fields[1], fields[2], fields[3]
        dump = fields[4] if len(fields) > 4 else "0"
        passno = fields[5] if len(fields) > 5 else "0"
        selected = (fstype in NET_FS) if pat is None else bool(pat.search(line))
        if not selected:
            continue
        opts = _sanitise_options(fstype, options)
        lines.append(f"{spec}\t{mountpoint}\t{fstype}\t{opts}\t{dump} {passno}")
    if not lines:
        return ""
    return BANNER + "\n".join(lines) + "\n"


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        print(__doc__, file=sys.stderr)
        return 2
    try:
        text = open(argv[1], encoding="utf-8", errors="replace").read()
    except OSError:
        return 0  # no fstab here is not an error: nothing to export
    out = export(text, argv[2] if len(argv) > 2 else None)
    if out:
        sys.stdout.write(out)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))

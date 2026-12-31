#!/usr/bin/env python3
"""emit_event.py — append one lab.event/1 record for the backup service.  Stdlib only, Python 3.8+.

    LAB_SPOOL=/var/spool/lab emit_event.py backup.completed --subject capture files=193 skipped=4

Opt-in: with LAB_SPOOL unset it does nothing and exits 0. The record follows lab's contract
(contracts/event.schema.json on lab `main`): one JSON object per line in
$LAB_SPOOL/events-YYYYMMDD.jsonl, id = 16 hex chars, ts = UTC ISO, source "backup".

Rules (covered by tests):
  * It never raises into a backup. An unwritable spool is a warning on stderr and exit 0.
  * Counts and status only. Keys are [a-z_], values are short numbers/words with control characters
    removed. There is no way to attach a path, command output or a secret (lab's "redaction happens at the
    producer" invariant), and a value that looks like a path is rejected.
  * One write() of one short line on an O_APPEND file: concurrent producers cannot interleave.
  * Run under sudo (capture-system.sh), the file is handed back to the invoking user.
"""
import datetime as dt
import hashlib
import json
import os
import re
import socket
import sys
import time

TYPES = {"backup.completed": "INFO", "backup.failed": "MED"}     # type -> severity
KEY_RE = re.compile(r"^[a-z][a-z_]{0,30}$")
MAX_KEYS = 20
MAX_VALUE = 80


def clean_value(raw):
    """int for digits, otherwise a short string with control characters stripped; None if unacceptable."""
    v = "".join(c for c in raw if c.isprintable()).strip()
    if not v or len(v) > MAX_VALUE or "/" in v or "\\" in v:
        return None
    return int(v) if v.isdigit() and len(v) < 16 else v


def build(typ, subject, host, data, now=None):
    ts = (now or dt.datetime.now(dt.timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ")
    # time_ns + nonce: pids are recycled quickly in containers, and ts only has 1 s resolution
    ident = hashlib.md5("|".join([typ, host, subject, ts, str(os.getpid()), str(time.time_ns()), os.urandom(4).hex()]).encode()).hexdigest()[:16]
    ev = {"schema": "lab.event/1", "id": ident, "ts": ts, "source": "backup", "type": typ,
          "severity": TYPES[typ], "host": host, "subject": subject}
    if data:
        ev["data"] = data
    return ev


def append(spool, ev):
    os.makedirs(spool, exist_ok=True)
    path = os.path.join(spool, "events-%s.jsonl" % ev["ts"][:10].replace("-", ""))
    line = (json.dumps(ev, sort_keys=True) + "\n").encode()
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o644)
    try:
        os.write(fd, line)                                   # a single write: atomic for a line this short
        if os.geteuid() == 0 and os.environ.get("SUDO_UID", "").isdigit():
            try:
                os.fchown(fd, int(os.environ["SUDO_UID"]), int(os.environ.get("SUDO_GID", "-1") or -1))
            except OSError:
                pass
    finally:
        os.close(fd)
    return path


def main(argv):
    if len(argv) < 2 or argv[1] in ("-h", "--help"):
        print(__doc__, file=sys.stderr)
        return 2
    typ, rest = argv[1], argv[2:]
    if typ not in TYPES:
        print("emit_event: type must be one of %s" % ", ".join(sorted(TYPES)), file=sys.stderr)
        return 2
    spool = os.environ.get("LAB_SPOOL", "")
    if not spool:
        return 0                                            # opt-in: not configured, nothing to do
    subject, data = "backup", {}
    i = 0
    while i < len(rest):
        a = rest[i]
        if a == "--subject" and i + 1 < len(rest):
            subject = clean_value(rest[i + 1]) or "backup"
            i += 2
            continue
        if "=" in a:
            k, _, v = a.partition("=")
            val = clean_value(v)
            if KEY_RE.match(k) and val is not None and len(data) < MAX_KEYS:
                data[k] = val
        i += 1
    try:
        host = socket.gethostname().split(".")[0] or "unknown"
        append(spool, build(typ, str(subject), host, data))
    except Exception as exc:                                # never raise into a backup
        print("emit_event: could not write to %s (%s: %s)" % (spool, exc.__class__.__name__, exc), file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))

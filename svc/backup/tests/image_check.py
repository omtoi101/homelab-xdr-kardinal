"""Helpers for tests/run.sh that look INSIDE a backup image (stdlib only; exit 0 = yes).

    image_check.py contains IMAGE NEEDLE [--member-suffix S]   some file (matching S) holds NEEDLE
    image_check.py has-part IMAGE PART                         the archive has <top>/PART/...
    image_check.py first-member IMAGE                          the first member is BACKUP-META.json
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))
import backup_images as b  # noqa: E402


def main(a):
    cmd, img = a[0], a[1]
    with b.open_tar(img) as tf:
        if cmd == "first-member":
            return 0 if next(iter(tf)).name.endswith("/BACKUP-META.json") else 1
        if cmd == "has-part":
            return 0 if any(m.name.split("/")[1:2] == [a[2]] for m in tf) else 1
        if cmd == "contains":
            needle = a[2].encode()
            suffix = a[a.index("--member-suffix") + 1] if "--member-suffix" in a else ""
            for m in tf:
                if m.isfile() and m.name.endswith(suffix) and needle in tf.extractfile(m).read():
                    return 0
            return 1
    return 2


sys.exit(main(sys.argv[1:]))

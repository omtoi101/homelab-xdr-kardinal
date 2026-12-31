#!/usr/bin/env python3
"""The console on fake upstreams, with something on every page, for browser.mjs. Prints one JSON line (url, token, password, viewer)
and serves until its stdin closes. By hand: python3 svc/admin/tests/browser_server.py, then open the address it prints."""
import json
import os
import sys
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_admin import ADMIN, VIEW, Lab, auth  # noqa: E402


def backup(aid, host, state="awaiting", **args):
    a = {"playbook": "backup.schedule", "mode": "desktop", "enabled": True, "schedule": "daily", "home_key": "home-admin"}
    a.update(args)
    return {"id": aid, "host": host, "verb": "config.change", "tier": 1, "args": a, "state": state, "severity": "LOW", "area": "backup", "key": "backup",
            "lane": "lab", "finding": f"desktop look-and-feel sync on {host} changes", "rationale": "switched in the console", "executable": True,
            "rollback": "restores the previous timer state", "rollbackable": state == "executed", "kind": "action",
            "approval": {"by": "admin", "platform": "console", "at": "2026-12-01T00:00:00Z"} if state in ("executed", "rejected") else None}


def main():
    password = "correct horse battery"
    os.environ["LAB_ADMIN_PASSWORD_HASH"] = auth.hash_password(password)
    lab = Lab()
    up = lab.up
    os.environ["LABXDR_READ_TOKEN"] = up.read_token
    os.environ["CVE_INTEL_TOKEN"] = up.cve_token
    up.review_extra = [backup("b" * 12, "gpu1", role="publish"), backup("c" * 12, "homeserver", role="sync"),
                       backup("d" * 12, "pve", "executed", mode="full"), backup("e" * 12, "gpu1", "rejected", mode="claude", enabled=False)]
    keep = ("id", "host", "verb", "tier", "state", "severity", "finding", "lane")
    acts = [{k: a[k] for k in keep} for a in up.review_extra if a["state"] == "awaiting"]
    acts.append({"id": "a" * 12, "host": "gpu1", "verb": "file.chmod", "tier": 1, "state": "awaiting", "severity": "HIGH", "finding": "shadow readable", "lane": "security"})
    up.lab["headline"] = {"awaiting_approval": 3, "awaiting_lab": 2, "findings": {"HIGH": 1}}
    up.lab["xdr"]["open_actions"] = acts
    up.lab["xdr"]["hosts"]["gpu1"]["backup"] = {"modes": {"desktop": {"on": True, "scheduled": False}}}
    up.backup_modes = {"desktop": {"want": "daily", "scheduled": "daily", "current": False, "request": {"id": "b" * 12, "state": "awaiting"}}}
    sid, csrf = lab.login()
    code, d, _ = lab.req("/api/config/labxdr", {"settings": {"backup.hosts": {"gpu1": {"desktop": True}}, "backup.desktop_source": "gpu1"}}, sid, csrf)
    assert code == 200, d
    print(json.dumps({"url": lab.url, "token": ADMIN, "password": password, "viewer": VIEW}), flush=True)
    try:
        sys.stdin.read()
    finally:
        lab.close()


if __name__ == "__main__":
    with mock.patch.dict(os.environ):
        main()

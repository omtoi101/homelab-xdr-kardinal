#!/usr/bin/env python3
"""smoke.sh stage: the decision system end to end, on the running smoke copy, with a REAL agent (svc/xdr/agent/labagent.py
as this user) whose audit reflects real files (svc/xdr/tests/fake-audit.sh). Nothing is mocked between the browser's
calls and the file on disk:

  agent audit -> labxdr proposes file.chmod for two world-readable .env files -> the console (signed in with the admin
  password, CSRF + same origin) shows them in Needs you -> refused without the password and with a wrong one -> approve
  one with the password, reject the other -> labxdr refuses a second decision -> the agent's next poll runs only the
  approved change (mode 664 -> 600; the rejected file untouched) -> roll it back from the console (a new change, approved
  with the password again) -> the agent restores 664 -> every step is in the console's audit log.

Usage: smoke_decisions.py CONSOLE_URL ADMIN_PASSWORD_FILE AGENT_JSON WORK_DIR REPO_ROOT
AGENT_JSON is what `lab-xdr enroll HOST` printed (controller, host, secret). Stdlib only; exit 1 on any failure."""
import http.cookiejar
import json
import os
import stat
import subprocess
import sys
import time
import urllib.error
import urllib.request

console, pw_file, agent_json, work, repo = sys.argv[1:6]
PW = open(pw_file).read().strip()
fails = []


def check(name, ok, detail=""):
    print(("ok   " if ok else "FAIL ") + name + ("" if ok or not detail else f" ({detail})"))
    if not ok:
        fails.append(name)
    return ok


jar = http.cookiejar.CookieJar()
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
CSRF = {"v": ""}


def call(path, body=None, csrf=True):
    h = {"Accept": "application/json", "Origin": console}
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        h["Content-Type"] = "application/json"
        if csrf and CSRF["v"]:
            h["X-CSRF-Token"] = CSRF["v"]
    req = urllib.request.Request(console + path, data=data, headers=h, method="POST" if data is not None else "GET")
    try:
        with opener.open(req, timeout=30) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        with e:
            try:
                return e.code, json.loads(e.read() or b"{}")
            except ValueError:
                return e.code, {}


def mode(p):
    return oct(stat.S_IMODE(os.stat(p).st_mode))[2:]


# ---- a host with two world-readable .env files, and a real agent for it
cfg = json.load(open(agent_json))
host = cfg["host"]
home = os.path.join(work, "home")
envs = [os.path.join(home, d, ".env") for d in ("app-a", "app-b")]
for p in envs:
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w") as fh:
        fh.write("TOKEN=not-a-real-secret\n")
    os.chmod(p, 0o664)
adir = os.path.join(work, "agent")
os.makedirs(adir, exist_ok=True)
cfg.update(state_dir=os.path.join(adir, "state"), audit_script=os.path.join(repo, "svc/xdr/tests/fake-audit.sh"),
           audit_homes=[home], poll_seconds=10, llama=[])
apath = os.path.join(adir, "agent.json")
with open(apath, "w") as fh:
    json.dump(cfg, fh)
os.chmod(apath, 0o600)
with open(os.path.join(adir, "policy.json"), "w") as fh:
    json.dump({"allow_verbs": ["file.chmod"], "playbooks": [], "chmod_paths": [os.path.join(home, "*", ".env")]}, fh)


def agent_poll():
    r = subprocess.run([sys.executable, os.path.join(repo, "svc/xdr/agent/labagent.py"), "--config", apath, "once"],
                       capture_output=True, text=True, timeout=180, env=dict(os.environ, FAKE_HOSTNAME=host))
    if r.returncode != 0:
        print("     agent:", (r.stderr or r.stdout)[-400:])
    return r.returncode == 0


# ---- sign in to the console with the admin password, like the login page
code, d = call("/api/login", {"username": "admin", "password": PW})
check("console sign-in with the admin password", code == 200 and d.get("csrf"), code)
CSRF["v"] = d.get("csrf", "")

check("the agent's first poll uploads its audit", agent_poll())
want = {}
for _ in range(40):                                  # labxdr debounces a new report, then proposes; nudge it with a cycle
    call("/api/xdr/ops", {"op": "cycle"})
    time.sleep(3)
    code, rv = call("/api/xdr/review")
    for a in (rv.get("actions") or []) if code == 200 else []:
        if a.get("host") == host and a.get("verb") == "file.chmod" and a.get("state") in ("awaiting", "new"):
            p = (a.get("args") or {}).get("path")
            if p in envs:
                want[p] = a
    if len(want) == 2:
        break
check("labxdr proposed file.chmod for both files, shown in the console's Needs you", len(want) == 2, f"{len(want)} of 2")
if len(want) != 2:
    sys.exit(1)
check("console decisions are on (approval.console)", rv.get("console_decisions") is True)
a, b = want[envs[0]], want[envs[1]]
check("each is executable by the host's agent, with its finding and undo", a.get("executable") and a.get("finding") and a.get("rollback"))

# ---- the gates
code, _ = call("/api/xdr/decide", {"id": a["id"], "decision": "approve", "password": PW}, csrf=False)
check("no CSRF token: refused", code == 403, code)
bar = rv.get("password_from_tier")
check("labxdr says from which tier the password is asked (approval.console_password_from_tier)", bar in (0, 1, 2), bar)
if (a.get("tier") or 0) >= (bar if bar is not None else 0):
    code, d = call("/api/xdr/decide", {"id": a["id"], "decision": "approve"})
    check("no password: refused", code == 403, code)
else:                                                # below the bar a password-less decision is allowed: it would decide it
    print(f"     tier {a.get('tier')} is below labxdr's password tier {bar}: one click decides it (tested in svc/admin and svc/xdr)")
code, d = call("/api/xdr/decide", {"id": a["id"], "decision": "approve", "password": PW + "-wrong"})
check("wrong password: refused", code == 403 and "password" in d.get("error", ""), (code, d))
check("nothing ran yet", mode(envs[0]) == "664" and mode(envs[1]) == "664")

# ---- decide: approve one, reject the other
code, d = call("/api/xdr/decide", {"id": a["id"], "decision": "approve", "password": PW})
check("approve with the password", code == 200 and d.get("ok"), (code, d))
code, d = call("/api/xdr/decide", {"id": b["id"], "decision": "reject", "password": PW})
check("reject with the password", code == 200 and d.get("ok"), (code, d))
code, d = call("/api/xdr/decide", {"id": a["id"], "decision": "approve", "password": PW})
check("a decided change cannot be decided again", code == 409, (code, d))

state = {}
for _ in range(10):
    agent_poll()
    code, rv = call("/api/xdr/review")
    state = {x["id"]: x for x in rv.get("actions") or []}
    if state.get(a["id"], {}).get("state") == "executed":
        break
    time.sleep(2)
check("the agent ran the approved change", state.get(a["id"], {}).get("state") == "executed", state.get(a["id"], {}).get("result"))
check("  and the file is now 600", mode(envs[0]) == "600", mode(envs[0]))
check("the rejected change did not run (file still 664, state rejected)", mode(envs[1]) == "664" and state.get(b["id"], {}).get("state") == "rejected",
      (mode(envs[1]), state.get(b["id"], {}).get("state")))
ap = state.get(a["id"], {}).get("approval") or {}
check("the approval names the console and the user", ap.get("platform") == "console" and ap.get("by"), ap)

# ---- roll back from the console: a new change, approved with the password again
code, d = call("/api/xdr/decide", {"id": a["id"], "decision": "rollback", "password": PW})
check("roll back with the password (asks for approval like any change)", code == 200 and d.get("ok"), (code, d))
rb = None
for _ in range(10):
    code, rv = call("/api/xdr/review")
    rb = next((x for x in rv.get("actions") or [] if x.get("kind") == "rollback" and x.get("host") == host
               and x.get("state") in ("awaiting", "new")), None)
    if rb:
        break
    time.sleep(2)
check("the rollback waits in Needs you", rb is not None)
if rb:
    check("  and has not run before approval", mode(envs[0]) == "600")
    code, d = call("/api/xdr/decide", {"id": rb["id"], "decision": "approve", "password": PW})
    check("approve the rollback", code == 200 and d.get("ok"), (code, d))
    for _ in range(10):
        agent_poll()
        if mode(envs[0]) == "664":
            break
        time.sleep(2)
    check("the agent rolled the file back to 664", mode(envs[0]) == "664", mode(envs[0]))

# ---- every decision is in the console's audit log, and the chain verifies
code, d = call("/api/audit?n=100")
acts = [(e.get("action"), e.get("ok")) for e in d.get("entries") or []]
for want_act in ("xdr.approve", "xdr.reject", "xdr.rollback"):
    check(f"audit log has {want_act}", (want_act, True) in acts)
check("audit log records the refused attempts", ("xdr.approve", False) in acts)
check("audit hash chain intact", (d.get("chain") or {}).get("ok") is True)
print("     decisions:", "all ok" if not fails else f"{len(fails)} failed")
sys.exit(1 if fails else 0)

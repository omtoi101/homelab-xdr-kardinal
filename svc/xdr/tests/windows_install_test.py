"""The Windows "Add client" line for real: a live labxdr over HTTPS hands it out, Windows' own PowerShell 5.1 runs it, the agent
polls and delivers its audit as SYSTEM; then the update line in PowerShell 7, and the documented way to remove it all.
It installs for real (a scheduled task, a root certificate, C:\\ProgramData\\labagent), so it runs only on a throwaway Windows
machine as administrator: LABXDR_INSTALL_TEST=1 python svc\\xdr\\tests\\windows_install_test.py"""
import hashlib, json, os, re, shutil, ssl, subprocess, sys, tempfile, threading, time, types
from pathlib import Path

if os.name != "nt" or os.environ.get("LABXDR_INSTALL_TEST") != "1":
    sys.exit("only on a throwaway Windows machine, with LABXDR_INSTALL_TEST=1")
# the controller is made for Linux; the one module Windows lacks is the file lock, and nobody else writes here
sys.modules.setdefault("fcntl", types.SimpleNamespace(LOCK_EX=2, LOCK_SH=1, LOCK_NB=4, LOCK_UN=8, flock=lambda *a: None))
HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent)]
from labxdr import config, server  # noqa: E402
from labxdr.pipeline import Controller  # noqa: E402

DST = Path(r"C:\ProgramData\labagent")
t = tempfile.mkdtemp(prefix="labxdr-")


def step(name):
    print("ok  ", name, flush=True)


def ps(script, shell="powershell"):
    """Run a script the way a pasted line runs: in that shell, as this (administrator) user."""
    p = Path(t, "paste.ps1"); p.write_text(script + "\n", encoding="ascii")
    env = {k: v for k, v in os.environ.items() if k.upper() != "PSMODULEPATH"}      # as in a new window, not as PowerShell 7's child
    r = subprocess.run([shell, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(p)], env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                       stderr=subprocess.STDOUT, timeout=600)
    return r.returncode, r.stdout.decode("utf-8", "replace")


def ask(expr):
    rc, out = ps(f"ConvertTo-Json -Compress @({expr})")
    assert rc == 0, out
    return json.loads(out)


def wait(what, check, seconds):
    end = time.time() + seconds
    while time.time() < end:
        if check():
            return
        time.sleep(1)
    _, out = ps("Get-ScheduledTask labagent | Get-ScheduledTaskInfo | Format-List; Get-ChildItem C:\\ProgramData\\labagent -Recurse -Depth 2 | Select-Object FullName, Length | Format-Table -AutoSize | Out-String -Width 200")
    sys.exit(f"FAIL: {what} (waited {seconds} s)\n{out}\n{json.dumps(ctl.store.state['hosts'].get('ci-win'), indent=1)[:3000]}\n{json.dumps(ctl.activity.tail(20), indent=1)}")


def make_certs():
    run = lambda *a: subprocess.run(["openssl", *a], cwd=t, check=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    key = ("-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes")
    run("req", "-x509", *key, "-keyout", "ca.key", "-out", "ca.crt", "-days", "2", "-subj", "/CN=lab install test", "-addext", "keyUsage=critical,keyCertSign,cRLSign")
    run("req", *key, "-keyout", "leaf.key", "-out", "leaf.csr", "-subj", "/CN=x")
    Path(t, "leaf.ext").write_text("subjectAltName=IP:127.0.0.1\nauthorityKeyIdentifier=keyid\nbasicConstraints=CA:FALSE\n")
    run("x509", "-req", "-in", "leaf.csr", "-CA", "ca.crt", "-CAkey", "ca.key", "-CAcreateserial", "-days", "2", "-extfile", "leaf.ext", "-out", "leaf.crt")
    pem = Path(t, "ca.crt").read_text()
    Path(t, "ca.crt").write_text(pem, newline="\n")
    return hashlib.sha1(ssl.PEM_cert_to_DER_cert(pem)).hexdigest().upper()


assert not DST.exists(), f"{DST} exists: this is not a throwaway machine"
thumb = make_certs()
ctl = Controller(config.merge(config.DEFAULTS, {
    "listen": "127.0.0.1:0", "data_dir": os.path.join(t, "data"), "spool": os.path.join(t, "spool"), "inbox": os.path.join(t, "inbox"), "poll_seconds": 10,
    "intel": {"enabled": False}, "cve": {"enabled": False}, "triage": {"enabled": False}, "llama_endpoints": []}))
threading.Thread(target=server.serve, args=(ctl, threading.Event(), False, False), daemon=True).start()
while not getattr(ctl, "httpd", None):
    time.sleep(0.05)
tls = server.Server(("127.0.0.1", 0), server.Handler)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(os.path.join(t, "leaf.crt"), os.path.join(t, "leaf.key"))
tls.socket = ctx.wrap_socket(tls.socket, server_side=True)
threading.Thread(target=tls.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
os.environ.update(LAB_SCHEME="https", LABXDR_HTTPS_URL=f"https://127.0.0.1:{tls.server_address[1]}", LABXDR_TLS_CA=os.path.join(t, "ca.crt"))
host = lambda: ctl.store.state["hosts"].get("ci-win") or {}
agent_pids = lambda: ask("Get-CimInstance Win32_Process -Filter \"name='python.exe'\" | Where-Object { $_.CommandLine -like '*labagent.py*' } | ForEach-Object { $_.ProcessId }")

line = ctl.clients.mint("ci-win", "test")["windows_command"]
pinned = re.search(r"'([0-9a-f]{64})'", line).group(1)
rc, out = ps(line.replace(pinned, "0" * 64))
assert rc and "nothing was run" in out and not DST.exists(), out
step("a download that is not the pinned file does not run")

DST.mkdir(); subprocess.run(["icacls", str(DST), "/setowner", "*S-1-5-32-545"], check=True, stdout=subprocess.DEVNULL)
rc, out = ps(line)
assert rc and "not made by an administrator" in " ".join(out.split()), out
assert ctl.store.tokens(), "the token is still good"
shutil.rmtree(DST)
step("a folder somebody else prepared is refused, and the line still works")

rc, out = ps(line)
print(out)
assert rc == 0 and "enrolled this machine" in out and "labagent installed" in out, rc
secret = json.loads((DST / "agent.json").read_text())["secret"]
assert secret not in out and not ctl.store.tokens(), "the key is not printed; the token is used up"
wait("the agent's first poll", lambda: host().get("last_seen"), 90)
state = next(h for h in ctl.clients.view()["hosts"] if h["host"] == "ci-win")
assert (state["state"], state["tls"]) == ("current", True), state
assert re.fullmatch(r"[0-9a-f]{16}", host().get("machine") or ""), "two PCs under one name can be told apart"
step("Windows PowerShell 5.1: one pasted line enrolls and installs; the agent polls over HTTPS")
wait("the agent's first audit", lambda: host().get("last_audit"), 400)
step("the audit arrives")

py = ask("Get-ChildItem C:\\ProgramData\\labagent\\python-*\\python.exe | ForEach-Object { $s = Get-AuthenticodeSignature $_.FullName; [string]$s.Status; $s.SignerCertificate.Subject }")
assert py[0] == "Valid" and "Python Software Foundation" in py[1], py
for p in ("", r"\agent.json", r"\labagent.py", r"\python-*\python.exe"):
    who = ask(f"(Get-Acl (Resolve-Path 'C:\\ProgramData\\labagent{p}')).Access | ForEach-Object {{ $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value }}")
    assert set(who) == {"S-1-5-18", "S-1-5-32-544"}, (p, who)
assert ask("(Get-ScheduledTask labagent).Principal.UserId; [string](Get-ScheduledTask labagent).State") in (["SYSTEM", "Running"], ["S-1-5-18", "Running"])
assert ask(f"Test-Path Cert:\\LocalMachine\\Root\\{thumb}") == [True], "Windows trusts the lab's certificates"
assert not list(DST.glob("install-*")), "no leftovers"
step("its own signed Python, a folder only SYSTEM and administrators can open, the certificate trusted")

before, seen = agent_pids(), host()["last_seen"]
rc, out = ps(ctl.clients.view()["windows_update_command"], "pwsh")
print(out)
assert rc == 0 and "updating its client" in out and "fetching Python" not in out, rc
assert json.loads((DST / "agent.json").read_text())["secret"] == secret, "an update keeps the key"
wait("a poll after the update", lambda: host()["last_seen"] > seen + 12, 90)
after = agent_pids()
assert len(before) == len(after) == 1 and before != after, ("the old agent was replaced by the new one", before, after)
step("PowerShell 7: the update line replaces the running agent and keeps its key")

rc, out = ps("Stop-ScheduledTask labagent; Unregister-ScheduledTask labagent -Confirm:$false; Remove-Item -Recurse -Force C:\\ProgramData\\labagent")
assert rc == 0 and not DST.exists() and agent_pids() == [], out
step("the documented way to remove it leaves nothing running")
print("windows install: all passed")

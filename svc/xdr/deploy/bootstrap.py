# The part of the one-line installer that talks to labxdr: enrolls this machine, or recognises it, and fetches the client files.
# bootstrap.sh (Linux) and bootstrap.ps1 (Windows) both carry it: labxdr/client.py puts it in at their ENROLL_PY mark.
# So: ASCII only, no line that is just PY and none that starts with '@ (they would end it early).
# Arguments: CONTROLLER DIR REPLACE(0|1); LAB_TOKEN and LAB_CA in the environment. Writes the files and `version` into DIR.
import hashlib, hmac, json, os, re, secrets, socket, ssl, sys, time, urllib.error, urllib.request
controller, tmp, replace = sys.argv[1], sys.argv[2], sys.argv[3] == "1"
WINDOWS = os.name == "nt"
CONF = r"C:\ProgramData\labagent\agent.json" if WINDOWS else "/etc/labagent/agent.json"      # the folder is locked on Windows
CA = (os.environ.get("LAB_CA", "").strip() + "\n").lstrip("\n")
TLS = ssl.create_default_context(cadata=CA or None) if controller.startswith("https") else None


def die(msg):
    sys.exit("lab installer: " + msg)


def machine_id():
    """Tells two machines apart that were given one name: the same hash as labagent.py's, never the id itself."""
    try:
        if WINDOWS:
            import winreg
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Cryptography", 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as k:
                mid = winreg.QueryValueEx(k, "MachineGuid")[0]
        else:
            with open("/etc/machine-id") as fh:
                mid = fh.read()
    except OSError:
        return None
    return hashlib.sha256(b"lab-machine:" + mid.strip().encode()).hexdigest()[:16]


def mac(key, *parts):
    return hmac.new(key, "\n".join(parts).encode(), hashlib.sha256).hexdigest()


def call(path, who, key, payload):
    """(status, answer). The same signing as labagent.py: the key never travels, the answer is bound to this request."""
    body, ts, nonce = json.dumps(payload).encode(), str(int(time.time())), secrets.token_hex(8)
    digest = lambda b: hashlib.sha256(b).hexdigest()
    req = urllib.request.Request(controller + path, data=body, method="POST", headers={
        "Content-Type": "application/json", "X-Lab-Host": who, "X-Lab-Ts": ts, "X-Lab-Nonce": nonce,
        "X-Lab-Sig": mac(key, "POST", path, ts, nonce, digest(body))})
    try:
        with urllib.request.urlopen(req, timeout=60, context=TLS) as r:
            data, sig = r.read(), r.headers.get("X-Lab-Sig", "")
    except urllib.error.HTTPError as e:
        with e:
            try:
                return e.code, json.loads(e.read())
            except ValueError:
                return e.code, {}
    except OSError as e:
        die(f"cannot reach {controller}: {getattr(e, 'reason', e)}")
    if not hmac.compare_digest(sig, mac(key, "RESP", path, nonce, digest(data))):
        die("the controller's answer has a bad signature: refusing it")
    return 200, json.loads(data)


def unseal(key, box):
    sub = lambda label: hmac.new(key, label, hashlib.sha256).digest()
    nonce, ct = bytes.fromhex(box["n"]), bytes.fromhex(box["c"])
    if not hmac.compare_digest(hmac.new(sub(b"lab-seal/mac/1"), nonce + ct, hashlib.sha256).hexdigest(), box["t"]):
        die("the sealed key failed its integrity check")
    ks, i = b"", 0
    while len(ks) < len(ct):
        ks += hmac.new(sub(b"lab-seal/enc/1"), nonce + i.to_bytes(4, "big"), hashlib.sha256).digest()
        i += 1
    return bytes(a ^ b for a, b in zip(ct, ks))


def load(path):
    try:
        with open(path) as fh:
            d = json.load(fh)
        bytes.fromhex(d["secret"])
        return d if d["host"] else None
    except (OSError, ValueError, KeyError, TypeError):
        return None


def save(d):
    os.makedirs(os.path.dirname(CONF), mode=0o700, exist_ok=True)
    fd = os.open(CONF + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        json.dump(d, fh, indent=1)
    os.replace(CONF + ".tmp", CONF)


def bundle(d):
    return call("/api/v1/agent/client", d["host"], bytes.fromhex(d["secret"]), {})


token = os.environ.get("LAB_TOKEN", "")
m = re.fullmatch(r"([0-9a-f]{8})\.([0-9a-f]{32})\.([a-z0-9][a-z0-9_.-]{0,62})", token)
if token and not m:
    die("that is not an install token: copy the whole line again")
have, where = load(CONF), CONF
if not have and not WINDOWS and os.environ.get("SUDO_USER"):        # a rootless agent of this user: install-agent.sh adopts it
    import pwd
    where = os.path.join(pwd.getpwnam(os.environ["SUDO_USER"]).pw_dir, ".config/labagent/agent.json")
    have = load(where)
status, doc = bundle(have) if have else (0, {})
if status not in (0, 200, 401):
    die(f"labxdr answered HTTP {status}: {doc.get('error', '')}")
if status == 401 and "skew" in str(doc.get("error")):
    die("this machine's clock is more than 5 minutes off: fix it (" + ("Settings > Time & language > Sync now" if WINDOWS else "timedatectl set-ntp true") +
        "), then run the line again")
if status == 200 and m and m.group(3) != have["host"] and not replace:
    die(f"this machine is already enrolled as '{have['host']}' and that works, but this line is for '{m.group(3)}'.\n"
        f"  Meant another machine? Run it there. To rename this one, add " + ("-Replace before the closing }." if WINDOWS else "--replace before the closing quote."))
if status == 200 and not (m and m.group(3) != have["host"]):
    print(f"==> this machine is enrolled as '{have['host']}': updating its client", flush=True)
    if where == CONF and (have["controller"].rstrip("/"), have.get("tls_ca_pem", "")) != (controller, CA):
        have = {k: v for k, v in have.items() if k != "tls_ca_pem"}
        save(dict(have, controller=controller, **({"tls_ca_pem": CA} if CA else {})))
elif m:
    tid, key, host = m.group(1), bytes.fromhex(m.group(2)), m.group(3)
    status, res = call("/api/v1/agent/enroll", tid, key, {"hostname": socket.gethostname(), "machine": machine_id()})
    if status != 200 or not res.get("ok"):
        die(str(res.get("error") or f"labxdr answered HTTP {status}"))
    if os.path.exists(CONF):
        os.replace(CONF, CONF + time.strftime(".replaced-%Y%m%d-%H%M%S"))
    homes = (have or {}).get("audit_homes")
    have = dict(res["config"], secret=unseal(key, res["sealed"]).decode(), **({"audit_homes": homes} if homes else {}))
    save(have)                                      # kept now: if a later step fails, the same line simply continues
    print(f"==> enrolled this machine ({socket.gethostname()}) as '{have['host']}'", flush=True)
    status, doc = bundle(have)
    if status != 200:
        die(f"could not fetch the client files: HTTP {status} {doc.get('error', '')}")
elif have:
    die(f"the controller refuses this machine's key (enrolled here as '{have['host']}'): get a line for it from the\n"
        "  lab console (Hosts -> Add client) and run that")
else:
    die("this machine is not enrolled yet: get its line from the lab console (Hosts -> Add client)")
files = doc.get("files") or []
if hashlib.sha256(json.dumps(files, sort_keys=True, separators=(",", ":")).encode()).hexdigest() != doc.get("version"):
    die("the client bundle does not match its version")
for f in files:
    if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]*(/[A-Za-z0-9_][A-Za-z0-9_.-]*)*", f["src"]):
        die("unexpected path in the client bundle")
    p = os.path.join(tmp, f["src"])
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w", encoding="utf-8", newline="") as fh:
        fh.write(f["text"])
with open(os.path.join(tmp, "version"), "w") as fh:
    fh.write(doc["version"])

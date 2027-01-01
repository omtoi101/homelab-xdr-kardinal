#!/usr/bin/env bash
# The lab client's installer, as labxdr serves it at /install.sh (svc/xdr/labxdr/client.py fills in its address).
# Run the line from the lab console (Hosts -> Add client) or `lab-xdr install-command [HOST]`: it pins this file's sha256.
#
#   --token T      one-time install token: enrolls this machine under the token's host name
#   (no token)     updates or repairs the client already enrolled here
#   --replace      this machine is enrolled under another name that still works: give it the token's name instead
#   anything else  goes to install-agent.sh (--home DIR, --no-wazuh, --no-auto-update, --sync-now, ...)
#
# It downloads the client files over a signed call (no repo checkout, no key on the command line or on the wire), keeps
# the enrollment in /etc/labagent/agent.json and runs install-agent.sh from them.
set -euo pipefail
controller='@CONTROLLER@'
# the certificate authority the controller's HTTPS is checked with (public; empty: the system's, or plain http on this machine)
lab_ca='@LAB_CA@'
case "$controller" in http://*|https://*) ;; *) echo "this is the template: fetch it from labxdr (/install.sh)" >&2; exit 2 ;; esac
token=""; replace=0; rest=()
while [ $# -gt 0 ]; do
  case "$1" in
    --token) token=${2:?--token needs the token}; shift 2 ;;
    --replace) replace=1; shift ;;
    *) rest+=("$1"); shift ;;
  esac
done
[ "$(id -u)" -eq 0 ] || { echo "run as root (the line starts with sudo)" >&2; exit 1; }
command -v systemctl >/dev/null || { echo "this host has no systemd: not supported by this installer" >&2; exit 1; }
if ! command -v python3 >/dev/null; then
  echo "installing python3"
  if command -v apt-get >/dev/null; then apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq python3
  elif command -v pacman >/dev/null; then pacman -S --needed --noconfirm python
  elif command -v dnf >/dev/null; then dnf install -y -q python3
  elif command -v zypper >/dev/null; then zypper --non-interactive install python3
  else echo "install python3 first" >&2; exit 1; fi
fi
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
version=$(LAB_TOKEN="$token" LAB_CA="$lab_ca" python3 -I - "$controller" "$tmp" "$replace" <<'PY'
import hashlib, hmac, json, os, pwd, re, secrets, socket, ssl, sys, time, urllib.error, urllib.request
controller, tmp, replace = sys.argv[1], sys.argv[2], sys.argv[3] == "1"
CONF = "/etc/labagent/agent.json"
CA = (os.environ.get("LAB_CA", "").strip() + "\n").lstrip("\n")
TLS = ssl.create_default_context(cadata=CA or None) if controller.startswith("https") else None


def die(msg):
    sys.exit("lab installer: " + msg)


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
if not have and os.environ.get("SUDO_USER"):        # a rootless agent of this user: install-agent.sh adopts it
    where = os.path.join(pwd.getpwnam(os.environ["SUDO_USER"]).pw_dir, ".config/labagent/agent.json")
    have = load(where)
status, doc = bundle(have) if have else (0, {})
if status not in (0, 200, 401):
    die(f"labxdr answered HTTP {status}: {doc.get('error', '')}")
if status == 401 and "skew" in str(doc.get("error")):
    die("this machine's clock is more than 5 minutes off: fix it (timedatectl set-ntp true), then run the line again")
if status == 200 and m and m.group(3) != have["host"] and not replace:
    die(f"this machine is already enrolled as '{have['host']}' and that works, but this line is for '{m.group(3)}'.\n"
        f"  Meant another machine? Run it there. To rename this one, add --replace before the closing quote.")
if status == 200 and not (m and m.group(3) != have["host"]):
    print(f"==> this machine is enrolled as '{have['host']}': updating its client", file=sys.stderr)
    if where == CONF and (have["controller"].rstrip("/"), have.get("tls_ca_pem", "")) != (controller, CA):
        have = {k: v for k, v in have.items() if k != "tls_ca_pem"}
        save(dict(have, controller=controller, **({"tls_ca_pem": CA} if CA else {})))
elif m:
    tid, key, host = m.group(1), bytes.fromhex(m.group(2)), m.group(3)
    try:
        mid = hashlib.sha256(b"lab-machine:" + open("/etc/machine-id").read().strip().encode()).hexdigest()[:16]
    except OSError:
        mid = None
    status, res = call("/api/v1/agent/enroll", tid, key, {"hostname": socket.gethostname(), "machine": mid})
    if status != 200 or not res.get("ok"):
        die(str(res.get("error") or f"labxdr answered HTTP {status}"))
    if os.path.exists(CONF):
        os.replace(CONF, CONF + time.strftime(".replaced-%Y%m%d-%H%M%S"))
    homes = (have or {}).get("audit_homes")
    have = dict(res["config"], secret=unseal(key, res["sealed"]).decode(), **({"audit_homes": homes} if homes else {}))
    save(have)                                      # kept now: if a later step fails, the same line simply continues
    print(f"==> enrolled this machine ({socket.gethostname()}) as '{have['host']}'", file=sys.stderr)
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
print(doc["version"])
PY
)
LAB_CLIENT_VERSION="$version" bash "$tmp/svc/xdr/deploy/install-agent.sh" ${rest[@]+"${rest[@]}"}

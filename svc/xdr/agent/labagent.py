#!/usr/bin/env python3
"""labagent: the lab XDR host agent. One file, stdlib only, Python 3.8+, Linux and Windows.

  labagent run            poll the controller forever (systemd / scheduled task); audits on the controller's schedule
  labagent once           one poll (+ an audit if one is due); for cron or a repeating scheduled task
  labagent audit          run the audit now and upload it
  labagent stats          print the stats a poll would send (no network)
  labagent resources      print the disk-bloat scan a poll sends every few hours (no network, deletes nothing)
  labagent selftest       check config, policy and every playbook in dry-run; no network, changes nothing
  labagent rollback ID    undo an executed action from its local rollback record (run by a human on this host)

What it does: runs svc/xdr/audit (lab-audit.sh / lab-audit.ps1) locally, uploads the redacted lab.audit/1 report, sends
small stats (cpu, memory, disks, temperatures, GPU), and executes *approved* lab.action/1 jobs from the controller.

What it refuses, whatever the controller says (local policy, defence in depth):
  - any verb or playbook not in this file and not allowed by the local policy file
  - any job without a recorded human approval when its tier needs one, or with an expired / replayed id
  - chmod that would ADD a permission bit, follow a symlink, or touch a path outside the policy globs
  - stopping protected units (ssh, the agent itself, networking), sshd changes that would lock out key-less users
  - arbitrary commands: there is no verb for them
Its own code is the exception, and this host's choice: while the local policy says `auto_update`, the agent replaces the
files it was installed with (agent, audit, backup scripts) by the controller's when their version differs. It checks the
bundle's hash, runs the new agent's self-test before switching, keeps the old files and goes back to them if the new
agent cannot poll. Never the policy, the config, systemd units or packages: those change only when you run the installer.
Transport: outbound HTTP(S) only, no listening port. Every request is HMAC-signed with this host's secret (the secret
never crosses the wire); every response is HMAC-signed by the controller and bound to the request nonce.
"""
import argparse, copy, ctypes, fnmatch, glob, hashlib, hmac, ipaddress, json, os, platform, re, secrets, shutil, socket, ssl, stat, subprocess, sys, time
import urllib.error, urllib.request

VERSION = "1.1"
WINDOWS = os.name == "nt"
DEFAULT_CONFIG = r"C:\ProgramData\labagent\agent.json" if WINDOWS else "/etc/labagent/agent.json"
DEFAULT_POLICY = {
    # verbs this host may execute at all; the controller only asks you to approve what an agent reports it can do
    "allow_verbs": ["file.chmod", "container.restart", "container.pause", "container.stop", "service.stop", "host.update.security", "config.change"],
    "playbooks": ["sshd.dropin", "win.firewall.restrict", "backup.schedule"],
    "max_tier": 2,
    "require_approval_from_tier": 1,      # jobs at or above this tier must carry an approval (the controller asks first)
    # chmod only ever REMOVES bits, and only on these paths (fnmatch on the resolved path)
    "chmod_paths": ["/etc/shadow", "/etc/gshadow", "/etc/sudoers.d/*", "/root/.ssh", "/root/.ssh/id_*", "/home/*/.ssh", "/home/*/.ssh/id_*",
                    "/home/*/.env", "/home/*/*/.env", "/home/*/*/*/.env", "/home/*/*/*/*/.env", "/home/*/.hermes/.env", "/home/*/*.json",
                    "/root/*/.env", "/opt/*/.env", "/opt/*/*/.env", "/srv/*/.env", "/srv/*/*/.env"],
    "protected_units": ["ssh", "sshd", "labagent", "networking", "systemd-networkd", "systemd-resolved", "NetworkManager", "wg-quick@wg0", "pve-cluster", "pvedaemon", "pveproxy"],
    "protected_containers": [],
    "sshd_dropin": "/etc/ssh/sshd_config.d/01-lab-hardening.conf",
    "sshd_bin": "sshd",
    "authorized_keys_globs": ["/home/*/.ssh/authorized_keys", "/root/.ssh/authorized_keys"],
    "update_timeout": 1800,
    # backup.schedule: systemd timers running svc/backup's lab-backup (installed beside the agent) as a home's owner
    "backup_dir": "/opt/labagent/backup",
    "systemd_dir": "/etc/systemd/system",
    "backup_env": "/etc/labagent/backup.env",
    "backup_shared_dir": "/var/lib/lab-backup",      # 0755: the verified desktop hash the timers' users must read
    # "system": timers in /etc/systemd/system, run as an audited home's owner (the agent runs as root).
    # "user": an agent running as a normal user (install-agent-user.sh): timers in that user's own systemd manager
    # (systemctl --user, systemd_dir ~/.config/systemd/user), only ever for that user.
    "systemd_scope": "system",
    # take client updates from the controller (the installers set this; false = only when you run the installer here)
    "auto_update": False,
    # with auto_update: also trust the lab's HTTPS certificate authority in this host's system store (--no-system-ca: false)
    "trust_lab_ca": True,
}
BACKUP_MODES = ("claude", "full", "desktop", "sync")
# What the console may set per backup mode (the `options` of a backup.schedule action: approved with it, so a change is a
# new request). Checked again here: the same rules as svc/xdr/labxdr/backup.py (tests prove they agree).
BACKUP_DENY = (".ssh", ".gnupg", ".password-store", ".aws", ".azure", ".kube", ".docker", ".netrc", ".pki", ".local/share/keyrings",
               ".config/gh", ".config/rclone", ".claude", ".codex", ".mozilla", ".config/google-chrome", ".config/chromium")
BACKUP_PATH_RE = re.compile(r"[A-Za-z0-9 ._+@,()&'-]+(/[A-Za-z0-9 ._+@,()&'-]+)*")
BACKUP_PATTERN_RE = re.compile(r"[A-Za-z0-9 ._+@,()&'*?~\[\]/-]{1,200}")


def backup_options(mode, o):
    """(clean options, '') or (None, why). keep: [daily, weekly, monthly]; full/sync: exclude patterns; sync: paths, max_mb."""
    o = {} if o is None else o
    if not isinstance(o, dict) or set(o) - {"keep", "exclude", "paths", "max_mb"}:
        return None, "options: only keep, exclude, paths and max_mb"
    out = {}
    if "keep" in o:
        k = o["keep"]
        if not (isinstance(k, list) and len(k) == 3 and all(type(x) is int and 0 <= x <= 1000 for x in k)) or not any(k):
            return None, "keep must be [daily, weekly, monthly], whole numbers 0-1000, not all 0"
        out["keep"] = k
    if "exclude" in o:
        e = o["exclude"]
        if mode not in ("full", "sync") or not isinstance(e, list) or len(e) > 64 or not all(
                isinstance(x, str) and BACKUP_PATTERN_RE.fullmatch(x) and ".." not in x.split("/") for x in e):
            return None, "exclude: at most 64 names or paths (letters, digits, space . _ + @ , ( ) & ' * ? ~ [ ] / -), full and sync only"
        out["exclude"] = e
    if "paths" in o or mode == "sync":
        ps = o.get("paths")
        if mode != "sync" or not isinstance(ps, list) or not 1 <= len(ps) <= 64:
            return None, "paths: the sync folders, 1-64 of them, sync only"
        for x in ps:
            q = str(x).strip("/") if isinstance(x, str) else ""
            if not (q and len(q) <= 200 and BACKUP_PATH_RE.fullmatch(q) and not any(c in ("", ".", "..") for c in q.split("/"))):
                return None, f"paths: {str(x)[:60]!r} is not a folder under home"
            if any(q == d or q.startswith(d + "/") or d.startswith(q + "/") for d in BACKUP_DENY):
                return None, f"paths: {q!r} holds credentials and is never synced"
        out["paths"] = [str(x).strip("/") for x in ps]
    if "max_mb" in o:
        if mode != "sync" or type(o["max_mb"]) is not int or not 1 <= o["max_mb"] <= 102400:
            return None, "max_mb: 1-102400, sync only"
        out["max_mb"] = o["max_mb"]
    return out, ""


def options_sha(o):
    return hashlib.sha256(json.dumps(o or {}, sort_keys=True, separators=(",", ":")).encode()).hexdigest()[:16]
BACKUP_CALENDAR = {"hourly": "hourly", "daily": "*-*-* 02:30:00", "weekly": "Sun *-*-* 03:30:00"}
SSHD_ALLOWED = {"passwordauthentication": {"no"}, "permitrootlogin": {"prohibit-password", "no"}, "permitemptypasswords": {"no"},
                "x11forwarding": {"no"}, "maxauthtries": {"3", "4"}, "kbdinteractiveauthentication": {"no"}}
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.@-]{0,127}$")
IP_RE = re.compile(r"^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(/(\d{1,2}))?$")
SECRET_RE = re.compile(r"(?i)(bearer\s+[A-Za-z0-9._~+/=-]{12,}|(?:api[_-]?key|token|secret|password|passwd)\s*[=:]\s*\S{6,}|sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|https?://[^\s/]*:[^\s/@]*@)")


def log(*a):
    print(time.strftime("%Y-%m-%dT%H:%M:%S"), "labagent:", *a, file=sys.stderr, flush=True)


def redact(text, n=2000):
    t = SECRET_RE.sub("<redacted>", str(text or ""))
    return t if len(t) <= n else t[: n // 2] + "\n...\n" + t[-n // 2:]


# ---------------------------------------------------------------- signing (same scheme as labxdr/crypto.py; tests prove they agree)
def body_hash(body):
    return hashlib.sha256(body or b"").hexdigest()


def sign(secret, method, path, ts, nonce, body):
    msg = "\n".join([method.upper(), path, str(ts), nonce, body_hash(body)]).encode()
    return hmac.new(secret, msg, hashlib.sha256).hexdigest()


def sign_response(secret, path, nonce, body):
    return hmac.new(secret, "\n".join(["RESP", path, nonce, body_hash(body)]).encode(), hashlib.sha256).hexdigest()


# ---------------------------------------------------------------- backups (same derivation / sealing as labxdr/crypto.py)
def backup_secrets(secret):
    d = lambda label: hmac.new(secret, label, hashlib.sha256).hexdigest()
    return {"rest_password": d(b"lab-backup/rest/1"), "repo_password": d(b"lab-backup/repo/1")}


def _keystream(key, nonce, n):
    out, i = bytearray(), 0
    while len(out) < n:
        out += hmac.new(key, nonce + i.to_bytes(4, "big"), hashlib.sha256).digest()
        i += 1
    return bytes(out[:n])


def unseal(secret, box):
    k_enc = hmac.new(secret, b"lab-seal/enc/1", hashlib.sha256).digest()
    k_mac = hmac.new(secret, b"lab-seal/mac/1", hashlib.sha256).digest()
    nonce, ct = bytes.fromhex(box["n"]), bytes.fromhex(box["c"])
    if not hmac.compare_digest(hmac.new(k_mac, nonce + ct, hashlib.sha256).hexdigest(), str(box.get("t", ""))):
        raise ValueError("sealed value failed its integrity check")
    return bytes(a ^ b for a, b in zip(ct, _keystream(k_enc, nonce, len(ct))))


def action_digest(action):
    """What an approval is bound to: host, verb, tier and args. Changing any of them needs a new approval."""
    core = {k: action.get(k) for k in ("id", "host", "verb", "tier", "args")}
    return hashlib.sha256(json.dumps(core, sort_keys=True, separators=(",", ":")).encode()).hexdigest()

def _fingerprint(fd, st):
    """What tells a file apart from one that replaced it, for a chmod rollback: size, mtime and, for a regular file up
    to 16 MiB, a SHA-256 of its content (read from the open fd)."""
    fp = {"size": st.st_size, "mtime_ns": st.st_mtime_ns}
    if stat.S_ISREG(st.st_mode) and st.st_size <= 16 << 20:
        h, pos = hashlib.sha256(), 0
        while True:
            chunk = os.pread(fd, 1 << 20, pos) if hasattr(os, "pread") else b""
            if not chunk:
                break
            h.update(chunk)
            pos += len(chunk)
        if hasattr(os, "pread"):
            fp["sha256"] = h.hexdigest()
    return fp


# ---------------------------------------------------------------- runtime activity (processes -> services, host counters, suspects)
MINER_NAMES = {"xmrig", "xmrig-notls", "xmrig-cuda", "xmr-stak", "xmr-stak-rx", "minerd", "cpuminer", "cpuminer-multi", "cpuminer-opt", "ccminer",
               "cgminer", "bfgminer", "sgminer", "ethminer", "nbminer", "t-rex", "trex", "lolminer", "gminer", "phoenixminer", "teamredminer",
               "nanominer", "srbminer", "srbminer-multi", "kdevtmpfsi", "kinsing", "sysrv", "xmrigdaemon", "nheqminer", "bminer", "wildrig",
               "xmrigminer", "c3pool", "moneroocean", "miner"}
MINER_ARGS = re.compile(r"stratum\+(?:tcp|ssl|tls)://\S+|--donate-level\b|--coin[= ](?:monero|xmr)\b|--algo[= ](?:rx/0|randomx|cn/r|kawpow|ethash|autolykos)\b"
                        r"|\b(?:moneroocean|minexmr|supportxmr|nanopool|2miners|f2pool|unmineable|hashvault|c3pool|herominers)\.\w+", re.I)
DEFAULT_POOL_PORTS = [3333, 3334, 3335, 3336, 4444, 5555, 5556, 5588, 6666, 7777, 9999, 10343, 14433, 14444, 17777, 20535, 45560, 45700]
TMP_DIRS = ("/tmp/", "/var/tmp/", "/dev/shm/")
# Interpreters and network tools whose stdin/stdout should never be a TCP connection to another host (a reverse shell).
SHELLS = {"bash", "sh", "dash", "zsh", "ksh", "ash", "fish", "busybox", "nc", "ncat", "netcat", "nc.traditional", "nc.openbsd", "socat",
          "telnet", "perl", "ruby", "php", "lua", "node", "python", "python2", "python3"}
# Download-and-run and socket one-liners (ATT&CK T1105 / T1059): what an intruder types, rarely what software runs.
ONELINER = re.compile(r"(?:curl|wget)\b[^|;&]{0,300}\|\s*(?:sudo\s+)?(?:ba|da|z|k)?sh\b|/dev/(?:tcp|udp)/[\w.:-]+/\d+"
                      r"|base64\s+(?:-d|--decode)\b[^|]{0,200}\|\s*(?:ba|da|z)?sh\b|\bnc(?:at)?\b[^|;]{0,200}\s-[ec]\s*/bin/(?:ba|da|z)?sh\b"
                      r"|mkfifo\s+/tmp/\S+[^|]{0,100}\|\s*/bin/(?:ba)?sh|python[0-9.]*\s+-c\s+.{0,300}socket\.socket.{0,300}(?:dup2|subprocess|pty)"
                      r"|perl\s+-e\s+.{0,300}socket.{0,200}exec|socat\s+.{0,200}exec:", re.I)
# Kernel threads have no executable and kthreadd (pid 2) as parent; a user process with one of these names is hiding.
KTHREAD = re.compile(r"^\[?(?:kworker/|ksoftirqd/|kthreadd|migration/|rcu_[a-z]+|kswapd|watchdog/|irq/\d|jbd2/|khugepaged|kcompactd|kdevtmpfs)")
RC_BAD = re.compile(r"LD_PRELOAD=|\balias\s+sudo=|HISTFILE=/dev/null")
# Discovery commands: four or more different ones alive under one parent at once is someone (or something) looking
# around (ATT&CK T1033/T1082/T1083). A build running `find` alone, or an admin typing `id`, is not.
RECON = frozenset(("id", "whoami", "uname", "hostname", "ip", "ifconfig", "ss", "netstat", "arp", "route", "w", "who", "last",
                   "lastlog", "getent", "find", "lsof", "nmap", "ping", "env", "printenv", "groups", "sudo"))
RECON_MIN = 4
WATCHED_LOGS = ("/var/log/auth.log", "/var/log/secure", "/var/log/syslog", "/var/log/messages", "/var/log/wtmp", "/var/log/btmp")
SSH_FAIL = re.compile(r"(?:Failed password|Invalid user|authentication failure|Failed publickey).*?(?:from|rhost=)\s*([0-9a-fA-F.:]+)")
HASH_KINDS = ("exec.tmp", "exec.oneliner", "masq.kthread", "shell.socket", "miner.name", "miner.args", "miner.pool")


def _hexip(h):
    """/proc/net/tcp's little-endian hex address -> ipaddress object (IPv4-mapped IPv6 unwrapped), or None."""
    try:
        b = bytes.fromhex(h)
    except ValueError:
        return None
    if len(b) == 4:
        return ipaddress.ip_address(b[::-1])
    if len(b) == 16:
        a = ipaddress.ip_address(b"".join(b[i:i + 4][::-1] for i in range(0, 16, 4)))
        return a.ipv4_mapped or a
    return None


def _tail(text, n):
    """The end of a command's output, from the start of a line (a cut one says nothing)."""
    t = (text or "").strip()
    if len(t) <= n:
        return t
    cut = t[-n:]
    return cut.split("\n", 1)[1] if "\n" in cut else cut


WIN_TMP = ("\\appdata\\local\\temp\\", "\\windows\\temp\\", "\\users\\public\\", "\\$recycle.bin\\", "\\programdata\\temp\\")
NET_SKIP = re.compile(r"^(lo|veth|br-|docker\d|virbr|tap|fwbr|fwpr|fwln|cali|flannel|cni|ifb|tun\d+$)")
DISK_RE = re.compile(r"^(sd[a-z]+|vd[a-z]+|xvd[a-z]+|nvme\d+n\d+|mmcblk\d+|md\d+)$")


def _me():
    import pwd
    return pwd.getpwuid(os.geteuid()).pw_name


def default_audit_script():
    """Installed: the audit sits beside this file (/opt/labagent). From a checkout: svc/xdr/audit, the sibling dir."""
    here = os.path.dirname(os.path.abspath(__file__))
    name = "lab-audit.ps1" if WINDOWS else "lab-audit.sh"
    for p in (os.path.join(here, name), os.path.join(here, "..", "audit", name)):
        if os.path.exists(p):
            return os.path.normpath(p)
    return os.path.join(here, name)


class Runtime:
    """Samples what is running: every process grouped into a service (systemd unit, docker container, Proxmox CT/VM,
    user:command), host-wide counters (forks/s, context switches, OOM kills, net and disk rates) and *evidence* of
    trouble (miner names / arguments / pool connections, executables in temp dirs or deleted). The controller decides
    what is a detection; the agent only measures. Reads /proc directly (no subprocess per process) within a time and
    pid budget, so a real fork bomb cannot stall the agent."""

    def __init__(self, cfg):
        self.root = cfg.get("proc_root", "/proc")
        self.tick = os.sysconf("SC_CLK_TCK") if hasattr(os, "sysconf") else 100
        self.page = os.sysconf("SC_PAGE_SIZE") if hasattr(os, "sysconf") else 4096
        self.max_pids = int(cfg.get("runtime_max_pids", 8000))
        self.budget = float(cfg.get("runtime_budget_s", 3.0))
        self.pool_ports = {int(x) for x in cfg.get("pool_ports", DEFAULT_POOL_PORTS)}
        self.tools = bool(cfg.get("runtime_tools", True))         # docker / systemctl / nvidia-smi helpers
        self.top = int(cfg.get("runtime_top", 25))
        self.prev = None
        self.clock = time.time                                     # rates use this (tests inject a fake clock)
        self.docker, self.docker_at, self._users = {}, 0.0, {}
        self.docker_ok = False          # did the last `docker ps` work? (if not, the container list is unknown, not empty)
        self._forced = False            # at most one forced refresh per sample, even if docker is down
        self._hashes = {}               # (dev, inode, mtime, size) -> {sha256, md5}: a running binary is hashed once
        self.hash_max = int(cfg.get("runtime_hash_max_mb", 64)) << 20
        self.fs = cfg.get("fs_root", "/")                          # tests point the persistence checks at a scratch tree
        self.homes = cfg.get("audit_homes") or [os.path.expanduser("~")]
        self.state_dir = cfg.get("state_dir")
        self.persist_every = float(cfg.get("persist_every_s", 300))
        self.persist_hold = float(cfg.get("persist_hold_h", 24)) * 3600
        self.bruteforce_min = int(cfg.get("bruteforce_min", 20))         # failed SSH logins from one address per look
        self.persist_allow = list(cfg.get("persist_allow", ["lab-*", "labagent*"]))
        self._persist_at, self._persist_last = 0.0, []

    # -- helpers
    def _r(self, *parts, n=65536):
        try:
            with open(os.path.join(self.root, *parts), "rb") as fh:
                return fh.read(n).decode("utf-8", "replace")
        except (OSError, ValueError):
            return None

    def _link(self, *parts):
        try:
            return os.readlink(os.path.join(self.root, *parts))
        except OSError:
            return None

    def _user(self, uid):
        if uid not in self._users:
            try:
                import pwd
                self._users[uid] = pwd.getpwuid(uid).pw_name
            except (ImportError, KeyError):
                self._users[uid] = str(uid)
        return self._users[uid]

    def _tool(self, cmd, timeout=10, any_rc=False):
        """A helper's stdout, or None. any_rc: keep the output of a non-zero exit too (systemctl is-active exits 3 for
        "inactive", which is the answer, not a failure)."""
        if not self.tools or not shutil.which(cmd[0]):
            return None
        try:
            p = subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=timeout, universal_newlines=True)
            return p.stdout if p.returncode == 0 or any_rc else None
        except (OSError, subprocess.TimeoutExpired):          # under a fork bomb fork() itself fails: never fatal
            return None

    def _docker_names(self, force=False):
        if force:
            if self._forced:
                return self.docker
            self._forced = True
        if force or time.time() - self.docker_at > 30:
            out = self._tool(["docker", "ps", "--no-trunc", "--format", "{{.ID}}\t{{.Names}}"])
            self.docker_at = time.time()
            self.docker_ok = out is not None
            if out is not None:
                self.docker = dict(l.split("\t", 1) for l in out.splitlines() if "\t" in l)
        return self.docker

    def classify(self, cg, comm, uid, ppid, pid):
        """(kind, service) for one process from its /proc/PID/cgroup text."""
        if pid == 2 or ppid == 2:
            return "kernel", "kernel"
        path = ""
        for line in (cg or "").splitlines():
            parts = line.split(":", 2)
            if len(parts) == 3 and (parts[0] == "0" or "name=systemd" in parts[1]):
                path = parts[2]
                if parts[0] == "0":
                    break
        m = re.search(r"docker[-/]([0-9a-f]{12,64})", path) or re.search(r"/(?:containerd|libpod|crio)[-/]([0-9a-f]{12,64})", path)
        if m:
            cid = m.group(1)
            names = self._docker_names()
            name = names.get(cid) or next((v for k, v in names.items() if k.startswith(cid)), None)
            if name is None:
                name = self._docker_names(force=True).get(cid)
            return "docker", name or cid[:12]
        m = re.search(r"/lxc(?:\.payload)?[./](\d+)", path)
        if m:
            return "lxc", "ct" + m.group(1)
        m = re.search(r"/qemu\.slice/(\d+)\.scope", path)
        if m:
            return "vm", "vm" + m.group(1)
        units = re.findall(r"/([^/]+)\.service(?=/|$)", path)
        if units and not units[-1].startswith("user@"):
            return "systemd", units[-1]
        if "user.slice" in path or "/user@" in path:
            return "user", f"{self._user(uid)}:{comm}"
        return "other", comm

    # -- the sample
    def sample(self):
        return self._sample_windows() if WINDOWS else self._sample_linux()

    def _host_counters(self):
        c = {}
        st = self._r("stat") or ""
        for line in st.splitlines():
            k, _, v = line.partition(" ")
            if k in ("processes", "ctxt", "procs_running", "procs_blocked"):
                try:
                    c[k] = int(v.split()[0])
                except (ValueError, IndexError):
                    pass
        for line in (self._r("vmstat") or "").splitlines():
            if line.startswith("oom_kill "):
                c["oom_kill"] = int(line.split()[1])
        for k, f in (("pid_max", ("sys", "kernel", "pid_max")), ("threads_max", ("sys", "kernel", "threads-max"))):
            v = self._r(*f)
            if v and v.strip().isdigit():
                c[k] = int(v)
        net = {}
        for line in (self._r("net", "dev") or "").splitlines()[2:]:
            if ":" not in line:
                continue
            iface, _, rest = line.partition(":")
            iface, f = iface.strip(), rest.split()
            if NET_SKIP.match(iface) or len(f) < 9:
                continue
            net[iface] = (int(f[0]), int(f[8]))
        disk = {}
        for line in (self._r("diskstats") or "").splitlines():
            f = line.split()
            if len(f) >= 10 and DISK_RE.match(f[2]):
                disk[f[2]] = (int(f[5]) * 512, int(f[9]) * 512)
        c["net"], c["disk"] = net, disk
        return c

    def _pool_conns(self, pids_ns):
        """{pid: 'ip:port'} for TCP this host opened to mining-pool ports, one /proc/PID/net/tcp read per network namespace.

        A connection whose local port is being listened on came in: its remote port is only the caller's random source
        port, and some pool ports (45560, 45700) lie in Linux's range for those. Wazuh's indexers, which hold dozens of
        connections to each other's 9300, were reported as miners that way."""
        hits = {}
        by_ns = {}
        for pid, ns in pids_ns.items():
            by_ns.setdefault(ns, []).append(pid)
        for ns, pids in by_ns.items():
            found, listening = [], set()
            for fname in ("tcp", "tcp6"):
                for line in (self._r(str(pids[0]), "net", fname, n=4 << 20) or "").splitlines()[1:]:
                    f = line.split()
                    if len(f) < 10 or f[3] not in ("01", "0A"):          # established, listening
                        continue
                    rip, _, rport = f[2].partition(":")
                    try:
                        lport, port = int(f[1].rpartition(":")[2], 16), int(rport, 16)
                    except ValueError:
                        continue
                    if f[3] == "0A":
                        listening.add(lport)
                    elif port in self.pool_ports:
                        ip = _hexip(rip)
                        found.append((f[9], lport, f"[{ip}]:{port}" if ip and ip.version == 6 else f"{ip or '?'}:{port}"))
            inodes = {inode: peer for inode, lport, peer in found if lport not in listening}
            if not inodes:
                continue
            for pid in pids:
                try:
                    fds = os.listdir(os.path.join(self.root, str(pid), "fd"))
                except OSError:
                    continue
                for fd in fds[:4096]:
                    l = self._link(str(pid), "fd", fd) or ""
                    if l.startswith("socket:[") and l[8:-1] in inodes:
                        hits[pid] = inodes[l[8:-1]]
                        break
        return hits

    def _conns(self, pids_ns):
        """{netns: {socket inode: (ip, port)}} for ESTABLISHED TCP to a non-loopback peer, one read per network namespace."""
        out, first = {}, {}
        for pid, n_ in pids_ns.items():
            first.setdefault(n_, pid)
        for n_, pid in list(first.items())[:200]:
            m = {}
            for fname in ("tcp", "tcp6"):
                for line in (self._r(str(pid), "net", fname, n=4 << 20) or "").splitlines()[1:]:
                    f = line.split()
                    if len(f) < 10 or f[3] != "01":
                        continue
                    rip, _, rport = f[2].partition(":")
                    ip = _hexip(rip)
                    if ip is None or ip.is_loopback:
                        continue
                    try:
                        m[f[9]] = (ip, int(rport, 16))
                    except ValueError:
                        continue
            out[n_] = m
        return out

    def _hash_exe(self, pid):
        """sha256 + md5 of a process's executable (works even when deleted on disk), cached by inode; None if unreadable or huge."""
        p = os.path.join(self.root, str(pid), "exe")
        try:
            st = os.stat(p)
            if not stat.S_ISREG(st.st_mode) or st.st_size > self.hash_max:
                return None
            key = (st.st_dev, st.st_ino, st.st_mtime, st.st_size)
            if key not in self._hashes:
                h, m = hashlib.sha256(), hashlib.md5()
                with open(p, "rb") as fh:
                    for chunk in iter(lambda: fh.read(1 << 20), b""):
                        h.update(chunk)
                        m.update(chunk)
                if len(self._hashes) > 500:
                    self._hashes.clear()
                self._hashes[key] = {"sha256": h.hexdigest(), "md5": m.hexdigest()}
            return self._hashes[key]
        except (OSError, ValueError):
            return None

    def _fs(self, path):
        return os.path.join(self.fs, path.lstrip("/")) if self.fs not in ("", "/") else path

    def _persist_files(self):
        """[(path, category, label)]: where persistence lives (ATT&CK T1574.006, T1053.003, T1543, T1098.004, T1546.004)."""
        out = [("/etc/ld.so.preload", "preload", "/etc/ld.so.preload")]
        g = lambda pat: sorted(glob.glob(self._fs(pat)))[:300]
        rel = lambda p: "/" + os.path.relpath(p, self.fs) if self.fs not in ("", "/") else p
        for pat in ("/etc/crontab", "/etc/cron.d/*", "/etc/cron.hourly/*", "/etc/cron.daily/*", "/etc/cron.weekly/*", "/var/spool/cron/crontabs/*"):
            out += [(rel(p), "cron", rel(p)) for p in g(pat)]
        for pat in ("/etc/systemd/system/*.service", "/etc/systemd/system/*.timer"):
            out += [(rel(p), "systemd", rel(p)) for p in g(pat)]
        for pat in ("/etc/profile", "/etc/bash.bashrc", "/etc/profile.d/*"):
            out += [(rel(p), "rc", rel(p)) for p in g(pat)]
        homes = list(dict.fromkeys(list(self.homes) + (["/root"] if self.fs in ("", "/") else [])))
        for h in homes:
            user = os.path.basename(h.rstrip("/")) or "root"
            for f_ in (".ssh/authorized_keys", ".ssh/authorized_keys2"):
                out.append((os.path.join(h, f_), "sshkey", f"~{user}/{f_}"))
            for f_ in (".bashrc", ".profile", ".bash_profile", ".zshrc", ".bash_login"):
                out.append((os.path.join(h, f_), "rc", f"~{user}/{f_}"))
            for p in sorted(glob.glob(os.path.join(h, ".config/systemd/user/*.service")) + glob.glob(os.path.join(h, ".config/systemd/user/*.timer")))[:100]:
                out.append((p, "systemd", f"~{user}/.config/systemd/user/{os.path.basename(p)}"))
        return out

    def _behaviours(self, now):
        """Defence evasion, container escape and brute-force signs, every persist_every_s, against the previous look
        (state_dir/behaviour.json); each held for persist_hold_h. The first look only records.
          evasion.logwipe   an auth/system log shrank to under half on the same inode with no fresh rotation (T1070.002)
          evasion.auditd    auditd was running and is not any more (T1562.001)
          escape.container  a container that can reach the host appeared: privileged, or docker.sock mounted (T1611)
          access.bruteforce 20+ failed SSH logins from one address since the last look (T1110)"""
        if now - getattr(self, "_beh_at", -1e18) < self.persist_every:
            return list(getattr(self, "_beh_last", []))
        self._beh_at = now
        path = os.path.join(self.state_dir, "behaviour.json") if self.state_dir else None
        try:
            with open(path) as fh:
                saved = json.load(fh)
        except (OSError, ValueError, TypeError):
            saved = {}
        held = dict(saved.get("held") or {})
        S = lambda k, ev, sev=None: {"kind": k, "service": "host", "svc_kind": "host", "comm": "", "pid": None, "evidence": redact(ev, 240), "cpu": None,
                                     **({"severity": sev} if sev else {})}
        hold = lambda key, sus: held.__setitem__(key, {"until": now + self.persist_hold, "s": sus})
        logs, old_logs = {}, saved.get("logs") or {}
        for p in WATCHED_LOGS:
            try:
                st = os.stat(self._fs(p))
            except OSError:
                continue
            logs[p] = [st.st_ino, st.st_size]
            o = old_logs.get(p)
            if o and o[0] == st.st_ino and o[1] > (64 << 10) and st.st_size < o[1] / 2:
                rotated = any(os.path.exists(self._fs(p + x)) and os.stat(self._fs(p + x)).st_mtime > now - max(2 * self.persist_every, 900)
                              for x in (".1", ".0", "-" + time.strftime("%Y%m%d", time.localtime(now))))
                if not rotated:
                    hold(f"logwipe|{p}", S("evasion.logwipe", f"{p} shrank from {o[1] >> 10} KiB to {st.st_size >> 10} KiB without a rotation", "HIGH"))
        auditd = None
        if os.path.exists(self._fs("/etc/audit/auditd.conf")) and shutil.which("systemctl"):
            a_ = self._tool(["systemctl", "is-active", "auditd"], any_rc=True)
            auditd = (a_ or "").strip().splitlines()[0] if (a_ or "").strip() else None
            if saved.get("auditd") == "active" and auditd and auditd != "active":
                hold("auditd", S("evasion.auditd", f"auditd was running and is now {auditd}"))
        ctrs, old_ctrs, docker_ok = {}, saved.get("containers"), False
        if shutil.which("docker") and self.tools:
            ps_ = self._tool(["docker", "ps", "-q"])
            ids = (ps_ or "").split()[:100]
            out = ""
            if ids:          # inspect each: one container exiting between ps and inspect must not lose the others
                out = "\n".join(filter(None, (self._tool(["docker", "inspect", "--format",
                                                           "{{.Name}}|{{.HostConfig.Privileged}}|{{range .Mounts}}{{.Source}},{{end}}", i]) for i in ids)))
            docker_ok = ps_ is not None and (not ids or bool(out))
            for line in (out or "").splitlines():
                nm, _, rest = line.partition("|")
                priv, _, mounts = rest.partition("|")
                flags = sorted(({"privileged"} if priv.strip() == "true" else set()) | ({"docker.sock"} if "docker.sock" in mounts else set()))
                ctrs[nm.lstrip("/")[:80]] = flags
            if old_ctrs is not None and docker_ok:
                for nm, flags in ctrs.items():
                    gained = sorted(set(flags) - set(old_ctrs.get(nm, [])))
                    if gained:
                        hold(f"escape|{nm}", S("escape.container", f"container {nm} {'appeared' if nm not in old_ctrs else 'now runs'} with {' and '.join(gained)} (it can reach the host)"))
        if shutil.which("journalctl") and self.tools:
            # a burst, not a tally: cap the look-back so a long agent downtime doesn't sum days of failures into one
            # "brute force" (and doesn't ask journalctl for days of logs). At most max(4*persist_every, 30 min).
            window = now - (saved.get("at") or now - self.persist_every)
            since = int(max(60, min(window, max(4 * self.persist_every, 1800))))
            j = self._tool(["journalctl", "-q", "--no-pager", "-o", "cat", "--since", f"-{since}s", "-u", "ssh", "-u", "sshd"], timeout=15) or ""
            per = {}
            for m_ in SSH_FAIL.finditer(j[-(4 << 20):]):
                per[m_.group(1)] = per.get(m_.group(1), 0) + 1
            worst = max(per.values()) if per else 0
            if worst >= self.bruteforce_min:
                hold("bruteforce", S("access.bruteforce", f"{worst} failed SSH logins from one address in {since // 60} min ({len(per)} address(es) failing)"))
        held = {k: v for k, v in held.items() if v.get("until", 0) > now}
        self._beh_last = [v["s"] for v in held.values()]
        if path:
            try:
                tmp = path + ".tmp"
                with open(tmp, "w") as fh:
                    # the baseline only grows from answers Docker gave: a failed call keeps the old one, a container
                    # that is down for a while keeps its flags (it is not "new" when it comes back)
                    base = dict(old_ctrs or {}, **ctrs) if docker_ok else old_ctrs
                    json.dump({"at": now, "logs": logs, "auditd": auditd or saved.get("auditd"), "containers": base, "held": held}, fh)
                os.replace(tmp, path)
            except OSError:
                pass
        return list(self._beh_last)

    def _persistence(self, now):
        """Persistence and anti-forensics evidence, every persist_every_s: present-state signals (an ld.so.preload hook,
        a startup file that runs downloaded code, history sent to /dev/null) and *changes* since the baseline in
        state_dir (a new SSH key, a new or edited cron job or systemd unit), each held for persist_hold_h. The first
        scan only records the baseline."""
        if now - self._persist_at < self.persist_every:
            return list(self._persist_last)
        self._persist_at = now
        path = os.path.join(self.state_dir, "persist.json") if self.state_dir else None
        try:
            with open(path) as fh:
                saved = json.load(fh)
        except (OSError, ValueError, TypeError):
            saved = None
        base, held = (saved or {}).get("files"), dict((saved or {}).get("held") or {})
        cur, out = {}, []
        S = lambda k, ev, sev=None: {"kind": k, "service": "host", "svc_kind": "host", "comm": "", "pid": None, "evidence": redact(ev, 240), "cpu": None,
                                     **({"severity": sev} if sev else {})}
        for p, cat, label in self._persist_files():
            fp = p if (cat in ("sshkey", "rc", "systemd") and p.startswith(tuple(self.homes))) else self._fs(p)
            try:
                with open(fp, "rb") as fh:
                    data = fh.read(256 << 10)
            except OSError:
                continue
            text = data.decode("utf-8", "replace")
            ent = {"h": hashlib.sha256(data).hexdigest()[:16]}
            bad = ONELINER.search(text) or (RC_BAD.search(text) if cat == "rc" else None)
            if cat == "preload" and text.strip():
                out.append(S("persist.preload", f"{label} preloads {text.strip().splitlines()[0][:120]} into every program"))
            if cat == "rc" and bad:
                out.append(S("persist.rc", f"{label} runs {bad.group(0)[:100]}"))
            if cat == "sshkey":
                ent["k"] = sorted({hashlib.sha256(l.split()[1].encode()).hexdigest()[:12] for l in text.splitlines()
                                   if len(l.split()) >= 2 and not l.startswith("#")})
            cur[label] = ent
            old = (base or {}).get(label)
            if base is None or (old and old.get("h") == ent["h"]):
                continue
            if cat == "sshkey":
                added = sorted(set(ent.get("k", [])) - set((old or {}).get("k", [])))
                if added:
                    held[f"sshkey|{label}"] = {"until": now + self.persist_hold, "s": S("persist.sshkey", f"{len(added)} SSH key(s) added to {label} (sha256 {', '.join(added[:3])})")}
            elif cat in ("cron", "systemd") and not any(fnmatch.fnmatch(os.path.basename(label), a) for a in self.persist_allow):
                what = "new" if old is None else "changed"
                ev = f"{what} {'cron job' if cat == 'cron' else 'systemd unit'} {label}" + (f" that runs {bad.group(0)[:100]}" if bad else "")
                held[f"{cat}|{label}"] = {"until": now + self.persist_hold, "s": S("persist." + cat, ev, "HIGH" if bad else "LOW")}
        for h in self.homes:
            for hf in (".bash_history", ".zsh_history"):
                p = os.path.join(h, hf)
                if os.path.islink(p) and os.readlink(p) == "/dev/null":
                    out.append(S("evasion.history", f"~{os.path.basename(h.rstrip('/'))}/{hf} is a link to /dev/null"))
        held = {k: v for k, v in held.items() if v.get("until", 0) > now}
        out += [v["s"] for v in held.values()]
        if path:
            try:
                tmp = path + ".tmp"
                with open(tmp, "w") as fh:
                    json.dump({"files": cur, "held": held}, fh)
                os.replace(tmp, path)
            except OSError:
                pass
        self._persist_last = out
        return list(out)

    def _sample_linux(self):
        t0, now = time.time(), self.clock()
        self._forced = False
        try:
            pids = [int(x) for x in os.listdir(self.root) if x.isdigit()]
        except OSError:
            return None
        host = self._host_counters()
        out = {"procs": len(pids), "ncpu": os.cpu_count() or 1, "truncated": False}
        for k in ("pid_max", "threads_max", "procs_running", "procs_blocked"):
            out[k] = host.get(k)
        prev = self.prev or {}
        el = now - prev["t"] if prev.get("t") and now > prev["t"] else None
        ticks, svcs, comms, suspects, ns = {}, {}, {}, [], {}
        shells, recon, ssh_clients = {}, {}, {}
        threads = 0
        deleted = {}
        for i, pid in enumerate(pids):
            if i >= self.max_pids or time.time() - t0 > self.budget:
                out["truncated"] = True
                break
            st = self._r(str(pid), "stat", n=4096)
            if not st or ")" not in st:
                continue
            comm = st[st.find("(") + 1:st.rfind(")")]
            f = st[st.rfind(")") + 2:].split()
            try:
                ppid, ut, sy, nth, start, rss = int(f[1]), int(f[11]), int(f[12]), int(f[17]), int(f[19]), int(f[21])
            except (ValueError, IndexError):
                continue
            threads += nth
            try:
                uid = os.stat(os.path.join(self.root, str(pid))).st_uid
            except OSError:
                uid = -1
            kind, name = self.classify(self._r(str(pid), "cgroup", n=8192), comm, uid, ppid, pid)
            key = (pid, start)
            ticks[key] = ut + sy
            cpu = None
            if el:
                cpu = max(0, (ut + sy) - prev["ticks"].get(key, 0)) / self.tick / el
            sv = svcs.setdefault(name, {"name": name, "kind": kind, "cpu": 0.0 if el else None, "mem": 0, "procs": 0, "threads": 0, "gpu_mem": 0})
            if cpu is not None:
                sv["cpu"] += cpu
            sv["mem"] += rss * self.page
            sv["procs"] += 1
            sv["threads"] += nth
            if kind == "kernel":
                continue
            comms[comm] = comms.get(comm, 0) + 1
            ln = self._link(str(pid), "ns", "net")
            if ln:
                ns[pid] = ln
            exe = self._link(str(pid), "exe") or ""
            argv = (self._r(str(pid), "cmdline", n=4096) or "").replace("\0", " ").strip()
            names = {comm.lower(), os.path.basename(exe.replace(" (deleted)", "")).lower(), os.path.basename(argv.split(" ")[0]).lower() if argv else ""}
            ev = None
            hit = names & MINER_NAMES
            if hit:
                ev = ("miner.name", f"process name {sorted(hit)[0]}")
            else:
                m = MINER_ARGS.search(argv)
                if m:
                    ev = ("miner.args", f"command line has {m.group(0)[:80]}")
            if ev:
                suspects.append({"kind": ev[0], "service": name, "svc_kind": kind, "comm": comm, "pid": pid, "evidence": redact(ev[1], 160), "cpu": cpu})
            if KTHREAD.match(comm) or (argv.startswith("[") and argv.endswith("]")):
                if exe and not exe.startswith("/memfd:"):            # a real kernel thread has no executable
                    suspects.append({"kind": "masq.kthread", "service": name, "svc_kind": kind, "comm": comm, "pid": pid,
                                     "evidence": redact(f"is named like a kernel thread ({(argv or comm)[:40]}) but runs {exe[:100]}", 200), "cpu": cpu})
            m1 = ONELINER.search(argv) if argv else None
            if m1:
                suspects.append({"kind": "exec.oneliner", "service": name, "svc_kind": kind, "comm": comm, "pid": pid,
                                 "evidence": redact(f"runs {m1.group(0)[:120]}", 200), "cpu": cpu})
            base = comm.lower()
            if base in RECON and ppid > 2:                   # init/kthreadd adopt every orphan: not one actor
                r_ = recon.setdefault(ppid, {"cmds": set(), "svc": (name, kind)})
                r_["cmds"].add(base)
            if base == "ssh" and kind in ("docker", "lxc", "systemd", "other"):        # an SSH client run by a service, not a person
                ssh_clients[pid] = (comm, name, kind)
            if base in SHELLS or re.fullmatch(r"python[23](?:\.\d+)?|perl5?[.\d]*|ruby[.\d]*|php[.\d-]*", base):
                shells[pid] = (comm, name, kind)
            if exe.startswith(TMP_DIRS):
                suspects.append({"kind": "exec.tmp", "service": name, "svc_kind": kind, "comm": comm, "pid": pid, "evidence": redact(f"runs from {exe[:120]}", 160), "cpu": cpu})
            elif exe.startswith("/memfd:"):        # fileless execution (runc does it for a moment; malware stays)
                suspects.append({"kind": "exec.memfd", "service": name, "svc_kind": kind, "comm": comm, "pid": pid, "evidence": redact(f"runs from memory: {exe[:80]}", 160), "cpu": cpu})
            elif exe.endswith(" (deleted)"):
                deleted.setdefault(name, (kind, comm, pid, exe))
        for name, (kind, comm, pid, exe) in list(deleted.items())[:10]:
            suspects.append({"kind": "exe.deleted", "service": name, "svc_kind": kind, "comm": comm, "pid": pid, "evidence": redact(f"binary replaced on disk: {exe[:100]}", 160), "cpu": None})
        conns = self._conns(ns)
        peers = {}
        for m_ in conns.values():
            for ip, port in m_.values():
                if ip.is_global:
                    peers[(str(ip), port)] = 1
        out["peers"] = [list(k) for k in list(peers)[:300]]      # public addresses this host talks to (matched against feeds by labxdr)
        for pid, (comm, name, kind) in list(shells.items())[:500]:
            m_ = conns.get(ns.get(pid)) or {}
            for fd in ("0", "1", "2") if m_ else ():
                l = self._link(str(pid), "fd", fd) or ""
                if l.startswith("socket:[") and l[8:-1] in m_:
                    ip, port = m_[l[8:-1]]
                    suspects.append({"kind": "shell.socket", "service": name, "svc_kind": kind, "comm": comm, "pid": pid,
                                     "evidence": f"has its input/output on a TCP connection to {ip}:{port}", "cpu": None})
                    break
        for ppid_, r_ in list(recon.items())[:50]:
            if len(r_["cmds"]) >= RECON_MIN:
                suspects.append({"kind": "discovery.burst", "service": r_["svc"][0], "svc_kind": r_["svc"][1], "comm": "", "pid": ppid_,
                                 "evidence": f"{len(r_['cmds'])} discovery commands at once under one parent ({', '.join(sorted(r_['cmds'])[:8])})", "cpu": None})
        for pid, (comm, name, kind) in list(ssh_clients.items())[:50]:
            m_ = conns.get(ns.get(pid)) or {}
            try:
                fds = os.listdir(os.path.join(self.root, str(pid), "fd"))[:64] if m_ else []
            except OSError:
                fds = []
            for fd in fds:
                l = self._link(str(pid), "fd", fd) or ""
                hit_ = m_.get(l[8:-1]) if l.startswith("socket:[") else None
                if hit_ and hit_[1] == 22 and hit_[0].is_private:
                    suspects.append({"kind": "lateral.ssh", "service": name, "svc_kind": kind, "comm": comm, "pid": pid,
                                     "evidence": f"opened an SSH session to another LAN host ({hit_[0]})", "cpu": None})
                    break
        for pid, peer in self._pool_conns(ns).items():
            st = self._r(str(pid), "stat", n=4096) or "(?)"
            comm = st[st.find("(") + 1:st.rfind(")")]
            kind, name = self.classify(self._r(str(pid), "cgroup", n=8192), comm, -1, 0, pid)
            suspects.append({"kind": "miner.pool", "service": name, "svc_kind": kind, "comm": comm, "pid": pid, "evidence": f"connected to mining-pool port {peer}", "cpu": None})
        # GPU memory per process -> service
        smi = self._tool(["nvidia-smi", "--query-compute-apps=pid,used_memory", "--format=csv,noheader,nounits"]) if shutil.which("nvidia-smi") else None
        gpu_owner = {}
        for line in (smi or "").splitlines():
            p_ = [x.strip() for x in line.split(",")]
            if len(p_) == 2 and p_[0].isdigit():
                gpu_owner[int(p_[0])] = float(p_[1]) * 1048576 if p_[1].replace(".", "", 1).isdigit() else 0
        for pid, b in gpu_owner.items():
            st = self._r(str(pid), "stat", n=4096)
            if st and ")" in st:
                comm = st[st.find("(") + 1:st.rfind(")")]
                kind, name = self.classify(self._r(str(pid), "cgroup", n=8192), comm, -1, 0, pid)
                sv = svcs.setdefault(name, {"name": name, "kind": kind, "cpu": 0.0 if el else None, "mem": 0, "procs": 0, "threads": 0, "gpu_mem": 0})
                sv["gpu_mem"] += b
        out["threads"] = threads
        out["services"] = self._top(svcs)
        out["top_comm"] = max(comms.items(), key=lambda x: x[1]) if comms else None
        hashed = 0
        for s_ in suspects:
            if s_["kind"] in HASH_KINDS and s_.get("pid") and hashed < 8:
                hv = self._hash_exe(s_["pid"])
                hashed += 1
                if hv:
                    s_.update(hv)
        suspects += self._persistence(now)
        suspects += self._behaviours(now)
        out["suspects"] = suspects[:60]
        # rates
        if el:
            for k, src in (("forks_ps", "processes"), ("ctxt_ps", "ctxt")):
                if src in host and src in prev:
                    out[k] = max(0, host[src] - prev[src]) / el
            if "oom_kill" in host and "oom_kill" in prev:
                out["oom_kills"] = max(0, host["oom_kill"] - prev["oom_kill"])
            out["net"] = [{"iface": i, "rx_bps": max(0, v[0] - prev["net"][i][0]) / el, "tx_bps": max(0, v[1] - prev["net"][i][1]) / el}
                          for i, v in host["net"].items() if i in prev.get("net", {})][:8]
            out["disk"] = [{"dev": d, "read_bps": max(0, v[0] - prev["disk"][d][0]) / el, "write_bps": max(0, v[1] - prev["disk"][d][1]) / el}
                           for d, v in host["disk"].items() if d in prev.get("disk", {})][:8]
        names = self._docker_names() if shutil.which("docker") and self.tools else None
        out["containers"] = sorted(names.values()) if names is not None and self.docker_ok else None
        fu = self._tool(["systemctl", "--failed", "--plain", "--no-legend", "--no-pager"]) if shutil.which("systemctl") else None
        out["failed_units"] = sorted({l.split()[0].lstrip("●*") for l in fu.splitlines() if l.split()}) if fu is not None else None
        self.prev = dict(host, t=now, ticks=ticks)
        out["scan_ms"] = int((time.time() - t0) * 1000)
        return out

    def _top(self, svcs):
        vals = list(svcs.values())
        keep = {s["name"] for s in sorted(vals, key=lambda s: -(s["cpu"] or 0))[:self.top]}
        keep |= {s["name"] for s in sorted(vals, key=lambda s: -s["mem"])[:self.top]}
        keep |= {s["name"] for s in sorted((v for v in vals if v["gpu_mem"]), key=lambda s: -s["gpu_mem"])[:10]}
        top = [dict(s, cpu=None if s["cpu"] is None else round(s["cpu"], 4)) for s in vals if s["name"] in keep]
        rest = [s for s in vals if s["name"] not in keep]
        if rest:
            top.append({"name": "(rest)", "kind": "rest", "cpu": None if rest[0]["cpu"] is None else round(sum(s["cpu"] or 0 for s in rest), 4),
                        "mem": sum(s["mem"] for s in rest), "procs": sum(s["procs"] for s in rest), "threads": sum(s["threads"] for s in rest), "gpu_mem": 0})
        return sorted(top, key=lambda s: -(s["cpu"] or 0))        # <= 2*top + 10 + 1 entries; nothing is dropped from the totals

    def _sample_windows(self):
        t0 = time.time()
        ports = ",".join(str(p) for p in sorted(self.pool_ports))
        ps = ("$ErrorActionPreference='SilentlyContinue'; $ports=@(%s); "
              "$p=@(Get-Process | ForEach-Object { ,@($_.Name, $_.Id, $_.CPU, $_.WorkingSet64, $_.Path, $_.Threads.Count) }); "
              "$l=@(Get-NetTCPConnection -State Listen | ForEach-Object { $_.LocalPort }); "      # a listened-on local port: the peer called us
              "$c=@(Get-NetTCPConnection -State Established | Where-Object { ($ports -contains $_.RemotePort) -and -not ($l -contains $_.LocalPort) } | ForEach-Object { ,@($_.OwningProcess, [string]$_.RemoteAddress, $_.RemotePort) }); "
              "ConvertTo-Json -Compress -Depth 4 -InputObject @{p=$p; c=$c}" % ports)
        out_txt = self._tool(["powershell", "-NoProfile", "-NonInteractive", "-Command", ps], timeout=30)
        if not out_txt:
            return None
        try:
            d = json.loads(out_txt)
        except ValueError:
            return None
        prev = self.prev or {}
        el = t0 - prev["t"] if prev.get("t") else None
        svcs, cpu_now, suspects, comms = {}, {}, [], {}
        threads = 0
        for row in d.get("p") or []:
            if not isinstance(row, list) or len(row) < 6:
                continue
            name, pid, cpu_s, ws, path, nth = row[0] or "?", row[1], row[2] or 0.0, row[3] or 0, (row[4] or ""), row[5] or 0
            cpu_now[pid] = (name, cpu_s)
            cpu = None
            if el:
                old = prev.get("cpu", {}).get(pid)
                base = old[1] if old and old[0] == name else 0.0
                cpu = max(0.0, cpu_s - base) / el
            sv = svcs.setdefault(name, {"name": name, "kind": "process", "cpu": 0.0 if el else None, "mem": 0, "procs": 0, "threads": 0, "gpu_mem": 0})
            if cpu is not None:
                sv["cpu"] += cpu
            sv["mem"] += ws; sv["procs"] += 1; sv["threads"] += nth
            threads += nth
            comms[name] = comms.get(name, 0) + 1
            low = name.lower()
            if low in MINER_NAMES:
                suspects.append({"kind": "miner.name", "service": name, "svc_kind": "process", "comm": name, "pid": pid, "evidence": f"process name {low}", "cpu": cpu})
            if any(t in path.lower() for t in WIN_TMP):
                suspects.append({"kind": "exec.tmp", "service": name, "svc_kind": "process", "comm": name, "pid": pid, "evidence": redact(f"runs from {path[:120]}", 160), "cpu": cpu})
        for row in d.get("c") or []:
            if isinstance(row, list) and len(row) == 3:
                name = cpu_now.get(row[0], ("?", 0))[0]
                suspects.append({"kind": "miner.pool", "service": name, "svc_kind": "process", "comm": name, "pid": row[0], "evidence": f"connected to mining-pool port {row[1]}:{row[2]}", "cpu": None})
        new = len(set(cpu_now) - set(prev.get("cpu", {}))) if prev else None
        out = {"procs": len(cpu_now), "ncpu": os.cpu_count() or 1, "threads": threads, "services": self._top(svcs), "suspects": suspects[:40],
               "top_comm": max(comms.items(), key=lambda x: x[1]) if comms else None, "truncated": False, "containers": None, "failed_units": None}
        if el and new is not None:
            out["forks_ps"] = new / el            # new processes per second (Windows has no fork counter)
        self.prev = {"t": t0, "cpu": cpu_now}
        out["scan_ms"] = int((time.time() - t0) * 1000)
        return out


# ---------------------------------------------------------------- config / state
DOCKER_SIZE_RE = re.compile(r"^\s*([\d.]+)\s*([kKMGTP]?i?B)?")
DOCKER_UNITS = {"B": 1, "KB": 1e3, "MB": 1e6, "GB": 1e9, "TB": 1e12, "PB": 1e15, "KIB": 1024, "MIB": 1 << 20, "GIB": 1 << 30, "TIB": 1 << 40}
ROTATED_RE = re.compile(r"\.(?:gz|xz|bz2|zst|old|\d+)$|\.\d+\.log$")
CACHE_KINDS = ("pip", "npm", "uv", "huggingface", "torch", "go-build", "yarn", "pnpm", "puppeteer", "ms-playwright", "bazel", "pypoetry", "thumbnails")


def docker_size(text):
    """Docker's own sizes: "12.3GB", "1.2GB (10%)", "0B", "512kB" (SI units, as `docker system df` prints them)."""
    m = DOCKER_SIZE_RE.match(str(text or ""))
    if not m:
        return None
    return int(float(m.group(1)) * DOCKER_UNITS.get((m.group(2) or "B").upper(), 1))


WAZUH_STATE_RE = re.compile(r"^(status|last_ack|last_keepalive)='([^']*)'", re.M)


WAZUH_ADDR_RE = re.compile(r"<address>\s*([A-Za-z0-9][A-Za-z0-9.:-]{0,252})\s*</address>")


def wazuh_identity(etc):
    """{"id", "name", "manager"} of the Wazuh agent whose config dir is `etc` (values None when unreadable)."""
    out = {"id": None, "name": None, "manager": None}
    try:
        with open(os.path.join(etc, "client.keys"), encoding="utf-8-sig", errors="replace") as fh:
            for line in fh.read(65536).splitlines():
                f = line.split()
                if len(f) >= 4 and f[0].isdigit() and re.match(r"^[A-Za-z0-9._-]{1,63}$", f[1]):
                    out["id"], out["name"] = f[0][:8], f[1].lower()     # f[3] is the agent's key: never kept
                    break
    except OSError:
        pass
    try:
        with open(os.path.join(etc, "ossec.conf"), encoding="utf-8-sig", errors="replace") as fh:
            m = WAZUH_ADDR_RE.search(fh.read(262144))
        out["manager"] = m.group(1) if m and m.group(1) != "MANAGER_IP" else None
    except OSError:
        pass
    return out


def wazuh_status(tool, root="/", windows=False, now=None):
    """The local Wazuh agent, as far as this host shows it: installed, running, its own connection state and how long
    since the manager last acknowledged it. Reads the agent's state file (it exists only while the agent runs) and the
    service state. Its identity too, so the controller can tie this Wazuh agent to this lab host whatever name it was
    enrolled under: the id and name from client.keys (only the first two fields: the key itself is never read out) and
    the manager address from ossec.conf. None = could not tell (e.g. /var/ossec unreadable without root)."""
    now = now or time.time()
    out = {"installed": False, "running": None, "status": None, "last_ack_s": None, "version": None,
           "id": None, "name": None, "manager": None}
    if windows:
        base = os.path.join(root if root not in ("", "/") else os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"), "ossec-agent")
        state = os.path.join(base, "wazuh-agent.state")
        out["installed"] = os.path.isdir(base)
        q = tool(["sc", "query", "WazuhSvc"])
        if q is not None:
            out["running"] = "RUNNING" in q
        try:
            with open(os.path.join(base, "VERSION"), encoding="utf-8-sig") as fh:
                out["version"] = fh.read().strip().lstrip("v")[:20] or None
        except OSError:
            pass
    else:
        base = os.path.join(root, "var", "ossec")
        state = os.path.join(base, "var", "run", "wazuh-agentd.state")
        v = tool(["dpkg-query", "-W", "-f=${Version}", "wazuh-agent"]) or tool(["rpm", "-q", "--qf", "%{VERSION}", "wazuh-agent"])
        out["version"] = v.strip()[:20] if v and v.strip() and "not installed" not in v else None
        out["installed"] = bool(out["version"]) or os.path.isdir(base)
        a = tool(["systemctl", "is-active", "wazuh-agent"])
        if a is not None or out["installed"]:
            out["running"] = (a or "").strip() == "active" if a is not None else None
    if not out["installed"]:
        return out
    out.update(wazuh_identity(base if windows else os.path.join(base, "etc")))
    try:
        with open(state, encoding="utf-8-sig", errors="replace") as fh:
            kv = dict(WAZUH_STATE_RE.findall(fh.read(4096)))
        out["status"] = kv.get("status") if kv.get("status") in ("connected", "disconnected", "pending") else None
        ack = kv.get("last_ack") or kv.get("last_keepalive")
        if ack:
            t = time.mktime(time.strptime(ack, "%Y-%m-%d %H:%M:%S"))
            out["last_ack_s"] = max(0, int(now - t))
        if out["running"] is None:
            out["running"] = True           # the file exists only while the agent runs
    except FileNotFoundError:
        if out["running"] is None and os.access(os.path.dirname(state), os.R_OK):
            out["running"] = False          # we can read the dir and the agent's file is gone: stopped
    except (OSError, ValueError):
        pass
    return out


class Resources:
    """Where the disk space went, measured in known places only (never a full-disk walk): Docker, the journal, /var/log,
    the apt cache, core dumps, old temp files, old kernels, per-home caches and Trash, and files over 1 GiB in the places
    big files live; on Windows Temp, the Windows Update download cache, the Recycle Bin and WSL / Docker Desktop disks.
    Bounded by a time budget and a file count, never follows a symlink, stays on one filesystem. It deletes nothing:
    the controller turns this into recommendations (svc/xdr/labxdr/resources.py)."""

    def __init__(self, cfg, runtime):
        self.fs = cfg.get("resources_root", "/")                   # tests point it at a scratch tree
        self.homes = cfg.get("audit_homes") or [os.path.expanduser("~")]
        self.min_item = int(cfg.get("resources_min_mb", 100)) << 20     # a model / orphan set / container log smaller than this is not listed
        self.budget = float(cfg.get("resources_budget_s", 30))
        self.max_files = int(cfg.get("resources_max_files", 300000))
        self.big = int(cfg.get("resources_big_mb", 1024)) << 20
        self.big_paths = cfg.get("resources_big_paths") or ["/var/lib/vz", "/srv", "/opt", "/data", "/mnt"]
        self.docker_root = cfg.get("docker_root", "/var/lib/docker")
        self.win_root = cfg.get("win_root", "C:\\")
        self.runtime = runtime
        self.clock = time.time

    def _p(self, path):
        return os.path.join(self.fs, path.lstrip("/")) if self.fs not in ("", "/") else path

    def _walk(self, top, older_s=None, rotated=False, bigs=None, label=None):
        """(bytes, files, old_or_rotated_bytes, truncated) under top: allocated size, lstat only, one filesystem."""
        total = files = part = 0
        try:
            dev = os.lstat(top).st_dev
        except OSError:
            return None
        now, stack = self.clock(), [top]
        while stack:
            if self.clock() > self.deadline or self.files > self.max_files:
                return total, files, part, True
            d = stack.pop()
            try:
                it = os.scandir(d)
            except OSError:
                continue
            with it:
                for e in it:
                    try:
                        st = e.stat(follow_symlinks=False)
                    except OSError:
                        continue
                    if stat.S_ISDIR(st.st_mode):
                        if st.st_dev == dev:
                            stack.append(e.path)
                        continue
                    if not stat.S_ISREG(st.st_mode):
                        continue
                    self.files += 1
                    files += 1
                    size = min(st.st_size, st.st_blocks * 512) if getattr(st, "st_blocks", None) is not None else st.st_size
                    total += size
                    if older_s is not None and now - st.st_mtime > older_s:
                        part += size
                    elif rotated and ROTATED_RE.search(e.name):
                        part += size
                    if bigs is not None and size >= self.big:
                        rel = os.path.relpath(e.path, top)
                        bigs.append({"place": (label + "/" + rel.replace(os.sep, "/")) if label else e.path, "bytes": size,
                                     "age_days": int(max(0, now - st.st_mtime) // 86400), "mount": self._mount(e.path)})
        return total, files, part, False

    def _mount(self, path):
        """The reported mount (one of the agent's `disks`) holding path: the longest prefix."""
        real = path
        if self.fs not in ("", "/"):
            rel = os.path.relpath(path, self.fs).replace(os.sep, "/")
            real = "/" if rel == "." else "/" + rel
        low = real.lower() if WINDOWS else real
        best = ""
        for m in self.mounts:
            mm = m.lower() if WINDOWS else m
            if (mm == "/" or low == mm or low.startswith(mm.rstrip("/\\") + ("\\" if WINDOWS else "/"))) and len(m) > len(best):
                best = m
        return best

    def _item(self, out, area, place, path, reclaim="all", **kw):
        r = self._walk(path, **kw)
        if not r or not r[0]:
            return None
        total, files, part, trunc = r
        it = {"area": area, "place": place, "bytes": total, "files": files, "truncated": trunc, "mount": self._mount(path),
              "reclaimable": total if reclaim == "all" else part if reclaim == "part" else None}
        out.append(it)
        return it

    def _home_label(self, home):
        name = os.path.basename(home.rstrip("/\\")) or "root"
        return "~" if len(self.homes) == 1 else "~" + name

    def scan(self, mounts=(), windows=None):
        windows = WINDOWS if windows is None else windows
        self.deadline, self.files, self.mounts = self.clock() + self.budget, 0, [m for m in mounts if m]
        out, bigs, t0 = [], [], self.clock()
        try:
            (self._scan_windows if windows else self._scan_linux)(out, bigs)
        except Exception as e:      # best effort: a scan never fails a poll
            log("resources scan:", type(e).__name__, e)
        bigs.sort(key=lambda b: -b["bytes"])
        return {"at": int(time.time()), "items": out[:80], "big": bigs[:20], "truncated": self.clock() > self.deadline or self.files > self.max_files,
                "scan_ms": int((self.clock() - t0) * 1000), "files": self.files}

    def _scan_linux(self, out, bigs):
        self._docker(out)
        self._item(out, "journal", "/var/log/journal", self._p("/var/log/journal"), reclaim=None)
        logs = self._walk(self._p("/var/log"), rotated=True)
        if logs and logs[0]:
            jr = next((i["bytes"] for i in out if i["area"] == "journal"), 0)
            out.append({"area": "logs", "place": "/var/log", "bytes": max(0, logs[0] - jr), "files": logs[1], "truncated": logs[3],
                        "reclaimable": logs[2], "mount": self._mount(self._p("/var/log"))})
        self._item(out, "apt", "/var/cache/apt/archives", self._p("/var/cache/apt/archives"))
        for p in ("/var/lib/systemd/coredump", "/var/crash"):
            self._item(out, "coredumps", p, self._p(p))
        for p in ("/tmp", "/var/tmp"):
            self._item(out, "tmp", p, self._p(p), reclaim="part", older_s=7 * 86400)
        self._kernels(out)
        for home in self.homes:
            lab = self._home_label(home)
            h = self._p(home)
            cache = os.path.join(h, ".cache")
            try:
                kids = sorted(os.scandir(cache), key=lambda e: e.name) if os.path.isdir(cache) else []
            except OSError:
                kids = []
            other = 0
            for e in kids:
                if not e.is_dir(follow_symlinks=False):
                    continue
                if e.name in CACHE_KINDS:
                    self._item(out, "cache." + e.name, f"{lab}/.cache/{e.name}", e.path)
                    if e.name == "huggingface":
                        self._hf(out, os.path.join(e.path, "hub"), f"{lab}/.cache/huggingface/hub")
                else:
                    r = self._walk(e.path)
                    other += r[0] if r else 0
            if other:
                out.append({"area": "cache.other", "place": f"{lab}/.cache", "bytes": other, "files": 0, "truncated": False,
                            "reclaimable": other, "mount": self._mount(cache)})
            self._item(out, "cache.npm", f"{lab}/.npm/_cacache", os.path.join(h, ".npm", "_cacache"))
            self._item(out, "trash", f"{lab}/.local/share/Trash", os.path.join(h, ".local", "share", "Trash"))
            for sub in ("Downloads", "models", ".ollama", ".lmstudio", "Videos", "ISOs"):
                if os.path.isdir(os.path.join(h, sub)):
                    self._walk(os.path.join(h, sub), bigs=bigs, label=f"{lab}/{sub}")
        for p in self.big_paths:
            if os.path.isdir(self._p(p)):
                self._walk(self._p(p), bigs=bigs, label=p)

    def _hf(self, out, hub, lab):
        """Hugging Face's cache by repo. A repo's blobs/ holds its files (or symlinks into the hub's shared blobs/), its
        snapshots/ the names pointing at them: size = what its blobs resolve to; a repo whose snapshots name no file is
        dead weight; a shared blob no repo links to is an orphan."""
        try:
            repos = [e for e in os.scandir(hub) if e.is_dir(follow_symlinks=False) and e.name.startswith(("models--", "datasets--", "spaces--"))]
        except OSError:
            return
        used, now = set(), self.clock()
        for r in sorted(repos, key=lambda e: e.name)[:200]:
            size, newest, named = 0, 0.0, 0
            try:
                blobs = list(os.scandir(os.path.join(r.path, "blobs")))
            except OSError:
                blobs = []
            for e in blobs:
                try:
                    tgt = os.path.realpath(e.path)
                    st = os.stat(tgt)
                except OSError:
                    continue
                if stat.S_ISREG(st.st_mode) and tgt not in used:
                    used.add(tgt)
                    size += st.st_size
            for d, _dirs, files in os.walk(os.path.join(r.path, "snapshots")):
                for f in files:
                    named += 1
                    try:
                        newest = max(newest, os.lstat(os.path.join(d, f)).st_mtime)
                    except OSError:
                        pass
            if size >= self.min_item:
                kind, _, name = r.name.partition("--")
                out.append({"area": "hf.model", "place": f"{kind[:-1]} {name.replace('--', '/')}" + ("" if named else " (no files left in its snapshots)"),
                            "bytes": size, "files": named, "truncated": False, "reclaimable": size, "unused": not named,
                            "age_days": int(max(0, now - newest) // 86400) if newest else None, "mount": self._mount(r.path)})
            if self.clock() > self.deadline:
                break
        orphans = 0
        for dd, _dirs, files in os.walk(os.path.join(hub, "blobs")):
            for f in files:
                fp = os.path.join(dd, f)
                if f.startswith(".") or f.endswith(".refs") or os.path.realpath(fp) in used:
                    continue
                try:
                    orphans += os.lstat(fp).st_size
                except OSError:
                    pass
        if orphans >= self.min_item:
            out.append({"area": "hf.orphans", "place": f"{lab}/blobs", "bytes": orphans, "files": 0, "truncated": False,
                        "reclaimable": orphans, "mount": self._mount(hub)})

    def _docker(self, out):
        df = self.runtime._tool(["docker", "system", "df", "--format", "{{json .}}"], timeout=60)
        if df:
            area = {"Images": "docker.images", "Containers": "docker.containers", "Local Volumes": "docker.volumes", "Build Cache": "docker.buildcache"}
            for line in df.splitlines():
                try:
                    r = json.loads(line)
                except ValueError:
                    continue
                a = area.get(r.get("Type"))
                size = docker_size(r.get("Size"))
                if a and size:
                    out.append({"area": a, "place": "docker " + a.split(".")[1], "bytes": size, "files": int(str(r.get("TotalCount") or 0).strip() or 0)
                                if str(r.get("TotalCount") or "0").strip().isdigit() else 0, "active": str(r.get("Active") or "")[:8],
                                "reclaimable": docker_size(r.get("Reclaimable")), "truncated": False, "mount": self._mount(self._p(self.docker_root))})
        names = self.runtime._docker_names() if df else {}
        logs = []
        for p in glob.glob(os.path.join(self._p(self.docker_root), "containers", "*", "*-json.log"))[:500]:
            try:
                size = os.lstat(p).st_size
            except OSError:
                continue
            cid = os.path.basename(os.path.dirname(p))
            logs.append((size, names.get(cid) or cid[:12]))
        for size, name in sorted(logs, reverse=True)[:5]:
            if size >= self.min_item // 2:
                out.append({"area": "docker.logs", "place": "container " + name, "bytes": size, "files": 1, "truncated": False,
                            "reclaimable": size, "mount": self._mount(self._p(self.docker_root))})

    def _kernels(self, out):
        mods = self._p("/lib/modules")
        try:
            vers = sorted((e.name for e in os.scandir(mods) if e.is_dir(follow_symlinks=False)), key=lambda v: [int(x) if x.isdigit() else x for x in re.findall(r"\d+|[a-z]+", v)])
        except OSError:
            return
        running = platform.release()
        old = [v for v in vers if v != running][:-1]       # the newest one that is not running stays as the fallback
        total = 0
        for v in old:
            r = self._walk(os.path.join(mods, v))
            total += r[0] if r else 0
            for f in glob.glob(os.path.join(self._p("/boot"), "*-" + v)):
                try:
                    total += os.lstat(f).st_size
                except OSError:
                    pass
        if old and total:
            out.append({"area": "kernels", "place": f"{len(old)} old kernel(s): " + ", ".join(old[:4]), "bytes": total, "files": len(old),
                        "truncated": False, "reclaimable": total, "mount": self._mount(self._p("/boot"))})

    def _scan_windows(self, out, bigs):
        root = self.win_root
        users = os.path.join(root, "Users")
        temp = 0
        files = 0
        trunc = False
        try:
            people = [e.path for e in os.scandir(users) if e.is_dir(follow_symlinks=False) and e.name not in ("Public", "Default", "Default User", "All Users")]
        except OSError:
            people = []
        for u in people:
            r = self._walk(os.path.join(u, "AppData", "Local", "Temp"))
            if r:
                temp += r[0]; files += r[1]; trunc = trunc or r[3]
        r = self._walk(os.path.join(root, "Windows", "Temp"))
        if r:
            temp += r[0]; files += r[1]; trunc = trunc or r[3]
        if temp:
            out.append({"area": "win.temp", "place": "Temp folders", "bytes": temp, "files": files, "truncated": trunc, "reclaimable": temp, "mount": self._mount(root)})
        self._item(out, "win.update", "Windows Update downloads", os.path.join(root, "Windows", "SoftwareDistribution", "Download"))
        self._item(out, "win.recycle", "Recycle Bin", os.path.join(root, "$Recycle.Bin"))
        vhd = []
        for u in people:
            vhd += glob.glob(os.path.join(u, "AppData", "Local", "Packages", "*", "LocalState", "*.vhdx"))
            vhd += glob.glob(os.path.join(u, "AppData", "Local", "Docker", "wsl", "*", "*.vhdx"))
            vhd += glob.glob(os.path.join(u, "AppData", "Local", "Docker", "wsl", "*", "*", "*.vhdx"))
            self._walk(os.path.join(u, "Downloads"), bigs=bigs, label="~" + os.path.basename(u) + "/Downloads")
        vhd += glob.glob(os.path.join(root, "ProgramData", "DockerDesktop", "vm-data", "*.vhdx"))
        for p in sorted(set(vhd))[:10]:
            try:
                size = os.lstat(p).st_size
            except OSError:
                continue
            parts = p.replace("\\", "/").split("/")
            who = parts[parts.index("Users") + 1] if "Users" in parts else ""
            what = "Docker Desktop" if "Docker" in parts or "DockerDesktop" in parts else next((x.split("_")[0].split(".")[-1] for x in parts if "_" in x and "." in x), "WSL")
            out.append({"area": "win.vhdx", "place": f"{what} disk {os.path.basename(p)}" + (f" (~{who})" if who else ""), "bytes": size, "files": 1,
                        "truncated": False, "reclaimable": None, "mount": self._mount(p)})


class Unreachable(RuntimeError):
    """No answer from the controller: the network or the controller, not this agent."""


def machine_id():
    """Tells two machines apart that were given the same host key; a hash, never the machine-id itself."""
    if WINDOWS:
        try:
            import winreg
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Cryptography", 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as k:
                return hashlib.sha256(b"lab-machine:" + winreg.QueryValueEx(k, "MachineGuid")[0].strip().encode()).hexdigest()[:16]
        except OSError:
            return None
    for p in ("/etc/machine-id", "/var/lib/dbus/machine-id"):
        try:
            with open(p, encoding="ascii") as fh:
                return hashlib.sha256(b"lab-machine:" + fh.read().strip().encode()).hexdigest()[:16]
        except (OSError, ValueError):
            continue
    return None


def _mkdirs(d, top):
    """Create d up to top, readable by the users the backup timers run as, whatever this process's umask is."""
    os.makedirs(d, exist_ok=True)
    while len(d) >= len(top):
        os.chmod(d, 0o755)
        d = os.path.dirname(d)


def _put(path, text, mode, top):
    _mkdirs(os.path.dirname(path), top)
    with open(path + ".tmp", "w", encoding="utf-8", newline="") as fh:
        fh.write(text)
    os.chmod(path + ".tmp", mode)
    os.replace(path + ".tmp", path)


class Agent:
    def __init__(self, cfg_path, dry_run=False):
        self.cfg_path = cfg_path
        try:
            with open(cfg_path, encoding="utf-8") as fh:
                self.cfg = json.load(fh)
        except OSError as e:
            raise SystemExit(f"labagent: cannot read config {cfg_path}: {e.strerror} (see svc/xdr/README.md: labxdr enroll HOST)")
        except json.JSONDecodeError as e:
            raise SystemExit(f"labagent: {cfg_path} is not JSON: {e}")
        for k in ("controller", "host", "secret"):
            if not self.cfg.get(k):
                raise SystemExit(f"labagent: config {cfg_path} lacks {k!r}")
        if not WINDOWS:
            try:
                if os.stat(cfg_path).st_mode & 0o077:
                    log(f"warning: {cfg_path} is readable by group/other; chmod 600 it (it holds the host secret)")
            except OSError:
                pass
        self.secret = bytes.fromhex(self.cfg["secret"]) if re.fullmatch(r"[0-9a-fA-F]{32,}", self.cfg["secret"]) else self.cfg["secret"].encode()
        self.host = self.cfg["host"].lower()
        self.dry_run = dry_run
        self.state_dir = self.cfg.get("state_dir") or (r"C:\ProgramData\labagent\state" if WINDOWS else "/var/lib/labagent")
        os.makedirs(os.path.join(self.state_dir, "rollback"), exist_ok=True)
        self.policy = copy.deepcopy(DEFAULT_POLICY)
        pol = self.cfg.get("policy_file") or os.path.join(os.path.dirname(cfg_path), "policy.json")
        if os.path.exists(pol):
            with open(pol, encoding="utf-8") as fh:
                self.policy.update(json.load(fh))
        self.state = self._load_state()
        self.audit_minutes = int(self.cfg.get("audit_minutes", 180))
        self._cpu_prev = None
        self.runtime = Runtime(self.cfg)
        self.resources = Resources(self.cfg, self.runtime)
        self.resources_minutes = int(self.cfg.get("resources_minutes", 360))
        self._resources_pending = None      # a scan not yet delivered (the poll that carried it failed)
        self.client_dir = os.path.dirname(os.path.abspath(__file__))
        self.restart = False                # the files on disk are another version now: the run loop starts them

    def _state_file(self):
        return os.path.join(self.state_dir, "state.json")

    def _load_state(self):
        try:
            with open(self._state_file(), encoding="utf-8") as fh:
                s = json.load(fh)
        except (OSError, json.JSONDecodeError):
            s = {}
        s.setdefault("done", {})
        s.setdefault("last_audit", 0)
        return s

    def save_state(self):
        cutoff = time.time() - 30 * 86400
        self.state["done"] = {k: v for k, v in self.state["done"].items() if v.get("ts", 0) > cutoff}
        tmp = self._state_file() + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(self.state, fh)
        os.replace(tmp, self._state_file())

    # ------------------------------------------------------------ transport
    def _ctx(self):
        if not self.cfg["controller"].startswith("https"):
            return None
        if self.cfg.get("tls_ca_pem"):
            return ssl.create_default_context(cadata=self.cfg["tls_ca_pem"])      # the lab's own CA, and no other
        ca = self.cfg.get("tls_ca")
        return ssl.create_default_context(cafile=ca) if ca else ssl.create_default_context()

    def call(self, path, payload, timeout=30):
        body = json.dumps(payload, separators=(",", ":")).encode()
        ts, nonce = int(time.time()), secrets.token_hex(8)
        req = urllib.request.Request(self.cfg["controller"].rstrip("/") + path, data=body, method="POST", headers={
            "Content-Type": "application/json", "User-Agent": f"labagent/{VERSION}", "X-Lab-Host": self.host, "X-Lab-Ts": str(ts),
            "X-Lab-Nonce": nonce, "X-Lab-Sig": sign(self.secret, "POST", path, ts, nonce, body)})
        try:
            with urllib.request.urlopen(req, timeout=timeout, context=self._ctx()) as r:
                data, rsig = r.read(), r.headers.get("X-Lab-Sig", "")
        except urllib.error.HTTPError as e:
            with e:                         # close the response the error holds before re-raising
                detail = e.read()[:200].decode(errors="replace")
            raise RuntimeError(f"controller answered HTTP {e.code} on {path}: {detail}")
        except (urllib.error.URLError, OSError) as e:
            raise Unreachable(f"cannot reach controller: {getattr(e, 'reason', e)}")
        if not hmac.compare_digest(rsig, sign_response(self.secret, path, nonce, data)):
            raise RuntimeError(f"controller response on {path} has a bad signature: refusing it")
        return json.loads(data or b"{}")

    def tls_move(self, offer):
        """The controller's signed answer names its HTTPS address and CA: try them, then keep them. Only ever from http to
        https, or to a new CA for the address in use; a config with a CA of your own (tls_ca) is left alone. True: moved."""
        if not isinstance(offer, dict) or self.dry_run:
            return False
        url, pem = str(offer.get("controller", "")).rstrip("/"), str(offer.get("ca", ""))
        secure = self.cfg["controller"].startswith("https")
        if (self.cfg["controller"].rstrip("/"), self.cfg.get("tls_ca_pem")) == (url, pem) or (secure and not self.cfg.get("tls_ca_pem")):
            return False
        try:
            if not re.fullmatch(r"https://[A-Za-z0-9.\-]+(:\d{1,5})?", url) or not re.fullmatch(
                    r"-----BEGIN CERTIFICATE-----\n[A-Za-z0-9+/=\n]{100,16000}-----END CERTIFICATE-----\n", pem):
                raise ValueError("not an https address with one certificate")
            with urllib.request.urlopen(url + "/healthz", timeout=15, context=ssl.create_default_context(cadata=pem)) as r:
                r.read(1000)
            new = dict(self.cfg, controller=url, tls_ca_pem=pem)
            fd = os.open(self.cfg_path + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(new, fh, indent=1)
            os.replace(self.cfg_path + ".tmp", self.cfg_path)
        except (OSError, ValueError) as e:
            why = f"cannot use HTTPS at {url[:80]} yet, trying again: {getattr(e, 'reason', e)}"
            if why != getattr(self, "_tls_why", None):
                self._tls_why = why
                log(why)
            return False
        self.cfg = new
        log(f"now connects over HTTPS: {url}, checked against the lab's own certificate authority")
        return True

    def ca_trust(self):
        """Programs on this host trust the lab's HTTPS too (system store; lab-ca.sh), once per CA. Part of automatic updates:
        only while this host's policy says auto_update, and not with trust_lab_ca false (--no-system-ca)."""
        pem, tool = self.cfg.get("tls_ca_pem"), os.path.join(self.client_dir, "lab-ca.sh")
        if (not pem or WINDOWS or self.dry_run or os.geteuid() != 0 or self.policy.get("auto_update") is not True
                or self.policy.get("trust_lab_ca", True) is not True or not os.path.exists(tool)):
            return
        sha = hashlib.sha256(pem.encode()).hexdigest()
        if self.state.get("ca_trusted") == sha:
            return
        path = os.path.join(self.state_dir, "lab-ca.crt")
        with open(path, "w", encoding="ascii") as fh:
            fh.write(pem)
        rc, out = self._run(["bash", tool, "trust", path], 120)
        log("system certificate store: " + (out.strip().splitlines() or ["?"])[-1][:200] + ("" if rc == 0 else " (not added; see lab-ca.sh)"))
        self.state["ca_trusted"] = sha                  # also after a failure: an unknown store stays unknown
        self.save_state()

    # ------------------------------------------------------------ audit
    def run_audit(self):
        out = os.path.join(self.state_dir, "audit")
        shutil.rmtree(out, ignore_errors=True)
        os.makedirs(out, exist_ok=True)
        llama = self.cfg.get("llama", [])
        script = self.cfg.get("audit_script") or default_audit_script()
        if not os.path.exists(script):
            raise RuntimeError(f"audit script not found: {script}")
        runs = []
        if WINDOWS:
            cmd = ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", script, "-OutDir", os.path.join(out, "win")]
            if llama:
                cmd += ["-Llama", ",".join(llama)]
            runs.append(("windows", cmd))
        else:
            homes = self.cfg.get("audit_homes") or [os.path.expanduser("~")]
            for home in homes:
                cmd = ["bash", script, "-o", os.path.join(out, os.path.basename(home.rstrip("/")) or "root"), "--home", home]
                if os.geteuid() != 0:
                    cmd.append("--no-sudo")     # an unattended agent never waits on a sudo prompt: root-only checks are skipped
                for ep in llama:
                    cmd += ["--llama", ep]
                runs.append((os.path.basename(home.rstrip("/")) or "root", cmd))
        reports = []
        for key, cmd in runs:
            t0 = time.time()
            try:
                p = subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=int(self.cfg.get("audit_timeout", 900)))
                rc = p.returncode
            except subprocess.TimeoutExpired:
                rc = "timeout"
            files = sorted(glob.glob(os.path.join(out, key if not WINDOWS else "win", "*.json")), key=os.path.getmtime)
            if not files:
                log(f"audit {key}: no JSON report (rc {rc})")
                continue
            with open(files[-1], encoding="utf-8-sig") as fh:
                doc = json.load(fh)
            if doc.get("schema") != "lab.audit/1" or not isinstance(doc.get("findings"), list):
                log(f"audit {key}: report is not lab.audit/1, skipped")
                continue
            doc["host"] = self.host          # the enrolled name is the identity; a renamed box must not split its history
            reports.append({"key": key, "doc": doc, "seconds": round(time.time() - t0, 1)})
        return reports

    def upload_audit(self):
        reports = self.run_audit()
        for r in reports:
            self.call("/api/v1/agent/report", r, timeout=120)
        self.state["last_audit"] = time.time()
        self.save_state()
        log(f"audit uploaded: {len(reports)} report(s)")
        return len(reports)

    # ------------------------------------------------------------ stats
    def stats(self):
        s = {"uptime": None, "load1": None, "cpu": None, "mem_total": None, "mem_avail": None, "disks": [], "temps": [], "gpus": []}
        try:
            s["disks"] = self._disks()
        except Exception as e:  # stats are best effort: never fail a poll over them
            log("stats disks:", e)
        if WINDOWS:
            self._stats_windows(s)
        else:
            self._stats_linux(s)
        s["gpus"] = self._gpus()
        try:
            if self.cfg.get("wazuh", True):
                s["wazuh"] = wazuh_status(self.runtime._tool, self.cfg.get("wazuh_root", "/"), WINDOWS)
        except Exception as e:      # best effort, like every stat
            log("stats wazuh:", type(e).__name__, e)
        try:
            s["runtime"] = self.runtime.sample()
        except Exception as e:      # never fail a poll over the process scan
            log("stats runtime:", type(e).__name__, e)
            s["runtime"] = None
        return s

    def _disks(self):
        out = []
        mounts = self.cfg.get("disks")
        if not mounts:
            if WINDOWS:
                mounts = [f"{c}:\\" for c in "CDEFGH" if os.path.exists(f"{c}:\\")]
            else:
                mounts, seen = [], set()
                try:
                    with open("/proc/mounts") as fh:
                        for line in fh:
                            dev, mp, fs = line.split()[:3]
                            if fs in ("ext4", "xfs", "btrfs", "zfs", "vfat", "cifs", "nfs", "nfs4", "ext3", "f2fs") and mp not in seen and not mp.startswith(("/snap", "/boot/efi", "/var/lib/docker")):
                                seen.add(mp); mounts.append(mp)
                except OSError:
                    mounts = ["/"]
        for m in mounts[:12]:
            try:
                u = shutil.disk_usage(m)
                out.append({"mount": m, "size": u.total, "free": u.free})
            except OSError:
                pass
        return out

    def _stats_linux(self, s):
        try:
            with open("/proc/uptime") as fh:
                s["uptime"] = float(fh.read().split()[0])
            with open("/proc/loadavg") as fh:
                s["load1"] = float(fh.read().split()[0])
            mi = {}
            with open("/proc/meminfo") as fh:
                for line in fh:
                    k, v = line.split(":", 1)
                    mi[k] = int(v.split()[0]) * 1024
            s["mem_total"], s["mem_avail"] = mi.get("MemTotal"), mi.get("MemAvailable")
            s["swap_total"], s["swap_free"] = mi.get("SwapTotal"), mi.get("SwapFree")
            with open("/proc/stat") as fh:
                f = [int(x) for x in fh.readline().split()[1:]]
            idle, total = f[3] + (f[4] if len(f) > 4 else 0), sum(f)
            if self._cpu_prev:
                dt_ = total - self._cpu_prev[1]
                s["cpu"] = round(1 - (idle - self._cpu_prev[0]) / dt_, 4) if dt_ > 0 else None
            self._cpu_prev = (idle, total)
        except (OSError, ValueError, IndexError) as e:
            log("stats linux:", e)
        for z in sorted(glob.glob("/sys/class/thermal/thermal_zone*"))[:16]:
            try:
                with open(z + "/temp") as fh:
                    t = int(fh.read().strip()) / 1000
                with open(z + "/type") as fh:
                    name = fh.read().strip()
                if -40 < t < 150:
                    s["temps"].append({"sensor": name, "celsius": t})
            except (OSError, ValueError):   # a zone with no data (seen on pve / LXC) is skipped, not fatal
                continue

    def _stats_windows(self, s):
        try:
            class MEM(ctypes.Structure):
                _fields_ = [("dwLength", ctypes.c_ulong), ("dwMemoryLoad", ctypes.c_ulong), ("ullTotalPhys", ctypes.c_ulonglong), ("ullAvailPhys", ctypes.c_ulonglong),
                            ("ullTotalPageFile", ctypes.c_ulonglong), ("ullAvailPageFile", ctypes.c_ulonglong), ("ullTotalVirtual", ctypes.c_ulonglong),
                            ("ullAvailVirtual", ctypes.c_ulonglong), ("ullAvailExtendedVirtual", ctypes.c_ulonglong)]
            m = MEM(); m.dwLength = ctypes.sizeof(MEM)
            ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(m))
            s["mem_total"], s["mem_avail"] = m.ullTotalPhys, m.ullAvailPhys
            s["uptime"] = ctypes.windll.kernel32.GetTickCount64() / 1000.0
            ft = [ctypes.c_ulonglong() for _ in range(3)]
            ctypes.windll.kernel32.GetSystemTimes(*[ctypes.byref(x) for x in ft])
            idle, total = ft[0].value, ft[1].value + ft[2].value        # kernel time includes idle
            if self._cpu_prev:
                d = total - self._cpu_prev[1]
                s["cpu"] = round(1 - (idle - self._cpu_prev[0]) / d, 4) if d > 0 else None
            self._cpu_prev = (idle, total)
        except Exception as e:
            log("stats windows:", e)

    def _gpus(self):
        smi = shutil.which("nvidia-smi")
        if not smi:
            return []
        q = "index,name,temperature.gpu,utilization.gpu,memory.used,memory.total,power.draw,fan.speed"
        try:
            p = subprocess.run([smi, f"--query-gpu={q}", "--format=csv,noheader,nounits"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=10, universal_newlines=True)
        except (OSError, subprocess.TimeoutExpired):
            return []
        out = []
        for line in p.stdout.splitlines():
            f = [x.strip() for x in line.split(",")]
            if len(f) < 8:
                continue

            def num(x):
                try:
                    return float(x)
                except ValueError:
                    return None
            out.append({"index": f[0], "name": f[1], "temp": num(f[2]), "util": num(f[3]), "mem_used": num(f[4]), "mem_total": num(f[5]), "power": num(f[6]), "fan": num(f[7])})
        return out

    # ------------------------------------------------------------ capabilities
    def capabilities(self):
        verbs, books = [], []
        allow = set(self.policy.get("allow_verbs", []))
        have = lambda c: shutil.which(c) is not None
        if WINDOWS:
            if "config.change" in allow and "win.firewall.restrict" in self.policy.get("playbooks", []):
                verbs.append("config.change"); books.append("win.firewall.restrict")
        else:
            if "file.chmod" in allow:
                verbs.append("file.chmod")
            if have("docker"):
                verbs += [v for v in ("container.restart", "container.pause", "container.stop") if v in allow]
            if have("systemctl") and "service.stop" in allow:
                verbs.append("service.stop")
            if have("apt-get") and "host.update.security" in allow:
                verbs.append("host.update.security")
            if "config.change" in allow and "sshd.dropin" in self.policy.get("playbooks", []) and (have(self.policy["sshd_bin"]) or os.path.exists("/usr/sbin/sshd")):
                verbs.append("config.change"); books.append("sshd.dropin")
            if "config.change" in allow and "backup.schedule" in self.policy.get("playbooks", []) and self.backup_ready()[0]:
                verbs.append("config.change"); books.append("backup.schedule")
        return {"verbs": sorted(set(verbs)), "playbooks": sorted(books), "max_tier": self.policy.get("max_tier", 2)}

    # ------------------------------------------------------------ poll loop
    def poll(self):
        payload = {"agent_version": VERSION, "os": platform.platform(), "python": platform.python_version(), "capabilities": self.capabilities(),
                   "last_audit": self.state.get("last_audit", 0), "stats": self.stats(), "fqdn": socket.gethostname()}
        if not WINDOWS:
            payload["backup"] = self.backup_report()
        res = self._resources_due(payload["stats"])
        if res:
            payload["resources"] = res
        payload["client"] = {"version": self.client_version() or "", "auto": self.policy.get("auto_update") is True and not WINDOWS,
                             "error": (self.state.get("client_bad") or {}).get("error", ""), "tls": bool(self.cfg.get("tls_ca_pem"))}
        payload["machine"] = machine_id()
        resp = self.call("/api/v1/agent/poll", payload)
        if self.state.pop("client_pending", None):
            log(f"client {(self.client_version() or '?')[:12]} polls fine: update kept")
            self.save_state()
        if res:
            self._resources_pending = None
            self.state["last_resources"] = res["at"]
            self.save_state()
        if self.tls_move(resp.get("tls")):
            return self.poll()                          # the rest of this answer is for the old address: ask again there
        self.ca_trust()
        self.audit_minutes = int(resp.get("audit_minutes") or self.audit_minutes)
        try:
            self.resources_minutes = max(30, int(resp.get("resources_minutes") or self.resources_minutes))
        except (TypeError, ValueError):
            pass
        if resp.get("resources_now"):
            self.state["last_resources"] = 0
        if not WINDOWS and isinstance(resp.get("backup"), dict):
            try:
                self.backup_configure(resp["backup"])
            except Exception as e:
                log("backup configuration from the controller ignored:", type(e).__name__, e)
        if not WINDOWS:
            for mode in (resp.get("backup_run") or [])[:8]:
                try:
                    self._backup_run_now(mode)
                except Exception as e:
                    log("backup run-now ignored:", type(e).__name__, e)
        for job in resp.get("jobs", []):
            self.handle(job)
        due = time.time() - self.state.get("last_audit", 0) >= self.audit_minutes * 60
        if resp.get("audit_now") or due:
            try:
                self.upload_audit()
            except Exception as e:
                log("audit failed:", e)
                self.state["last_audit"] = time.time() - max(0, self.audit_minutes * 60 - 900)   # retry in 15 min, not every poll
                self.save_state()
        self.client_update(resp.get("client"))
        return resp

    # ------------------------------------------------------------ its own code (svc/xdr/labxdr/client.py serves it)
    def client_version(self):
        """The installed bundle's version ("local": installed from a checkout), or None when no installer put it here."""
        try:
            with open(os.path.join(self.client_dir, ".client-version"), encoding="utf-8") as fh:
                return fh.read().strip() or None
        except OSError:
            return None

    def client_update(self, offer):
        want = str(offer.get("version", "")) if isinstance(offer, dict) else ""
        have = self.client_version()
        if WINDOWS or self.dry_run or self.policy.get("auto_update") is not True or not have or not re.fullmatch(r"[0-9a-f]{64}", want):
            return
        if want == have:
            if self.state.pop("client_bad", None):      # an installer run put it here after all
                self.save_state()
            return
        if (self.state.get("client_bad") or {}).get("version") == want:
            return                                      # this one failed here: wait for the next
        try:
            doc = self.call("/api/v1/agent/client", {}, timeout=120)
        except Exception as e:
            log("client update: not fetched, next poll tries again:", e)
            return
        try:
            self._client_install(doc, want)
        except Exception as e:
            self._client_bad(want, f"{type(e).__name__}: {e}")
            return
        self.state["client_pending"] = {"version": want, "from": have, "fails": 0}
        self.save_state()
        self.restart = True
        log(f"client updated {have[:12]} -> {want[:12]}: restarting into it")

    def _client_bad(self, version, why):
        why = redact(why, 200)
        log(f"client update {version[:12]} refused, staying on the current one: {why}")
        self.state["client_bad"] = {"version": version, "error": why, "ts": time.time()}
        self.save_state()

    def _client_install(self, doc, want):
        files = doc.get("files")
        if not isinstance(files, list) or hashlib.sha256(json.dumps(files, sort_keys=True, separators=(",", ":")).encode()).hexdigest() != want:
            raise ValueError("the bundle is not the version the controller announced")
        files = [f for f in files if f.get("dest") is not None]
        for f in files:
            if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]*(/[A-Za-z0-9_][A-Za-z0-9_.-]*)*", str(f["dest"])) or f.get("mode") not in ("644", "755"):
                raise ValueError(f"unexpected file in the bundle: {str(f['dest'])[:60]!r}")
        if not any(f["dest"] == "labagent.py" for f in files):
            raise ValueError("the bundle has no agent")
        new, prev = os.path.join(self.client_dir, ".new"), os.path.join(self.client_dir, ".prev")
        shutil.rmtree(new, ignore_errors=True)
        try:
            for f in files:
                _put(os.path.join(new, f["dest"]), f["text"], int(f["mode"], 8), new)
            for f in files:                             # every script at least parses, and the new agent runs on this host
                if f["text"].startswith("#!") and "bash" in f["text"].split("\n", 1)[0]:
                    rc, out = self._run(["bash", "-n", os.path.join(new, f["dest"])], 30)
                    if rc:
                        raise ValueError(f"{f['dest']} does not parse: {out.strip()[-120:]}")
            rc, out = self._run([sys.executable, os.path.join(new, "labagent.py"), "--config", os.path.abspath(self.cfg_path), "selftest"], 300)
            if rc:
                raise ValueError(f"the new agent's self-test failed (rc {rc}): {out.strip()[-160:]}")
            shutil.rmtree(prev, ignore_errors=True)
            for f in files + [{"dest": ".client-version"}]:
                cur = os.path.join(self.client_dir, f["dest"])
                if os.path.exists(cur):
                    _mkdirs(os.path.dirname(os.path.join(prev, f["dest"])), self.client_dir)
                    shutil.copy2(cur, os.path.join(prev, f["dest"]))
            try:
                for f in files:
                    dst = os.path.join(self.client_dir, f["dest"])
                    _mkdirs(os.path.dirname(dst), self.client_dir)
                    os.replace(os.path.join(new, f["dest"]), dst)     # a script running now keeps the file it opened
                _put(os.path.join(self.client_dir, ".client-version"), want + "\n", 0o644, self.client_dir)
            except Exception:
                self._client_restore()
                raise
        finally:
            shutil.rmtree(new, ignore_errors=True)

    def _client_restore(self):
        prev = os.path.join(self.client_dir, ".prev")
        for d, _, names in os.walk(prev):
            for n in names:
                src = os.path.join(d, n)
                dst = os.path.join(self.client_dir, os.path.relpath(src, prev))
                shutil.copy2(src, dst + ".tmp")
                os.replace(dst + ".tmp", dst)

    def client_poll_failed(self, why):
        """The run loop's poll raised. Freshly updated, and not just the network: after three, the old files come back."""
        p = self.state.get("client_pending")
        if not p or isinstance(why, Unreachable):
            return
        p["fails"] = p.get("fails", 0) + 1
        if p["fails"] >= 3:
            self._client_restore()
            self.state.pop("client_pending", None)
            self._client_bad(p["version"], f"could not poll after the update, rolled back: {why}")
            self.restart = True
        else:
            self.save_state()

    def _resources_due(self, stats):
        """The disk-bloat scan, on the controller's schedule (resources_minutes, default 6 h): measured here, judged there."""
        if self._resources_pending:
            return self._resources_pending
        if self.resources_minutes <= 0 or time.time() - self.state.get("last_resources", 0) < self.resources_minutes * 60:
            return None
        self._resources_pending = self.resources.scan([d["mount"] for d in stats.get("disks") or []])
        return self._resources_pending

    def handle(self, job):
        jid = str(job.get("job_id", ""))
        if not re.fullmatch(r"[0-9a-f]{16}", jid):
            log("job without a valid id ignored"); return
        if jid in self.state["done"]:           # replay / duplicate delivery: report the stored outcome again, do nothing
            self._report(jid, job, self.state["done"][jid]["result"]); return
        try:
            res = self.check_job(job)
            if res is None:
                if job.get("kind") == "rollback":
                    res = self.rollback((job["action"].get("args") or {}).get("rollback_of", ""))
                else:
                    res = self.execute(job["action"])
        except Exception as e:
            res = {"status": "failed", "detail": f"agent error: {type(e).__name__}: {e}"}
        res["detail"] = redact(res.get("detail", ""))
        self.state["done"][jid] = {"ts": time.time(), "result": res}
        self.save_state()
        self._report(jid, job, res)
        if res["status"] == "executed" and job.get("kind") != "rollback":
            self.state["last_audit"] = 0        # verify: re-audit on the next poll so the controller sees the finding close
            self.save_state()

    def _report(self, jid, job, res):
        try:
            self.call("/api/v1/agent/result", {"job_id": jid, "action_id": (job.get("action") or {}).get("id"), "kind": job.get("kind", "action"), **res})
        except Exception as e:
            log("result upload failed (will be re-sent if the job is delivered again):", e)

    def check_job(self, job):
        """None when the job may run; else a refusal result. Local policy beats the controller."""
        a = job.get("action") or {}
        if job.get("kind") not in ("action", "rollback"):
            return {"status": "refused", "detail": f"unknown job kind {job.get('kind')!r}"}
        if a.get("schema") != "lab.action/1" or str(a.get("host", "")).lower() != self.host:
            return {"status": "refused", "detail": "job is not a lab.action/1 for this host"}
        if float(job.get("expires", 0)) < time.time():
            return {"status": "refused", "detail": "job expired"}
        tier = int(a.get("tier", 9))
        if tier > int(self.policy.get("max_tier", 2)):
            return {"status": "refused", "detail": f"tier {tier} above this host's max_tier"}
        if a.get("verb") not in self.policy.get("allow_verbs", []):
            return {"status": "refused", "detail": f"verb {a.get('verb')} not allowed by local policy"}
        if tier >= int(self.policy.get("require_approval_from_tier", 1)) or a.get("requires_approval"):
            ap = job.get("approval") or {}
            # a controller-side policy auto-approval is not a human: it only counts where THIS host's policy waives approval
            if not ap.get("by") or ap.get("platform") == "policy" or ap.get("digest") != action_digest(a):
                return {"status": "refused", "detail": "no human approval bound to this exact action"}
        return None

    # ------------------------------------------------------------ playbooks
    def execute(self, a):
        verb, args = a["verb"], a.get("args") or {}
        fn = {"file.chmod": self.pb_chmod, "container.restart": self.pb_container, "container.pause": self.pb_container, "container.stop": self.pb_container,
              "service.stop": self.pb_service_stop, "host.update.security": self.pb_update, "config.change": self.pb_config}.get(verb)
        if not fn:
            return {"status": "refused", "detail": f"no playbook for {verb} in this agent"}
        return fn(a, args)

    def _save_rollback(self, aid, rec):
        rec.update({"action_id": aid, "ts": time.time()})
        p = os.path.join(self.state_dir, "rollback", aid + ".json")
        with open(p, "w", encoding="utf-8") as fh:
            json.dump(rec, fh)

    def _run(self, cmd, timeout=120, env=None):
        if self.dry_run:
            return 0, "dry-run: " + " ".join(cmd)
        try:
            p = subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout, universal_newlines=True, env=env)
            return p.returncode, p.stdout
        except subprocess.TimeoutExpired:
            return 124, f"timed out after {timeout}s"
        except OSError as e:
            return 127, str(e)

    def _resolve_home(self, path, args):
        """'~' is resolved from THIS agent's own audit_homes (the report key is the home's basename), never from a
        path the controller sends."""
        if path.startswith("~"):
            key = str(args.get("home_key", ""))
            homes = self.cfg.get("audit_homes") or [os.path.expanduser("~")]
            home = next((h for h in homes if (os.path.basename(h.rstrip("/")) or "root") == key), None)
            if not home:
                return None
            path = os.path.join(home, path[1:].lstrip("/"))
        return path

    def pb_chmod(self, a, args):
        if WINDOWS:
            return {"status": "refused", "detail": "file.chmod is POSIX only"}
        path = self._resolve_home(str(args.get("path", "")), args)
        mode_s = str(args.get("mode", ""))
        if path is None:
            return {"status": "refused", "detail": "path starts with ~ and its home_key is not one of this agent's audit_homes"}
        if not re.fullmatch(r"0?[0-7]{3}", mode_s) or not os.path.isabs(path):
            return {"status": "refused", "detail": "bad path or mode"}
        new = int(mode_s, 8)
        real = os.path.realpath(path)
        if not any(fnmatch.fnmatchcase(real, g) for g in self.policy["chmod_paths"]):
            return {"status": "refused", "detail": f"{real} is outside the chmod allowlist"}
        try:
            st = os.lstat(real)
        except OSError as e:
            return {"status": "failed", "detail": f"cannot stat {real}: {e.strerror}"}
        if stat.S_ISLNK(st.st_mode) or not (stat.S_ISREG(st.st_mode) or stat.S_ISDIR(st.st_mode)):
            return {"status": "refused", "detail": "not a regular file or directory"}
        cur = stat.S_IMODE(st.st_mode)
        if new & ~cur & 0o7777:
            return {"status": "refused", "detail": f"mode {mode_s} would add permissions to {oct(cur)[2:]}: chmod may only tighten"}
        if cur == new:
            return {"status": "executed", "detail": f"{real} already {mode_s}"}
        if self.dry_run:
            return {"status": "executed", "detail": f"dry-run: chmod {oct(cur)[2:]} -> {mode_s} {real}"}
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | (getattr(os, "O_DIRECTORY", 0) if stat.S_ISDIR(st.st_mode) else 0)
        fd = os.open(real, flags)
        try:
            fst = os.fstat(fd)
            if (fst.st_dev, fst.st_ino) != (st.st_dev, st.st_ino):
                return {"status": "refused", "detail": "path changed while checking it"}
            fp = _fingerprint(fd, fst)  # before the change: chmod moves ctime, never size, mtime or content
            os.fchmod(fd, new)
            after = os.fstat(fd)
            self._save_rollback(a["id"], dict(fp, verb="file.chmod", path=real, mode=oct(cur)[2:], dev=st.st_dev, ino=st.st_ino, ctime_ns=after.st_ctime_ns))
        finally:
            os.close(fd)
        return {"status": "executed", "detail": f"chmod {oct(cur)[2:]} -> {mode_s} {real}"}

    def pb_container(self, a, args):
        name = str(args.get("container", ""))
        if not NAME_RE.match(name) or name in self.policy.get("protected_containers", []):
            return {"status": "refused", "detail": "bad or protected container name"}
        verb = a["verb"].split(".")[1]
        rc, out = self._run(["docker", "inspect", "--format", "{{.State.Status}}", name], 30)
        if rc != 0:
            return {"status": "failed", "detail": f"container {name} not found: {out.strip()[:200]}"}
        rc, out = self._run(["docker", verb, name], 180)
        if rc == 0:
            self._save_rollback(a["id"], {"verb": a["verb"], "container": name, "undo": {"pause": "unpause", "stop": "start"}.get(verb)})
        return {"status": "executed" if rc == 0 else "failed", "detail": f"docker {verb} {name}: rc {rc} {out.strip()[-300:]}"}

    def pb_service_stop(self, a, args):
        unit = str(args.get("unit") or args.get("service") or "")
        base = unit[:-8] if unit.endswith(".service") else unit
        if not NAME_RE.match(unit) or base in self.policy.get("protected_units", []) or unit in self.policy.get("protected_units", []):
            return {"status": "refused", "detail": f"unit {unit!r} is invalid or protected"}
        rc, out = self._run(["systemctl", "stop", unit], 120)
        if rc == 0:
            self._save_rollback(a["id"], {"verb": "service.stop", "unit": unit})
        return {"status": "executed" if rc == 0 else "failed", "detail": f"systemctl stop {unit}: rc {rc} {out.strip()[-300:]}"}

    def pb_update(self, a, args):
        if WINDOWS:
            return {"status": "refused", "detail": "Windows updates are applied by Windows Update, not the agent"}
        if args.get("manager", "apt") != "apt" or not shutil.which("apt-get"):
            return {"status": "refused", "detail": "only apt is supported"}
        env = dict(os.environ, DEBIAN_FRONTEND="noninteractive", NEEDRESTART_MODE="a")
        rc, out = self._run(["apt-get", "update", "-q"], 600, env)
        if rc != 0:
            return {"status": "failed", "detail": f"apt-get update rc {rc}: {_tail(out, 500)}"}
        rc, sim = self._run(["apt-get", "-s", "-o", "Debug::NoLocking=1", "upgrade"], 300, env)
        pkgs = sorted({m.group(1) for m in re.finditer(r"^Inst (\S+) .*security", sim, re.M | re.I)})
        if args.get("scope", "security-only") != "security-only":
            return {"status": "refused", "detail": "only scope=security-only is supported"}
        if not pkgs:
            return {"status": "executed", "detail": "no pending security updates (already applied?)"}
        if any(not re.fullmatch(r"[a-z0-9][a-z0-9+.:-]*", p) for p in pkgs):
            return {"status": "failed", "detail": "unexpected package name in apt output"}
        cmd = ["apt-get", "install", "-y", "-q", "--only-upgrade", "-o", "Dpkg::Options::=--force-confold", "-o", "Dpkg::Options::=--force-confdef"] + pkgs
        rc, out = self._run(cmd, int(self.policy.get("update_timeout", 1800)), env)
        reboot = os.path.exists("/var/run/reboot-required")
        self._save_rollback(a["id"], {"verb": "host.update.security", "packages": pkgs, "undo": None})
        # what matters first, the names last (as many as fit); apt's own output only when it failed
        names, shown = "", 0
        while shown < len(pkgs) and len(names) + len(pkgs[shown]) < 900:
            names, shown = f"{names} {pkgs[shown]}", shown + 1
        head = (f"{len(pkgs)} security package(s) {'updated' if rc == 0 else f'NOT all updated (apt-get rc {rc})'}."
                + (" REBOOT REQUIRED (not done by the agent)." if reboot else ""))
        return {"status": "executed" if rc == 0 else "failed",
                "detail": head + (f"\nPackages:{names}" + (f" … and {len(pkgs) - shown} more" if shown < len(pkgs) else ""))
                + (f"\napt-get said:\n{_tail(out, 600)}" if rc else "")}

    def pb_config(self, a, args):
        book = args.get("playbook")
        if book not in self.policy.get("playbooks", []):
            return {"status": "refused", "detail": f"config.change needs a known playbook; {book!r} is not allowed here (manual change)"}
        if book == "sshd.dropin":
            return self.pb_sshd(a, args)
        if book == "win.firewall.restrict":
            return self.pb_winfw(a, args)
        if book == "backup.schedule":
            return self.pb_backup(a, args)
        return {"status": "refused", "detail": f"playbook {book} is not implemented"}

    def pb_sshd(self, a, args):
        if WINDOWS:
            return {"status": "refused", "detail": "sshd.dropin is Linux only"}
        m = re.fullmatch(r"\s*([A-Za-z][A-Za-z0-9]*)\s+(\S+)\s*", str(args.get("set", "")))
        if not m or m.group(2).lower() not in SSHD_ALLOWED.get(m.group(1).lower(), set()):
            return {"status": "refused", "detail": f"sshd setting {args.get('set')!r} is not in the hardening allowlist"}
        key, val = m.group(1), m.group(2)
        if key.lower() == "passwordauthentication" and not self._someone_has_keys():
            return {"status": "refused", "detail": "no login user has an authorized_keys file: disabling passwords would lock everyone out"}
        path = self.policy["sshd_dropin"]
        old = None
        if os.path.exists(path):
            with open(path, encoding="utf-8") as fh:
                old = fh.read()
        lines = [l for l in (old or "# managed by labagent (svc/xdr); undo with: labagent rollback ACTION_ID\n").splitlines() if not re.match(rf"\s*{key}\s", l, re.I)]
        new = "\n".join(lines + [f"{key} {val}"]) + "\n"
        if self.dry_run:
            return {"status": "executed", "detail": f"dry-run: would write {path}: {key} {val}"}
        os.makedirs(os.path.dirname(path), exist_ok=True)
        self._save_rollback(a["id"], {"verb": "config.change", "playbook": "sshd.dropin", "path": path, "old": old})
        with open(path + ".tmp", "w", encoding="utf-8") as fh:
            fh.write(new)
        os.chmod(path + ".tmp", 0o644)
        os.replace(path + ".tmp", path)
        rc, out = self._run([self.policy["sshd_bin"], "-t"], 30)
        if rc != 0:
            self._restore_file(path, old)
            return {"status": "failed", "detail": f"sshd -t rejected the change, restored: {out[-300:]}"}
        rc, eff = self._run([self.policy["sshd_bin"], "-T"], 30)
        if f"{key.lower()} {val.lower()}" not in eff.lower():
            self._restore_file(path, old)
            return {"status": "failed", "detail": f"{key} is still not {val} in the effective config (an earlier file sets it; sshd uses the first value): restored"}
        rc2, out2 = self._run(["systemctl", "reload", "ssh"], 30)
        if rc2 != 0:
            rc2, out2 = self._run(["systemctl", "reload", "sshd"], 30)
        return {"status": "executed" if rc2 == 0 else "failed", "detail": f"{path}: {key} {val}; reload rc {rc2} {out2.strip()[-200:]}"}

    def _someone_has_keys(self):
        for p in [x for g in self.policy.get("authorized_keys_globs", []) for x in glob.glob(g)]:
            try:
                with open(p, encoding="utf-8", errors="replace") as fh:
                    if any(l.strip() and not l.lstrip().startswith("#") for l in fh):
                        return True
            except OSError:
                continue
        return False

    def _restore_file(self, path, old):
        if old is None:
            try:
                os.remove(path)
            except OSError:
                pass
        else:
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(old)

    def pb_winfw(self, a, args):
        port = str(args.get("port", ""))
        remotes = args.get("remote") or []
        remotes = [remotes] if isinstance(remotes, str) else list(remotes)
        if not port.isdigit() or not 0 < int(port) < 65536 or not remotes or not all(self._ok_ip(r) for r in remotes):
            return {"status": "refused", "detail": "bad port or remote address list"}
        ps = ("$ErrorActionPreference='Stop'; $pt='%s'; $remote=@(%s); "
              "$rules=@(Get-NetFirewallRule -Direction Inbound -Action Allow -Enabled True | Where-Object { $p=@(($_ | Get-NetFirewallPortFilter).LocalPort); "
              "($p -contains $pt) -or (($p -contains 'Any') -and ($_.DisplayName -match 'llama')) }); $out=@(); "
              "foreach ($r in $rules) { $old=@(($r | Get-NetFirewallAddressFilter).RemoteAddress); "
              "if ($old -contains 'Any') { %s $out += [pscustomobject]@{Name=$r.Name; Old=$old} } }; ConvertTo-Json -Compress -InputObject @($out)"
              % (port, ",".join("'%s'" % r for r in remotes), "" if self.dry_run else "Set-NetFirewallRule -Name $r.Name -RemoteAddress $remote;"))
        if not WINDOWS:
            return {"status": "refused", "detail": "win.firewall.restrict needs Windows"} if not self.dry_run else {"status": "executed", "detail": "dry-run: " + ps[:120]}
        p = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", ps], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=120, universal_newlines=True)
        if p.returncode != 0:
            return {"status": "failed", "detail": p.stdout[-400:]}
        try:
            changed = json.loads(p.stdout.strip() or "[]")
        except json.JSONDecodeError:
            changed = []
        if not self.dry_run:
            self._save_rollback(a["id"], {"verb": "config.change", "playbook": "win.firewall.restrict", "rules": changed})
        return {"status": "executed", "detail": f"{'would restrict' if self.dry_run else 'restricted'} {len(changed)} inbound rule(s) for port {port} to {', '.join(remotes)}"}

    @staticmethod
    def _ok_ip(r):
        m = IP_RE.match(str(r))
        return bool(m) and all(int(x) <= 255 for x in m.groups()[:4]) and (m.group(6) is None or int(m.group(6)) <= 32)

    # ------------------------------------------------------------ rollback
    def rollback(self, aid):
        if not re.fullmatch(r"[0-9a-f]{12}", str(aid)):
            return {"status": "refused", "detail": "bad action id"}
        p = os.path.join(self.state_dir, "rollback", aid + ".json")
        try:
            with open(p, encoding="utf-8") as fh:
                rb = json.load(fh)
        except OSError:
            return {"status": "failed", "detail": f"no rollback record for {aid} on this host"}
        v = rb.get("verb")
        if v == "file.chmod":
            path = rb["path"]
            replaced = {"status": "refused", "detail": "file was replaced or changed since the change; not restoring its mode (do it by hand if intended)"}
            try:
                st = os.lstat(path)
            except OSError as e:
                return {"status": "refused", "detail": f"{path} is gone ({e.strerror}); nothing to restore"}
            if (st.st_dev, st.st_ino, st.st_ctime_ns) != (rb["dev"], rb["ino"], rb.get("ctime_ns")) or stat.S_ISLNK(st.st_mode):
                return replaced
            fd = None
            try:
                fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
            except OSError:
                pass            # e.g. tightened to 000 under a non-root agent: compare what lstat shows
            try:
                fst = os.fstat(fd) if fd is not None else st
                # Inode numbers are reused at once and ctime moves in clock ticks (~4 ms on ext4), so a file replaced
                # right after the change can match all three above. Size, mtime and content cannot. (Records written
                # before 2026-11-29 carry none of them and keep the old check.)
                fp = _fingerprint(fd, fst) if fd is not None else {"size": fst.st_size, "mtime_ns": fst.st_mtime_ns}
                if (fst.st_dev, fst.st_ino) != (st.st_dev, st.st_ino) or any(
                        k in rb and k in fp and fp[k] != rb[k] for k in ("size", "mtime_ns", "sha256")):
                    return replaced
                if not self.dry_run:
                    if fd is not None:
                        os.fchmod(fd, int(rb["mode"], 8))       # the very file just checked, never a re-resolved path
                    else:
                        os.chmod(path, int(rb["mode"], 8))
            finally:
                if fd is not None:
                    os.close(fd)
            res = {"status": "rolled_back", "detail": f"chmod {rb['mode']} {path}"}
        elif v in ("container.pause", "container.stop") and rb.get("undo"):
            rc, out = self._run(["docker", rb["undo"], rb["container"]], 180)
            res = {"status": "rolled_back" if rc == 0 else "failed", "detail": f"docker {rb['undo']} {rb['container']}: rc {rc}"}
        elif v == "service.stop":
            rc, out = self._run(["systemctl", "start", rb["unit"]], 120)
            res = {"status": "rolled_back" if rc == 0 else "failed", "detail": f"systemctl start {rb['unit']}: rc {rc}"}
        elif v == "config.change" and rb.get("playbook") == "sshd.dropin":
            if not self.dry_run:
                self._restore_file(rb["path"], rb.get("old"))
            rc, out = self._run(["systemctl", "reload", "ssh"], 30)
            res = {"status": "rolled_back", "detail": f"restored {rb['path']}; reload rc {rc}"}
        elif v == "config.change" and rb.get("playbook") == "backup.schedule":
            res = self._backup_restore(rb)
        elif v == "config.change" and rb.get("playbook") == "win.firewall.restrict" and WINDOWS:
            n = 0
            for r in rb.get("rules", []):
                name = str(r.get("Name", "")).replace("'", "''")
                old = ",".join("'%s'" % str(x).replace("'", "''") for x in (r.get("Old") or ["Any"]))
                p2 = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", f"Set-NetFirewallRule -Name '{name}' -RemoteAddress @({old})"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=60)
                n += p2.returncode == 0
            res = {"status": "rolled_back", "detail": f"restored {n} firewall rule(s)"}
        else:
            return {"status": "refused", "detail": f"{v} cannot be rolled back automatically (security updates: restore a snapshot)"}
        if res["status"] == "rolled_back" and not self.dry_run:
            os.replace(p, p + ".done")
        return res

    # ------------------------------------------------------------ backups (playbook backup.schedule)
    def _backup_paths(self):
        d = os.path.join(self.state_dir, "backup")
        return d, os.path.join(d, "schedules.json"), os.path.join(d, "controller.json"), os.path.join(self.policy["backup_shared_dir"], "desktop-expected.json")

    def _sync_expected(self):
        return os.path.join(self.policy["backup_shared_dir"], "sync-expected.json")

    def _options_file(self, mode, user):
        return os.path.join(self.policy["backup_shared_dir"], f"options-{mode}-{user}.json")

    def _user_scope(self):
        return self.policy.get("systemd_scope") == "user"

    def _sysctl(self):
        return ["systemctl", "--user"] if self._user_scope() else ["systemctl"]

    def backup_ready(self):
        if WINDOWS:
            return False, "backups are scheduled on Linux hosts (systemd) only"
        if not shutil.which("systemctl"):
            return False, "no systemd here"
        if self._user_scope() and not os.environ.get("XDG_RUNTIME_DIR"):
            return False, "systemd_scope user, but no user systemd session (XDG_RUNTIME_DIR unset)"
        if not shutil.which("restic"):
            return False, "restic is not installed (apt install restic / pacman -S restic)"
        if not os.path.exists(os.path.join(self.policy["backup_dir"], "lab-backup")):
            return False, f"lab-backup is not installed in {self.policy['backup_dir']} (re-run install-agent.sh)"
        return True, ""

    def _homes(self):
        """The users whose home this agent audits: backups only ever run as one of them, never a name the controller sends."""
        import pwd
        out = []
        for h in self.cfg.get("audit_homes") or [os.path.expanduser("~")]:
            try:
                user = pwd.getpwuid(os.stat(h).st_uid).pw_name
            except (OSError, KeyError):
                continue
            out.append({"home_key": os.path.basename(h.rstrip("/")) or "root", "user": user, "home": h})
        return out

    def _schedules(self):
        try:
            with open(self._backup_paths()[1], encoding="utf-8") as fh:
                d = json.load(fh)
        except (OSError, ValueError):
            return {}
        # a registry entry whose timer file is gone (removed by hand) is not scheduled any more
        return {m: v for m, v in d.items() if m in BACKUP_MODES and os.path.exists(os.path.join(self.policy["systemd_dir"], v.get("timer", "-")))}

    def _backup_run_now(self, mode):
        """Run an already-scheduled backup mode once, now (the console's Run-now op). It refuses any mode not scheduled
        here, so it can only fire a unit a human already approved to run unattended; it installs nothing, changes no
        config and takes no argument but the mode -- it is exactly the `systemctl start` the timer does each night."""
        ok, why = self.backup_ready()
        if not ok:
            log(f"backup run-now ignored ({mode}): {why}")
            return
        cur = self._schedules().get(mode)
        if not cur:
            log(f"backup run-now ignored: {mode} is not scheduled here")
            return
        unit = cur.get("timer", "")[:-6] + ".service"
        if not re.fullmatch(r"lab-backup-[a-z]+-[a-z_][a-z0-9_-]*\.service", unit):
            return                                # the unit name comes from our own registry, but never start anything else
        rc, out = self._run(self._sysctl() + ["start", "--no-block", unit], 30)
        if rc:
            log(f"backup run-now: systemctl start {unit} rc={rc}: {out.strip()[-200:]}")
        else:
            log(f"backup run-now: started {unit}")

    def _write_schedules(self, d):
        bdir, path = self._backup_paths()[:2]
        os.makedirs(bdir, exist_ok=True)
        with open(path + ".tmp", "w", encoding="utf-8") as fh:
            json.dump(d, fh)
        os.replace(path + ".tmp", path)

    def backup_report(self):
        ok, why = self.backup_ready()
        sched = self._schedules()
        last = {}
        homes = {h["user"]: h["home"] for h in self._homes()}
        for m, v in sched.items():
            r = self._read_user_state(homes.get(v.get("user")), m)
            if r:
                last[m] = r
        out = {"ready": ok, "why": why, "homes": [{"home_key": h["home_key"], "user": h["user"]} for h in self._homes()][:8],
               "scheduled": {m: dict({k: v.get(k) for k in ("user", "schedule", "role")}, options_sha=v.get("options_sha") or options_sha(v.get("options") or {}))
                             for m, v in sched.items()}, "last": last}
        usage = self._backup_usage(sched)
        if usage:
            out["usage"] = usage
        return out

    def _backup_usage(self, sched):
        """Sizes for the console (Backups -> Sizes): the first home's top-level entries and each sync folder, measured
        every 6 h within a time budget (names and byte counts only, never file contents). Cached in the agent's state."""
        cached = self.state.get("backup_usage")
        if cached and time.time() - cached.get("time", 0) < 6 * 3600:
            return cached
        homes = self._homes()
        if not homes or not self.backup_ready()[0]:
            return cached
        home = homes[0]["home"]
        deadline = time.monotonic() + float(self.cfg.get("backup_usage_budget_s", 20))
        partial = [False]

        def size(path):
            total, stack = 0, [path]
            while stack:
                if time.monotonic() > deadline:
                    partial[0] = True
                    break
                d = stack.pop()
                try:
                    with os.scandir(d) as it:
                        for e in it:
                            try:
                                st = e.stat(follow_symlinks=False)
                            except OSError:
                                continue
                            if stat.S_ISDIR(st.st_mode):
                                stack.append(e.path)
                            elif stat.S_ISREG(st.st_mode):
                                total += st.st_size
                except OSError:
                    continue
            return total

        top = []
        try:
            entries = sorted(os.scandir(home), key=lambda e: e.name)
        except OSError:
            entries = []
        for e in entries[:400]:
            try:
                st = e.stat(follow_symlinks=False)
            except OSError:
                continue
            n = size(e.path) if stat.S_ISDIR(st.st_mode) else (st.st_size if stat.S_ISREG(st.st_mode) else 0)
            name = "".join(ch for ch in e.name if ch.isprintable())[:80]
            top.append([name + ("/" if stat.S_ISDIR(st.st_mode) else ""), n])
        top.sort(key=lambda x: -x[1])
        sync = {}
        so = ((sched.get("sync") or {}).get("options") or {}).get("paths") or []
        for q in so[:64]:
            p = os.path.join(home, q)
            if os.path.isdir(p) and not os.path.islink(p):
                sync[q] = size(p)
            elif os.path.isfile(p) and not os.path.islink(p):
                sync[q] = os.path.getsize(p)
        u = {"time": int(time.time()), "user": homes[0]["user"], "home": sum(x[1] for x in top), "top": top[:40],
             "sync": sync, "partial": partial[0]}
        self.state["backup_usage"] = u
        try:
            self.save_state()
        except Exception:
            pass
        return u

    def _read_user_state(self, home, mode):
        """A run's result, written by lab-backup as the home's owner. Read as root, so: no symlinks, owned by that user,
        small, and only the known fields go on (a user cannot make the agent read and report another file)."""
        if not home:
            return None
        path = os.path.join(home, ".local", "state", "lab-backup", mode + ".json")
        try:
            fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        except OSError:
            return None
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_uid != os.stat(home).st_uid or st.st_size > 65536:
                return None
            doc = json.loads(os.read(fd, 65536).decode("utf-8", "replace"))
        except (OSError, ValueError):
            return None
        finally:
            os.close(fd)
        if not isinstance(doc, dict):
            return None
        return {k: doc[k] for k in ("ok", "time", "files", "bytes", "snapshot", "note", "sha256", "role") if k in doc}

    def backup_configure(self, b):
        """The controller's `backup` block: rest-server URL, desktop source, its sealed credentials and the verified hash.
        Kept on this host (root-only) and rendered into the EnvironmentFile the timers read."""
        url = str(b.get("url", ""))
        if not re.fullmatch(r"https?://[A-Za-z0-9.\-]+(:\d{1,5})?/?", url):
            raise ValueError("bad backup url")
        d = b.get("desktop") if isinstance(b.get("desktop"), dict) else {}
        conf = {"url": url.rstrip("/")}
        if d:
            src = str(d.get("source", ""))
            if src and not re.fullmatch(r"[a-z0-9][a-z0-9_.-]{0,62}", src):
                raise ValueError("bad desktop source")
            conf["desktop_source"] = src
            if isinstance(d.get("sealed"), dict):
                creds = json.loads(unseal(self.secret, d["sealed"]))
                conf["desktop"] = {k: str(creds[k]) for k in ("rest_password", "repo_password") if re.fullmatch(r"[0-9a-f]{64}", str(creds.get(k, "")))}
            sha = d.get("sha256")
            if sha and re.fullmatch(r"[0-9a-f]{64}", str(sha)):
                conf["desktop_sha256"] = sha
        sy = b.get("sync") if isinstance(b.get("sync"), dict) else None
        if sy is not None:
            peers = sy.get("peers") if isinstance(sy.get("peers"), dict) else {}
            conf["sync_peers"] = {h: s for h, s in list(peers.items())[:64]
                                  if re.fullmatch(r"[a-z0-9][a-z0-9_.-]{0,62}", str(h)) and h != self.host and re.fullmatch(r"[0-9a-f]{64}", str(s))}
        bdir, _, cpath, expected = self._backup_paths()
        os.makedirs(bdir, mode=0o700, exist_ok=True)
        os.makedirs(os.path.dirname(expected), exist_ok=True)
        os.chmod(os.path.dirname(expected), 0o755)    # the timers' users read desktop-expected.json (a hash, no secret)
        old = None
        try:
            with open(cpath, encoding="utf-8") as fh:
                old = json.load(fh)
        except (OSError, ValueError):
            pass
        if old != conf:
            fd = os.open(cpath + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w") as fh:
                json.dump(conf, fh)
            os.replace(cpath + ".tmp", cpath)
        if conf.get("desktop_sha256"):
            doc = json.dumps({"source": conf.get("desktop_source"), "sha256": conf["desktop_sha256"]})
            with open(expected + ".tmp", "w", encoding="utf-8") as fh:
                fh.write(doc)
            os.chmod(expected + ".tmp", 0o644)
            os.replace(expected + ".tmp", expected)
        if "sync_peers" in conf:          # the peers' verified hashes (no secret): the sync timer's user reads them
            sp = self._sync_expected()
            with open(sp + ".tmp", "w", encoding="utf-8") as fh:
                json.dump({"peers": conf["sync_peers"]}, fh)
            os.chmod(sp + ".tmp", 0o644)
            os.replace(sp + ".tmp", sp)
        if self._schedules():
            self._write_backup_env(conf)

    def _write_backup_env(self, conf=None):
        if conf is None:
            try:
                with open(self._backup_paths()[2], encoding="utf-8") as fh:
                    conf = json.load(fh)
            except (OSError, ValueError):
                return False
        scheme, _, rest = conf["url"].partition("://")
        mine = backup_secrets(self.secret)
        lines = [f"RESTIC_REPOSITORY=rest:{scheme}://{self.host}:{mine['rest_password']}@{rest}/{self.host}/",
                 f"RESTIC_PASSWORD={mine['repo_password']}"]
        dk = conf.get("desktop") or {}
        if dk.get("rest_password"):
            lines += [f"LAB_BACKUP_DESKTOP_REPOSITORY=rest:{scheme}://desktop:{dk['rest_password']}@{rest}/desktop/",
                      f"LAB_BACKUP_DESKTOP_PASSWORD={dk['repo_password']}"]
        if conf.get("desktop_source"):
            lines.append(f"LAB_BACKUP_DESKTOP_SOURCE={conf['desktop_source']}")
        if scheme == "https" and self.cfg.get("tls_ca_pem"):      # restic (Go) checks the backup server against this file only
            ca = os.path.join(os.path.dirname(self._backup_paths()[3]), "lab-ca.crt")
            if not self.dry_run:
                _put(ca, self.cfg["tls_ca_pem"], 0o644, os.path.dirname(ca))      # public; the timers' users read it
            lines.append(f"SSL_CERT_FILE={ca}")
        lines.append(f"LAB_BACKUP_DESKTOP_EXPECTED={self._backup_paths()[3]}")
        lines.append(f"LAB_BACKUP_SYNC_EXPECTED={self._sync_expected()}")
        lines.append(f"LAB_BACKUP_HOST_NAME={self.host}")        # restic's --host: the name the controller knows this host by
        text = "\n".join(lines) + "\n"
        path = self.policy["backup_env"]
        try:
            with open(path, encoding="utf-8") as fh:
                if fh.read() == text:
                    return True
        except OSError:
            pass
        if self.dry_run:
            return True
        os.makedirs(os.path.dirname(path), exist_ok=True)
        fd = os.open(path + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)   # read by systemd (root) only
        with os.fdopen(fd, "w") as fh:
            fh.write(text)
        os.replace(path + ".tmp", path)
        return True

    def _backup_units(self, mode, user, schedule, role, aid, options_file=None):
        name = f"lab-backup-{mode}-{user}"
        svc = ["[Unit]", f"Description=lab-backup {mode} for {user} (managed by labagent, action {aid}; undo: labagent rollback {aid})",
               "Wants=network-online.target", "After=network-online.target", "", "[Service]", "Type=oneshot", f"User={user}",
               f"EnvironmentFile={self.policy['backup_env']}"]
        if self._user_scope():               # a user manager runs everything as that user: User= is not allowed there
            svc.remove(f"User={user}")
            svc.append("Environment=PATH=%h/.local/bin:/usr/local/bin:/usr/bin:/bin")
        if role:
            svc.append(f"Environment=LAB_BACKUP_DESKTOP_ROLE={role}")
        if options_file:
            svc.append(f"Environment=LAB_BACKUP_OPTIONS={options_file}")
        svc += [f"ExecStart={os.path.join(self.policy['backup_dir'], 'lab-backup')} {mode}", "Nice=10", "IOSchedulingClass=idle",
                "TimeoutStartSec=6h", "NoNewPrivileges=yes"] + ([] if self._user_scope() else ["PrivateTmp=yes"]) + [""]
        tmr = ["[Unit]", f"Description=lab-backup {mode} for {user} ({schedule})", "", "[Timer]", f"OnCalendar={BACKUP_CALENDAR[schedule]}",
               "RandomizedDelaySec=30min", "Persistent=true", "", "[Install]", "WantedBy=timers.target", ""]
        return name, "\n".join(svc), "\n".join(tmr)

    def pb_backup(self, a, args):
        """Switch one backup mode on (install + enable its timer, run it once now) or off (disable + remove it).
        Everything here is fixed: the command is lab-backup MODE, the user is the owner of one of this agent's own
        audited homes, the schedule one of three calendars. Rollback restores the previous unit files and state."""
        ok, why = self.backup_ready()
        if not ok:
            return {"status": "refused", "detail": why}
        mode, enabled = args.get("mode"), args.get("enabled")
        if mode not in BACKUP_MODES or not isinstance(enabled, bool):
            return {"status": "refused", "detail": "backup.schedule needs mode (claude|full|desktop|sync) and enabled (true|false)"}
        sched = self._schedules()
        sd = self.policy["systemd_dir"]
        if enabled:
            schedule, role = args.get("schedule"), args.get("role")
            if schedule not in BACKUP_CALENDAR:
                return {"status": "refused", "detail": "schedule must be hourly, daily or weekly"}
            if mode == "desktop" and role not in ("publish", "sync"):
                return {"status": "refused", "detail": "a desktop backup needs role publish or sync"}
            if mode != "desktop":
                role = None
            if not os.path.exists(self._backup_paths()[2]):
                return {"status": "refused", "detail": "the controller has not sent the backup server's address yet (is its backup URL set?): try again after the next poll"}
            home = next((h for h in self._homes() if h["home_key"] == str(args.get("home_key", ""))), None)
            if not home:
                return {"status": "refused", "detail": "home_key is not one of this agent's audited homes"}
            user = home["user"]
            if not re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", user) or user == "root":
                return {"status": "refused", "detail": f"refusing to run backups as {user!r}"}
            if self._user_scope() and user != _me():
                return {"status": "refused", "detail": f"this agent runs as {_me()}: it schedules backups for that user only"}
            opts, why = backup_options(mode, args.get("options"))
            if opts is None:
                return {"status": "refused", "detail": why}
            ofile = self._options_file(mode, user) if opts else None
            name, svc, tmr = self._backup_units(mode, user, schedule, role, a["id"], ofile)
            files = {os.path.join(sd, name + ".service"): svc, os.path.join(sd, name + ".timer"): tmr}
            if ofile:
                files[ofile] = json.dumps(opts, sort_keys=True) + "\n"
        else:
            cur = sched.get(mode)
            if not cur:
                return {"status": "executed", "detail": f"{mode} backup is not scheduled here: nothing to remove"}
            files = {os.path.join(sd, cur["timer"]): None, os.path.join(sd, cur["timer"][:-6] + ".service"): None}
            if cur.get("options_file"):
                files[cur["options_file"]] = None
        old = {}
        prev = sched.get(mode)
        if prev:     # switching user / schedule / role: the previous timer goes too
            for f in (prev["timer"], prev["timer"][:-6] + ".service"):
                p = os.path.join(sd, f)
                files.setdefault(p, None)
            if prev.get("options_file"):
                files.setdefault(prev["options_file"], None)
        for p in files:
            try:
                with open(p, encoding="utf-8") as fh:
                    old[p] = fh.read()
            except OSError:
                old[p] = None
        if self.dry_run:
            return {"status": "executed", "detail": f"dry-run: would {'install' if enabled else 'remove'} {', '.join(sorted(os.path.basename(p) for p in files))}"}
        self._save_rollback(a["id"], {"verb": "config.change", "playbook": "backup.schedule", "files": old, "registry": sched})
        if prev:
            self._run(self._sysctl() + ["disable", "--now", prev["timer"]], 60)
        for p, text in files.items():
            if text is None:
                try:
                    os.remove(p)
                except OSError:
                    pass
            else:
                os.makedirs(os.path.dirname(p), exist_ok=True)
                with open(p + ".tmp", "w", encoding="utf-8") as fh:
                    fh.write(text)
                os.chmod(p + ".tmp", 0o644)       # unit files and options (folders, patterns, counts): no secret
                os.replace(p + ".tmp", p)
        new = {m: v for m, v in sched.items() if m != mode}
        if enabled:
            new[mode] = {"user": user, "schedule": schedule, "role": role, "timer": name + ".timer", "action": a["id"],
                         "options": opts, "options_sha": options_sha(opts), "options_file": ofile}
            self._write_schedules(new)            # before the env file: it is only written while something is scheduled
            self._write_backup_env()
        else:
            self._write_schedules(new)
        rc, out = self._run(self._sysctl() + ["daemon-reload"], 60)
        if enabled:
            rc, out = self._run(self._sysctl() + ["enable", "--now", name + ".timer"], 60)
            if rc != 0:
                self._backup_restore({"files": old, "registry": sched})
                return {"status": "failed", "detail": f"systemctl enable {name}.timer failed, restored: {out.strip()[-200:]}"}
            self._run(self._sysctl() + ["start", "--no-block", name + ".service"], 30)       # the first run now, not tonight
            return {"status": "executed", "detail": f"{mode} backup scheduled {schedule} for {user}" + (f" ({role})" if role else "") + "; first run started"}
        return {"status": "executed", "detail": f"{mode} backup switched off ({cur['timer']} removed)"}

    def _backup_restore(self, rb):
        """Rollback: put back the unit files and registry exactly as they were, then reconcile systemd with them."""
        if not self.dry_run:
            for p in rb.get("files", {}):
                if p.endswith(".timer") and os.path.exists(p):
                    self._run(self._sysctl() + ["disable", "--now", os.path.basename(p)], 60)
            for p, text in rb.get("files", {}).items():
                unit = str(p).startswith(self.policy["systemd_dir"].rstrip("/") + "/") and re.fullmatch(r"lab-backup-[a-z]+-[a-z_][a-z0-9_-]*\.(service|timer)", os.path.basename(p))
                opt = os.path.dirname(str(p)) == self.policy["backup_shared_dir"].rstrip("/") and re.fullmatch(r"options-[a-z]+-[a-z_][a-z0-9_-]*\.json", os.path.basename(p))
                if not (unit or opt):
                    continue                 # a rollback record only ever touches this playbook's own unit and options files
                if text is None:
                    try:
                        os.remove(p)
                    except OSError:
                        pass
                else:
                    with open(p, "w", encoding="utf-8") as fh:
                        fh.write(text)
            self._write_schedules(rb.get("registry") or {})
            self._run(self._sysctl() + ["daemon-reload"], 60)
            for m, v in (rb.get("registry") or {}).items():
                self._run(self._sysctl() + ["enable", "--now", v["timer"]], 60)
        return {"status": "rolled_back", "detail": "backup timers restored to their previous state"}

    # ------------------------------------------------------------ selftest
    def selftest(self):
        ok = True
        print(f"labagent {VERSION} on {platform.platform()} as host {self.host!r}; controller {self.cfg['controller']}")
        print("capabilities:", json.dumps(self.capabilities()))
        st = self.stats(); time.sleep(0.3); st = self.stats()
        print(f"stats: cpu={st['cpu']} mem_avail={st['mem_avail']} disks={len(st['disks'])} temps={len(st['temps'])} gpus={len(st['gpus'])}")
        rt = st.get("runtime") or {}
        print(f"runtime: procs={rt.get('procs')} services={len(rt.get('services') or [])} forks_ps={rt.get('forks_ps')} suspects={len(rt.get('suspects') or [])} scan_ms={rt.get('scan_ms')}")
        ok &= bool(rt.get("procs")) and bool(rt.get("services"))
        self.dry_run = True
        probe = {"schema": "lab.action/1", "id": "0" * 12, "host": self.host, "verb": "file.chmod", "tier": 2, "args": {}}
        refusal = self.check_job({"kind": "action", "job_id": "0" * 16, "expires": time.time() + 60, "action": probe})
        print("unapproved tier-2 job refused:", bool(refusal))
        ok &= bool(refusal)
        script = self.cfg.get("audit_script") or default_audit_script()
        print("audit script:", script, "present" if os.path.exists(script) else "MISSING")
        ok &= os.path.exists(script)
        return ok


def main(argv=None):
    p = argparse.ArgumentParser(prog="labagent", description=__doc__.split("\n")[0])
    p.add_argument("--config", default=os.environ.get("LABAGENT_CONFIG", DEFAULT_CONFIG))
    p.add_argument("--dry-run", action="store_true", help="playbooks report what they would do and change nothing")
    sp = p.add_subparsers(dest="cmd", required=True)
    for c in ("run", "once", "audit", "stats", "resources", "selftest"):
        sp.add_parser(c)
    r = sp.add_parser("rollback"); r.add_argument("action_id")
    a = p.parse_args(argv)
    ag = Agent(a.config, dry_run=a.dry_run)
    if a.cmd == "stats":
        ag.stats(); time.sleep(0.5)
        print(json.dumps(ag.stats(), indent=1)); return 0
    if a.cmd == "resources":
        print(json.dumps(ag.resources.scan([d["mount"] for d in ag._disks()]), indent=1)); return 0
    if a.cmd == "selftest":
        return 0 if ag.selftest() else 1
    if a.cmd == "rollback":
        res = ag.rollback(a.action_id); print(json.dumps(res)); return 0 if res["status"] == "rolled_back" else 1
    if a.cmd == "audit":
        ag.upload_audit(); return 0
    if a.cmd == "once":
        ag.poll(); return 0
    poll_s = max(10, int(ag.cfg.get("poll_seconds", 60)))
    backoff = poll_s
    log(f"started as {ag.host}, polling {ag.cfg['controller']} every {poll_s}s")
    while True:
        try:
            ag.poll(); backoff = poll_s
        except Exception as e:
            log("poll failed:", e)
            backoff = min(backoff * 2, 900)
            ag.client_poll_failed(e)
        if ag.restart:
            sys.stdout.flush(); sys.stderr.flush()
            os.execv(sys.executable, [sys.executable, os.path.join(ag.client_dir, "labagent.py"), "--config", a.config, "run"])
        time.sleep(backoff)


if __name__ == "__main__":
    sys.exit(main())

"""The client side, served by the controller: the one-line installer and the agents' automatic updates.

  GET  /install.sh             deploy/bootstrap.sh with this controller's URL filled in. Public, holds no secret. The line
                               people paste pins its sha256, so a tampered download does not run.
  POST /api/v1/agent/enroll    signed with a one-time install token; the answer carries the host's agent config, its
                               secret sealed with the token's key (neither the token's key nor the secret is sent bare)
  POST /api/v1/agent/client    signed by the host; the client bundle: the files of deploy/client-files.txt and their version

The bundle is read once, at start, from the files this controller was installed with (in the stack: root-owned, inside
the image). There is no route, setting or data-dir file that can change what agents are given: shipping a new client is
rebuilding labxdr. An agent takes an update only while its own policy says `auto_update`.
"""
import hashlib, json, os, re, secrets, time, urllib.parse
from pathlib import Path

from . import crypto

MANIFEST = "svc/xdr/deploy/client-files.txt"
BOOTSTRAP = "svc/xdr/deploy/bootstrap.sh"
TOKEN_TTL = 3600
TOKEN_MAX = 100
LIVE_SECONDS = 900          # a host that polled this recently is in use: another machine may not take its name
HOST_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,62}$")


def version_of(files):
    """What a bundle is called: the sha256 of its content. The agent computes the same (tests prove they agree)."""
    return hashlib.sha256(json.dumps(files, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def build(repo):
    files = []
    for line in (Path(repo) / MANIFEST).read_text(encoding="utf-8").splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        mode, src, dest = line.split()
        files.append({"src": src, "dest": None if dest == "-" else dest, "mode": mode,
                      "text": (Path(repo) / src).read_text(encoding="utf-8")})
    return {"version": version_of(files), "files": files}


def wildcard(host):
    """True for an address that means 'every interface' (or none at all): 0.0.0.0, ::, [::], ''."""
    return str(host or "").strip().strip("[]").lower() in ("", "0.0.0.0", "::", "*")


def public_url(cfg, override=None):
    """The URL agents reach this controller on, or ValueError (never 0.0.0.0: an agent could not connect to it)."""
    url = override or os.environ.get("LABXDR_PUBLIC_URL") or f"http://{cfg['listen']}"
    u = urllib.parse.urlsplit(url)
    if u.scheme not in ("http", "https") or not u.hostname or not re.fullmatch(r"https?://[A-Za-z0-9.:\[\]_-]+/?", url):
        raise ValueError(f"{url!r} is not a controller URL: use http(s)://HOST[:PORT]")
    if wildcard(u.hostname):
        raise ValueError(f"{url} names every interface, not an address agents can reach: pass --controller "
                         "http://LAN_IP:8787 (or set LABXDR_PUBLIC_URL; the compose stack does)")
    return url


def agent_config(cfg, host, secret, controller, homes=None):
    from . import wazuh_alerts
    d = {"controller": controller, "host": host, "secret": secret, "poll_seconds": cfg["poll_seconds"],
         "audit_minutes": cfg["audit_minutes"], "audit_homes": homes or None, "llama": list(cfg.get("llama_endpoints") or []),
         "wazuh_enroll": wazuh_alerts.enrollment(cfg)}      # the installer adopts a Wazuh agent or installs one
    return {k: v for k, v in d.items() if v is not None}


class Clients:
    def __init__(self, ctl, repo):
        self.ctl, self.error = ctl, None
        try:
            self.bundle = build(repo)
            self.script = (Path(repo) / BOOTSTRAP).read_text(encoding="utf-8")
        except (OSError, ValueError) as e:
            self.bundle, self.script, self.error = None, None, f"no client bundle here: {e}"
        self.version = self.bundle["version"] if self.bundle else None

    # ------------------------------------------------------------ the line to paste
    def install_script(self):
        """The bytes of GET /install.sh, or None when there is nothing to serve."""
        if not self.bundle:
            return None
        try:
            return self.script.replace("@CONTROLLER@", public_url(self.ctl.cfg).rstrip("/")).encode()
        except ValueError:
            return None

    def command(self, token=None):
        """One line for any shell (bash, zsh, fish): all of it runs inside one `sudo bash -c`, in single quotes."""
        body = self.install_script()
        if body is None:
            raise ValueError(self.error or "set LABXDR_PUBLIC_URL to the address your hosts reach labxdr on")
        sha = hashlib.sha256(body).hexdigest()
        return (f"sudo bash -c 'f=$(mktemp) && curl -fsSL {public_url(self.ctl.cfg).rstrip('/')}/install.sh -o $f && "
                f"echo \"{sha}  $f\" | sha256sum -c --quiet && bash $f{' --token ' + token if token else ''}'")

    # ------------------------------------------------------------ one-time install tokens
    def mint(self, host, by):
        host = str(host).lower()
        if not HOST_RE.match(host):
            raise ValueError("a host name is lowercase letters, digits, '.', '_' and '-' (at most 63)")
        self.command()                                   # refuse before minting when no line could be given
        now, tid, key = time.time(), secrets.token_hex(4), secrets.token_hex(16)

        def change(tokens):
            for k in [k for k, t in tokens.items() if t["expires"] < now or t["host"] == host]:
                del tokens[k]                            # a new line for a host replaces its unused older one
            if len(tokens) >= TOKEN_MAX:
                raise ValueError("too many unused install tokens: wait for some to expire")
            tokens[tid] = {"key": key, "host": host, "expires": now + TOKEN_TTL, "by": by}
        self.ctl.store.tokens_txn(change)
        self.ctl.store.ledger("install.token", host=host, by=by)
        self.ctl.activity.add("agent", f"install command created by {by} (one use, valid {TOKEN_TTL // 60} min)", host)
        return {"host": host, "command": self.command(f"{tid}.{key}.{host}"), "expires": int(now + TOKEN_TTL),
                "known": host in self.ctl.store.agents}

    def token(self, tid):
        t = self.ctl.store.tokens().get(str(tid))
        return t if t and t["expires"] >= time.time() else None

    def redeem(self, tid, payload):
        """An authenticated enroll request -> the answer. A host that is already enrolled keeps its secret: its backup
        repository's password is derived from it, so a reinstall must not change it."""
        host = (self.token(tid) or {}).get("host")
        if not host:
            return {"ok": False, "error": "this install line was used already or has expired: get a new one"}
        machine = clean_machine(payload.get("machine"))
        with self.ctl.store.lock:
            hs = self.ctl.store.state["hosts"].get(host) or {}
            if machine and hs.get("machine") and hs["machine"] != machine and time.time() - hs.get("last_seen", 0) < LIVE_SECONDS:
                return {"ok": False, "error": f"{host} is in use by another machine right now: pick another name, or stop labagent there first"}
        taken = []
        self.ctl.store.tokens_txn(lambda tokens: taken.append(tokens.pop(tid, None)))       # single use, atomically
        if not taken[0]:
            return {"ok": False, "error": "this install line was used already: get a new one"}
        secret = self.ctl.store.enroll(host)
        self.ctl.reload_agents()
        self.ctl.backups.write_htpasswd()                # the backup server knows a new host before its first run
        conf = agent_config(self.ctl.cfg, host, None, public_url(self.ctl.cfg))
        self.ctl.activity.add("agent", f"enrolled with an install command ({str(payload.get('hostname', ''))[:63]!r})", host)
        return {"ok": True, "config": conf, "sealed": crypto.seal(bytes.fromhex(taken[0]["key"]), secret.encode())}

    # ------------------------------------------------------------ agents
    def on_poll(self, host, hs, p):
        """Record which client this host runs, and say so when it changes. Under store.lock."""
        c, old = p.get("client"), hs.get("client") or {}
        if isinstance(c, dict):
            v = str(c.get("version", ""))
            new = {"version": v if re.fullmatch(r"[0-9a-f]{64}|local", v) else "", "auto": c.get("auto") is True,
                   "error": " ".join(str(c.get("error") or "").split())[:200]}
            if old.get("version") and new["version"] != old["version"]:
                self.ctl.activity.add("agent", f"client updated to {new['version'][:12] or '?'}", host)
            if new["error"] and new["error"] != old.get("error"):
                self.ctl.activity.add("agent", f"client update failed, still on the previous one: {new['error']}", host, "MED")
            hs["client"] = new
        else:
            hs.pop("client", None)                       # an agent from before automatic updates
        m, now = clean_machine(p.get("machine")), time.time()
        if m and hs.get("machine") and m != hs["machine"] and now - hs.get("machine_alert", 0) > 86400:
            hs["machine_alert"] = now
            self.ctl.activity.add("agent", "this host's key is now used by a different machine: reinstalled, or one machine was set up "
                                  "with another's config (give each its own line from Add client)", host, "MED")
        if m:
            hs["machine"] = m

    def view(self):
        """For the console's Add client page (read API: no secret, no token)."""
        out = {"version": self.version, "error": self.error, "update_command": None, "hosts": []}
        self.ctl.reload_agents()                # hosts enrolled from the CLI since the last agent call
        try:
            out["update_command"] = self.command()
        except ValueError as e:
            out["error"] = str(e)
        with self.ctl.store.lock:
            for h in sorted(self.ctl.store.agents):
                hs = self.ctl.store.state["hosts"].get(h) or {}
                c = hs.get("client")
                state = ("windows" if str(hs.get("os", "")).startswith("Windows") else "never" if not hs.get("last_seen") else "old" if not c else
                         "current" if c["version"] == self.version else "failed" if c["error"] else "updating" if c["auto"] else "manual")
                out["hosts"].append({"host": h, "os": hs.get("os", ""), "last_seen": hs.get("last_seen"), "state": state,
                                     "version": (c or {}).get("version", "")[:12], "auto": bool((c or {}).get("auto")), "error": (c or {}).get("error", "")})
        return out


def clean_machine(m):
    return m if isinstance(m, str) and re.fullmatch(r"[0-9a-f]{16}", m) else None

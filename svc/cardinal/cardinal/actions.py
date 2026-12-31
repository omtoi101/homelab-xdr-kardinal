"""Turning a model's suggested action into a lab.action/1 proposal, or refusing it.

The model may only point at changes the lab's agents already make (and undo) with fixed playbooks. Everything it
suggests is checked here against the same allowlists the agent enforces; labxdr checks it all again when it reads the
outbox, and the agent once more before it runs anything. Nothing here runs anything: a proposal waits for a human.
"""
import ipaddress, json, re

from . import guard
from .cases import h12

SSHD_DROPIN = "/etc/ssh/sshd_config.d/01-lab-hardening.conf"
SSHD_SETS = {"PasswordAuthentication no", "PermitRootLogin prohibit-password", "PermitRootLogin no", "PermitEmptyPasswords no"}
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.@-]{0,127}$")
TIER = {"file.chmod": 1, "container.restart": 1, "container.pause": 1, "container.stop": 2, "service.stop": 2,
        "host.update.security": 2, "config.change": 2}
UNDO = {"file.chmod": "chmod back to the mode the agent recorded", "container.pause": "docker unpause the container",
        "container.stop": "docker start the container", "service.stop": "systemctl start the unit",
        "config.change": "the agent restores what it recorded before the change"}


def menu():
    """The action menu shown to the model (short: it is in every plan prompt)."""
    return ("file.chmod {path,mode} (tighten only) | container.restart|container.pause|container.stop {container} | service.stop {unit} | "
            "host.update.security {} (apt security updates) | config.change {playbook:\"sshd.dropin\",set:" + "|".join(f'"{s}"' for s in sorted(SSHD_SETS)) + "} | "
            "config.change {playbook:\"win.firewall.restrict\",port:N,remote:[\"IP\"]}")


def check(verb, args, host, os_name=""):
    """(clean args, tier, '') or (None, None, why not): the agents' allowlists, then the hard guardrails (guard.py)."""
    clean, tier, why = _shape(verb, args, os_name)
    why = why or guard.refuse(verb, clean, host, os_name)
    return (None, None, why) if why else (clean, tier, "")


def _shape(verb, args, os_name=""):
    if verb not in TIER:
        return None, None, f"{str(verb)[:30]} is not an action the agents have"
    if not isinstance(args, dict):
        args = {}
    win = "windows" in (os_name or "").lower()
    if verb == "file.chmod":
        path, mode = str(args.get("path", "")), str(args.get("mode", ""))
        if win or not re.fullmatch(r"0?[0-7]{3}", mode) or not path.startswith("/") or ".." in path.split("/") or len(path) > 300:
            return None, None, "chmod needs an absolute path and an octal mode (Linux)"
        return {"path": path, "mode": mode.lstrip("0").rjust(3, "0")}, 1, ""
    if verb.startswith("container."):
        name = str(args.get("container", ""))
        if not NAME_RE.match(name):
            return None, None, "a container name is needed"
        return {"container": name}, TIER[verb], ""
    if verb == "service.stop":
        unit = str(args.get("unit", ""))
        if win or not NAME_RE.match(unit):
            return None, None, "a systemd unit name is needed"
        return {"unit": unit}, 2, ""
    if verb == "host.update.security":
        if win:
            return None, None, "Windows updates come from Windows Update"
        return {"manager": "apt", "scope": "security-only"}, 2, ""
    book = args.get("playbook")
    if book == "sshd.dropin":
        s = " ".join(str(args.get("set", "")).split())
        if win or s not in SSHD_SETS:
            return None, None, "sshd setting not in the hardening allowlist"
        out = {"playbook": "sshd.dropin", "file": SSHD_DROPIN, "set": s}
        if s.startswith(("PasswordAuthentication", "PermitRootLogin")):
            out["precheck"] = "confirm key login works from a second session"
        return out, 2, ""
    if book == "win.firewall.restrict":
        try:
            port = int(args.get("port"))
            remote = [str(ipaddress.ip_address(str(r))) for r in (args.get("remote") or [])][:4]
        except (TypeError, ValueError):
            return None, None, "firewall restrict needs a port and remote IPs"
        if not win or not 1 <= port <= 65535 or not remote:
            return None, None, "firewall restrict is for a Windows host, a port and remote IPs"
        return {"playbook": "win.firewall.restrict", "port": port, "remote": remote}, 2, ""
    return None, None, "config.change needs a known playbook (sshd.dropin, win.firewall.restrict)"


def request(host, verb, args, tier, why, by, nonce):
    """The outbox entry for a change a person asked for in the console. The nonce is part of the id, so the same change
    (a restart, say) can be asked for again later; severity LOW keeps it a console decision, not an urgent chat one."""
    why = " ".join(str(why or "").split())[:300]
    return {"id": h12(host, "cardinal", verb, json.dumps(args, sort_keys=True), nonce), "request": nonce, "host": host, "verb": verb, "tier": tier,
            "args": args, "rationale": f"asked for by {by}: {why}" if why else f"asked for by {by}", "rollback": UNDO.get(verb, "not reversible by the agent"),
            "finding": {"id": "", "severity": "LOW", "text": f"Requested in the console by {by}: {why or verb}", "fix": "", "basis_key": "audit"}}


def proposal(case, host, verb, args, tier, rationale, ref=None):
    """The outbox entry labxdr reads (see svc/xdr/labxdr/pipeline.py _cardinal_proposals)."""
    ref = ref or {}
    return {"id": h12(host, "cardinal", verb, json.dumps(args, sort_keys=True)), "host": host, "verb": verb, "tier": tier, "args": args,
            "rationale": " ".join(str(rationale or "").split())[:400], "rollback": UNDO.get(verb, "not reversible by the agent"),
            "finding": {"id": ref.get("finding_id", ""), "severity": case["severity"], "text": case["text"][:400], "fix": case["fix"][:400],
                        "basis_key": ref.get("key") or "audit"},
            "task": case["id"]}

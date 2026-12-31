"""Hard guardrails on what an AI may ask the agents to do: plain rules, no model, no setting that loosens them.

The agents' playbooks are already few, fixed and mostly undoable. This refuses the uses of them that could still cut a
client off or switch its protection off: stopping what you log in through, the network, the firewall, the monitoring or
the lab itself; file modes that lock an account out of its own files; firewall rules on remote-access ports. It covers
every change an AI proposes (the cardinal's own and those asked for in the console's chat). A person who really wants
one of these does it by hand.

svc/xdr/labxdr/guard.py and svc/admin/admin/guard.py are byte-for-byte copies: labxdr applies it again to whatever it
reads from the outbox, and the console to every fix its assistant suggests approving, so a
faulty cardinal cannot get around it (tests/test_integration.py fails if they differ).
"""
import ipaddress, re

# systemd units: remote access, network and name resolution, firewall, containers, login, storage and file shares,
# clustering, time, scheduled jobs, monitoring, and the lab's own
UNITS = re.compile(
    r"^(?:sshd?|dropbear|labagent|lab-.+|networking|network|network-?manager.*|systemd-.+|wpa_supplicant.*|dhcpcd.*|dhclient.*|isc-dhcp-.+|ifup.*|ifupdown.*|resolvconf|"
    r"dnsmasq|unbound|named|bind9|pihole.*|adguard.*|coredns|tailscaled?|wg-quick.*|wireguard.*|openvpn.*|zerotier.*|cloudflared.*|strongswan.*|"
    r"ufw|nftables|iptables|ip6tables|firewalld|netfilter-persistent|fail2ban|crowdsec.*|apparmor|auditd|"
    r"docker.*|containerd.*|podman.*|libvirtd.*|virtqemud.*|"
    r"dbus.*|polkit.*|user|user-runtime-dir|getty|serial-getty|console-getty|container-getty|init|rescue|emergency|gdm3?|lightdm|sddm|display-manager|logind|"
    r"pve.*|proxmox.*|qemu-server|qmeventd|corosync.*|ceph.*|spiceproxy|lxc.*|lxcfs|watchdog-mux|ksmtuned|"
    r"zfs.*|zed|lvm2?.*|mdadm.*|mdmonitor.*|iscsid?.*|open-iscsi|multipathd|nfs.*|rpcbind|smbd?|nmbd|samba.*|winbind|autofs|"
    r"chrony.*|ntp.*|ntpsec.*|cron|crond|cronie|anacron|atd|rsyslog|unattended-upgrades|apt-daily.*|"
    r"wazuh.*|ossec.*|osqueryd|falco.*|clamav.*|"
    r"caddy|nginx|traefik|haproxy)$", re.I)
UNIT_KINDS = ("service", "timer", "socket")
# containers whose stop or pause takes the lab, name resolution, remote access or the monitoring down with it
# (compose names: PROJECT-SERVICE-1)
CONTAINERS = re.compile(
    r"^(?:.*[-_.])?(?:labxdr|docker-proxy|cardinal|backup-server|omniroute|caddy|prometheus|alertmanager|loki|cve-intel|"
    r"wazuh[-_.]?(?:manager|indexer|dashboard)|pihole|pi-hole|adguard(?:home)?|unbound|dnsmasq|coredns|traefik|nginx-proxy(?:-manager)?|"
    r"wireguard|wg-easy|tailscale|cloudflared|headscale)(?:[-_.]\d+)?$", re.I)
LAB_ONLY = re.compile(r"^(?:lab[-_])?(?:admin|dashboard|mcp|forgejo)(?:[-_]\d+)?$", re.I)      # names other projects use too
# file.chmod: path -> the modes that keep the file usable by its owner (the agent only ever removes bits)
MODES = ((re.compile(r"^/etc/g?shadow$"), ("640",)),
         (re.compile(r"^/etc/sudoers\.d/[^/]+$"), ("440", "400")),
         (re.compile(r"^(?:/root|/home/[^/]+)/\.ssh$"), ("700",)),
         (re.compile(r"^(?:/root|/home/[^/]+)/\.ssh/id_[^/]+\.pub$"), ("644", "640", "600")),
         (re.compile(r"^(?:/root|/home/[^/]+)/\.ssh/id_[^/]+$"), ("600", "400")),
         (re.compile(r"^/(?:home|root|opt|srv)/.+/\.env$"), ("600", "640")),
         (re.compile(r"^/home/[^/]+/\.env$"), ("600", "640")),
         (re.compile(r"^/home/[^/]+/[^/]+\.json$"), ("600", "640", "644")))
# Windows ports a firewall rule must not narrow: SSH, DNS, RPC/SMB, WinRM, RDP, VNC
PORTS = {22, 53, 135, 139, 445, 3389, 5900, 5985, 5986}


def refuse(verb, args, host="", os_name=""):
    """Why an AI may not propose this, in words for a person; '' when it may."""
    args = args if isinstance(args, dict) else {}
    if verb == "service.stop":
        unit = str(args.get("unit", ""))
        base, dot, kind = unit.rpartition(".")
        if dot and kind.lower() in ("service", "timer", "socket", "target", "mount", "automount", "swap", "path", "slice", "scope", "device"):
            if kind.lower() not in UNIT_KINDS:
                return f"{unit} is not a service: stopping a {kind} unit can take the host down"
            unit = base
        if UNITS.match(unit.split("@", 1)[0]):
            return f"{unit} is protected: stopping it could cut the host off or switch its protection off"
    elif verb in ("container.stop", "container.pause"):
        name = str(args.get("container", ""))
        if re.fullmatch(r"[0-9a-fA-F]{3,64}", name):
            return f"{name} looks like a container ID: use its name, so everyone can see what would stop"
        if CONTAINERS.match(name) or LAB_ONLY.match(name):
            return f"{name} is protected: the lab, name resolution, remote access or the monitoring depends on it (a restart is allowed)"
    elif verb == "file.chmod":
        path, mode = str(args.get("path", "")), str(args.get("mode", ""))
        modes = next((m for rx, m in MODES if rx.match(path)), None)
        if modes is None or ".." in path.split("/"):
            return f"{path[:120]} is not one of the files the agents may tighten (keys, shadow, sudoers.d, .env, a home's .json)"
        if mode not in modes:
            return f"mode {mode[:8]} on {path[:120]} could lock its owner or a service out: use {' or '.join(modes)}"
    elif verb == "config.change" and args.get("playbook") == "win.firewall.restrict":
        if not isinstance(args.get("port"), int) or isinstance(args["port"], bool):
            return "the firewall rule needs a port number"
        if args["port"] in PORTS:
            return f"port {args['port']} is remote access or a base service of Windows: a wrong rule would lock you out"
        for r in args.get("remote") if isinstance(args.get("remote"), list) and args["remote"] else [""]:
            try:
                ip = ipaddress.ip_address(str(r))
            except ValueError:
                return "the firewall rule needs plain IP addresses"
            if not ip.is_private or ip.is_loopback or ip.is_unspecified or ip.is_link_local or ip.is_multicast:
                return f"{ip} is not a private LAN address"
    elif verb == "config.change" and args.get("playbook") == "sshd.dropin":
        if args.get("set") == "PermitRootLogin no" and re.search(r"proxmox|pve", f"{host} {os_name}", re.I):
            return "Proxmox nodes use root over SSH between themselves: use PermitRootLogin prohibit-password"
    return ""


def warning(verb, args):
    """What a person should know before approving a change the rules allow; '' when there is nothing to add."""
    args = args if isinstance(args, dict) else {}
    return {"container.stop": "Whatever uses this container stops working until it is started again (the change can be reversed).",
            "container.pause": "The container stops answering until it is resumed (the change can be reversed).",
            "container.restart": "The container is unavailable for a few seconds. A restart cannot be reversed.",
            "service.stop": "Whatever uses this service stops working until it is started again (the change can be reversed).",
            "host.update.security": "Services may restart while packages are updated. Updates cannot be reversed.",
            "file.chmod": "Programs that read this file as another user lose access (the change can be reversed).",
            "config.change": {"sshd.dropin": "Check that key login works from a second session first. The agent refuses when no key is installed, tests the config and restores it if it is wrong.",
                              "win.firewall.restrict": "Only the listed addresses can reach this port afterwards (the change can be reversed)."}.get(args.get("playbook"), "")}.get(verb, "")

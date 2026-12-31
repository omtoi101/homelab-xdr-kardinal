"""Settings of the start page: one JSON file (LAB_HOME_CONFIG), every key optional. What the file may hold: README.md."""
import ipaddress
import json
import os
import re
import urllib.parse

DEFAULTS = {
    "title": "Home",
    "group_by": "kind",          # kind (Media, Files, Network...) or host
    "search": "",                # the page's default search engine, a URL the words are added to; "" = DuckDuckGo
    "machines": True,            # the hosts' load, memory and disks (from Prometheus)
    "detect": True,              # list what the lab's agents report
    "unknown": True,             # also list web pages the catalogue does not know, under their own title
    "icons_from_cdn": False,     # let browsers fetch missing icons from cdn.jsdelivr.net
    "keep_days": 7,              # how long a service that is gone stays on the page, shown as down
    "scan": {"networks": [], "every_hours": 24, "ports": []},
    "hide": [],                  # hosts ("desktop") or services ("homeserver:9000") to leave out
    "change": {},                # "homeserver:8096": {"name", "url", "group", "icon", "description"}
    "services": [],              # your own: {"name", "url", "group", "icon", "description", "check"}
    "setup": {},                 # an exported browser setup: what a browser without its own starts with
}
MAX_ADDRESSES = 1024
PRIVATE = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10")]
TEXT = {"name": 60, "group": 40, "icon": 200, "description": 160}


def private(addr):
    """A LAN or VPN IPv4 address: the only kind this service connects to on its own."""
    try:
        ip = ipaddress.IPv4Address(addr)
    except ValueError:
        return False
    return any(ip in n for n in PRIVATE)


def web_url(text):
    if not isinstance(text, str) or re.search(r"[\s\x00-\x1f\\]", text):
        return None
    try:
        u = urllib.parse.urlsplit(text)
        port = u.port
    except ValueError:
        return None
    return text if u.scheme in ("http", "https") and u.hostname and port != 0 and not u.username and not u.password else None


def networks(value):
    """["192.168.1.0/24"] or "192.168.1.0/24, ..." -> networks; ValueError says what is wrong with one."""
    out = []
    for item in re.split(r"[\s,]+", value) if isinstance(value, str) else value:
        if not item:
            continue
        try:
            net = ipaddress.IPv4Network(str(item), strict=False)
        except ValueError:
            raise ValueError(f"scan: {item!r} is not an IPv4 network such as 192.168.1.0/24") from None
        if not any(net.subnet_of(p) for p in PRIVATE):
            raise ValueError(f"scan: {net} is not a private network")
        out.append(net)
    if sum(n.num_addresses for n in out) > MAX_ADDRESSES:
        raise ValueError(f"scan: more than {MAX_ADDRESSES} addresses (a /24 has 256)")
    return out


def _entry(raw, where, need_url):
    if not isinstance(raw, dict):
        raise ValueError(f"{where}: expected an object")
    unknown = set(raw) - set(TEXT) - {"url"} - ({"check"} if need_url else set())
    if unknown:
        raise ValueError(f"{where}: unknown setting {sorted(unknown)[0]!r}")
    out = {}
    for k, n in TEXT.items():
        if k in raw:
            if not isinstance(raw[k], str) or not raw[k].strip():
                raise ValueError(f"{where}: {k} must be text")
            out[k] = raw[k].strip()[:n]
    if "url" in raw or need_url:
        out["url"] = web_url(raw.get("url")) or _bad(f"{where}: url must start with http:// or https://")
    if need_url:
        if "name" not in out:
            raise ValueError(f"{where}: name is missing")
        check = raw.get("check", True)
        out["check"] = check if isinstance(check, bool) else web_url(check) or _bad(f"{where}: check must be true, false or a URL")
    return out


def _bad(text):
    raise ValueError(text)


def clean(raw):
    if not isinstance(raw, dict):
        raise ValueError("the file must hold one JSON object")
    cfg = json.loads(json.dumps(DEFAULTS))
    for k, v in raw.items():
        if k.startswith("_"):
            continue
        if k not in DEFAULTS:
            raise ValueError(f"unknown setting {k!r}")
        if k == "keep_days":
            if isinstance(v, bool) or not isinstance(v, (int, float)) or not 0 <= v <= 365:
                raise ValueError("keep_days must be a number from 0 to 365")
        elif type(v) is not type(DEFAULTS[k]):
            raise ValueError(f"{k}: wrong type, expected something like {json.dumps(DEFAULTS[k])}")
        cfg[k] = v
    cfg["title"] = cfg["title"].strip()[:40] or DEFAULTS["title"]
    if cfg["group_by"] not in ("kind", "host"):
        raise ValueError('group_by must be "kind" or "host"')
    if cfg["search"] and not web_url(cfg["search"]):
        raise ValueError("search must be a web address")
    scan = {**DEFAULTS["scan"], **cfg["scan"]}
    if set(scan) != set(DEFAULTS["scan"]):
        raise ValueError(f"scan: unknown setting {sorted(set(scan) - set(DEFAULTS['scan']))[0]!r}")
    if not isinstance(scan["networks"], list) or not isinstance(scan["ports"], list):
        raise ValueError("scan: networks and ports must be lists")
    if any(isinstance(p, bool) or not isinstance(p, int) or not 0 < p < 65536 for p in scan["ports"]) or len(scan["ports"]) > 50:
        raise ValueError("scan: ports must be up to 50 port numbers")
    if isinstance(scan["every_hours"], bool) or not isinstance(scan["every_hours"], (int, float)) or not 1 <= scan["every_hours"] <= 720:
        raise ValueError("scan: every_hours must be a number from 1 to 720")
    scan["networks"] = networks(scan["networks"])
    cfg["scan"] = scan
    if not all(isinstance(h, str) for h in cfg["hide"]):
        raise ValueError("hide: expected a list of names")
    cfg["hide"] = [h.lower() for h in cfg["hide"]]
    cfg["change"] = {k.lower(): _entry(v, f"change {k!r}", False) for k, v in cfg["change"].items()}
    cfg["services"] = [_entry(v, f"services, number {i}", True) for i, v in enumerate(cfg["services"], 1)]
    return cfg


def load(path, env=os.environ):
    """(settings, problem). A broken file never takes the page down: defaults, and the page says what is wrong."""
    problem, cfg = "", clean({})
    try:
        if path and os.path.exists(path):
            with open(path, encoding="utf-8-sig") as fh:
                cfg = clean(json.load(fh))
    except (OSError, ValueError) as e:
        problem = f"The start page's settings file has a problem, so it is not used: {e}"
    try:
        if env.get("LAB_HOME_SCAN", "").strip():
            cfg["scan"]["networks"] = networks(env["LAB_HOME_SCAN"])
    except ValueError as e:
        problem = problem or f"LAB_HOME_SCAN is not used: {e}"
    return cfg, problem

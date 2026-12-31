"""What runs in the lab: ports the agents report (labxdr's /api/v1/listeners), ports a network scan found (off unless
networks are set), and the lab's own pages. Each open port is asked once for its front page; what answers like a web page
becomes a tile, named after the app the catalogue recognises (container image first, then page title).

Everything here comes from machines and pages this service does not control. So: it connects to private addresses only,
sends one plain GET without any credential, reads at most 64 kB for at most a few seconds, and follows no redirect to
another host or port."""
import concurrent.futures as cf
import html
import http.client
import json
import os
import re
import socket
import ssl
import sys
import threading
import time
import urllib.parse
import urllib.request

from .config import private

with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "catalog.json"), encoding="utf-8") as _fh:
    CATALOG = json.load(_fh)
KINDS = ["Lab", "Media", "Files", "Home", "Apps", "Games", "Network", "Servers", "Monitoring", "Development", "AI", "Other"]
# Never asked for a web page. Printers print whatever reaches 9100; the rest are not web pages (databases, mail, Wazuh...).
SKIP_PORTS = {21, 22, 23, 25, 53, 88, 110, 111, 135, 137, 138, 139, 143, 179, 389, 445, 464, 465, 514, 515, 548, 554, 587, 593, 631, 636, 853, 873, 993,
              995, 1433, 1514, 1515, 1516, 1521, 1716, 1883, 2049, 2375, 2376, 3268, 3269, 3306, 3389, 5222, 5353, 5355, 5357, 5432, 5672, 5985, 5986, 6379,
              6443, 8883, 11211, 22000, 25565, 27017, 50000, 55000} | set(range(5900, 5911)) | set(range(9100, 9110))
CONTAINER_PROXIES = re.compile(r"docker|rootless|conmon|^$", re.I)
VIRTUAL = re.compile(r"^(docker|br-|veth|virbr|cni|flannel|podman|lxc|lxd|vEthernet)", re.I)
TUNNEL = re.compile(r"^(wg|tun|tap|tailscale|zt|nordlynx)", re.I)
HTTPS_PORTS = {443, 5001, 8006, 8007, 8443, 8920, 8971, 9443}
SCAN_PORTS = sorted(({p for a in CATALOG for p in a["ports"]} | {80, 443, 8000, 8080, 8081, 8088, 8443, 8888}) - SKIP_PORTS)
DEFAULT_PORT = {"http": 80, "https": 443}
TLS = ssl.create_default_context()
TLS.check_hostname = False                    # home servers sign their own certificates; nothing secret is sent
TLS.verify_mode = ssl.CERT_NONE
for _a in CATALOG:
    _a["re"] = re.compile(_a["title"], re.I) if _a["title"] else None


def log(*a):
    print("lab-homepage:", *a, file=sys.stderr, flush=True)


# ---------------------------------------------------------------------------------------------------- one web page
def request(scheme, host, port, path="/", timeout=4.0, limit=65536):
    """(status, headers, body) of one GET. The whole exchange has a deadline, not only each read."""
    end = time.monotonic() + timeout * 2
    conn = (http.client.HTTPSConnection(host, port, timeout=timeout, context=TLS) if scheme == "https"
            else http.client.HTTPConnection(host, port, timeout=timeout))
    try:
        conn.request("GET", path, headers={"User-Agent": "lab-homepage", "Accept": "text/html,*/*;q=0.5", "Connection": "close"})
        r = conn.getresponse()
        body = b""
        while len(body) < limit and time.monotonic() < end:
            chunk = r.read1(8192)
            if not chunk:
                break
            body += chunk
        return r.status, r.headers, body
    finally:
        conn.close()


def title_of(body):
    m = re.search(rb"<title[^>]*>(.*?)</title", body, re.I | re.S)
    return re.sub(r"\s+", " ", html.unescape(m.group(1).decode("utf-8", "replace"))).strip()[:80] if m else ""


def front_page(scheme, ip, port, timeout):
    """(status, headers, body) after redirects within this very port, or the word for where it points instead: "https"
    (this port, the other scheme), "port" (this machine, another port) or "name" (another address: a public name, a
    sign-in page)."""
    path = "/"
    for _ in range(4):
        status, headers, body = request(scheme, ip, port, path, timeout)
        if status not in (301, 302, 303, 307, 308):
            break
        u = urllib.parse.urlsplit(urllib.parse.urljoin(f"{scheme}://{ip}:{port}{path}", headers.get("Location", "")))
        if u.scheme not in DEFAULT_PORT:
            break
        if u.hostname != ip:
            return "name"
        if (u.port or DEFAULT_PORT[u.scheme]) != port:
            return "port"
        if u.scheme != scheme:
            return "https"
        path = (u.path or "/") + ("?" + u.query if u.query else "")
    return status, headers, body


def look(ip, port, timeout=4.0):
    """What a port serves: {"scheme", "status", "title"} for a web page, {} when it answers but is not one, None when it
    does not answer (or is broken right now)."""
    answered = False
    for scheme in (("https", "http") if port in HTTPS_PORTS else ("http", "https")):
        try:
            got = front_page(scheme, ip, port, timeout)
        except (OSError, http.client.HTTPException, ValueError):
            continue
        if got == "name":
            return {"scheme": scheme, "status": 302, "title": ""}
        if got == "port":
            return {}                         # that port has its own tile
        if got == "https":
            continue
        status, headers, body = got
        if status == 400 and b"HTTPS" in body.upper():
            continue
        answered = True
        if status >= 500:
            return None
        kind = headers.get("Content-Type", "").split(";")[0].strip().lower()
        if (status == 401 and headers.get("WWW-Authenticate")) or (kind in ("text/html", "application/xhtml+xml") and (status < 400 or status in (401, 403))):
            return {"scheme": scheme, "status": status, "title": title_of(body)}
    return {} if answered else None


# ---------------------------------------------------------------------------------------------------- names
def image_path(image):
    """registry.lan:5000/linuxserver/sonarr:4@sha256:... -> linuxserver/sonarr"""
    ref = image.split("@", 1)[0].lower()
    first, _, rest = ref.partition("/")
    if rest and ("." in first or ":" in first or first == "localhost"):
        ref = rest
    head, _, last = ref.rpartition("/")
    return (head + "/" if head else "") + last.split(":", 1)[0]


def recognise(image, title, port):
    path = image_path(image or "")
    if path:
        for a in CATALOG:
            if any(path == i or ("/" not in i and path.rsplit("/", 1)[-1] == i) for i in a["images"]):
                return a
    if title:
        for a in CATALOG:
            if a["re"] and a["re"].search(title) and (port in a["ports"] or not a.get("only_on_ports")):
                return a
    return None


def addresses(text):
    """"eth0=192.168.1.10/24 docker0=172.17.0.1/16" -> [("eth0", "192.168.1.10")]: private ones, real interfaces first."""
    found = [(n.strip(), ip) for n, ip in re.findall(r"(\S[^=]*?)=(\d{1,3}(?:\.\d{1,3}){3})(?:/\d+)?(?=\s|$)", text or "")]
    found = [(n, ip) for n, ip in found if private(ip) and not VIRTUAL.match(n)]
    return sorted(found, key=lambda x: bool(TUNNEL.match(x[0])))


def address_for(scope, ips, near=""):
    """The address to open a listener on, or None when it is not one of the host's own private addresses."""
    if scope.startswith("lan:"):
        ip = scope[4:].split("%", 1)[0]
        return ip if private(ip) else None
    if scope != "ALL-IFACES" or not ips:
        return None
    same = [ip for _, ip in ips if near and ip.rsplit(".", 1)[0] == near.rsplit(".", 1)[0]]
    return (same or [ips[0][1]])[0]


# ---------------------------------------------------------------------------------------------------- the lab's own pages
# name, what it is, icon, its URL's variable, how it is checked from inside the stack. Listed once it has answered.
OWN = [("Lab console", "Findings, fixes and approvals", "mdi-flask-outline", "LAB_URL_CONSOLE", "http://admin:8090/"),
       ("Grafana", "Graphs of every host", "grafana", "LAB_URL_GRAFANA", "http://grafana:3000/api/health"),
       ("OmniRoute", "AI gateway", "mdi-api", "LAB_URL_OMNIROUTE", "http://omniroute:20128/healthz"),
       ("Forgejo", "Git", "forgejo", "LAB_URL_FORGEJO", "http://forgejo:3000/api/healthz"),
       ("T3 Code", "Coding agents", "mdi-robot-outline", "LAB_URL_T3CODE", "http://t3code:8097/"),
       ("Hermes", "AI agent", "mdi-robot-outline", "LAB_URL_T3_HERMES", "http://t3-hermes:9119/")]


def own_pages(env):
    return [{"id": "lab:" + n.lower().replace(" ", "-"), "name": n, "about": about, "icon": icon, "url": env[var], "check": check}
            for n, about, icon, var, check in OWN if env.get(var)]


def check(url, timeout=6.0):
    """{"status", "latency" in ms} of a GET, or {"error": true} when nothing answers."""
    u = urllib.parse.urlsplit(url)
    start = time.monotonic()
    try:
        status, _, _ = request(u.scheme, u.hostname, u.port or DEFAULT_PORT[u.scheme],
                               (u.path or "/") + ("?" + u.query if u.query else ""), timeout, limit=1)
    except (OSError, http.client.HTTPException, ValueError):
        return {"error": True}
    return {"status": status, "latency": round((time.monotonic() - start) * 1000, 1)}


class Lab:
    """The list of services, kept in one JSON file so a restart shows what was there and what is missing."""

    RETRY = 3600                               # ask a port that is not a web page again after this long

    def __init__(self, settings, env=os.environ, now=time.time):
        self.settings, self.env, self.now = settings, env, now     # settings: a function, the file may change
        self.path = os.path.join(env.get("LAB_HOME_DATA") or "/var/lib/lab-homepage", "state.json")
        self.lock = threading.Lock()
        self.not_pages, self.checks, self.check_locks = {}, {}, {}
        self.hosts, self.xdr = [], "waiting"
        self.state = {"found": {}, "own": {}, "scan": {}}
        try:
            with open(self.path, encoding="utf-8") as fh:
                old = json.load(fh)
            self.state = {k: old[k] if isinstance(old.get(k), dict) else {} for k in self.state}
        except (OSError, ValueError, AttributeError):
            pass

    def save(self):
        with self.lock:
            text = json.dumps(self.state, separators=(",", ":"))
        try:
            with open(self.path + ".new", "w", encoding="utf-8") as fh:
                fh.write(text)
            os.replace(self.path + ".new", self.path)
        except OSError as e:
            log(f"cannot save {self.path}: {e}")

    # ------------------------------------------------------------------------------------------------ finding
    def reports(self):
        """labxdr's list of listeners, or None when it cannot be had."""
        base, token = self.env.get("LAB_XDR_URL", ""), self.env.get("LABXDR_READ_TOKEN", "")
        if not base or not token:
            return None
        try:
            req = urllib.request.Request(base.rstrip("/") + "/api/v1/listeners", headers={"Authorization": "Bearer " + token})
            with urllib.request.urlopen(req, timeout=15) as r:
                hosts = json.loads(r.read(32 << 20))["hosts"]
            return [h for h in hosts if isinstance(h, dict) and isinstance(h.get("host"), str)]
        except (OSError, ValueError, KeyError, TypeError, http.client.HTTPException) as e:
            log(f"labxdr: {type(e).__name__}: {e}")
            return None

    def own_ports(self):
        """This stack's published ports: its pages are listed by name, its machine endpoints not at all."""
        return self.env.get("LAB_BIND", ""), {int(p) for p in re.findall(r"\d+", self.env.get("LAB_OWN_PORTS", ""))}

    def candidates(self, reports):
        """{id: {...}} of the ports worth asking."""
        bind, own = self.own_ports()
        out = {}
        for h in reports:
            ips = addresses(h.get("ips"))
            mine = {ip for _, ip in ips}
            for p in (h.get("ports") if isinstance(h.get("ports"), list) else [])[:1000]:
                if not isinstance(p, dict) or not isinstance(p.get("port"), int) or not 0 < p["port"] < 65536 or p["port"] in SKIP_PORTS:
                    continue
                process, container = str(p.get("process") or ""), str(p.get("container") or "")
                if p["port"] >= 32768 and not container and not CONTAINER_PROXIES.search(process):
                    continue                   # a program's passing port, not a service
                ip = address_for(str(p.get("scope") or ""), ips, bind)
                if not ip or (ip != bind and mine and ip not in mine) or (bind in mine | {ip} and p["port"] in own):
                    continue
                out[f"{h['host']}:{p['port']}"] = {"host": h["host"], "ip": ip, "port": p["port"], "container": container, "image": str(p.get("image") or ""),
                                                   "process": "" if CONTAINER_PROXIES.search(process) else process, "from": "agent"}
        return out

    def ask(self, wanted, ask=look):
        """Look at each candidate not known yet; returns nothing, updates the list."""
        now, todo = self.now(), {}
        with self.lock:
            for key, c in wanted.items():
                old = self.state["found"].get(key)
                same = old and all(old.get(k) == c[k] for k in ("ip", "container", "image"))
                if old:
                    old["seen"] = now
                if same and now - old.get("asked", 0) < 24 * 3600:
                    continue
                if not old and now - self.not_pages.get((key, c["image"]), -1e12) < self.RETRY:
                    continue
                todo[key] = c
        with cf.ThreadPoolExecutor(16) as pool:
            for (key, c), page in zip(todo.items(), pool.map(lambda c: ask(c["ip"], c["port"]), todo.values())):
                with self.lock:
                    if page:
                        self.state["found"][key] = {**c, **page, "seen": now, "asked": now}
                    elif page == {}:
                        self.not_pages[(key, c["image"])] = now
                        self.state["found"].pop(key, None)
        with self.lock:
            self.not_pages = {k: t for k, t in self.not_pages.items() if now - t < self.RETRY}

    def refresh(self):
        cfg = self.settings()
        for page in own_pages(self.env):
            if "status" in check(page["check"], 4):
                with self.lock:
                    self.state["own"][page["id"]] = self.now()
        reports = self.reports() if cfg["detect"] else None
        if reports is not None:
            self.hosts = sorted(h["host"] for h in reports)
            self.ask(self.candidates(reports))
            covered = {ip for h in reports for _, ip in addresses(h.get("ips"))}
            with self.lock:                    # an agent on a scanned machine knows better than the scan did
                self.state["found"] = {k: s for k, s in self.state["found"].items() if s["from"] != "scan" or s["ip"] not in covered}
        self.xdr = "off" if not cfg["detect"] else "ok" if reports is not None else "unreachable"
        self.scan(cfg["scan"], {ip for h in reports or [] for _, ip in addresses(h.get("ips"))})
        old = self.now() - cfg["keep_days"] * 86400 - 600
        nets = cfg["scan"]["networks"]
        with self.lock:
            # what was not looked for is not gone: agents' services expire only while labxdr answers
            self.state["found"] = {k: s for k, s in self.state["found"].items()
                                   if (s["seen"] >= old if s["from"] == "scan" else reports is None or s["seen"] >= old) and (s["from"] != "scan" or nets)}
            self.state["own"] = {k: t for k, t in self.state["own"].items() if t >= old}
        self.save()

    def scan(self, cfg, covered, connect=None):
        nets = [str(n) for n in cfg["networks"]]
        last = self.state["scan"]
        if not nets or (last.get("networks") == nets and self.now() - last.get("at", 0) < cfg["every_hours"] * 3600):
            return
        bind, own = self.own_ports()
        ports = sorted(set(SCAN_PORTS) | (set(cfg["ports"]) - SKIP_PORTS))
        ips = [str(ip) for n in cfg["networks"] for ip in (n.hosts() if n.prefixlen < 31 else n) if str(ip) not in covered]
        log(f"scanning {', '.join(nets)}: {len(ips)} addresses, {len(ports)} ports")

        def is_open(t):
            try:
                socket.create_connection(t, 0.5).close()
                return True
            except OSError:
                return False

        # by port, then address: one machine never gets a burst of connections
        targets = [(ip, p) for p in ports for ip in ips if not (ip == bind and p in own)]
        with cf.ThreadPoolExecutor(64) as pool:
            hits = [t for t, ok in zip(targets, pool.map(connect or is_open, targets)) if ok]
        names = {}
        for ip in {ip for ip, _ in hits}:
            try:
                names[ip] = re.sub(r"[^a-z0-9-]", "", socket.gethostbyaddr(ip)[0].split(".")[0].lower())[:40] or ip
            except OSError:
                names[ip] = ip
        self.ask({f"{ip}:{p}": {"host": names[ip] if not names[ip].isdigit() else ip, "ip": ip, "port": p, "container": "", "image": "", "process": "", "from": "scan"}
                  for ip, p in hits})
        with self.lock:
            self.state["scan"] = {"networks": nets, "at": self.now()}
        log(f"scan done: {len(hits)} open ports on {len(names)} machines")

    # ------------------------------------------------------------------------------------------------ the list
    def services(self):
        """Every tile, in order: {id, name, description, icon, href, host, group, check}."""
        cfg, hide = self.settings(), set(self.settings()["hide"])
        with self.lock:
            found, own = {k: dict(s) for k, s in self.state["found"].items()}, set(self.state["own"])
        out = [{"id": p["id"], "name": p["name"], "description": p["about"], "icon": p["icon"], "href": p["url"], "host": "Lab", "kind": "Lab", "check": p["check"]}
               for p in own_pages(self.env) if p["id"] in own]
        # one app often answers on several ports (80 and 443): keep its best one
        best = {}
        for key, s in found.items() if cfg["detect"] or cfg["scan"]["networks"] else ():
            if not cfg["detect"] and s["from"] != "scan":
                continue
            app = recognise(s["image"], s["title"], s["port"])
            if key.lower() in hide or s["host"].lower() in hide or not (app or cfg["unknown"]):
                continue
            label = app["id"] if app else s["title"].lower() or key
            group = (s["host"], label, s["container"] or s["process"])
            # the settings file can pin a port; then https, then the usual ports, then the lowest
            rank = (key.lower() not in cfg["change"], s["scheme"] != "https", s["port"] not in (80, 443), s["port"])
            if group not in best or rank < best[group][0]:
                best[group] = (rank, key, s, app)
        for _, key, s, app in best.values():
            plain = DEFAULT_PORT[s["scheme"]] == s["port"]
            name = app["name"] if app else s["title"] or s["container"] or s["process"] or key
            out.append({"id": key, "name": name[:60], "description": f"{app['about']} on {s['host']}" if app else f"On {s['host']}, port {s['port']}",
                        "icon": app["id"] if app else "mdi-web", "href": f"{s['scheme']}://{s['ip']}{'' if plain else ':%d' % s['port']}/",
                        "host": s["host"], "kind": app["kind"] if app else "Other", "check": f"{s['scheme']}://{s['ip']}:{s['port']}/"})
        for s in cfg["services"]:
            out.append({"id": "own:" + s["name"].lower(), "name": s["name"], "description": s.get("description", ""), "icon": s.get("icon", "mdi-web"), "href": s["url"],
                        "host": "", "kind": s.get("group", "Other"), "check": s["url"] if s["check"] is True else s["check"] or None})
        seen, result = set(), []
        for s in out:
            if s["id"].lower() in hide or s["id"] in seen:
                continue
            seen.add(s["id"])
            c = cfg["change"].get(s["id"].lower(), {})
            fixed = "group" in c or s["id"].startswith("own:")
            s.update({k: c[f] for f, k in (("name", "name"), ("description", "description"), ("icon", "icon"), ("url", "href"), ("group", "kind")) if f in c})
            s["group"] = s["kind"] if cfg["group_by"] == "kind" or fixed or s["kind"] == "Lab" else s["host"]
            result.append(s)
        order = {k: i for i, k in enumerate(KINDS)}
        last = order.pop("Other")
        return sorted(result, key=lambda s: (last if s["group"] == "Other" else order.get(s["group"], last - 0.5), s["group"].lower() if s["group"] not in order else "",
                                             0 if s["kind"] == "Lab" else 1, "" if s["kind"] == "Lab" else s["name"].lower()))

    def status(self, sid):
        """A fresh check of one listed service (at most one every 10 s each), or None for an id that is not listed."""
        s = next((s for s in self.services() if s["id"] == sid), None)
        if not s or not s["check"]:
            return None
        with self.lock:
            lock = self.check_locks.setdefault(s["check"], threading.Lock())
        with lock:
            at, answer = self.checks.get(s["check"], (-1e12, None))
            if time.monotonic() - at > 10:
                answer = check(s["check"])
                self.checks[s["check"]] = (time.monotonic(), answer)
        return answer

"""The start page's server: settings, what it recognises, what it refuses to connect to, and its HTTP answers."""
import json
import os
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from homepage import config, discover  # noqa: E402
from homepage.server import App, allowed_host, make_server  # noqa: E402

DAY = 86400


class Web:
    """A fake app: routes = {path: (status, headers, body)}."""

    def __init__(self, routes, tls=None):
        outer = self
        self.seen = []

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                outer.seen.append((self.path, dict(self.headers)))
                status, headers, body = routes.get(self.path.split("?")[0], (404, {"Content-Type": "text/plain"}, "no"))
                body = body.encode() if isinstance(body, str) else body
                self.send_response(status)
                for k, v in headers.items():
                    self.send_header(k, v.replace("PORT", str(outer.port)))
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        class S(ThreadingHTTPServer):
            daemon_threads = True

            def handle_error(self, *a):
                pass
        self.httpd = S(("127.0.0.1", 0), H)
        if tls:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(tls)
            self.httpd.socket = ctx.wrap_socket(self.httpd.socket, server_side=True, do_handshake_on_connect=False)
        self.port = self.httpd.server_address[1]
        self.url = f"http://127.0.0.1:{self.port}"
        threading.Thread(target=self.httpd.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()


HTML = {"Content-Type": "text/html; charset=utf-8"}


def html(title, status=200):
    return (status, HTML, f"<html><head><title>{title}</title></head></html>")


def report(host="homeserver", ips="eth0=192.168.1.10/24 docker0=172.17.0.1/16", ports=()):
    return {"host": host, "ips": ips, "os": "Debian", "collected_at": "2026-01-01T00:00:00Z", "ports": list(ports)}


def port(n, scope="ALL-IFACES", process="docker-proxy", container="", image=""):
    return {"port": n, "scope": scope, "process": process, "container": container, "image": image}


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.file = os.path.join(self.tmp.name, "config.json")
        self.env = {"LAB_HOME_DATA": self.tmp.name, "LAB_HOME_CONFIG": self.file}
        self.time = 1e9

    def web(self, *a, **kw):
        w = Web(*a, **kw)
        self.addCleanup(w.close)
        return w

    def write(self, **cfg):
        Path(self.file).write_text(json.dumps(cfg))

    def lab(self, **cfg):
        c = config.clean(cfg)
        return discover.Lab(lambda: c, self.env, now=lambda: self.time)


class Settings(Base):
    def test_shipped_example_and_readme_examples_are_valid(self):
        shipped = HERE.parents[2] / "deploy" / "config" / "homepage.config.json"
        self.assertEqual(config.load(str(shipped), {})[1], "")
        blocks = [b.split("```")[0] for b in (HERE.parent / "README.md").read_text().split("```json\n")[1:]]
        self.assertTrue(blocks)
        for b in blocks:
            config.clean(json.loads(b))

    def test_mistakes_are_named_and_never_take_the_page_down(self):
        for bad, words in (({"titel": "x"}, "titel"), ({"group_by": "colour"}, "group_by"), ({"services": [{"name": "x"}]}, "url"),
                           ({"services": [{"name": "x", "url": "javascript:alert(1)"}]}, "url"), ({"change": {"a:1": {"colour": "x"}}}, "colour"),
                           ({"scan": {"networks": ["8.8.8.0/24"]}}, "private"), ({"scan": {"networks": ["10.0.0.0/8"]}}, "1024"),
                           ({"scan": {"networks": ["127.0.0.0/30"]}}, "private"), ({"scan": {"networks": ["169.254.0.0/24"]}}, "private"),
                           ({"machines": "yes"}, "machines"), ({"keep_days": -1}, "keep_days"), ({"scan": {"every_hours": 0}}, "every_hours"),
                           ({"scan": {"network": []}}, "network"), ({"services": [{"name": "x", "url": "http://user:pw@h/"}]}, "url")):
            self.write(**bad)
            cfg, problem = config.load(self.file, {})
            self.assertIn(words, problem, bad)
            self.assertEqual(cfg, config.clean({}), bad)
        Path(self.file).write_text("{nope")
        self.assertTrue(config.load(self.file, {})[1])
        self.assertEqual(config.load(self.file + ".missing", {}), (config.clean({}), ""))

    def test_scan_is_off_unless_asked_for(self):
        self.assertEqual(config.load(None, {})[0]["scan"]["networks"], [])
        self.assertEqual([str(n) for n in config.load(None, {"LAB_HOME_SCAN": "192.168.1.0/24 10.1.0.0/28"})[0]["scan"]["networks"]], ["192.168.1.0/24", "10.1.0.0/28"])
        cfg, problem = config.load(None, {"LAB_HOME_SCAN": "1.1.1.0/24"})
        self.assertEqual(cfg["scan"]["networks"], []); self.assertIn("private", problem)

    def test_the_file_is_read_again_when_it_changes(self):
        self.write(title="One")
        app = App(self.env)
        self.assertEqual(app.page()["title"], "One")
        self.write(title="Another")
        self.assertEqual(app.page()["title"], "Another")


class Recognise(Base):
    def test_catalogue(self):
        ids = [a["id"] for a in discover.CATALOG]
        self.assertEqual(len(ids), len(set(ids)))
        for a in discover.CATALOG:
            self.assertIn(a["kind"], discover.KINDS, a)
            self.assertTrue(a["images"] or a["title"], a)
            self.assertFalse(set(a["ports"]) & discover.SKIP_PORTS, a)

    def test_by_image_then_title(self):
        r = lambda *a: (discover.recognise(*a) or {}).get("id")
        self.assertEqual(r("lscr.io/linuxserver/sonarr:4.0@sha256:abc", "", 1), "sonarr")
        self.assertEqual(r("registry.lan:5000/me/jellyfin", "", 1), "jellyfin")
        self.assertEqual(r("gotify/server:2", "", 1), "gotify"); self.assertIsNone(r("someone/server", "", 1))
        self.assertEqual(r("", "homeserver - Proxmox Virtual Environment", 8006), "proxmox")
        self.assertIsNone(r("nginx:1", "My page", 80)); self.assertIsNone(r("", "", 3000))
        self.assertEqual(r("", "Loading...", 9090), "cockpit"); self.assertIsNone(r("", "Loading...", 80), "too common a title anywhere else")

    def test_front_pages(self):
        w = self.web({"/": (302, {"Location": "/web/index.html"}, ""), "/web/index.html": html(" Jellyfin\n &amp; friends")})
        self.assertEqual(discover.look("127.0.0.1", w.port), {"scheme": "http", "status": 200, "title": "Jellyfin & friends"})
        self.assertTrue(all("Authorization" not in h and "Cookie" not in h for _, h in w.seen))
        for route, want in (((200, {"Content-Type": "application/json"}, "{}"), {}), (html("x", 404), {}), (html("Sign in", 401), {"scheme": "http", "status": 401, "title": "Sign in"}),
                            ((401, {"WWW-Authenticate": "Basic"}, ""), {"scheme": "http", "status": 401, "title": ""}), (html("oops", 502), None),
                            ((302, {"Location": "http://127.0.0.1:1/"}, ""), {}), ((302, {"Location": "https://cloud.home.lan/"}, ""), {"scheme": "http", "status": 302, "title": ""})):
            self.assertEqual(discover.look("127.0.0.1", self.web({"/": route}).port, 1), want, route)
        loop = self.web({"/": (302, {"Location": "/"}, "")})
        self.assertEqual(discover.look("127.0.0.1", loop.port, 1), {}); self.assertLessEqual(len(loop.seen), 8)
        self.assertIsNone(discover.look("127.0.0.1", 1, 1), "nothing listens")

    def test_https_with_a_self_signed_certificate(self):
        pem = os.path.join(self.tmp.name, "c.pem")
        r = subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", pem + ".k", "-out", pem + ".c",
                            "-subj", "/CN=x", "-days", "2"], capture_output=True)
        if r.returncode:
            self.skipTest("no openssl")
        Path(pem).write_text(Path(pem + ".k").read_text() + Path(pem + ".c").read_text())
        w = self.web({"/": html("Portainer")}, tls=pem)
        self.assertEqual(discover.look("127.0.0.1", w.port, 2), {"scheme": "https", "status": 200, "title": "Portainer"})

    def test_an_endless_page_is_cut_off(self):
        w = self.web({"/": (200, HTML, b"<title>big</title>" + b"x" * 5_000_000)})
        self.assertEqual(len(discover.request("http", "127.0.0.1", w.port)[2]) <= 65536 + 8192, True)


class Addresses(Base):
    def test_only_the_hosts_own_private_addresses(self):
        ips = discover.addresses("wg0=10.8.0.2/24 docker0=172.17.0.1/16 eth0=192.168.1.10/24 br-1a=172.18.0.1/16 ppp0=203.0.113.9/32")
        self.assertEqual(ips, [("eth0", "192.168.1.10"), ("wg0", "10.8.0.2")])
        self.assertEqual(discover.addresses("vEthernet (WSL)=172.20.0.1 Ethernet 2=192.168.1.40"), [("Ethernet 2", "192.168.1.40")])
        self.assertEqual(discover.address_for("ALL-IFACES", ips), "192.168.1.10")
        self.assertEqual(discover.address_for("ALL-IFACES", ips, "10.8.0.1"), "10.8.0.2", "the one on the server's own network")
        self.assertEqual(discover.address_for("lan:192.168.1.10%eth0", ips), "192.168.1.10")
        for bad in ("lan:127.0.0.1", "lan:169.254.169.254", "lan:8.8.8.8", "lan:evil.example", "loopback", ""):
            self.assertIsNone(discover.address_for(bad, ips), bad)

    def test_a_host_cannot_point_the_page_at_another_machine(self):
        lab = self.lab()
        self.assertEqual(lab.candidates([report(ports=[port(80, "lan:192.168.1.1")])]), {})
        self.assertEqual(lab.candidates([report(ips="eth0=169.254.169.254/16 eth1=8.8.8.8/8", ports=[port(80)])]), {})

    def test_ports_never_asked(self):
        ports = [port(n) for n in (22, 445, 3306, 5432, 6379, 9100)] + [port(45123, process="spotify"), port(8096, "loopback", "x"), port(70000), {"port": "80"}, "junk"]
        self.assertEqual(self.lab().candidates([report(ports=ports), {"host": "x"}]), {})
        self.assertIn("homeserver:45123", self.lab().candidates([report(ports=[port(45123, container="app")])]))
        self.assertFalse(set(discover.SCAN_PORTS) & discover.SKIP_PORTS)

    def test_the_labs_own_ports_are_not_found_twice(self):
        self.env.update(LAB_BIND="192.168.1.10", LAB_OWN_PORTS="8090 3000")
        got = self.lab().candidates([report(ports=[port(8090), port(3000), port(5601)]), report("gpu1", "eth0=192.168.1.20/24", [port(3000)])])
        self.assertEqual(sorted(got), ["gpu1:3000", "homeserver:5601"])


class Services(Base):
    PAGES = {8096: "Jellyfin", 80: "Nextcloud", 443: "Nextcloud", 9000: "Some tool", 3000: "Grafana"}

    def fill(self, lab, reports=None, pages=None):
        pages = self.PAGES if pages is None else pages
        reports = reports or [report(ports=[port(8096, container="jellyfin", image="jellyfin/jellyfin"), port(80), port(443), port(9000), port(5555)])]
        asked = []

        def ask(ip, p):
            asked.append(p)
            return {"scheme": "https" if p == 443 else "http", "status": 200, "title": pages[p]} if p in pages else {}
        lab.ask(lab.candidates(reports), ask)
        return sorted(asked)

    def test_tiles(self):
        lab = self.lab()
        self.fill(lab)
        got = {s["id"]: s for s in lab.services()}
        self.assertEqual(sorted(got), ["homeserver:443", "homeserver:8096", "homeserver:9000"], "one Nextcloud, over https")
        self.assertEqual(got["homeserver:443"]["href"], "https://192.168.1.10/")
        j = got["homeserver:8096"]
        self.assertEqual((j["name"], j["group"], j["href"], j["icon"], j["host"]), ("Jellyfin", "Media", "http://192.168.1.10:8096/", "jellyfin", "homeserver"))
        self.assertEqual((got["homeserver:9000"]["name"], got["homeserver:9000"]["group"]), ("Some tool", "Other"))
        self.assertEqual([s["group"] for s in lab.services()][-1], "Other")

    def test_settings_change_hide_add_and_group(self):
        lab = self.lab(hide=["homeserver:9000"], change={"HomeServer:8096": {"name": "Films", "url": "https://films.home.lan", "group": "Family"}},
                       services=[{"name": "Router", "url": "http://192.168.1.1", "group": "Network"}, {"name": "Docs", "url": "https://docs.example/", "check": False}])
        self.fill(lab)
        got = {s["id"]: s for s in lab.services()}
        self.assertNotIn("homeserver:9000", got)
        f = got["homeserver:8096"]
        self.assertEqual((f["name"], f["href"], f["group"], f["check"]), ("Films", "https://films.home.lan", "Family", "http://192.168.1.10:8096/"))
        self.assertEqual(got["own:router"]["check"], "http://192.168.1.1"); self.assertIsNone(got["own:docs"]["check"])
        pinned = self.lab(change={"homeserver:80": {"name": "Cloud"}})
        self.fill(pinned)
        self.assertIn("homeserver:80", [s["id"] for s in pinned.services()], "naming a port in the file picks it over https")
        self.assertEqual({s["group"] for s in self.filled(group_by="host").services()}, {"homeserver"})
        self.assertNotIn("homeserver:9000", [s["id"] for s in self.filled(unknown=False).services()])
        self.assertEqual(self.filled(hide=["homeserver"]).services(), [])
        self.assertEqual(self.filled(detect=False).services(), [])

    def filled(self, **cfg):
        lab = self.lab(**cfg)
        self.fill(lab)
        return lab

    def test_each_port_is_asked_seldom(self):
        lab = self.lab()
        self.assertEqual(self.fill(lab), [80, 443, 5555, 8096, 9000])
        self.time += 300
        self.assertEqual(self.fill(lab), [])
        self.time += 3600
        self.assertEqual(self.fill(lab), [5555], "not a web page an hour ago")
        self.time += DAY
        self.assertEqual(self.fill(lab), [80, 443, 5555, 8096, 9000])

    def test_gone_services_stay_a_while_then_go_and_survive_a_restart(self):
        lab = self.lab()
        self.fill(lab)
        lab.reports = lambda: [report(ports=[])]
        lab.refresh()
        self.assertEqual(len(lab.services()), 3)
        again = self.lab()
        self.assertEqual(len(again.services()), 3, "read back from the state file")
        self.time += 8 * DAY
        again.reports = lambda: None
        again.refresh()
        self.assertEqual((len(again.services()), again.xdr), (3, "unreachable"), "an XDR that is down hides nothing")
        again.reports = lambda: [report(ports=[])]
        again.refresh()
        self.assertEqual(again.services(), [])

    def test_a_broken_state_file_starts_empty(self):
        for text in ("{", "[]", '{"found": 3}'):
            Path(self.tmp.name, "state.json").write_text(text)
            self.assertEqual(self.lab().services(), [])

    def test_the_labs_own_pages_once_they_answered(self):
        w = self.web({"/": html("console")})
        self.env.update(LAB_URL_CONSOLE="https://lab.home.lan", LAB_URL_GRAFANA="http://192.168.1.10:3000")
        old = discover.OWN
        self.addCleanup(setattr, discover, "OWN", old)
        discover.OWN = [(n, a, i, v, w.url if v == "LAB_URL_CONSOLE" else "http://127.0.0.1:1/") for n, a, i, v, _ in old]
        lab = self.lab(detect=False)
        lab.refresh()
        self.assertEqual([(s["name"], s["group"], s["href"]) for s in lab.services()], [("Lab console", "Lab", "https://lab.home.lan")])


class Scan(Base):
    def test_scan(self):
        lab = self.lab(scan={"networks": ["192.168.1.0/28"]})
        tried, looked = [], []

        def connect(t):
            tried.append(t)
            return t == ("192.168.1.5", 8123)
        old, name = discover.look, discover.socket.gethostbyaddr
        self.addCleanup(setattr, discover.socket, "gethostbyaddr", name)
        discover.socket.gethostbyaddr = lambda ip: ("Attic<script>.home.lan", [], [])
        lab.ask.__func__.__defaults__, saved = ((lambda ip, p: looked.append((ip, p)) or {"scheme": "http", "status": 200, "title": "Home Assistant"}),), lab.ask.__func__.__defaults__
        self.addCleanup(setattr, discover.Lab.ask, "__defaults__", saved)
        cfg = lab.settings()["scan"]
        lab.scan(cfg, {"192.168.1.9"}, connect)
        self.assertIs(old, discover.look)
        self.assertEqual({ip for ip, _ in tried}, {f"192.168.1.{i}" for i in range(1, 15) if i != 9}, "no network address, no machine an agent covers")
        self.assertEqual(looked, [("192.168.1.5", 8123)])
        self.assertEqual([(s["id"], s["name"], s["host"]) for s in lab.services()], [("192.168.1.5:8123", "Home Assistant", "atticscript")])
        n = len(tried)
        lab.scan(cfg, set(), connect); self.assertEqual(len(tried), n, "once a day")
        lab.reports = lambda: [report("attic", "eth0=192.168.1.5/24", [])]
        lab.refresh()
        self.assertEqual(lab.services(), [], "an agent on the machine takes over")

    def test_no_networks_no_connection(self):
        lab = self.lab()
        lab.scan(lab.settings()["scan"], set(), lambda t: self.fail("connected"))


class Http(Base):
    def setUp(self):
        super().setUp()
        self.up = self.web({"/": html("Jellyfin"), "/api/v1/listeners": (200, {"Content-Type": "application/json"}, json.dumps({"hosts": [report()]})),
                            "/api/v1/query": (200, {"Content-Type": "application/json"}, json.dumps({"data": {"result": [{"metric": {"host": "a"}}]}}))})
        self.env.update(LAB_XDR_URL=self.up.url, LABXDR_READ_TOKEN="read-tok", LAB_PROMETHEUS_URL=self.up.url)
        self.write(title="My lab", services=[{"name": "Films", "url": self.up.url + "/", "icon": "jellyfin"}, {"name": "Odd", "url": "http://192.168.1.1", "icon": "nosuch", "check": False}])
        self.app = App(self.env)
        server = make_server(self.app, "127.0.0.1:0")
        self.addCleanup(server.server_close); self.addCleanup(server.shutdown)
        threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
        self.url = f"http://127.0.0.1:{server.server_address[1]}"

    def get(self, path, method="GET", **headers):
        try:
            with urllib.request.urlopen(urllib.request.Request(self.url + path, headers=headers, method=method), timeout=10) as r:
                return r.status, r.read(), r.headers
        except urllib.error.HTTPError as e:
            with e:
                return e.code, e.read(), e.headers

    def test_the_page_and_its_data(self):
        code, body, headers = self.get("/")
        self.assertEqual(code, 200); self.assertIn(b"app.js", body); self.assertIn("default-src 'self'", headers["Content-Security-Policy"])
        self.assertEqual(json.loads(self.get("/api/page")[1])["title"], "My lab")
        groups = json.loads(self.get("/api/services")[1])
        self.assertEqual([(g["name"], [(s["id"], s["icon"], s["check"]) for s in g["services"]]) for g in groups],
                         [("Other", [("own:films", "/icons/jellyfin.png", True), ("own:odd", "", False)])], "an icon it does not have is not fetched from elsewhere")
        self.assertEqual(json.loads(self.get("/api/check?id=own:films")[1])["status"], 200)
        self.assertEqual(json.loads(self.get("/fleet")[1])["data"]["result"], [{"metric": {"host": "a"}}])

    def test_the_browser_never_chooses_what_is_checked(self):
        n = len(self.up.seen)
        for q in ("?id=" + self.up.url, "?id=own:odd", "?id=", "", "?url=" + self.up.url):
            self.assertEqual(self.get("/api/check" + q)[0], 404, q)
        self.assertEqual(len(self.up.seen), n)
        self.assertNotIn("query=up", "".join(p for p, _ in self.up.seen)); self.get("/fleet?query=up")
        self.assertNotIn("query=up", "".join(p for p, _ in self.up.seen))

    def test_read_only_and_only_its_own_files(self):
        for m in ("POST", "PUT", "DELETE", "PATCH", "OPTIONS"):
            self.assertEqual(self.get("/api/page", m)[0], 405, m)
        for p in ("/../homepage/server.py", "/%2e%2e/homepage/server.py", "//etc/passwd", "/icons/", "/fonts/LICENSE", "/state.json"):
            self.assertEqual(self.get(p)[0], 404, p)
        code, body, _ = self.get("/", "HEAD"); self.assertEqual((code, body), (200, b""))

    def test_a_website_cannot_read_it_through_its_own_name(self):
        for name in ("evil.example", "evil.example:8091", "192.168.1.10.evil.example", ""):
            self.assertEqual(self.get("/api/services", Host=name)[0], 421, name)
        self.assertEqual(self.get("/healthz", Host="evil.example")[0], 200)
        env = {"LAB_HOME_PUBLIC_URL": "https://start.example.org", "LAB_TLS_DOMAIN": "lab.example.org", "LAB_HOME_NAMES": "a.example.org"}
        for name in ("192.168.1.10:8091", "[fd00::1]:8091", "homeserver", "localhost:8091", "home.lan", "start.home.arpa", "start.example.org", "home.lab.example.org", "a.example.org"):
            self.assertTrue(allowed_host(name, env), name)
        self.assertFalse(allowed_host("b.example.org", env))

    def test_the_read_token_goes_to_labxdr_only(self):
        self.app.lab.refresh()
        self.assertEqual(self.app.lab.hosts, ["homeserver"])
        self.assertEqual({p for p, h in self.up.seen if "Authorization" in h}, {"/api/v1/listeners"})
        for path in ("/", "/api/page", "/api/services", "/fleet"):
            self.assertNotIn(b"read-tok", self.get(path)[1])
        self.assertNotIn("read-tok", Path(self.tmp.name, "state.json").read_text())


if __name__ == "__main__":
    unittest.main(verbosity=1)

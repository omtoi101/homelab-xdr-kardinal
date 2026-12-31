"""Wazuh, alerts (docs/WAZUH.md): labxdr reads the Wazuh indexer's alerts and turns them into findings.

Pull, read-only: one `_search` per poll on `wazuh-alerts-4.x-*` (level >= min_level, after a stored `search_after`
checkpoint, so nothing is read twice or missed across restarts), and the manager API's `/agents` (JWT, re-login on
401) to know which agents exist. Nothing is written to Wazuh, nothing is executed.

Redacted by construction: from an alert only the rule id, level, groups, MITRE ids, rule description, agent name and
time are kept. Never full_log, data.*, syscheck paths, command lines or addresses.

One finding per (host, rule): a repeating rule is a count and a last-seen, not a flood. It clears after quiet_hours
without a hit. When the XDR's own detector reported the same ATT&CK technique on that host, the finding says so (one
finding, both sources named).

TLS is verified against the Wazuh root CA (`ca_file`); there is no switch to turn verification off. Passwords are
read from files (`password_file`, `api_password_file`), mounted one at a time.
"""
import base64
import hashlib
import json
import re
import ssl
import time
import urllib.error
import urllib.request

DEFAULTS = {
    "alerts": False,                # read the indexer (needs the Phase 0 users, CA and URLs below)
    "min_level": 7,
    "levels": {"LOW": 7, "MED": 10, "HIGH": 12},
    "quiet_hours": 24,              # a rule with no new hit for this long is resolved
    "poll_minutes": 5,
    "max_hits": 500,                # per poll; the rest waits for the next one (the checkpoint keeps its place)
    "lookback_minutes": 60,         # where the very first poll starts
    "indexer_url": "",              # e.g. https://192.168.1.10:9200
    "user": "labxdr-ro",
    "password_file": "/run/secrets/wazuh_indexer_password",
    "manager_url": "",              # e.g. https://192.168.1.10:55000 (optional: names the unknown devices)
    "api_user": "labxdr-ro",
    "api_password_file": "/run/secrets/wazuh_api_password",
    "ca_file": "/etc/labxdr/wazuh-root-ca.pem",
    "api_cert_sha256": "",          # the manager API's own self-signed certificate, pinned (wazuh-docker's is for "localhost")
    "aliases": {},                  # Wazuh agent name -> lab host, when they differ: {"win-pc-7": "desktop"}
    "devices": True,                # agents that are not lab hosts (phones, laptops) get findings under their own name
    "lab_hosts": [],                # hosts to treat as the lab's own even without a lab agent; hosts with one are always
    "dashboard_url": "",            # e.g. https://wazuh.home.lan : findings link to Threat Hunting there
    "agent_manager": "",            # where new Wazuh agents enrol (lab-xdr enroll hands it to the installer); "" = manager_url's host
    "agent_version": "",            # the agent version installers pin; "" = the manager's own, read from its API at enroll time
    "timeout": 20,
    "vuln_compare_hours": 6,        # Phase 4: Wazuh's vulnerability states vs the XDR's own CVE matches, per host
}
MITRE_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$")
HOST_RE = re.compile(r"^[a-z0-9][a-z0-9.-]{0,62}$")


class WazuhError(Exception):
    pass


def agent_manager(w):
    """Where the lab's Wazuh agents should report: wazuh.agent_manager, else the manager API's host."""
    import urllib.parse
    return w.get("agent_manager") or (urllib.parse.urlsplit(w.get("manager_url") or "").hostname or "")


def enrollment(cfg, client=None):
    """What an installer needs to put a Wazuh agent on a new host: {"manager", "version"}, or None (Wazuh not set up).
    Never a credential: the agent registers itself (authd), with a password only if the installer is given one."""
    w = dict(DEFAULTS, **{k: v for k, v in (cfg.get("wazuh") or {}).items() if k in DEFAULTS})
    mgr = agent_manager(w)
    if not re.match(r"^[A-Za-z0-9][A-Za-z0-9.:-]{0,252}$", mgr or ""):
        return None
    ver = w["agent_version"] if re.match(r"^\d+\.\d+\.\d+$", w["agent_version"] or "") else None
    if not ver and w["manager_url"]:
        try:
            ver = (client or Client(w)).version()
        except Exception:                 # the manager is down: the installer then takes the newest 4.x and says so
            ver = None
    return {k: v for k, v in {"manager": mgr, "version": ver}.items() if v}


def _clip(s, n):
    return " ".join(str(s or "").split())[:n]


def normalize(hit):
    """An indexer hit -> the few fields the lab keeps, or None. Nothing else of the alert survives."""
    src = (hit or {}).get("_source") or {}
    rule, agent = src.get("rule") or {}, src.get("agent") or {}
    try:
        level = int(rule.get("level"))
    except (TypeError, ValueError):
        return None
    rid = re.sub(r"[^0-9]", "", str(rule.get("id") or ""))[:10]
    name = str(agent.get("name") or "").strip().lower()
    if not rid or not name:
        return None
    mitre = [t for t in ((rule.get("mitre") or {}).get("id") or []) if isinstance(t, str) and MITRE_RE.match(t)][:6]
    groups = [re.sub(r"[^A-Za-z0-9_.-]", "", g)[:40] for g in (rule.get("groups") or []) if isinstance(g, str)][:8]
    return {"rule": rid, "level": max(0, min(16, level)), "agent": re.sub(r"[^a-z0-9._-]", "", name)[:63],
            "desc": _clip(rule.get("description"), 200), "mitre": mitre, "groups": groups,
            "ts": str(src.get("timestamp") or src.get("@timestamp") or "")[:40]}


class Client:
    """The indexer and the manager API over HTTPS with the Wazuh CA. Basic auth to the indexer, JWT to the manager."""

    def __init__(self, cfg, opener=None):
        self.cfg = cfg
        self._jwt = None
        ctx = ssl.create_default_context(cafile=cfg["ca_file"]) if cfg.get("ca_file") else ssl.create_default_context()
        # The chain and the host name are verified. Only RFC 5280's strict profile is relaxed: wazuh-certs-tool makes its
        # root CA with plain `openssl req -x509`, without the keyUsage extension that Python 3.13's strict mode requires.
        ctx.verify_flags &= ~getattr(ssl, "VERIFY_X509_STRICT", 0)
        self.ctx = ctx
        self.open = opener or (lambda req, timeout: urllib.request.urlopen(req, timeout=timeout, context=self.ctx))   # noqa: S310

    @staticmethod
    def _secret(path):
        try:
            with open(path, encoding="utf-8") as fh:
                return fh.read().strip()
        except OSError as e:
            raise WazuhError(f"cannot read {path}: {e.strerror}")

    def _call(self, method, url, headers, body=None):
        data = json.dumps(body).encode() if body is not None else None
        h = dict(headers, Accept="application/json")
        if data is not None:
            h["Content-Type"] = "application/json"
        req = urllib.request.Request(url, data=data, method=method, headers=h)
        try:
            with self.open(req, self.cfg["timeout"]) as r:
                return r.status, json.loads(r.read(16 << 20) or b"null")
        except urllib.error.HTTPError as e:
            with e:
                return e.code, None
        except (urllib.error.URLError, OSError, ValueError, ssl.SSLError) as e:
            raise WazuhError(f"{url.split('/')[2]}: {getattr(e, 'reason', e)}")

    def vuln_ids(self, agent, limit=20000):
        """The CVE ids Wazuh's vulnerability detector holds for one agent (read + search on wazuh-states-vulnerabilities-*)."""
        auth = base64.b64encode(f"{self.cfg['user']}:{self._secret(self.cfg['password_file'])}".encode()).decode()
        url = self.cfg["indexer_url"].rstrip("/") + "/wazuh-states-vulnerabilities-*/_search"
        out, after = set(), None
        while len(out) < limit:
            comp = {"size": 1000, "sources": [{"id": {"terms": {"field": "vulnerability.id"}}}]}
            if after:
                comp["after"] = after
            body = {"size": 0, "query": {"bool": {"filter": [{"term": {"agent.name": agent}}]}}, "aggs": {"v": {"composite": comp}}}
            code, doc = self._call("POST", url, {"Authorization": "Basic " + auth}, body)
            if code != 200 or not isinstance(doc, dict):
                raise WazuhError(f"indexer vulnerabilities: HTTP {code}")
            agg = (doc.get("aggregations") or {}).get("v") or {}
            for b in agg.get("buckets") or []:
                v = str((b.get("key") or {}).get("id") or "").upper()      # compared case-insensitively with the XDR's ids
                if re.match(r"^(CVE-\d{4}-\d{4,}|GHSA-[0-9A-Z-]{14})$", v):
                    out.add(v)
            after = agg.get("after_key")
            if not after or not agg.get("buckets"):
                break
        return out

    def search(self, body):
        auth = base64.b64encode(f"{self.cfg['user']}:{self._secret(self.cfg['password_file'])}".encode()).decode()
        code, doc = self._call("POST", self.cfg["indexer_url"].rstrip("/") + "/wazuh-alerts-4.x-*/_search", {"Authorization": "Basic " + auth}, body)
        if code != 200 or not isinstance(doc, dict):
            raise WazuhError(f"indexer search: HTTP {code}")
        return doc

    def _manager(self, method, url, headers, body=None):
        """The manager API. With api_cert_sha256 its certificate is pinned (checked before any credential is sent);
        otherwise it is verified against ca_file like the indexer."""
        pin = (self.cfg.get("api_cert_sha256") or "").lower().replace(":", "")
        if not pin:
            return self._call(method, url, headers, body)
        import hashlib as _h, http.client, urllib.parse
        u = urllib.parse.urlsplit(url)
        ctx = ssl.create_default_context()
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE        # replaced by the pin below
        c = http.client.HTTPSConnection(u.hostname, u.port or 443, context=ctx, timeout=self.cfg["timeout"])
        try:
            c.connect()
            if _h.sha256(c.sock.getpeercert(binary_form=True)).hexdigest() != pin:
                raise WazuhError(f"{u.netloc}: the manager's certificate does not match api_cert_sha256")
            h = dict(headers, Accept="application/json")
            data = json.dumps(body).encode() if body is not None else None
            if data is not None:
                h["Content-Type"] = "application/json"
            c.request(method, u.path + (f"?{u.query}" if u.query else ""), body=data, headers=h)
            r = c.getresponse()
            raw = r.read(16 << 20)
            try:
                return r.status, json.loads(raw or b"null")
            except ValueError:
                return r.status, None
        except (OSError, ssl.SSLError, http.client.HTTPException) as e:
            raise WazuhError(f"{u.netloc}: {e}")
        finally:
            c.close()

    def _login(self):
        auth = base64.b64encode(f"{self.cfg['api_user']}:{self._secret(self.cfg['api_password_file'])}".encode()).decode()
        code, doc = self._manager("POST", self.cfg["manager_url"].rstrip("/") + "/security/user/authenticate", {"Authorization": "Basic " + auth})
        tok = ((doc or {}).get("data") or {}).get("token") if code == 200 else None
        if not tok:
            raise WazuhError(f"manager login: HTTP {code}")
        self._jwt = tok

    def _api_get(self, path, what):
        url = self.cfg["manager_url"].rstrip("/") + path
        for attempt in (0, 1):
            if not self._jwt:
                self._login()
            code, doc = self._manager("GET", url, {"Authorization": "Bearer " + self._jwt})
            if code == 401 and attempt == 0:             # the token expired (15 min by default): log in again once
                self._jwt = None
                continue
            if code != 200:
                raise WazuhError(f"manager {what}: HTTP {code}")
            return (doc or {}).get("data") or {}
        raise WazuhError(f"manager {what}: unauthorized")

    def version(self):
        """The manager's version ("4.14.10"): agents must not be newer than it."""
        v = str(self._api_get("/", "/").get("api_version") or "").lstrip("v")
        return v if re.match(r"^\d+\.\d+\.\d+$", v) else None

    def agents(self):
        items = self._api_get("/agents?select=name,status,os.name&limit=500", "/agents").get("affected_items") or []
        return [{"name": str(a.get("name") or "").lower()[:63], "status": str(a.get("status") or "")[:20],
                 "os": _clip((a.get("os") or {}).get("name"), 40)} for a in items if isinstance(a, dict)]


class Alerts:
    def __init__(self, cfg, client=None):
        w = cfg.get("wazuh") or {}
        self.cfg = dict(DEFAULTS, **{k: v for k, v in w.items() if k in DEFAULTS})
        self.client = client
        self.learned = {}               # Wazuh agent name -> lab host, as each host's own labagent reports it

    def ready(self):
        return bool(self.cfg["alerts"] and self.cfg["indexer_url"])

    def due(self, st, now):
        return self.ready() and now - (st.get("polled_at") or 0) >= self.cfg["poll_minutes"] * 60

    def severity(self, level):
        lv = self.cfg["levels"]
        return "HIGH" if level >= lv["HIGH"] else "MED" if level >= lv["MED"] else "LOW" if level >= lv["LOW"] else None

    def host_of(self, agent, known):
        a = self.cfg["aliases"].get(agent) or self.learned.get(agent)
        if a:
            return a
        if agent in known:
            return agent
        short = agent.split(".")[0]
        return short if short in known else None

    def query(self, st, now):
        must = [{"range": {"rule.level": {"gte": int(self.cfg["min_level"])}}}]
        body = {"size": int(self.cfg["max_hits"]), "sort": [{"timestamp": "asc"}, {"id": "asc"}], "query": {"bool": {"filter": must}},
                "_source": ["timestamp", "id", "rule.id", "rule.level", "rule.description", "rule.groups", "rule.mitre.id", "agent.name"]}
        if st.get("after"):
            body["search_after"] = st["after"]
        else:
            since = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(now - self.cfg["lookback_minutes"] * 60))
            must.append({"range": {"timestamp": {"gte": since}}})
        return body

    def poll(self, st, known, now=None):
        """One poll: fetch, fold into st["rules"], advance the checkpoint. st is the persisted state (caller saves it).
        Returns {"new": [(host, rule record)], "unknown": [agent names seen for the first time], "hits": n}."""
        now = now or time.time()
        client = self.client or Client(self.cfg)
        doc = client.search(self.query(st, now))
        hits = ((doc.get("hits") or {}).get("hits") or [])[: int(self.cfg["max_hits"])]
        rules, seen_unknown = st.setdefault("rules", {}), st.setdefault("unknown", [])
        new, unknown, techs = [], [], []
        for hit in hits:
            a = normalize(hit)
            if hit.get("sort"):
                st["after"] = hit["sort"][:2]            # the checkpoint: the last hit's sort values
            if not a or a["level"] < self.cfg["min_level"]:
                continue
            host = self.host_of(a["agent"], set(known) | set(self.cfg["lab_hosts"]))
            if not host and a["agent"] not in seen_unknown and len(seen_unknown) < 500:
                seen_unknown.append(a["agent"])
                unknown.append(a["agent"])
            if not host and self.cfg["devices"]:
                host = a["agent"].replace("_", "-")       # not a lab host: a device, its findings under its own name
            if not host or not HOST_RE.match(host):
                continue
            k = f"{host}|{a['rule']}"
            r = rules.get(k)
            if r is None:
                r = rules[k] = {"host": host, "rule": a["rule"], "agent": a["agent"], "count": 0, "first": now, "level": a["level"],
                                "desc": a["desc"], "mitre": a["mitre"], "groups": a["groups"]}
                new.append((host, r))
            r["count"] += 1
            r["last"] = now
            if a["mitre"] and len(techs) < 2000:
                techs.append((host, a["mitre"], alert_time(a["ts"], now)))   # chains read when it happened, not when we polled
            r["last_ts"] = a["ts"]
            r["level"] = max(r["level"], a["level"])
        for k in [k for k, r in rules.items() if now - r.get("last", now) > self.cfg["quiet_hours"] * 3600]:
            del rules[k]
        if len(rules) > 5000:                            # bounded state: keep the most recent
            for k in sorted(rules, key=lambda k: rules[k].get("last", 0))[: len(rules) - 5000]:
                del rules[k]
        if self.cfg["manager_url"] and now - (st.get("agents_at") or 0) >= 3600:   # the manager's agent list, hourly
            try:
                ags = client.agents()
                st["agents"] = [{"name": a["name"], "status": a["status"], "host": self.host_of(a["name"], set(known) | set(self.cfg["lab_hosts"]))}
                                for a in ags[:500]]
                st["agents_at"], st["agents_error"] = now, None
                for a in st["agents"]:
                    if not a["host"] and a["name"] not in seen_unknown and len(seen_unknown) < 500:
                        seen_unknown.append(a["name"])
                        unknown.append(a["name"])
            except WazuhError as e:                      # the alerts still count; the agent list waits for the next hour
                st["agents_at"], st["agents_error"] = now, str(e)[:200]
        st["polled_at"] = now
        st["last_hits"] = len(hits)
        st["error"] = None
        return {"new": new, "unknown": unknown, "hits": len(hits), "more": len(hits) >= int(self.cfg["max_hits"]), "techniques": techs}

    def findings(self, host, st, own_techniques=(), merged=()):
        """merged: techniques the XDR's own finding already tells together with Wazuh (labxdr/attack.py merged()):
        a rule whose every technique is among them is left out here, the runtime finding names it."""
        out = []
        for r in sorted((st.get("rules") or {}).values(), key=lambda r: (-r["level"], r["rule"])):
            if r["host"] != host:
                continue
            if r["mitre"] and set(r["mitre"]) <= set(merged) and set(r["mitre"]) <= set(own_techniques):
                continue
            sev = self.severity(r["level"])
            if not sev:
                continue
            both = sorted(set(r["mitre"]) & set(own_techniques))
            mitre = f" [{', '.join(r['mitre'])}]" if r["mitre"] else ""
            corr = f"; the lab's own detector saw {', '.join(both)} on this host too" if both else ""
            last = time.strftime("%Y-%m-%d %H:%M", time.gmtime(r["last"]))
            link = (f"{self.cfg['dashboard_url'].rstrip('/')}/app/threat-hunting (rule.id:{r['rule']} and agent.name:{r['agent']})"
                    if self.cfg["dashboard_url"] else f"Wazuh dashboard, Threat Hunting: rule.id:{r['rule']} agent.name:{r['agent']}")
            f = {"id": hashlib.sha256(f"{host}|wazuh-alert|{r['rule']}".encode()).hexdigest()[:12], "severity": sev, "area": "wazuh",
                 "text": f"Wazuh rule {r['rule']} (level {r['level']}): {r['desc']}{mitre}: {r['count']} hit(s), last {last} UTC{corr}",
                 "fix": f"look at the alerts in {link}; Wazuh's rule description says what it saw", "sources": ["wazuh", "xdr"] if both else ["wazuh"]}
            if r["mitre"]:
                f["technique"] = r["mitre"][:8]
            if r.get("groups"):
                f["groups"] = r["groups"][:8]             # Wazuh's rule groups: what the bridge's Wazuh rules match on
            out.append(f)
        return out


def alert_time(ts, default):
    """Wazuh's timestamp ("2026-12-02T10:00:01.123+0000") as epoch seconds; the poll time when it cannot be read."""
    import datetime
    m = re.match(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.\d+)?(Z|[+-]\d{2}:?\d{2})?$", str(ts or ""))
    if not m:
        return default
    tz = (m.group(2) or "Z").replace(":", "")
    off = 0 if tz == "Z" else (1 if tz[0] == "+" else -1) * (int(tz[1:3]) * 3600 + int(tz[3:5]) * 60)
    t = datetime.datetime.strptime(m.group(1), "%Y-%m-%dT%H:%M:%S").replace(tzinfo=datetime.timezone.utc).timestamp() - off
    return min(t, default)


def rules_for(st, host, technique):
    """The Wazuh rule ids that reported this technique on this host (for the merged finding's text)."""
    return sorted(r["rule"] for r in (st.get("rules") or {}).values() if r["host"] == host and technique in (r.get("mitre") or []))


def compare_vulns(wazuh_ids, xdr_ids, samples=8):
    """One host's two CVE lists side by side (Phase 4: two weeks of these decide which becomes the source of truth)."""
    both, w_only, x_only = wazuh_ids & xdr_ids, wazuh_ids - xdr_ids, xdr_ids - wazuh_ids
    return {"both": len(both), "wazuh_only": len(w_only), "xdr_only": len(x_only), "wazuh_total": len(wazuh_ids), "xdr_total": len(xdr_ids),
            "agreement": round(len(both) / len(wazuh_ids | xdr_ids), 3) if wazuh_ids | xdr_ids else None,
            "samples": {"wazuh_only": sorted(w_only)[:samples], "xdr_only": sorted(x_only)[:samples]}}


def techniques(findings):
    """ATT&CK ids named in the XDR's own runtime findings (their text carries them)."""
    out = set()
    for f in findings or []:
        out.update(t for t in f.get("technique") or [] if isinstance(t, str) and MITRE_RE.match(t))
        out.update(re.findall(r"\bT\d{4}(?:\.\d{3})?\b", str(f.get("text") or "") + " " + str(f.get("fix") or "")))
    return out

"""What the cardinal reads, all read-only: labxdr's read API (open + recent actions, findings incl. Wazuh), cve-intel's
newest records, and labxdr's generated watchlist (which software runs on which host). It also posts its concise chat
notifications through labxdr's notify-only alert relay, so it holds no Discord token of its own."""
import json, re, time, urllib.error, urllib.parse, urllib.request

from .config import secret


class SourceError(Exception):
    pass


def get_json(url, token="", timeout=20, limit=8 * 1024 * 1024):
    req = urllib.request.Request(url, headers={"Accept": "application/json", **({"Authorization": "Bearer " + token} if token else {})})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:  # noqa: S310 (fixed, configured URL)
            return json.loads(r.read(limit) or b"null")
    except urllib.error.HTTPError as e:
        with e:
            raise SourceError(f"HTTP {e.code} from {urllib.parse.urlsplit(url).path}")
    except (urllib.error.URLError, OSError) as e:
        raise SourceError(f"unreachable: {getattr(e, 'reason', e)}")
    except ValueError:
        raise SourceError("not JSON")


def post_json(url, body, token="", timeout=15):
    req = urllib.request.Request(url, data=json.dumps(body).encode(), method="POST",
                                 headers={"Content-Type": "application/json", **({"Authorization": "Bearer " + token} if token else {})})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:  # noqa: S310
            return r.status
    except urllib.error.HTTPError as e:
        with e:
            raise SourceError(f"HTTP {e.code}")
    except (urllib.error.URLError, OSError) as e:
        raise SourceError(f"unreachable: {getattr(e, 'reason', e)}")


class Xdr:
    def __init__(self, cfg):
        self.c = cfg["xdr"]

    def _get(self, path):
        return get_json(self.c["base"].rstrip("/") + path, secret(self.c["read_token_env"]))

    def review(self):
        d = self._get("/api/v1/review?days=14")
        if not isinstance(d, dict) or not isinstance(d.get("actions"), list):
            raise SourceError("review: unexpected answer")
        return d

    def findings(self):
        d = self._get("/api/v1/findings")
        if isinstance(d, dict) and isinstance(d.get("findings"), dict):
            d = d["findings"]
        if not isinstance(d, dict):
            raise SourceError("findings: unexpected answer")
        return {h: [f for f in fs if isinstance(f, dict)] for h, fs in d.items() if isinstance(fs, list)}

    def summary(self):
        d = self._get("/api/v1/summary")
        return d if isinstance(d, dict) else {}

    def notify(self, title, lines, severity="MED"):
        """One chat message through labxdr's relay (Alertmanager v4 shape, receiver "cardinal"). Never raises."""
        tok = secret(self.c.get("alerts_token_env"))
        if not tok or not lines:
            return False
        sev = {"HIGH": "critical", "MED": "warning"}.get(severity, "info")
        alerts = [{"status": "firing", "labels": {"alertname": title[:80], "severity": sev, "host": host or "lab"},
                   "annotations": {"summary": text[:290]}} for host, text in lines[:10]]
        try:
            post_json(self.c["base"].rstrip("/") + "/api/v1/alerts", {"version": "4", "receiver": "cardinal", "status": "firing", "alerts": alerts}, tok)
            return True
        except SourceError:
            return False


class Cve:
    def __init__(self, cfg):
        self.c = cfg["cve"]

    def fresh(self, now=None):
        """The newest records (published or first seen within fresh_hours), worth a look by score, KEV or exploit."""
        if not self.c.get("enabled"):
            return []
        now = now or time.time()
        q = urllib.parse.urlencode({"sort": "first_seen", "descending": "true", "limit": max(1, min(500, int(self.c.get("scan", 300))))})
        d = get_json(self.c["base"].rstrip("/") + "/api/vulnerabilities?" + q, secret(self.c["token_env"]), timeout=30)
        items = d.get("items") if isinstance(d, dict) else None
        if not isinstance(items, list):
            raise SourceError("cve-intel: unexpected answer")
        cut = now - float(self.c.get("fresh_hours", 72)) * 3600
        out = []
        for v in items:
            if not isinstance(v, dict):
                continue
            ts = max(_ts(v.get("published_at")), _ts(v.get("first_seen_at")))
            score = v.get("cvss_score") if isinstance(v.get("cvss_score"), (int, float)) else 0
            if ts < cut or not (score >= float(self.c.get("min_cvss", 7.0)) or v.get("kev") or v.get("exploit_available")):
                continue
            out.append({"cve": str(v.get("display_id") or v.get("cve_id") or "")[:40], "title": " ".join(str(v.get("title") or "").split())[:200],
                        "desc": " ".join(str(v.get("description") or v.get("summary") or "").split())[:400],
                        "vendor": str(v.get("vendor") or "")[:80], "product": str(v.get("product") or "")[:80],
                        "cvss": score or None, "kev": bool(v.get("kev")), "exploit": bool(v.get("exploit_available")),
                        "watched": bool(v.get("matched_watchlist")), "tier": str(v.get("tier") or "")[:4]})
        return out


def _ts(s):
    if not isinstance(s, str) or len(s) < 10:
        return 0
    try:
        return time.mktime(time.strptime(s[:19].replace("T", " "), "%Y-%m-%d %H:%M:%S")) - time.timezone
    except ValueError:
        try:
            return time.mktime(time.strptime(s[:10], "%Y-%m-%d")) - time.timezone
        except ValueError:
            return 0


def inventory(path):
    """labbridge's watchlist YAML -> [{name, aliases, versions, hosts}]. A line-based read of the exact shape labbridge
    writes (stdlib has no YAML); anything else is skipped."""
    out, cur = [], None
    try:
        with open(path, encoding="utf-8") as f:
            lines = f.read(4 * 1024 * 1024).splitlines()
    except OSError:
        return []
    for line in lines:
        m = re.match(r"\s*-\s*name:\s*(.+)$", line)
        if m:
            cur = {"name": _val(m.group(1)), "aliases": [], "versions": [], "hosts": []}
            out.append(cur)
            continue
        if cur is None:
            continue
        m = re.match(r"\s+(aliases|versions|notes):\s*(.+)$", line)
        if not m:
            continue
        v = _val(m.group(2))
        if m.group(1) == "notes":
            cur["hosts"] = [h.strip() for h in str(v).replace("seen on:", "").split(",") if h.strip()]
        elif isinstance(v, list):
            cur[m.group(1)] = [str(x) for x in v][:20]
    return [e for e in out if isinstance(e["name"], str) and e["name"]]


def _val(s):
    s = s.strip()
    try:
        return json.loads(s)
    except ValueError:
        return s.strip("'\"")

"""The console's CVE view: reads cve-intel's read API (bearer CVE_INTEL_TOKEN, server side only; the browser never sees
the token and cve-intel's own UI is not needed). GET only, every query parameter whitelisted and bounded, every field
projected and length-capped, links only http(s). cve-intel accepts the bearer on reads only, so a leak of this token
cannot change a source or the watchlist."""
import os
import re
import urllib.parse

from . import monitor

TIERS = ("P0", "P1", "P2", "P3")
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE")
SORTS = ("priority", "cvss", "epss", "published", "first_seen", "updated", "cve")
CVE_RE = re.compile(r"^(CVE|GHSA)-[0-9A-Za-z-]{4,40}$", re.I)
PAGE_MAX = 100


def _s(v, n=200):
    return v[:n] if isinstance(v, str) else None


def _n(v):
    return v if isinstance(v, (int, float)) and not isinstance(v, bool) and v == v else None


def _b(v):
    return v if isinstance(v, bool) else None


def _url(v):
    v = _s(v, 500)
    return v if v and urllib.parse.urlsplit(v).scheme in ("http", "https") else None


def _get(cfg, path, timeout):
    c = cfg.get("cve") or {}
    base = c.get("base")
    if not base:
        return False, "cve-intel is not configured for the console (cve.base)"
    tok = os.environ.get(c.get("token_env") or "", "")
    if not tok:
        return False, f"{c.get('token_env') or 'CVE_INTEL_TOKEN'} is not set for the console"
    return monitor.get_json(base.rstrip("/") + path, timeout, {"Authorization": "Bearer " + tok})


def item(v):
    """One vulnerability as the list shows it."""
    return {"id": _n(v.get("id")), "cve": _s(v.get("display_id") or v.get("cve_id"), 60), "title": _s(v.get("title"), 300),
            "vendor": _s(v.get("vendor"), 100), "product": _s(v.get("product"), 100), "tier": _s(v.get("tier"), 12),
            "priority": _n(v.get("priority_score")), "cvss": _n(v.get("cvss_score")), "severity": _s(v.get("severity"), 12),
            "epss": _n(v.get("epss_score")), "kev": _b(v.get("kev")), "exploit": _b(v.get("exploit_available")),
            "rce": _s(v.get("rce_label"), 40), "watch": _s(v.get("matched_watchlist"), 100),
            "published": _s(v.get("published_at"), 30), "seen": _s(v.get("first_seen_at"), 30), "status": _s(v.get("status"), 20)}


def summary(cfg, timeout=5):
    """Counts (tiers, watched, KEV...), the collector health and every source's state with its reason."""
    ok, ov = _get(cfg, "/api/overview?trend_days=7", timeout)
    if not ok or not isinstance(ov, dict):
        return {"available": False, "error": ov if isinstance(ov, str) else "unexpected answer from cve-intel"}
    c = ov.get("counts") if isinstance(ov.get("counts"), dict) else {}
    tiers = c.get("tiers") if isinstance(c.get("tiers"), dict) else {}
    out = {"available": True,
           "counts": {k: _n(c.get(k)) for k in ("total", "active", "pending", "watched", "kev", "kev_ransomware", "critical", "high",
                                                "exploit_available", "rce_confirmed", "last_24h", "last_7d")},
           "tiers": {t: _n(tiers.get(t)) or 0 for t in TIERS}, "watched_tiers": {}, "sources": [], "health": {}}
    for t in TIERS:                                   # watched per tier: the total of a one-row page
        ok, d = _get(cfg, "/api/vulnerabilities?" + urllib.parse.urlencode({"watched": "true", "tier": t, "limit": 1}), timeout)
        out["watched_tiers"][t] = _n(d.get("total")) if ok and isinstance(d, dict) else None
    ok, h = _get(cfg, "/api/health", timeout)
    if ok and isinstance(h, dict):
        col = h.get("collectors") if isinstance(h.get("collectors"), dict) else {}
        pipe = h.get("pipeline") if isinstance(h.get("pipeline"), dict) else {}
        out["health"] = {"status": _s(h.get("status"), 20), "records": _n(col.get("records")), "failing": _n(col.get("sources_failing")),
                         "misconfigured": _n(col.get("sources_misconfigured")), "queue": _n(pipe.get("queue_depth")),
                         "errors": _n(pipe.get("errors"))}
    ok, srcs = _get(cfg, "/api/sources", timeout)
    for s in (srcs if ok and isinstance(srcs, list) else [])[:50]:
        if isinstance(s, dict):
            out["sources"].append({"id": _s(s.get("id"), 60), "name": _s(s.get("name"), 100), "enabled": _b(s.get("enabled")),
                                   "health": _s(s.get("health"), 20), "why": _s(s.get("last_error"), 400),
                                   "last_ok": _s(s.get("last_success_at"), 30)})
    return out


def search(cfg, q, timeout=5):
    """A page of vulnerabilities. q: the browser's query; only known keys with valid values go on."""
    p = {}
    s = str(q.get("search") or "").strip()[:200]
    if s:
        p["search"] = s
    if q.get("tier") in TIERS:
        p["tier"] = q["tier"]
    if str(q.get("severity") or "").upper() in SEVERITIES:
        p["severity"] = str(q["severity"]).upper()
    for k in ("watched", "kev", "exploit_available"):
        if q.get(k) in ("true", "false"):
            p[k] = q[k]
    p["sort"] = q.get("sort") if q.get("sort") in SORTS else "priority"
    p["descending"] = "false" if q.get("desc") == "0" else "true"
    try:
        p["limit"] = max(1, min(PAGE_MAX, int(q.get("limit", 50))))
        p["offset"] = max(0, min(100000, int(q.get("offset", 0))))
    except (TypeError, ValueError):
        p["limit"], p["offset"] = 50, 0
    ok, d = _get(cfg, "/api/vulnerabilities?" + urllib.parse.urlencode(p), timeout)
    if not ok or not isinstance(d, dict):
        return {"available": False, "error": d if isinstance(d, str) else "unexpected answer from cve-intel", "items": []}
    items = [item(v) for v in (d.get("items") if isinstance(d.get("items"), list) else [])[:PAGE_MAX] if isinstance(v, dict)]
    return {"available": True, "total": _n(d.get("total")) or 0, "offset": p["offset"], "limit": p["limit"], "items": items}


def _affected(a):
    return {k: _s(a.get(k), 200) for k in ("vendor", "product", "package_name", "ecosystem", "version_start_including",
                                            "version_end_excluding", "version_end_including", "version_exact", "fixed_version",
                                            "versions_raw")}


def detail(cfg, vid=None, cve=None, timeout=5):
    """Everything the detail view shows: description, scores, affected products and the fix, sources, exploits."""
    if cve is not None:
        if not CVE_RE.match(cve):
            return {"available": False, "error": "not a CVE id"}
        page = search(cfg, {"search": cve, "limit": 10}, timeout)
        if not page.get("available"):
            return page
        hit = [x for x in page["items"] if (x.get("cve") or "").upper() == cve.upper()]
        if not hit:
            return {"available": False, "error": f"{cve} is not in cve-intel's database", "missing": True}
        vid = hit[0]["id"]
    try:
        vid = int(vid)
    except (TypeError, ValueError):
        return {"available": False, "error": "bad id"}
    ok, v = _get(cfg, f"/api/vulnerabilities/{vid}", timeout)
    if not ok or not isinstance(v, dict):
        return {"available": False, "error": v if isinstance(v, str) else "unexpected answer from cve-intel"}
    out = item(v)
    out.update(available=True, description=_s(v.get("description"), 6000), vector=_s(v.get("cvss_vector"), 200),
               cvss_version=_s(v.get("cvss_version"), 10), epss_pct=_n(v.get("epss_percentile")), kev_due=_s(v.get("kev_due_date"), 30),
               ransomware=_b(v.get("kev_ransomware")), network=_b(v.get("network_exploitable")), auth=_b(v.get("auth_required")),
               rce_evidence=_s(v.get("rce_evidence"), 300), multiplier=_n(v.get("watchlist_multiplier")),
               aliases=[a for a in (_s(x, 80) for x in (v.get("aliases") or [])[:20]) if a],
               fixed=[f for f in (_s(x, 120) for x in (v.get("fixed_versions") or [])[:30]) if f],
               affected=[_affected(a) for a in (v.get("affected_products") or [])[:40] if isinstance(a, dict)],
               sources=[{"name": _s(s.get("source_name") or s.get("source_id"), 100), "url": _url(s.get("url")),
                         "ext": _s(s.get("external_id"), 120)} for s in (v.get("sources") or [])[:20] if isinstance(s, dict)],
               exploits=[{"url": _url(x.get("url")), "source": _s(x.get("source"), 60), "kind": _s(x.get("kind"), 40)}
                         for x in (v.get("exploits") or [])[:20] if isinstance(x, dict)],
               score=[{"name": _s(c.get("name"), 30), "value": _n(c.get("value")), "max": _n(c.get("maximum"))}
                      for c in ((v.get("score_breakdown") or {}).get("components") or [])[:12] if isinstance(c, dict)])
    return out

"""Cases: what the cardinal adjudicates, built deterministically (no model) and kept small. This is where tokens are saved.

- Only what has no automatic remedy reaches a model: labxdr's `manual` actions, a fix that `failed`, a fix whose finding
  is `still_present`, and fresh CVEs (from cve-intel) on software the lab runs that no host finding covers yet.
- One case per problem, not per host: the same finding on three hosts is one case listing three hosts.
- CVE notices are grouped per piece of software (ten kernel CVEs = one "upgrade the kernel" case).
- Each case has a fingerprint over its stable content (no pids, counts or timestamps): an unchanged case keeps its
  cached verdict and costs nothing on the next pass.
- Prompt lines are compact pipe-separated text with short ids (c1, c2...), bounded per field; Wazuh rule lines are
  attached only to cases on the same host and subject, at most two.
"""
import hashlib, json, re

SEV_RANK = {"HIGH": 0, "MED": 1, "LOW": 2, "INFO": 3}
CVE_RE = re.compile(r"\b(?:CVE-\d{4}-\d{4,7}|GHSA-[\w-]{14})\b", re.I)
STOP = {"server", "linux", "debian", "client", "agent", "service", "the", "and", "core", "tools", "common", "data", "libs", "library",
        "python3", "docker", "kernel", "node", "http", "open", "plugin", "manager", "engine", "stable", "latest"}


def h12(*parts):
    return hashlib.md5("|".join(map(str, parts)).encode()).hexdigest()[:12]


def norm(text):
    """Stable form of a finding's text: what changes between runs (pids, counts, times, sizes) is blanked."""
    t = str(text or "")
    t = re.sub(r"\(pid \d+\)", "(pid N)", t)
    t = re.sub(r"\b\d+ hit\(s\), last [\d\- :]+UTC", "N hits", t)
    t = re.sub(r"\b\d{4}-\d{2}-\d{2}[T ][\d:]+Z?", "TIME", t)
    t = re.sub(r"\b\d+(?:\.\d+)? ?(?:cores|%|GB|MB|KB|min|h)\b", "N", t)
    return " ".join(t.split())[:400]


def short(text, n):
    t = " ".join(str(text or "").split())
    return t if len(t) <= n else t[: n - 1] + "…"


def _software(text):
    m = re.search(r" affects (.+?) on this host", text or "")
    if not m:
        return None
    sw = m.group(1)
    return sw.rsplit(" ", 1)[0] if re.search(r" \S*\d\S*$", sw) else sw


def build(review, findings, fresh=None, inventory=None):
    """-> {case_id: case}. review: labxdr /api/v1/review; findings: {host: [finding]}; fresh: cve-intel records flagged
    relevant by the fast tier (or None); inventory: labbridge watchlist entries."""
    cases = {}

    def add(key, kind, reason, sev, area, host, text, fix, ref, group_text=None):
        c = cases.get(key)
        if c is None:
            c = cases[key] = {"id": key, "kind": kind, "reason": reason, "severity": sev, "area": area, "hosts": [], "text": short(text, 300),
                              "fix": short(fix, 200), "items": [], "refs": [], "context": []}
        if SEV_RANK.get(sev, 9) < SEV_RANK.get(c["severity"], 9):
            c["severity"] = sev
        if host and host not in c["hosts"]:
            c["hosts"].append(host)
        if group_text and group_text not in c["items"] and len(c["items"]) < 8:
            c["items"].append(group_text)
        if ref:
            c["refs"].append(ref)
        return c

    for a in review.get("actions") or []:
        if not isinstance(a, dict) or a.get("source") == "cardinal" or a.get("kind") == "rollback":
            continue
        if a.get("state") == "manual":
            reason = "manual"
        elif a.get("state") == "failed":
            reason = "failed"
        elif a.get("state") == "executed" and a.get("verify") == "still_present":
            reason = "still_present"
        else:
            continue
        sev, area, text = a.get("severity") or "MED", a.get("area") or "?", a.get("finding") or ""
        ref = {"host": a.get("host"), "action": a.get("id"), "finding_id": a.get("finding_id") or "", "key": a.get("key") or "audit"}
        if reason == "failed":
            ref["result"] = short((a.get("result") or {}).get("detail") if isinstance(a.get("result"), dict) else a.get("result"), 200)
        sw = _software(text) if area == "cve" else None
        if sw and reason == "manual":
            cve = (CVE_RE.search(text) or [None])[0] if CVE_RE.search(text) else None
            item = short(re.sub(r" affects .+$", "", text), 110)
            add(h12("sw", sw.lower()), "cve", reason, sev, "cve", a.get("host"), f"CVEs matched to {sw}", "upgrade or patch " + sw, ref, item)
            if cve:
                cases[h12("sw", sw.lower())].setdefault("cves", []).append(cve.upper())
            continue
        add(h12("x", reason, area, a.get("verb"), norm(text)), "finding", reason, sev, area, a.get("host"), text, a.get("fix") or "", ref)

    # Wazuh context: per host, rule lines; attached to a case on that host whose subject they share (max two)
    wz = {}
    for host, fs in (findings or {}).items():
        for f in fs:
            if f.get("area") == "wazuh" and f.get("severity") in ("HIGH", "MED", "LOW"):
                wz.setdefault(host, []).append(short(re.sub(r"\s*:\s*\d+ hit\(s\).*$", "", f.get("text") or ""), 120))
    for c in cases.values():
        if c["area"] == "wazuh":
            continue
        words = {w for w in re.findall(r"[a-z]{4,}", (c["text"] + " " + c["area"]).lower()) if w not in STOP}
        for host in c["hosts"]:
            for line in wz.get(host, []):
                if len(c["context"]) < 2 and words & set(re.findall(r"[a-z]{4,}", line.lower())):
                    c["context"].append(f"wazuh@{host}: {line}")

    # fresh CVEs: one case each, on the hosts that run the software
    for v in fresh or []:
        hosts, sw = v.get("hosts") or [], v.get("software") or v.get("product") or "?"
        text = f"{v['cve']} ({'CVSS ' + str(v['cvss']) if v.get('cvss') else 'no score'}{', KEV' if v.get('kev') else ''}{', exploit public' if v.get('exploit') else ''}): {short(v.get('title') or v.get('desc'), 160)}"
        c = add(h12("fresh", v["cve"]), "fresh_cve", "fresh", "HIGH" if v.get("kev") or (v.get("cvss") or 0) >= 9 else "MED", "cve", None, text,
                f"check {sw} on {', '.join(hosts) or 'the hosts that run it'}", {"cve": v["cve"]})
        for h in hosts:
            if h not in c["hosts"]:
                c["hosts"].append(h)
        c["cves"] = [v["cve"]]
        if v.get("desc"):
            c["context"].append("desc: " + short(v["desc"], 240))

    for c in cases.values():
        c["hosts"].sort()
        c["fp"] = h12(c["kind"], c["reason"], c["area"], norm(c["text"]), c["fix"], ",".join(c["hosts"]), "|".join(sorted(norm(i) for i in c["items"])))
    return cases


def prompt_line(sid, c):
    """One case as the model sees it: ~1 line, bounded."""
    parts = [f"[{sid}] {c['severity']} {c['area']} hosts={','.join(c['hosts'][:6]) or '?'}", c["text"]]
    if c["items"]:
        parts.append("items: " + " ; ".join(short(i, 90) for i in c["items"][:6]))
    if c["fix"]:
        parts.append("hint: " + c["fix"])
    if c["reason"] != "manual":
        parts.append("status: " + {"failed": "the agent's fix FAILED", "still_present": "fixed, but the finding is still there", "fresh": "new CVE, not yet matched to a host finding"}.get(c["reason"], c["reason"]))
    for r in c["refs"][:1]:
        if r.get("result"):
            parts.append("agent said: " + r["result"])
    parts += c["context"][:2]
    return " | ".join(parts)


# Model-free verdicts (0 tokens): known remedies the agents' playbooks express exactly, and CVEs whose every match names
# another platform or product than the software it was matched to.
KNOWN = [(re.compile(r"^sshd PasswordAuthentication is enabled\b"), "PasswordAuthentication no",
          "password logins invite brute force; keys only (confirm your key login first)"),
         (re.compile(r"^sshd PermitEmptyPasswords is yes\b"), "PermitEmptyPasswords no", "an account without a password could log in"),
         (re.compile(r"^sshd PermitRootLogin is (yes|enabled)\b"), "PermitRootLogin prohibit-password", "root may log in with a password")]
FOREIGN = ("android", "azure", "microsoft windows", "windows kernel", "red hat enterprise", "rhel", "cisco", "plex media", "hp openview",
           "jboss", "freeipa", "tinyauth", "erlang/otp", "gimp", "ios ", "macos", "sharepoint", "exchange server", "fortinet", "ivanti")


def rule_verdict(c):
    """A verdict without a model, or None."""
    for rx, setting, why in KNOWN:
        if rx.search(c["text"]):
            return {"v": "fix", "why": why, "risk": "low", "tier": "rule", "model": "rules",
                    "steps": ["check that key login works for every account you use", f"approve the change below ({setting}, as an sshd drop-in, checked with sshd -t)"],
                    "act": {"verb": "config.change", "args": {"playbook": "sshd.dropin", "set": setting}}}
    if c["kind"] in ("cve", "fresh_cve") and c["items"]:
        soft = (c.get("software") or c["text"]).lower()
        def foreign(t):
            head = t.lower().split(" affects ")[0]
            return any(w in head and not any(tok in soft for tok in w.split()) for w in FOREIGN)
        if all(foreign(i) for i in c["items"]):
            return {"v": "not_applicable", "why": "the CVE is for another platform or product; it matched only by a similar name",
                    "risk": "low", "tier": "rule", "model": "rules", "steps": ["dismiss it"], "act": None}
    return None


def match_inventory(cves, inventory, limit=20):
    """Cheap, model-free prefilter: a fresh CVE is a candidate only if a word of its vendor/product/title names software
    in the lab's inventory. Returns [record + {software, hosts}] (bounded)."""
    names = []
    for e in inventory or []:
        toks = {e["name"].lower()} | {a.lower() for a in e.get("aliases") or [] if isinstance(a, str)}
        toks = {t for t in toks if len(t) >= 3 and t not in STOP}
        if toks:
            names.append((toks, e))
    out = []
    for v in cves:
        if v.get("watched"):
            continue                       # labxdr's bridge already matches watched CVEs to hosts (findings)
        hay = " ".join((v.get("vendor") or "", v.get("product") or "", v.get("title") or "")).lower()
        words = set(re.findall(r"[a-z0-9][a-z0-9.+_-]{2,}", hay))
        for toks, e in names:
            if any((t in words) if " " not in t else (t in hay) for t in toks):
                out.append(dict(v, software=e["name"] + (" " + e["versions"][0] if e.get("versions") else ""), hosts=list(e.get("hosts") or [])[:8]))
                break
        if len(out) >= limit:
            break
    return out


def dumps(obj):
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=False)

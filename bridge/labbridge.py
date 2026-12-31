#!/usr/bin/env python3
"""labbridge: glue between the lab services. stdlib only, Python 3.8+.

  validate FILE SCHEMA          check a document against contracts/ (audit|event|action)
  watchlist AUDIT...            software inventory -> cve-intel watchlist.yaml entries (stdout)
  cve --input FILE|--base URL   cve-intel matches -> per-host lab.audit/1 findings (needs --audit for correlation)
  scan MASSCAN.json AUDIT...    external port scan (masscan -oJ / -oL / JSONL) vs what hosts say they listen on -> lab.audit/1 findings
  events PREV NEW               diff two audit runs -> lab.event/1 JSONL (opened/resolved/changed)
  packet AUDIT...               compact text brief for an LLM (t2 triage), ~1 KB per host
  actions AUDIT...              findings -> lab.action/1 proposals (rule table below; nothing is executed)
  backup SPOOL                  backup.* events in the spool -> per-host lab.audit/1 findings (stale / failed / never)
  nuclei FILE... [--audit A]    nuclei JSONL or -json-export array (your own scans) -> per-host lab.audit/1 findings
  status [--spool DIR]          one-screen summary of the spool: events per source/type, newest per host

Inputs may be a file, a glob, or a directory of lab.audit/1 JSON; a document, a list, or JSON lines.
Events/actions go to stdout, or to $LAB_SPOOL when --spool is given.
"""
import argparse, datetime as dt, glob, hashlib, json, os, re, sys, urllib.error, urllib.parse, urllib.request
from pathlib import Path

CONTRACTS = Path(__file__).resolve().parent.parent / "contracts"
# Wazuh alerts (labxdr, part A phase 3): existing verbs only, a human approves as always. The alert is redacted (no log
# line, path or address), so nothing here can name a container or a port: these tell you, with Wazuh's description.
WAZUH_SSH = re.compile(r"(?i)\b(PermitRootLogin|PasswordAuthentication|PermitEmptyPasswords)\b")


def _wazuh_action(f):
    groups = set(f.get("groups") or [])
    tech = set(f.get("technique") or [])
    desc = re.sub(r"^Wazuh rule \d+ \(level \d+\): ", "", f["text"])
    if "T1110" in tech or (groups & {"authentication_failures", "authentication_failed"} and groups & {"sshd", "windows", "win_authentication_failed"}):   # T1110 = Brute Force; else auth-failure + login-service groups
        why = f"brute force against this host's logins (Wazuh: {desc[:160]}): check the source in the Wazuh dashboard; keep password logins off"
    elif groups & {"rootcheck", "trojan"}:
        why = f"Wazuh's rootkit/trojan check fired (Wazuh: {desc[:160]}): look at the host before trusting it"
    else:
        why = f"Wazuh: {desc[:200]}"
    return {"verb": "notify", "tier": 0, "args": {"severity": f["severity"], "area": "wazuh", "source": "wazuh"}, "rollback": "", "rationale": why}


SEV_ORDER = {"HIGH": 0, "MED": 1, "LOW": 2, "INFO": 3}
TIER_TO_SEV = {"P0": "HIGH", "P1": "HIGH", "P2": "MED", "P3": "LOW"}   # cve-intel tiers (app/constants.py)


def now():
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


TS_RE = re.compile(r"^(\d{4})-(\d\d)-(\d\d)T(\d\d):(\d\d):(\d\d)(?:[.,](\d+))?\s*(Z|[+-]\d\d:?\d\d)?", re.I)


def parse_ts(ts):
    """Any timestamp the contracts allow (Z, +hh:mm, +hhmm, any fraction, naive = UTC) -> aware UTC datetime.
    Explicit, because datetime.fromisoformat() before Python 3.11 rejects most of these forms."""
    m = TS_RE.match(str(ts).strip())
    if not m:
        raise ValueError(f"not a timestamp: {ts!r}")
    y, mo, d, hh, mi, ss, frac, tz = m.groups()
    off = dt.timezone.utc
    if tz and tz.upper() != "Z":
        sign = -1 if tz[0] == "-" else 1
        tz = tz[1:].replace(":", "")
        off = dt.timezone(sign * dt.timedelta(hours=int(tz[:2]), minutes=int(tz[2:])))
    us = int((frac or "0")[:6].ljust(6, "0"))
    return dt.datetime(int(y), int(mo), int(d), int(hh), int(mi), int(ss), us, tzinfo=off).astimezone(dt.timezone.utc)


def h(*parts, n=12):
    return hashlib.md5("|".join(map(str, parts)).encode()).hexdigest()[:n]


# ---------------------------------------------------------------- JSON Schema subset (type, required, properties, items, enum, const, pattern, minimum, maximum, minLength)
def validate(doc, schema, path="$"):
    errs = []
    t = schema.get("type")
    types = {"object": dict, "array": list, "string": str, "boolean": bool, "integer": int, "number": (int, float)}
    if t and not (isinstance(doc, types[t]) and not (t in ("integer", "number") and isinstance(doc, bool))):
        return [f"{path}: expected {t}, got {type(doc).__name__}"]
    if "const" in schema and doc != schema["const"]:
        errs.append(f"{path}: must be {schema['const']!r}")
    if "enum" in schema and doc not in schema["enum"]:
        errs.append(f"{path}: {doc!r} not in {schema['enum']}")
    if isinstance(doc, str):
        if "pattern" in schema and not re.search(schema["pattern"], doc):
            errs.append(f"{path}: {doc!r} does not match {schema['pattern']}")
        if len(doc) < schema.get("minLength", 0):
            errs.append(f"{path}: too short")
    if isinstance(doc, (int, float)) and not isinstance(doc, bool) and "minimum" in schema and doc < schema["minimum"]:
        errs.append(f"{path}: {doc} < {schema['minimum']}")
    if isinstance(doc, (int, float)) and not isinstance(doc, bool) and "maximum" in schema and doc > schema["maximum"]:
        errs.append(f"{path}: {doc} > {schema['maximum']}")
    if isinstance(doc, dict):
        for k in schema.get("required", []):
            if k not in doc:
                errs.append(f"{path}: missing {k!r}")
        for k, sub in schema.get("properties", {}).items():
            if k in doc:
                errs += validate(doc[k], sub, f"{path}.{k}")
    if isinstance(doc, list) and "items" in schema:
        for i, x in enumerate(doc):
            errs += validate(x, schema["items"], f"{path}[{i}]")
    return errs


def load_schema(name):
    return json.loads((CONTRACTS / ({"audit": "audit-report"}.get(name, name) + ".schema.json")).read_text())


def check(doc, name):
    errs = validate(doc, load_schema(name))
    if errs:
        raise SystemExit(f"invalid lab.{name} document:\n  " + "\n  ".join(errs[:10]))
    return doc


# ---------------------------------------------------------------- IO
def read_json_any(f):
    """A JSON document, a JSON list, or JSON lines. Unparseable lines are skipped, never fatal."""
    try:
        txt = Path(f).read_text(encoding="utf-8-sig", errors="replace")   # -sig: Windows PowerShell 5.1 writes a BOM
    except OSError as e:
        raise SystemExit(f"labbridge: cannot read {f}: {e.strerror}")
    try:
        d = json.loads(txt)
        return d if isinstance(d, list) else [d]
    except json.JSONDecodeError:
        out = []
        for line in txt.splitlines():
            line = line.strip().rstrip(",")
            if line.startswith("{"):
                try:
                    out.append(json.loads(line))
                except json.JSONDecodeError:
                    pass
        return out


def expand(paths, exts=("*.json", "*.jsonl")):
    files = []
    for p in paths:
        if os.path.isdir(p):
            files += sorted(f for e in exts for f in glob.glob(os.path.join(p, e)))
        else:
            hits = sorted(glob.glob(p))
            if not hits and not os.path.exists(p):
                raise SystemExit(f"labbridge: no such file: {p}")
            files += hits or [p]
    return files


def read_docs(paths):
    """Valid lab.audit/1 documents from files/globs/dirs. An invalid one is skipped with a warning, never fatal:
    one bad producer must not stop the rest of the fleet. Several docs for one host are kept separate here."""
    out, schema = [], load_schema("audit")
    for f in expand(paths):
        for x in read_json_any(f):
            if not (isinstance(x, dict) and x.get("schema") == "lab.audit/1"):
                continue
            errs = validate(x, schema)
            if errs:
                print(f"labbridge: skipping invalid lab.audit/1 document in {f}: {errs[0]}", file=sys.stderr)
                continue
            out.append(x)
    return out


def by_host(docs):
    """Merge findings of every document per host (several sources may report on one host)."""
    out = {}
    for d in docs:
        e = out.setdefault(d["host"], {"collected_at": d.get("collected_at", ""), "findings": {}})
        e["collected_at"] = max(e["collected_at"], d.get("collected_at", ""))
        for f in d.get("findings", []):
            e["findings"][f["id"]] = f
    return out


def emit(records, spool, prefix):
    if spool and not records:
        print("0 records", file=sys.stderr)
        return
    if not spool:
        for r in records:
            print(json.dumps(r, sort_keys=True))
        return
    d = Path(os.environ.get("LAB_SPOOL", "spool"))
    d.mkdir(parents=True, exist_ok=True)
    f = d / f"{prefix}-{dt.date.today():%Y%m%d}.jsonl"
    with f.open("a") as fh:
        for r in records:
            fh.write(json.dumps(r, sort_keys=True) + "\n")
    print(f"{len(records)} record(s) -> {f}", file=sys.stderr)


def finding(sev, area, text, fix="", host="lab"):
    return {"id": h(host, area, text), "severity": sev, "area": area, "text": text, "fix": fix}


def audit_doc(host, tool, findings, **extra):
    d = {"schema": "lab.audit/1", "tool": tool, "collected_at": now(), "host": host, "findings": findings}
    d.update(extra)
    return d


# ---------------------------------------------------------------- watchlist (audit -> cve-intel)
# Exact strings, and never a bare generic word: cve-intel matches every token of an alias, so "linux" matched every Red
# Hat Enterprise Linux advisory, "kernel" Windows and Android, "node" HP's Network Node Manager, "ssh" Cisco's and
# Erlang's SSH servers, "nvidia" every NVIDIA product. A missed boost is cheaper than a wrong "affects this host".
ALIASES = {"docker engine": ["docker", "docker engine", "moby", "containerd", "runc"], "linux kernel": ["linux kernel"], "openssh": ["openssh"],
           "openssl": ["openssl", "libssl"], "node.js": ["node.js", "nodejs"], "proxmox": ["proxmox", "proxmox ve"], "llama.cpp": ["llama.cpp", "llama-server", "ggml"],
           "litellm": ["litellm", "litellm proxy"], "open-webui": ["open webui", "open-webui"], "wireguard": ["wireguard"],
           "windows": ["windows", "microsoft windows", "windows 11", "windows 10", "windows server"],
           "nvidia gpu display driver": ["nvidia gpu display driver", "nvidia display driver", "nvidia gpu driver"],
           "git": ["git", "git for windows"], "python": ["python", "cpython"], "nginx": ["nginx"]}
# Container images named after a role, not a product (portainer/agent, wazuh/manager): on their own they would match
# any advisory with that word, so they are watched as "<namespace> <name>" (portainer agent).
GENERIC = {"agent", "api", "app", "backend", "base", "client", "core", "dashboard", "db", "database", "exporter", "frontend",
           "gateway", "indexer", "manager", "node", "proxy", "runner", "server", "service", "ui", "web", "worker"}


def sw_name(s):
    """The name a software entry is watched and matched under (lowercase)."""
    name = s["name"].lower()
    src = str(s.get("source") or "")
    if s.get("kind") == "application" and name in GENERIC and src.startswith("docker-image:"):
        parts = src[len("docker-image:"):].split("@")[0].rsplit(":", 1)[0].split("/")
        if len(parts) >= 2 and re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,62}", parts[-2] or ""):
            return f"{parts[-2]} {name}"
    return name


def cmd_watchlist(a):
    merged = {}
    for d in read_docs(a.audit):
        for s in d.get("software", []):
            key = (s["kind"], sw_name(s))
            e = merged.setdefault(key, {"versions": set(), "hosts": set()})
            ver = (s.get("version") or "").split(",")[0].strip()      # older audits appended ", N running / M total"
            if ver and ver != "latest":
                e["versions"].add(ver)
            e["hosts"].add(d["host"])
    print("# Generated by labbridge from audit inventories. Merge into cve-intel config/watchlist.yaml (seeded at startup).\nentries:")
    for (kind, name), e in sorted(merged.items()):
        al = sorted(set(ALIASES.get(name, []) + [name]))
        print(f"  - name: {json.dumps(name)}\n    kind: {kind}\n    multiplier: {a.multiplier}\n    aliases: {json.dumps(al)}")
        if e["versions"]:
            print(f"    versions: {json.dumps(sorted(e['versions']))}")
        print(f"    notes: {json.dumps('seen on: ' + ', '.join(sorted(e['hosts'])))}")


# ---------------------------------------------------------------- cve (cve-intel -> findings per host)
def fetch_cves(a):
    if a.input:
        return json.loads(Path(a.input).read_text()).get("items", [])
    items, offset, limit = [], 0, max(1, min(a.limit, 500))      # cve-intel caps limit at 500
    tok = os.environ.get(a.token_env)
    for _ in range(a.max_pages):
        q = urllib.parse.urlencode({"watched": "true", "min_priority": a.min_priority, "limit": limit, "offset": offset, "sort": "priority"})
        req = urllib.request.Request(f"{a.base.rstrip('/')}/api/vulnerabilities?{q}", headers={"Accept": "application/json"})
        if tok:
            req.add_header("Authorization", "Bearer " + tok)     # reads only: cve-intel refuses bearer for writes
        try:
            with urllib.request.urlopen(req, timeout=20) as r:
                page = json.load(r)
        except urllib.error.HTTPError as e:
            e.close()
            hint = f" (set {a.token_env} to cve-intel's API_TOKEN)" if e.code in (401, 403) else ""
            raise SystemExit(f"labbridge cve: {a.base} answered HTTP {e.code}{hint}")
        except (urllib.error.URLError, OSError) as e:
            raise SystemExit(f"labbridge cve: cannot reach {a.base}: {getattr(e, 'reason', e)}")
        got = page.get("items", [])
        items += got
        if not page.get("has_more") or not got:
            break
        offset += len(got)
    return items


def fetch_affected(a, v):
    """The CVE's affected products with their version ranges: inline (an --input page may carry them), else from
    cve-intel's detail endpoint. None when unknown (no id, or the call failed)."""
    if isinstance(v.get("affected_products"), list):
        return v["affected_products"]
    if a.input or v.get("id") is None:
        return None
    req = urllib.request.Request(f"{a.base.rstrip('/')}/api/vulnerabilities/{int(v['id'])}", headers={"Accept": "application/json"})
    if os.environ.get(a.token_env):
        req.add_header("Authorization", "Bearer " + os.environ[a.token_env])
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return json.load(r).get("affected_products") or []
    except (urllib.error.URLError, OSError, ValueError):
        return None


def vkey(ver):
    """A comparable version: "6.12.115+deb13.1" -> (6, 12, 115); "10.0p2" -> (10, 0, 'p', 2). Distro suffixes after + or ~
    are the distro's build, not the upstream version the ranges speak of."""
    ver = re.split(r"[+~]", str(ver).strip().lstrip("vV"))[0]
    return tuple(int(t) if t.isdigit() else t for t in re.findall(r"\d+|[a-z]+", ver.lower()))


def _vcmp(x, y):
    for p, q in zip(x, y):
        if p != q:
            if isinstance(p, int) != isinstance(q, int):      # 1.0 vs 1.0rc1: a number sorts after a pre-release tag
                return 1 if isinstance(p, int) else -1
            return -1 if p < q else 1
    return (len(x) > len(y)) - (len(x) < len(y))


def _same_scheme(x, y):
    """Both versions start the same way (a number, or a tag like llama.cpp's build "b7000"): only then do they compare."""
    return bool(x) and bool(y) and isinstance(x[0], int) == isinstance(y[0], int)


def version_verdict(ver, rows, names):
    """True (the host's version is in an affected range), False (outside every range: fixed or never affected), None
    (no version data for this software, or only bounds in another numbering, e.g. llama.cpp build "b7000" against
    "1.0": unknown, never "fixed"). Only rows about this software count, not the other products listed."""
    v = vkey(ver)
    if not v or not isinstance(rows, list):
        return None
    norm = lambda x: re.sub(r"[_\s]+", " ", str(x or "").lower()).strip()
    one = lambda x: x if x and "," not in str(x) else None     # "0, 5.10.275, 6.12.119" is a summary of fixes, not a bound
    mine = [dict(r, fixed_version=one(r.get("fixed_version"))) for r in rows
            if isinstance(r, dict) and (norm(r.get("product")) in names or norm(r.get("package_name")) in names)]
    bounded = [r for r in mine if any(r.get(k) for k in ("version_start_including", "version_start_excluding", "version_end_including",
                                                          "version_end_excluding", "fixed_version"))
               or str(r.get("version_exact") or "") not in ("", "*", "-")]
    keys = ("version_start_including", "version_start_excluding", "version_end_including", "version_end_excluding", "fixed_version", "version_exact")
    bounded = [r for r in bounded if all(_same_scheme(v, vkey(r[k])) for k in keys if str(r.get(k) or "") not in ("", "*", "-"))]
    if not bounded:
        return None
    for r in bounded:
        ex = str(r.get("version_exact") or "")
        if ex not in ("", "*", "-") and not any(r.get(k) for k in ("version_start_including", "version_start_excluding", "version_end_including", "version_end_excluding")):
            if _vcmp(v, vkey(ex)) == 0:
                return True
            continue
        if r.get("version_start_including") and _vcmp(v, vkey(r["version_start_including"])) < 0:
            continue
        if r.get("version_start_excluding") and _vcmp(v, vkey(r["version_start_excluding"])) <= 0:
            continue
        end = r.get("version_end_excluding") or r.get("fixed_version")
        if end and _vcmp(v, vkey(end)) >= 0:
            continue
        if r.get("version_end_including") and _vcmp(v, vkey(r["version_end_including"])) > 0:
            continue
        return True
    return False


DOWNGRADE = {"HIGH": "MED", "MED": "LOW", "LOW": "LOW"}


def cmd_cve(a):
    audits = read_docs(a.audit or [])
    per_host = {}
    for v in fetch_cves(a):
        # matched_watchlist is cve-intel's own verdict and is set on first sight; vendor/product can stay
        # empty until NVD enrichment, so relying on them alone missed the newest (most urgent) CVEs.
        # Not the vendor: "affects nvidia gpu display driver" because the vendor is NVIDIA is how Triton or a Jetson
        # advisory became a finding on every GPU host.
        names = {str(v.get(k) or "").strip().lower() for k in ("product", "matched_watchlist")} - {""}
        names |= {a for n in list(names) for a in ALIASES.get(n, [])}
        sev = TIER_TO_SEV.get(v.get("tier"), "LOW")
        did, title = str(v.get("display_id") or ""), str(v.get("title") or "")
        if did and title.startswith(did):                 # "CVE-X CVE-X: ..." -> "CVE-X: ..."
            title = title[len(did):].lstrip(" :")
        label = f"{did} {title}".strip()[:110]
        detail = f"tier {v.get('tier')}, priority {v.get('priority_score')}, CVSS {v.get('cvss_score')}"
        cid = v.get("display_id") or v.get("cve_id") or label
        hits, rows = {}, ...
        for d in audits:
            for s in d.get("software", []):
                al = set(ALIASES.get(sw_name(s), [])) | {sw_name(s)}
                if al & names:
                    ver = (s.get("version") or "").split(",")[0].strip()
                    if rows is ...:
                        rows = fetch_affected(a, v)
                    verdict = version_verdict(ver, rows, al | {sw_name(s).replace("_", " ")})
                    if verdict is False:                  # this version is outside every affected range: fixed
                        continue
                    hits.setdefault(d["host"], {})[f"{s['name']} {ver}".strip()] = verdict
        for host, sw in hits.items():
            known = any(sw.values())
            # Without version data the match is by name only: shown, one level lower, and never a HIGH request.
            note = "" if known else ", version not checked: no range data"
            # id = host + CVE, not the text: an upgrade that leaves the host vulnerable must not look like "resolved"
            f = finding(sev if known else DOWNGRADE[sev], "cve", f"{label} affects {', '.join(sorted(sw))} on this host ({detail}{note})",
                        f"update or patch the affected software; details: {cid}", host)
            f["id"] = h(host, "cve", cid)
            per_host.setdefault(host, {})[f["id"]] = f
        if not hits and not audits:
            f = finding(sev, "cve", f"{label} ({detail}); product {v.get('product')}", "", "lab")
            f["id"] = h("lab", "cve", cid)
            per_host.setdefault("lab", {})[f["id"]] = f
    docs = [check(audit_doc(host, "labbridge cve", sorted(fs.values(), key=lambda f: f["id"])), "audit") for host, fs in sorted(per_host.items())]
    for d in docs:
        print(json.dumps(d, sort_keys=True))


# ---------------------------------------------------------------- scan (pentest -> findings)
SENSITIVE = {2375: "Docker API", 6379: "Redis", 5432: "PostgreSQL", 3306: "MySQL", 27017: "MongoDB", 9200: "Elasticsearch", 11211: "memcached", 11434: "Ollama", 8888: "HexStrike/Jupyter", 23: "telnet", 5900: "VNC", 445: "SMB"}


def load_masscan(path):
    """{ip: {(proto, port), ...}} from masscan -oJ (one record per port, ",\n" separated; old builds leave a trailing
    comma), -oL ("open tcp 22 1.2.3.4 ts") or JSON lines. Banner records imply the port is open."""
    txt = Path(path).read_text(errors="replace")
    out = {}

    def add(ip, proto, port):
        if ip and port:
            out.setdefault(ip, set()).add((str(proto or "tcp").lower(), int(port)))
    if txt.lstrip().startswith(("[", "{")):
        try:
            recs = json.loads(re.sub(r",\s*\]\s*$", "]", txt.strip()))
            recs = recs if isinstance(recs, list) else [recs]
        except json.JSONDecodeError:
            recs = read_json_any(path)
        for r in recs:
            if not isinstance(r, dict) or "ip" not in r:
                continue
            for p in r.get("ports", []) or []:
                if p.get("status", "open") == "open" or "service" in p:
                    add(r["ip"], p.get("proto"), p.get("port"))
    else:
        for line in txt.splitlines():
            f = line.split()
            if len(f) >= 4 and f[0] == "open" and f[2].isdigit():
                add(f[3], f[1], f[2])
    return out


def ip_index(audits):
    by_ip = {}
    for d in audits:
        for ip in re.findall(r"(\d+\.\d+\.\d+\.\d+)", (d.get("facts") or {}).get("ips", "")):
            if not ip.startswith("127."):
                by_ip[ip] = d
    return by_ip


def cmd_scan(a):
    audits = read_docs(a.audit)
    by_ip = ip_index(audits)
    docs = []
    for ip, opened in sorted(load_masscan(a.scan).items()):
        known = by_ip.get(ip)
        open_ports = sorted({po for _, po in opened})
        host = known["host"] if known else ip
        fs = []
        listen = {(l["proto"], l["port"]): l for l in (known or {}).get("listeners", [])}
        for proto, port in sorted(opened, key=lambda x: (x[1], x[0])):
            seen = listen.get((proto, port))
            label = SENSITIVE.get(port)
            if label:
                fs.append(finding("HIGH", "pentest", f"{label} port {port} is reachable from the scanner", "close or firewall the port", host))
            elif known and seen is None:
                fs.append(finding("MED", "pentest", f"port {port} is open from outside but the audit did not see it listening (docker-published or stale audit?)", "re-run the audit; identify the owner", host))
            elif known and seen and seen["scope"].startswith("loopback"):
                fs.append(finding("HIGH", "pentest", f"port {port} is loopback-only per the audit but reachable from outside", "check NAT/proxy/forwarding", host))
            elif not known:
                fs.append(finding("INFO", "pentest", f"port {port} open on {ip} (no audit for this host)", "audit the host", host))
        if known:
            for (pr, po), l in sorted(listen.items()):
                if l["scope"] == "ALL-IFACES" and (pr, po) not in opened and pr == "tcp":
                    fs.append(finding("INFO", "pentest", f"port {po} is bound to all interfaces per the audit but not reachable from the scanner (firewalled)", "", host))
        docs.append(check(audit_doc(host, "labbridge scan", fs, facts={"scanned_ip": ip, "open_ports": ",".join(map(str, open_ports))}), "audit"))
    for d in docs:
        print(json.dumps(d, sort_keys=True))


# ---------------------------------------------------------------- events (diff two runs)
PATH_RE = re.compile(r"""(?<![\w:/.~])(?:[A-Za-z]:\\(?:[^\\\s"'<>|]+\\)*|/(?:[^/\s"'<>|]+/)+)(?=[^/\\\s"'<>|])""")


def scrub(text):
    """Events never carry paths (CLAUDE.md spool rule): /home/u/x/.env -> .../.env, C:\\Users\\u\\a.log -> ...\\a.log.
    The last component stays so the message still reads; actions-*.jsonl keep full paths for the executor."""
    return PATH_RE.sub(lambda m: "...\\" if m.group(0)[1:2] == ":" else ".../", text)


def cmd_events(a):
    prev = {host: e["findings"] for host, e in by_host(read_docs([a.prev])).items()}
    ev = []
    for host, cur in sorted(by_host(read_docs([a.new])).items()):
        d = {"host": host, "collected_at": cur["collected_at"]}
        old = prev.get(host, {}); new = cur["findings"]
        def mk(typ, f, extra=None):
            ev.append(check({"schema": "lab.event/1", "id": h(typ, d["host"], f["id"], d["collected_at"], n=16), "ts": now(), "source": "audit", "type": typ, "severity": f["severity"],
                             "host": d["host"], "subject": f["id"], "data": dict({"area": f["area"], "text": scrub(f["text"]), "fix": scrub(f.get("fix", ""))}, **(extra or {}))}, "event"))
        for i, f in new.items():
            if i not in old:
                mk("finding.opened", f)
            elif old[i]["severity"] != f["severity"]:
                mk("finding.changed", f, {"was": old[i]["severity"]})
        for i, f in old.items():
            if i not in new:
                mk("finding.resolved", f)
    emit(ev, a.spool, "events")


# ---------------------------------------------------------------- packet (LLM brief)
def cmd_packet(a):
    for d in read_docs(a.audit):
        fx = d.get("facts") or {}
        fs = sorted(d["findings"], key=lambda f: (SEV_ORDER[f["severity"]], f["area"]))
        c = {s: sum(1 for f in fs if f["severity"] == s) for s in SEV_ORDER}
        print(f"HOST {d['host']} [{fx.get('role', '?')}] {fx.get('os', '')} | gpu: {fx.get('gpu', '-')} | {fx.get('environments', '')}")
        print(f"  counts: HIGH {c['HIGH']} MED {c['MED']} LOW {c['LOW']} INFO {c['INFO']}")
        for f in [x for x in fs if x["severity"] in ("HIGH", "MED")][: a.max]:
            print(f"  [{f['id']}] {f['severity']} {f['area']}: {f['text'][:150]}" + (f" -> {f['fix'][:80]}" if f.get("fix") else ""))
        print()


# ---------------------------------------------------------------- actions (rules; proposals only)
def _name(text):
    m = re.search(r"container (\S+)", text)
    return m.group(1) if m else ""


def _mode(t, default):
    m = re.search(r"mode (?:is )?(\d{3,4})", t)
    return m.group(1) if m else default


SSHD_DROPIN = "/etc/ssh/sshd_config.d/01-lab-hardening.conf"
GATEWAY_IP = os.environ.get("LAB_GATEWAY_IP", "").strip()   # the LLM gateway host: the only one that should reach an inference port. Unset: that fix stays manual


def _llama_fw(port):
    if not GATEWAY_IP:          # never guess an address: without one there is nothing to restrict the port to
        return {"port": port, "change": "limit the rule's RemoteAddress to your LLM gateway host (set LAB_GATEWAY_IP to get this as a one-click fix)"}
    return {"playbook": "win.firewall.restrict", "port": port, "remote": [GATEWAY_IP]}


RULES = [  # (area, regex on text, verb, tier, args(text), rollback(text), why); first match wins
    ("perms", r"^SSH private key (\S+) has mode", "file.chmod", 1, lambda t: {"path": t.split()[3], "mode": "600"}, lambda t: f"chmod {_mode(t, '644')} {t.split()[3]}", "private key readable by other users"),
    ("perms", r"^~/\.ssh mode is", "file.chmod", 1, lambda t: {"path": "~/.ssh", "mode": "700"}, lambda t: f"chmod {_mode(t, '755')} ~/.ssh", "~/.ssh readable by other users"),
    ("perms", r"^/etc/shadow mode is", "file.chmod", 1, lambda t: {"path": "/etc/shadow", "mode": "640"}, lambda t: f"chmod {_mode(t, '644')} /etc/shadow", "password hashes readable"),
    ("perms", r"^~/\.hermes/\.env mode \d+", "file.chmod", 1, lambda t: {"path": "~/.hermes/.env", "mode": "600"}, lambda t: f"chmod {_mode(t, '644')} ~/.hermes/.env", "Hermes secrets readable by other users"),
    ("perms", r"readable by group/other", "file.chmod", 1, lambda t: {"path": t.split(" is readable")[0], "mode": "600"}, lambda t: "chmod " + (re.search(r"mode (\d+)", t) or [0, "644"])[1] + " " + t.split(" is readable")[0], "secrets file readable by other users"),
    ("docker", r"mounts docker\.sock", "config.change", 2, lambda t: {"container": _name(t), "change": "remove docker.sock bind or use docker-socket-proxy"}, lambda t: "restore previous compose file", "docker.sock grants host root"),
    ("docker", r"--privileged", "config.change", 2, lambda t: {"container": _name(t), "change": "drop privileged; add only required caps/devices"}, lambda t: "restore previous compose file", "privileged container"),
    ("docker", r"publishes sensitive port", "config.change", 2, lambda t: {"container": _name(t), "change": "bind published port to 127.0.0.1 or LAN IP"}, lambda t: "restore previous compose file", "datastore published on all interfaces"),
    ("docker", r"REQUIRE_API_KEY=false|WEBUI_AUTH=False", "config.change", 2, lambda t: {"container": _name(t), "change": "enable authentication"}, lambda t: "restore previous env", "open gateway/UI"),
    ("config", r"REQUIRE_API_KEY=false", "config.change", 2, lambda t: {"file": t.split(":")[0], "set": "REQUIRE_API_KEY=true"}, lambda t: "restore previous .env", "open gateway"),
    # sshd keeps the FIRST value it reads: the drop-in must sort before Debian's 50-cloud-init.conf, hence 01-
    ("ssh", r"PermitRootLogin yes", "config.change", 2, lambda t: {"playbook": "sshd.dropin", "file": SSHD_DROPIN, "set": "PermitRootLogin prohibit-password", "precheck": "confirm key login works from a second session"}, lambda t: "remove the drop-in and reload sshd", "root can log in with a password"),
    ("ssh", r"PermitEmptyPasswords", "config.change", 2, lambda t: {"playbook": "sshd.dropin", "file": SSHD_DROPIN, "set": "PermitEmptyPasswords no"}, lambda t: "remove the drop-in and reload sshd", "empty SSH passwords allowed"),
    ("ssh", r"PasswordAuthentication", "config.change", 2, lambda t: {"playbook": "sshd.dropin", "file": SSHD_DROPIN, "set": "PasswordAuthentication no", "precheck": "confirm key login works from a second session"}, lambda t: "remove the drop-in and reload sshd", "password SSH enabled"),
    ("firewall", r"llama port (\d+) is allowed from ANY remote address", "config.change", 2, lambda t: _llama_fw(int(re.search(r"port (\d+)", t).group(1))), lambda t: "restore each rule's previous RemoteAddress (recorded by the agent)", "inference port open to every address"),
    ("llama", r"(?i)api[- ]key|all interfaces|0\.0\.0\.0", "config.change", 2, lambda t: {"change": "enable llama-server api-key auth and bind the LAN IP"}, lambda t: "restart with previous flags", "inference endpoint open to the LAN"),
    ("updates", r"security package updates", "host.update.security", 2, lambda t: {"manager": "apt", "scope": "security-only"}, lambda t: "snapshot/vzdump before applying", "pending security updates"),
    # runtime detections from svc/xdr: stop the container / unit a miner, temp-dir binary or fork bomb runs in (tier 2: you approve)
    ("runtime", r"^(possible (?:crypto miner|fork bomb|reverse shell|download-and-run|disguised process)|process \S+ \(pid \d+\) runs from /).* in container (\S+)$", "container.stop", 2, lambda t: {"container": re.search(r" in container (\S+)$", t).group(1)}, lambda t: "docker start the container", "malicious or runaway process in a container"),
    ("runtime", r"^(possible (?:crypto miner|fork bomb|reverse shell|download-and-run|disguised process)|process \S+ \(pid \d+\) runs from /).* in systemd unit (\S+)\.service$", "service.stop", 2, lambda t: {"unit": re.search(r" in systemd unit (\S+)$", t).group(1)}, lambda t: "systemctl start the unit", "malicious or runaway process in a systemd unit"),
    ("network", r".", "config.change", 2, lambda t: {"change": "bind to LAN IP / firewall the port"}, lambda t: "restore previous config", "service exposed on all interfaces"),
]


SEV_ORDER = {"HIGH": 0, "MED": 1, "LOW": 2, "INFO": 3}


def _cve_groups(d):
    """CVE findings of one report, grouped by the software they affect: one decision per piece of software, not one
    per CVE (61 approval requests to "apply security updates" for one node.js and one kernel was the result).
    The remedy is upgrading that software; for apt-managed packages the "pending security updates" finding already
    proposes the playbook that does it. Grouped actions are notify (fix by hand), pointed at the worst finding."""
    groups = {}
    for f in d["findings"]:
        if f.get("area") != "cve" or f["severity"] not in ("HIGH", "MED"):
            continue
        m = re.search(r" affects (.+?) on this host", f["text"])
        groups.setdefault(m.group(1) if m else "watched software", []).append(f)
    out = []
    for sw, fs in sorted(groups.items()):
        fs.sort(key=lambda f: (SEV_ORDER.get(f["severity"], 9), f["text"]))
        ids = [x.split()[0] for x in (f["text"] for f in fs) if re.match(r"(?i)(CVE|GHSA)-", x)]
        name = sw.rsplit(" ", 1)[0] if re.search(r" \S*\d\S*$", sw) else sw
        out.append((fs[0], {"verb": "notify", "tier": 0, "args": {"software": sw[:120], "cves": len(fs), "severity": fs[0]["severity"], "area": "cve"},
                            "rollback": "", "rationale": f"{len(fs)} watched CVE(s) affect {sw}: upgrade {name} ({', '.join(ids[:8])}{', ...' if len(ids) > 8 else ''})",
                            "group": h(d["host"], "cve-group", name)}))
    return out


def cmd_actions(a):
    out = []
    docs = list(read_docs(a.audit))
    # A Wazuh SCA failure about an sshd setting the host's own audit already flagged corroborates that proposal (named
    # in its rationale) instead of asking a second time.
    sca = {}
    for d in docs:
        for f in d["findings"]:
            m = WAZUH_SSH.search(f["text"]) if f.get("area") == "wazuh" and "sca" in (f.get("groups") or []) else None
            if m:
                sca.setdefault((d["host"], m.group(1).lower()), f)
    audit_ssh = {(d["host"], m.group(1).lower()) for d in docs for f in d["findings"]
                 if f.get("area") == "ssh" and f["severity"] in ("HIGH", "MED") for m in [WAZUH_SSH.search(f["text"])] if m}
    for d in docs:
        for f, act in _cve_groups(d):
            out.append(check({"schema": "lab.action/1", "id": act.pop("group"), "created": now(), "finding_id": f["id"], "host": d["host"], "verb": act["verb"],
                              "args": act["args"], "tier": act["tier"], "requires_approval": False, "status": "proposed", "rationale": act["rationale"], "rollback": act["rollback"]}, "action"))
        for f in d["findings"]:
            m = WAZUH_SSH.search(f["text"]) if f.get("area") == "wazuh" and "sca" in (f.get("groups") or []) else None
            # Wazuh's SCA failures are level 7 (LOW): an sshd one still gets the sshd.dropin proposal
            if (f["severity"] not in ("HIGH", "MED") and not m) or f.get("area") == "cve":
                continue
            rule = next((r for r in RULES if r[0] == f["area"] and re.search(r[1], f["text"])), None)
            if m and (d["host"], m.group(1).lower()) in sca and sca[(d["host"], m.group(1).lower())] is f:
                if (d["host"], m.group(1).lower()) in audit_ssh:
                    continue                                   # the audit's own sshd proposal covers it (and says Wazuh agrees)
                rule = next((r for r in RULES if r[0] == "ssh" and re.search(r[1], f["text"])), None)   # Wazuh alone saw it
            if rule:
                _, _, verb, tier, args, rb, why = rule
                act = {"verb": verb, "tier": tier, "args": args(f["text"]), "rollback": rb(f["text"]), "rationale": why}
                if f.get("area") == "ssh" and m is None:
                    k = WAZUH_SSH.search(f["text"])
                    if k and (d["host"], k.group(1).lower()) in sca:
                        act["rationale"] += " (Wazuh's SCA check agrees)"
            elif f.get("area") == "wazuh":
                act = _wazuh_action(f)
            else:
                act = {"verb": "notify", "tier": 0, "args": {"severity": f["severity"], "area": f["area"]}, "rollback": "", "rationale": "no automatic remedy defined: tell a human"}
            out.append(check({"schema": "lab.action/1", "id": h(d["host"], f["id"], act["verb"]), "created": now(), "finding_id": f["id"], "host": d["host"], "verb": act["verb"],
                              "args": act["args"], "tier": act["tier"], "requires_approval": act["tier"] >= 2, "status": "proposed", "rationale": act["rationale"], "rollback": act["rollback"]}, "action"))
    emit(out, a.spool, "actions")


# ---------------------------------------------------------------- backup (events -> findings; interaction #7)
def read_events(spool):
    """All lab.event/1 records under a spool dir (events-*.jsonl); bad lines are skipped, never fatal."""
    out = []
    for f in sorted(glob.glob(os.path.join(str(spool), "events-*.jsonl"))):
        try:
            text = Path(f).read_text(errors="replace")
        except OSError:
            continue
        for line in text.splitlines():
            try:
                e = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(e, dict) and e.get("schema") == "lab.event/1" and not validate(e, load_schema("event")):
                out.append(e)
    return out


def cmd_backup(a):
    ev = [e for e in read_events(a.spool) if e["source"] == "backup"]
    hosts = {}
    for e in ev:
        hosts.setdefault(e.get("host", "unknown"), []).append(e)
    for want in a.expect or []:
        hosts.setdefault(want, [])
    ref = parse_ts(a.now) if a.now else dt.datetime.now(dt.timezone.utc)
    for host in sorted(hosts):
        evs = sorted(hosts[host], key=lambda e: parse_ts(e["ts"]))
        ok = [e for e in evs if e["type"] == "backup.completed"]
        fs = []
        if not ok:
            fs.append(finding("MED", "backup", "no completed backup has ever been recorded", "run svc/backup capture.sh with LAB_SPOOL set", host))
        else:
            age = (ref - parse_ts(ok[-1]["ts"])).days
            if age > a.max_age_days:
                fs.append(finding("MED", "backup", f"last completed backup is stale (older than {a.max_age_days} days)", "run svc/backup capture.sh", host))
        if evs and evs[-1]["type"] == "backup.failed":
            fs.append(finding("HIGH" if not ok else "MED", "backup", "the most recent backup run failed", "inspect the capture log on the host", host))
        print(json.dumps(check(audit_doc(host, "labbridge backup", fs, facts={"backup_events": str(len(evs))}), "audit"), sort_keys=True))


# ---------------------------------------------------------------- nuclei (your own scans -> findings)
NUCLEI_SEV = {"critical": "HIGH", "high": "HIGH", "medium": "MED", "low": "LOW", "info": "INFO", "unknown": "INFO"}


def _nuclei_host(rec):
    raw = str(rec.get("host") or rec.get("matched-at") or rec.get("url") or rec.get("ip") or "unknown")
    u = urllib.parse.urlparse(raw if "//" in raw else "//" + raw)
    return u.hostname or raw


def cmd_nuclei(a):
    by_ip = ip_index(read_docs(a.audit)) if a.audit else {}
    per = {}
    for f in expand(a.files, exts=("*.jsonl", "*.json")):
        for rec in read_json_any(f):
            if not isinstance(rec, dict) or not (rec.get("template-id") or rec.get("info")):
                continue
            info = rec.get("info") or {}
            sev = NUCLEI_SEV.get(str(info.get("severity", "unknown")).lower(), "INFO")
            host = _nuclei_host(rec)
            ip = rec.get("ip") or host
            if ip in by_ip:
                host = by_ip[ip]["host"]
            name = str(info.get("name") or rec.get("template-id") or "finding")[:120]
            at = str(rec.get("matched-at") or rec.get("host") or "")[:160]
            per.setdefault(host, {})[h(host, rec.get("template-id", name), at)] = finding(sev, "pentest", f"{name} [{rec.get('template-id', '?')}] at {at}", "see the template reference; patch or restrict exposure", host)
    for host in sorted(per):
        fs = sorted(per[host].values(), key=lambda f: (SEV_ORDER[f["severity"]], f["text"]))
        print(json.dumps(check(audit_doc(host, "labbridge nuclei", fs), "audit"), sort_keys=True))


# ---------------------------------------------------------------- status
def cmd_status(a):
    ev = read_events(a.spool)
    by = {}
    newest = {}
    for e in ev:
        by[(e["source"], e["type"])] = by.get((e["source"], e["type"]), 0) + 1
        if e["ts"] >= newest.get(e.get("host", "-"), ("", ""))[0]:   # same producer format: lexical == chronological
            newest[e.get("host", "-")] = (e["ts"], e["type"])
    print(f"{len(ev)} event(s) in {a.spool}")
    for (src, typ), n in sorted(by.items()):
        print(f"  {src:<10} {typ:<20} {n}")
    for host, (ts, typ) in sorted(newest.items()):
        print(f"  newest {host}: {typ} @ {ts}")


def ts_arg(v):
    try:
        parse_ts(v)
    except ValueError as e:
        raise argparse.ArgumentTypeError(str(e))
    return v


def main(argv=None):
    for stream in (sys.stdout, sys.stderr):           # a Windows console is cp1252: never die printing finding text
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass
    p = argparse.ArgumentParser(prog="labbridge", description=__doc__.split("\n")[0])
    sp = p.add_subparsers(dest="cmd", required=True)
    s = sp.add_parser("validate"); s.add_argument("file"); s.add_argument("schema", choices=["audit", "event", "action"])
    s = sp.add_parser("watchlist"); s.add_argument("audit", nargs="+"); s.add_argument("--multiplier", type=float, default=1.2)
    s = sp.add_parser("cve"); s.add_argument("--input"); s.add_argument("--base", default="http://127.0.0.1:8080"); s.add_argument("--token-env", default="CVE_INTEL_TOKEN")
    s.add_argument("--min-priority", type=int, default=40); s.add_argument("--limit", type=int, default=100); s.add_argument("--max-pages", type=int, default=20); s.add_argument("--audit", nargs="*")
    s = sp.add_parser("scan"); s.add_argument("scan"); s.add_argument("audit", nargs="*")
    s = sp.add_parser("events"); s.add_argument("prev"); s.add_argument("new"); s.add_argument("--spool", action="store_true")
    s = sp.add_parser("packet"); s.add_argument("audit", nargs="+"); s.add_argument("--max", type=int, default=12)
    s = sp.add_parser("actions"); s.add_argument("audit", nargs="+"); s.add_argument("--spool", action="store_true")
    s = sp.add_parser("backup"); s.add_argument("spool"); s.add_argument("--max-age-days", type=int, default=8); s.add_argument("--expect", nargs="*"); s.add_argument("--now", type=ts_arg)
    s = sp.add_parser("nuclei"); s.add_argument("files", nargs="+"); s.add_argument("--audit", nargs="*", help="audits used to map scanned IPs to host names")
    s = sp.add_parser("status"); s.add_argument("--spool", default=os.environ.get("LAB_SPOOL", "spool"))
    a = p.parse_args(argv)
    if a.cmd == "validate":
        docs = read_json_any(a.file)
        if not docs:
            raise SystemExit(f"labbridge: {a.file} holds no JSON document")
        for d in docs:
            check(d, a.schema)
        print("ok" if len(docs) == 1 else f"ok ({len(docs)} documents)")
    else:
        globals()["cmd_" + a.cmd](a)


if __name__ == "__main__":
    main()

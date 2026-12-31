"""The tools lab-mcp offers. Each is read-only (it observes the lab) except `escalate` and `ask_local`, which spend
model time through OmniRoute. None can approve, run, restart or change anything: decisions stay in the lab console."""
import json

from .backends import BackendError, redact
from .escalate import WHYS

LOCAL_COMBOS = ("t2-brain", "t0-fast", "t1-long", "lab-local", "log-parse")   # lab data may go here: all local models
SEVERITIES = ("HIGH", "MED", "LOW", "INFO")
MAX_TEXT = 60000


def _s(**props):
    req = [k for k, v in props.items() if v.pop("required", False)]
    return {"type": "object", "properties": props, "required": req, "additionalProperties": False}


TOOLS = [
    {"name": "lab_summary", "title": "Lab overview",
     "description": "Every host the XDR knows: online/offline, last audit, findings per severity, backup state, open actions. Start here.",
     "inputSchema": _s(host={"type": "string", "description": "only this host (e.g. gpu1)"}), "annotations": {"readOnlyHint": True}},
    {"name": "lab_findings", "title": "XDR findings",
     "description": "Current findings (audit, CVE, runtime detections with MITRE ATT&CK ids, resources, Wazuh agent health), filtered.",
     "inputSchema": _s(host={"type": "string"}, severity={"type": "string", "enum": list(SEVERITIES)},
                       area={"type": "string", "description": "e.g. cve, docker, ssh, runtime, resources, wazuh"},
                       contains={"type": "string", "description": "substring of the finding text"},
                       limit={"type": "integer", "minimum": 1, "maximum": 500, "default": 50}),
     "annotations": {"readOnlyHint": True}},
    {"name": "lab_review", "title": "Actions awaiting a human",
     "description": "Proposed fixes and their state (pending approval, manual, done). Read-only: approving happens only in the lab console with the admin password.",
     "inputSchema": _s(host={"type": "string"}, limit={"type": "integer", "minimum": 1, "maximum": 200, "default": 30}),
     "annotations": {"readOnlyHint": True}},
    {"name": "lab_resources", "title": "Storage / RAM bloat",
     "description": "Per-host disks (days to full), memory, top memory users, and the bloat recommendations (caches, logs, images, models).",
     "inputSchema": _s(host={"type": "string"}), "annotations": {"readOnlyHint": True}},
    {"name": "lab_activity", "title": "XDR activity log",
     "description": "Recent XDR events (detections, findings raised/cleared, actions, alerts, backups), newest last.",
     "inputSchema": _s(host={"type": "string"}, kind={"type": "string", "description": "e.g. detection, finding, alert, action, wazuh, backup"},
                       severity={"type": "string", "enum": list(SEVERITIES)}, n={"type": "integer", "minimum": 1, "maximum": 500, "default": 50}),
     "annotations": {"readOnlyHint": True}},
    {"name": "lab_attack", "title": "MITRE ATT&CK techniques",
     "description": "ATT&CK techniques seen per host in the last 30 days (XDR detections and Wazuh alerts: count, first/last, sources) and "
                    "attack chains (getting in, then staying, then using it, on one host within an hour), and Wazuh's vulnerability list vs the XDR's per host.",
     "inputSchema": _s(host={"type": "string"}), "annotations": {"readOnlyHint": True}},
    {"name": "lab_alerts", "title": "Firing alerts",
     "description": "Prometheus alerts that are firing or pending now (stack services, backups, GPUs, disks, XDR).",
     "inputSchema": _s(), "annotations": {"readOnlyHint": True}},
    {"name": "lab_services", "title": "Stack services",
     "description": "The lab compose stack's services: running, healthy, optional (off by choice), memory, restarts.",
     "inputSchema": _s(), "annotations": {"readOnlyHint": True}},
    {"name": "lab_query", "title": "PromQL query",
     "description": "An instant PromQL query against the lab's Prometheus (lab_*, labxdr_*, lab_stack_* metrics). Read-only.",
     "inputSchema": _s(query={"type": "string", "maxLength": 500, "required": True}), "annotations": {"readOnlyHint": True}},
    {"name": "gateway_models", "title": "Models and combos",
     "description": "What the lab's OmniRoute offers to lab-mcp: tier combos (t0-fast ... t3-sonnet) and models.",
     "inputSchema": _s(), "annotations": {"readOnlyHint": True}},
    {"name": "ask_local", "title": "Ask a local model",
     "description": "Ask one of the lab's own models (free, stays in the lab, lab data allowed): t2-brain (the largest: plans, hard questions), "
                    "t0-fast (the smallest: quick jobs), t1-long (long context), log-parse, lab-local.",
     "inputSchema": _s(prompt={"type": "string", "maxLength": 60000, "required": True},
                       combo={"type": "string", "enum": list(LOCAL_COMBOS), "default": "t2-brain"},
                       max_tokens={"type": "integer", "minimum": 16, "maximum": 8192, "default": 1024}),
     "annotations": {"readOnlyHint": True, "openWorldHint": False}},
    {"name": "escalate", "title": "Escalate to Claude (graded, budgeted)",
     "description": "Ask Claude when a local model is not enough. The lab's brain grades the difficulty locally; checks and summaries "
                    "(why=check|summary) and difficulty 1-3 go to Haiku, hard ones (why=stuck|review|hard, difficulty 4-5) to Sonnet at "
                    "medium effort. Never above Sonnet. A small daily budget applies: use it for an audit summary check, a large "
                    "synthesis, or after two failed local attempts, not for routine work. Brief <= 12000 chars; secrets are redacted.",
     "inputSchema": _s(question={"type": "string", "required": True}, why={"type": "string", "enum": list(WHYS), "required": True},
                       context={"type": "string", "description": "3 bullets of context and <= 40 lines of evidence"},
                       tried={"type": "string", "description": "what was already tried (stuck)"},
                       cap={"type": "string", "enum": ["haiku"], "description": "never use more than Haiku for this call"}),
     "annotations": {"readOnlyHint": True, "openWorldHint": True}},
    {"name": "escalation_budget", "title": "Claude budget left today",
     "description": "Calls and estimated dollars spent on Claude today through escalate, and what is left.",
     "inputSchema": _s(), "annotations": {"readOnlyHint": True}},
]
NAMES = {t["name"] for t in TOOLS}


def _host(v):
    return str(v).strip().lower()[:63] if v else None


def _limit(v, default, hi):
    try:
        return max(1, min(hi, int(v)))
    except (TypeError, ValueError):
        return default


class Tools:
    def __init__(self, lab, escalator):
        self.lab, self.esc = lab, escalator

    def call(self, name, args, client="?"):
        """-> (result object, is_error)."""
        if not isinstance(name, str) or name not in NAMES:
            return {"error": f"unknown tool {str(name)[:60]}"}, True
        if not isinstance(args, dict):
            return {"error": "arguments must be an object"}, True
        try:
            out = getattr(self, "t_" + name)(args, client)
        except BackendError as e:
            return {"error": str(e)}, True
        except Exception as e:                                # a backend answer of an unexpected shape: an error, not a crash
            return {"error": f"{name} failed: {type(e).__name__}: {str(e)[:200]}"}, True
        return out, isinstance(out, dict) and "error" in out

    # ---- XDR ----
    def t_lab_summary(self, a, client):
        s = self.lab.xdr_get("summary")
        h = _host(a.get("host"))
        hosts = s.get("hosts") or {}
        if h:
            hosts = {k: v for k, v in hosts.items() if k == h}
        return {"hosts": hosts, "open_actions": len(s.get("open_actions") or []), **{k: v for k, v in s.items() if k not in ("hosts", "open_actions")}}

    def t_lab_findings(self, a, client):
        doc = self.lab.xdr_get("findings", {"host": _host(a.get("host"))})
        sev, area, sub = a.get("severity"), (a.get("area") or "").lower(), (a.get("contains") or "").lower()
        n = _limit(a.get("limit"), 50, 500)
        out, total = {}, 0
        order = {s: i for i, s in enumerate(SEVERITIES)}
        for host, fs in (doc or {}).items():
            keep = [f for f in fs or [] if (not sev or f.get("severity") == sev) and (not area or str(f.get("area", "")).lower() == area)
                    and (not sub or sub in str(f.get("text", "")).lower())]
            keep.sort(key=lambda f: order.get(f.get("severity"), 9))
            total += len(keep)
            if keep:
                out[host] = keep
        flat = [(h, f) for h, fs in out.items() for f in fs]
        flat.sort(key=lambda x: order.get(x[1].get("severity"), 9))
        shown = {}
        for h, f in flat[:n]:
            shown.setdefault(h, []).append(f)
        return {"findings": shown, "matched": total, "shown": min(n, total)}

    def t_lab_review(self, a, client):
        doc = self.lab.xdr_get("review")
        acts = [x for x in (doc.get("actions") or []) if not a.get("host") or x.get("host") == _host(a.get("host"))]
        n = _limit(a.get("limit"), 30, 200)
        slim = [{k: x.get(k) for k in ("id", "host", "verb", "tier", "state", "severity", "area", "finding", "fix", "created")} for x in acts[:n]]
        return {"actions": slim, "total": len(acts), "note": "approve or reject only in the lab console (password step-up)"}

    def t_lab_resources(self, a, client):
        doc = self.lab.xdr_get("resources")
        h = _host(a.get("host"))
        if h and isinstance(doc, dict):
            doc = dict(doc, hosts=[x for x in doc.get("hosts") or [] if x.get("host") == h])
        return doc

    def t_lab_activity(self, a, client):
        rows = self.lab.xdr_get("activity", {"n": _limit(a.get("n"), 50, 500), "host": _host(a.get("host")),
                                             "kind": a.get("kind"), "severity": a.get("severity")})
        return {"events": rows}

    def t_lab_attack(self, a, client):
        d = self.lab.xdr_get("attack")
        h = _host(a.get("host"))
        rows = [r for r in (d.get("techniques") or []) if not h or r.get("host") == h]
        fs = self.lab.xdr_get("findings", {"host": h})
        chains = [dict(f, host=host) for host, l in (fs or {}).items() for f in l or [] if f.get("area") == "attack"]
        vul = {k: v for k, v in ((d.get("vulns") or {}).get("hosts") or {}).items() if not h or k == h}
        return {"techniques": rows, "chains": chains, "days": d.get("days"), "window_minutes": d.get("window_minutes"),
                "vulns_wazuh_vs_xdr": vul}

    # ---- Prometheus ----
    def t_lab_alerts(self, a, client):
        d = self.lab.prom_get("alerts")
        al = [{"name": (x.get("labels") or {}).get("alertname"), "state": x.get("state"), "severity": (x.get("labels") or {}).get("severity"),
               "labels": {k: v for k, v in (x.get("labels") or {}).items() if k not in ("alertname", "severity")},
               "summary": (x.get("annotations") or {}).get("summary") or (x.get("annotations") or {}).get("description"),
               "since": x.get("activeAt")} for x in (d or {}).get("alerts") or []]
        return {"alerts": al, "firing": sum(1 for x in al if x["state"] == "firing")}

    def t_lab_services(self, a, client):
        rows = {}
        for metric, field in (("lab_stack_container_running", "running"), ("lab_stack_container_healthy", "healthy"),
                              ("lab_stack_container_optional", "optional"), ("lab_stack_container_memory_bytes", "memory_bytes")):
            for r in self.lab.prom_get("query", {"query": metric}).get("result") or []:
                svc = (r.get("metric") or {}).get("service") or (r.get("metric") or {}).get("name") or "?"
                try:
                    v = float(r["value"][1])
                except (KeyError, IndexError, TypeError, ValueError):
                    continue
                rows.setdefault(svc, {})[field] = int(v)
        return {"services": rows, "source": "the lab console's metrics (lab_stack_*) in Prometheus"}

    def t_lab_query(self, a, client):
        q = str(a.get("query") or "").strip()
        if not q or len(q) > 500:
            return {"error": "query: 1-500 characters of PromQL"}
        d = self.lab.prom_get("query", {"query": q})
        res = d.get("result") if isinstance(d, dict) else d
        if isinstance(res, list) and len(res) > 300:
            return {"resultType": d.get("resultType"), "result": res[:300], "truncated": len(res)}
        return d

    # ---- models ----
    def t_gateway_models(self, a, client):
        ids = self.lab.models()
        combos = sorted(i for i in ids if "/" not in i)
        return {"combos": combos, "models": sorted(i for i in ids if "/" in i and not i.startswith(("auto", "no-think"))),
                "local_combos_for_ask_local": list(LOCAL_COMBOS)}

    def t_ask_local(self, a, client):
        combo = a.get("combo") or "t2-brain"
        if combo not in LOCAL_COMBOS:
            return {"error": f"combo must be one of {', '.join(LOCAL_COMBOS)} (local models only)"}
        prompt = str(a.get("prompt") or "")
        if not prompt.strip():
            return {"error": "prompt is empty"}
        text, usage, model = self.lab.chat(combo, [{"role": "user", "content": redact(prompt)}],
                                           max_tokens=_limit(a.get("max_tokens"), 1024, 8192), timeout=600)
        return {"answer": text, "combo": combo, "model": model, "tokens": usage.get("total_tokens")}

    # ---- Claude ----
    def t_escalate(self, a, client):
        return self.esc.run(str(a.get("question") or ""), a.get("why"), str(a.get("context") or ""), str(a.get("tried") or ""),
                            a.get("cap"), client)

    def t_escalation_budget(self, a, client):
        return dict(self.esc.today(), daily_calls=self.esc.daily_calls, daily_usd=self.esc.daily_usd,
                    tiers=self.esc.tiers)


def redact_obj(x):
    """Redact every string inside a JSON-shaped object (keys too): the result stays valid JSON."""
    if isinstance(x, str):
        return redact(x)
    if isinstance(x, dict):
        return {redact(str(k)): redact_obj(v) for k, v in x.items()}
    if isinstance(x, (list, tuple)):
        return [redact_obj(v) for v in x]
    return x


def as_content(obj):
    """A tool result as MCP content: readable JSON text plus the structured object, both redacted, bounded."""
    if isinstance(obj, str):
        return [{"type": "text", "text": redact(obj)[:MAX_TEXT]}], None
    obj = redact_obj(obj)
    text = json.dumps(obj, indent=1, default=str)
    if len(text) > MAX_TEXT:
        return [{"type": "text", "text": text[:MAX_TEXT] + f"\n... [truncated: {len(text)} chars; narrow the query]"}], None
    return [{"type": "text", "text": text}], (obj if isinstance(obj, dict) else None)

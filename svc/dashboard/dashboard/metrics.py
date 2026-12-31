"""Prometheus text exposition for the dashboard itself (no client library). Cheap: it scans only the current day's
spool and does one health sweep, so a 60 s scrape stays light even with a large spool.

  dashboard_up                       1 while serving
  dashboard_build_info{version}      1
  dashboard_service_up{service,kind} 1 up / 0 down  (per configured tile)
  dashboard_events_today{source,type} events seen in today's spool
  dashboard_findings{host,severity}  current findings (from the XDR read API, if reachable)
  dashboard_agents_silent            agents that stopped polling (XDR offline flag or last poll too old)
"""


def _esc(v):
    return str(v).replace("\\", "\\\\").replace("\n", " ").replace('"', '\\"')


def _line(out, name, labels, value):
    if value is None:
        return
    lab = ",".join(f'{k}="{_esc(v)}"' for k, v in sorted(labels.items()))
    out.append(f"{name}{{{lab}}} {float(value):.6g}" if lab else f"{name} {float(value):.6g}")


def render(cfg):
    from . import __version__, sources
    timeout = int(cfg.get("upstream_timeout", 5))
    out = []
    out.append("# HELP dashboard_up 1 while the dashboard serves")
    out.append("# TYPE dashboard_up gauge")
    _line(out, "dashboard_up", {}, 1)
    out.append("# HELP dashboard_build_info build metadata")
    out.append("# TYPE dashboard_build_info gauge")
    _line(out, "dashboard_build_info", {"version": __version__}, 1)

    out.append("# HELP dashboard_service_up 1 if a configured service answered its health check")
    out.append("# TYPE dashboard_service_up gauge")
    for s in sources.service_health(cfg.get("services") or [], timeout):
        if s.get("up") is None:
            continue
        _line(out, "dashboard_service_up", {"service": s["name"], "kind": s.get("kind", "")}, 1 if s["up"] else 0)

    out.append("# HELP dashboard_events_today events seen in today's spool by source and type")
    out.append("# TYPE dashboard_events_today gauge")
    stats = sources.read_events(cfg.get("spool"), 1, 0).get("stats", {})
    for key, n in sorted(stats.get("by_source_type", {}).items()):
        src, _, typ = key.partition("|")
        _line(out, "dashboard_events_today", {"source": src, "type": typ}, n)

    out.append("# HELP dashboard_findings current findings per host and severity (via the XDR read API)")
    out.append("# TYPE dashboard_findings gauge")
    xdr = sources.xdr_summary(cfg, timeout)
    if xdr.get("available"):
        for host, hs in (xdr.get("hosts") or {}).items():
            for sev, n in (hs.get("findings") or {}).items():
                _line(out, "dashboard_findings", {"host": host, "severity": sev}, n)
        out.append("# HELP dashboard_agents_silent agents that stopped polling the XDR")
        out.append("# TYPE dashboard_agents_silent gauge")
        _line(out, "dashboard_agents_silent", {}, sum(1 for hs in (xdr.get("hosts") or {}).values() if hs.get("silent")))

    return "\n".join(out) + "\n"

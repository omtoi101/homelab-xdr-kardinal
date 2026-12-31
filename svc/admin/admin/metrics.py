"""Prometheus exposition for the whole stack, as the panel sees it (no client library). It gives every service a
health series, including those without a /metrics of their own (cve-intel, OmniRoute, Redis, Alertmanager...):

  lab_stack_container_running{service}        1 running / 0 deployed but not running
  lab_stack_container_optional{service}       1 for an optional service (stopped = off, not a problem)
  lab_stack_container_healthy{service}        1 healthy / 0 unhealthy (only for containers with a healthcheck)
  lab_stack_container_cpu_cores{service}      CPU cores used since the previous sample
  lab_stack_container_memory_bytes{service}   memory in use (page cache excluded)
  lab_stack_container_memory_limit_bytes{service}
  lab_stack_container_events_total{service,event}   die / crash (non-zero exit) / restart / oom / start since the panel started
  lab_stack_http_up{service}                  the panel's own health check of the service
  lab_stack_services_deployed / lab_stack_docker_up
  lab_admin_up, lab_admin_build_info{version}, lab_admin_config_changes_total, lab_admin_actions_total,
  lab_admin_logins_total{result}, lab_admin_audit_chain_ok, lab_admin_overrides_writable
"""


def _esc(v):
    return str(v).replace("\\", "\\\\").replace("\n", " ").replace('"', '\\"')


def _line(out, name, labels, value):
    if value is None:
        return
    lab = ",".join(f'{k}="{_esc(v)}"' for k, v in sorted(labels.items()))
    out.append(f"{name}{{{lab}}} {float(value):.6g}" if lab else f"{name} {float(value):.6g}")


def _meta(out, name, kind, text):
    out.append(f"# HELP {name} {text}")
    out.append(f"# TYPE {name} {kind}")


def render(ctl):
    from . import __version__
    ov = ctl.monitor.overview()
    out = []
    _meta(out, "lab_admin_up", "gauge", "1 while the admin panel serves")
    _line(out, "lab_admin_up", {}, 1)
    _meta(out, "lab_admin_build_info", "gauge", "build metadata")
    _line(out, "lab_admin_build_info", {"version": __version__}, 1)
    _meta(out, "lab_stack_docker_up", "gauge", "1 if the Docker socket proxy answered")
    _line(out, "lab_stack_docker_up", {}, 1 if ov["docker"]["ok"] else 0)
    _meta(out, "lab_stack_services_deployed", "gauge", "services of the stack with a container")
    _line(out, "lab_stack_services_deployed", {}, ov["summary"]["deployed"])
    series = (
        ("lab_stack_container_running", "gauge", "1 if the service's container runs, 0 if deployed but not running"),
        ("lab_stack_container_optional", "gauge", "1 if the service is optional: on or off by choice, so stopped is not a problem"),
        ("lab_stack_container_healthy", "gauge", "1 healthy, 0 unhealthy (containers with a healthcheck)"),
        ("lab_stack_container_cpu_cores", "gauge", "CPU cores used"),
        ("lab_stack_container_memory_bytes", "gauge", "memory in use, page cache excluded"),
        ("lab_stack_container_memory_limit_bytes", "gauge", "memory limit"),
        ("lab_stack_http_up", "gauge", "1 if the service answered the panel's health check"),
    )
    rows = {name: [] for name, _, _ in series}
    events = []
    for s in ov["services"]:
        lab = {"service": s["service"]}
        if s["http"] is not None:
            rows["lab_stack_http_up"].append((lab, 1 if s["http"]["up"] else 0))
        if not s["deployed"]:
            continue
        rows["lab_stack_container_running"].append((lab, 1 if s["state"] == "running" else 0))
        if s.get("optional"):
            rows["lab_stack_container_optional"].append((lab, 1))
        if s["health"] in ("healthy", "unhealthy"):
            rows["lab_stack_container_healthy"].append((lab, 1 if s["health"] == "healthy" else 0))
        rows["lab_stack_container_cpu_cores"].append((lab, s["cpu_cores"]))
        rows["lab_stack_container_memory_bytes"].append((lab, s["mem_bytes"]))
        rows["lab_stack_container_memory_limit_bytes"].append((lab, s["mem_limit"]))
        for ev, n in sorted((s.get("events") or {}).items()):
            events.append(({"service": s["service"], "event": ev}, n))
    for name, kind, text in series:
        _meta(out, name, kind, text)
        for lab, v in rows[name]:
            _line(out, name, lab, v)
    _meta(out, "lab_stack_container_events_total", "counter", "container events seen since the panel started")
    for lab, v in events:
        _line(out, "lab_stack_container_events_total", lab, v)
    c = ctl.store.counters
    _meta(out, "lab_admin_config_changes_total", "counter", "configuration saves and restores")
    _line(out, "lab_admin_config_changes_total", {}, c["config_changes"])
    _meta(out, "lab_admin_actions_total", "counter", "audited admin actions (saves, restarts, ops...)")
    _line(out, "lab_admin_actions_total", {}, c["actions"])
    _meta(out, "lab_admin_logins_total", "counter", "sign-ins by result")
    a = ctl.auth.stats
    _line(out, "lab_admin_logins_total", {"result": "ok"}, a["login_ok"])
    _line(out, "lab_admin_logins_total", {"result": "failed"}, a["login_failed"])
    _line(out, "lab_admin_logins_total", {"result": "locked_out"}, a["locked_out"])
    ok, _, _ = ctl.store.verify_audit()
    _meta(out, "lab_admin_audit_chain_ok", "gauge", "1 while the audit log's hash chain verifies")
    _line(out, "lab_admin_audit_chain_ok", {}, 1 if ok else 0)
    _meta(out, "lab_admin_overrides_writable", "gauge", "1 if the panel can save settings")
    _line(out, "lab_admin_overrides_writable", {}, 0 if ctl.store.writable() else 1)
    return "\n".join(out) + "\n"

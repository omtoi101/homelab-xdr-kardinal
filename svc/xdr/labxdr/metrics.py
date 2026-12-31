"""Prometheus text exposition of the controller's state and the agents' stats (no client library needed).

lab_*      host telemetry relayed by agents (works on Windows and Proxmox without extra exporters)
labxdr_*   the XDR itself: findings, actions, approvals, executions, agents, cycles
"""
import time

from .store import read_json


def _esc(v):
    return str(v).replace("\\", "\\\\").replace("\n", " ").replace('"', '\\"')


def _line(out, name, labels, value):
    if value is None:
        return
    lab = ",".join(f'{k}="{_esc(v)}"' for k, v in sorted(labels.items()))
    out.append(f"{name}{{{lab}}} {float(value):.6g}" if lab else f"{name} {float(value):.6g}")


HELP = {
    "labxdr_up": ("gauge", "1 while the controller serves"),
    "labxdr_agent_last_seen_seconds": ("gauge", "seconds since the agent last polled"),
    "labxdr_audit_age_seconds": ("gauge", "seconds since the newest audit report of the host"),
    "labxdr_host_info": ("gauge", "host identity (value 1)"),
    "labxdr_findings": ("gauge", "current findings per host and severity (latest reports, all audited homes, de-duplicated)"),
    "labxdr_cve_matches": ("gauge", "cve-intel matches per host from the last CVE pass"),
    "labxdr_actions": ("gauge", "action records per host and state"),
    "labxdr_approvals_pending": ("gauge", "requests waiting for a human"),
    "labxdr_executions_total": ("counter", "agent results per verb and result"),
    "labxdr_verify": ("gauge", "executed actions by verification outcome"),
    "labxdr_cycles_total": ("counter", "analysis cycles run"),
    "labxdr_cycle_errors_total": ("counter", "analysis cycles that raised"),
    "labxdr_cycle_last_success_timestamp_seconds": ("gauge", "unix time of the last good cycle"),
    "labxdr_cycle_duration_seconds": ("gauge", "duration of the last good cycle"),
    "labxdr_chat_errors_total": ("counter", "failed chat deliveries"),
    "labxdr_alerts_relayed_total": ("counter", "Alertmanager alerts relayed to chat (POST /api/v1/alerts)"),
    "lab_backup_enabled": ("gauge", "1 if this backup mode is switched on for the host (admin panel / backup.hosts)"),
    "lab_backup_scheduled": ("gauge", "1 if the host's agent reports the mode's timer installed"),
    "lab_backup_last_ok": ("gauge", "1 if the mode's last run succeeded, 0 if it failed"),
    "lab_backup_last_run_timestamp_seconds": ("gauge", "when the mode last ran (unix time)"),
    "lab_backup_last_success_timestamp_seconds": ("gauge", "when the mode last succeeded (unix time)"),
    "lab_backup_last_bytes": ("gauge", "bytes the last run processed"),
    "labxdr_auth_failures_total": ("counter", "rejected agent requests (bad signature, replay, skew, unknown host)"),
    "lab_host_up": ("gauge", "1 if the agent polled within 3 poll intervals"),
    "lab_host_cpu_ratio": ("gauge", "CPU busy ratio between two polls"),
    "lab_host_load1": ("gauge", "1-minute load average (Linux)"),
    "lab_host_memory_total_bytes": ("gauge", "physical memory"),
    "lab_host_memory_available_bytes": ("gauge", "available memory"),
    "lab_host_uptime_seconds": ("gauge", "uptime"),
    "lab_host_disk_size_bytes": ("gauge", "filesystem size"),
    "lab_host_disk_free_bytes": ("gauge", "filesystem free space"),
    "lab_host_swap_total_bytes": ("gauge", "swap size"),
    "lab_host_swap_free_bytes": ("gauge", "swap free"),
    "lab_disk_days_to_full": ("gauge", "days until the filesystem is full at its steady rate of the last days (only while filling steadily)"),
    "lab_resource_reclaimable_bytes": ("gauge", "space the Resources recommendations would free, per host and area"),
    "lab_resource_recommendations": ("gauge", "open Resources recommendations per host and severity"),
    "lab_wazuh_agent_installed": ("gauge", "1 if the host has a Wazuh agent installed (reported by its lab agent)"),
    "lab_wazuh_agent_running": ("gauge", "1 if that Wazuh agent runs (absent when the lab agent cannot tell)"),
    "lab_wazuh_agent_connected": ("gauge", "1 if that Wazuh agent says it is connected to its manager (absent when unreadable: the lab agent needs root)"),
    "lab_wazuh_alerts_up": ("gauge", "1 if labxdr's last read of the Wazuh indexer worked (absent while wazuh.alerts is off)"),
    "lab_wazuh_alert_rules": ("gauge", "Wazuh rules with hits in the last wazuh.quiet_hours, per host and lab severity"),
    "lab_wazuh_alert_hits": ("gauge", "hits of those rules, per host and lab severity"),
    "lab_vuln_compare": ("gauge", "CVE ids per host and side: both, wazuh_only, xdr_only (Wazuh's vulnerability states vs the XDR's matches)"),
    "lab_host_temperature_celsius": ("gauge", "thermal zone temperature"),
    "lab_gpu_temperature_celsius": ("gauge", "GPU temperature (nvidia-smi)"),
    "lab_gpu_utilization_ratio": ("gauge", "GPU utilisation 0-1"),
    "lab_gpu_memory_used_bytes": ("gauge", "GPU memory used"),
    "lab_gpu_memory_total_bytes": ("gauge", "GPU memory total"),
    "lab_gpu_power_watts": ("gauge", "GPU power draw"),
    "lab_gpu_fan_ratio": ("gauge", "GPU fan speed 0-1"),
    "lab_service_cpu_cores": ("gauge", "CPU used by a service (systemd unit, container, Proxmox CT/VM, user:command), in cores, averaged over the last poll"),
    "lab_service_memory_bytes": ("gauge", "resident memory of a service (sum over its processes)"),
    "lab_service_processes": ("gauge", "processes in a service"),
    "lab_service_threads": ("gauge", "threads in a service"),
    "lab_service_gpu_memory_bytes": ("gauge", "GPU memory held by a service (nvidia-smi compute apps)"),
    "lab_host_processes": ("gauge", "processes on the host"),
    "lab_host_threads": ("gauge", "threads on the host"),
    "lab_host_pid_limit": ("gauge", "kernel pid_max"),
    "lab_host_forks_per_second": ("gauge", "new processes per second over the last poll"),
    "lab_host_context_switches_per_second": ("gauge", "context switches per second"),
    "lab_host_procs_running": ("gauge", "runnable processes"),
    "lab_host_procs_blocked": ("gauge", "processes blocked on I/O"),
    "lab_host_oom_kills_total": ("counter", "OOM killer invocations seen by the agent"),
    "lab_host_network_receive_bytes_per_second": ("gauge", "receive rate per interface"),
    "lab_host_network_transmit_bytes_per_second": ("gauge", "transmit rate per interface"),
    "lab_host_disk_read_bytes_per_second": ("gauge", "read rate per disk"),
    "lab_host_disk_write_bytes_per_second": ("gauge", "write rate per disk"),
    "lab_host_containers": ("gauge", "running docker containers"),
    "lab_host_failed_units": ("gauge", "failed systemd units"),
    "lab_host_scan_milliseconds": ("gauge", "time the agent's process scan took"),
    "labxdr_detections": ("gauge", "active runtime detections per host, kind and severity"),
    "labxdr_detections_raised_total": ("counter", "runtime detections raised, per kind"),
    "labxdr_activity_total": ("counter", "activity log entries since start, per kind"),
    "labxdr_loki_queue": ("gauge", "activity entries waiting to be pushed to Loki"),
    "labxdr_loki_pushed_total": ("counter", "activity entries pushed to Loki"),
    "labxdr_loki_dropped_total": ("counter", "activity entries dropped because the Loki queue was full"),
    "labxdr_loki_errors_total": ("counter", "failed Loki pushes"),
}


def render(ctl):
    st, now = ctl.store.state, time.time()
    rows = {k: [] for k in HELP}
    rows["labxdr_up"].append(({}, 1))
    poll = float(ctl.cfg.get("poll_seconds", 60))
    with ctl.store.lock:
        wst = st.get("wazuh_alerts") or {}
        if ctl.wazuh_alerts.ready() and wst.get("polled_at"):
            rows["lab_wazuh_alerts_up"].append(({}, 0 if wst.get("error") else 1))
            agg = {}
            for r in (wst.get("rules") or {}).values():
                sev = ctl.wazuh_alerts.severity(r["level"])
                if sev:
                    a = agg.setdefault((r["host"], sev), [0, 0])
                    a[0] += 1
                    a[1] += r["count"]
            for h, c in sorted(((st.get("wazuh_vulns") or {}).get("hosts") or {}).items()):
                for side in ("both", "wazuh_only", "xdr_only"):
                    rows["lab_vuln_compare"].append(({"host": h, "side": side}, c.get(side, 0)))
            for (h, sev), (n, hits) in sorted(agg.items()):
                rows["lab_wazuh_alert_rules"].append(({"host": h, "severity": sev}, n))
                rows["lab_wazuh_alert_hits"].append(({"host": h, "severity": sev}, hits))
        for host, hs in sorted(st["hosts"].items()):
            b = {"host": host}
            rows["labxdr_host_info"].append(({"host": host, "os": (hs.get("os") or "")[:60], "agent": hs.get("agent_version") or "none"}, 1))
            _backup_rows(rows, ctl.cfg, host, hs)
            if hs.get("last_seen"):
                rows["labxdr_agent_last_seen_seconds"].append((b, now - hs["last_seen"]))
                rows["lab_host_up"].append((b, 1 if now - hs["last_seen"] < 3 * poll + 30 else 0))
            if hs.get("last_audit"):
                rows["labxdr_audit_age_seconds"].append((b, now - hs["last_audit"]))
            s = hs.get("stats") or {}
            for k, m in (("cpu", "lab_host_cpu_ratio"), ("load1", "lab_host_load1"), ("mem_total", "lab_host_memory_total_bytes"),
                         ("mem_avail", "lab_host_memory_available_bytes"), ("uptime", "lab_host_uptime_seconds")):
                if s.get(k) is not None:
                    rows[m].append((b, s[k]))
            for d in s.get("disks", []):
                rows["lab_host_disk_size_bytes"].append((dict(b, mount=d["mount"]), d.get("size")))
                rows["lab_host_disk_free_bytes"].append((dict(b, mount=d["mount"]), d.get("free")))
            rows["lab_host_swap_total_bytes"].append((b, s.get("swap_total")))
            rows["lab_host_swap_free_bytes"].append((b, s.get("swap_free")))
            w = s.get("wazuh")
            if w:
                rows["lab_wazuh_agent_installed"].append((b, 1 if w["installed"] else 0))
                if w["installed"] and w["running"] is not None:
                    rows["lab_wazuh_agent_running"].append((b, 1 if w["running"] else 0))
                if w["installed"] and w["status"]:
                    rows["lab_wazuh_agent_connected"].append((b, 1 if w["status"] == "connected" else 0))
            if ctl.resources.cfg["enabled"] and s:
                for m, days in ctl.resources.forecast(hs, now).items():
                    rows["lab_disk_days_to_full"].append((dict(b, mount=m), days))
                recs, per_area, per_sev = ctl.resources.recommend(host, hs, now), {}, {}
                for r in recs:
                    per_sev[r["severity"]] = per_sev.get(r["severity"], 0) + 1
                    if r["bytes"] and not r["area"].startswith(("mem.", "big")):
                        per_area[r["area"]] = per_area.get(r["area"], 0) + r["bytes"]
                for a, v in sorted(per_area.items()):
                    rows["lab_resource_reclaimable_bytes"].append((dict(b, area=a), v))
                for sev in ("HIGH", "MED", "LOW", "INFO"):
                    rows["lab_resource_recommendations"].append((dict(b, severity=sev), per_sev.get(sev, 0)))
            for t in s.get("temps", []):
                rows["lab_host_temperature_celsius"].append((dict(b, sensor=t["sensor"]), t.get("celsius")))
            rt = s.get("runtime") or {}
            for k, m in (("procs", "lab_host_processes"), ("threads", "lab_host_threads"), ("pid_max", "lab_host_pid_limit"), ("forks_ps", "lab_host_forks_per_second"),
                         ("ctxt_ps", "lab_host_context_switches_per_second"), ("procs_running", "lab_host_procs_running"), ("procs_blocked", "lab_host_procs_blocked"),
                         ("scan_ms", "lab_host_scan_milliseconds")):
                if rt.get(k) is not None:
                    rows[m].append((b, rt[k]))
            if rt:
                rows["lab_host_oom_kills_total"].append((b, hs.get("oom_total", 0)))
            for k, m in (("containers", "lab_host_containers"), ("failed_units", "lab_host_failed_units")):
                if rt.get(k) is not None:
                    rows[m].append((b, len(rt[k])))
            for sv in rt.get("services") or []:
                sl = dict(b, service=sv["name"], kind=sv["kind"])
                rows["lab_service_cpu_cores"].append((sl, sv.get("cpu")))
                rows["lab_service_memory_bytes"].append((sl, sv.get("mem")))
                rows["lab_service_processes"].append((sl, sv.get("procs")))
                rows["lab_service_threads"].append((sl, sv.get("threads")))
                if sv.get("gpu_mem"):
                    rows["lab_service_gpu_memory_bytes"].append((sl, sv["gpu_mem"]))
            for n in rt.get("net") or []:
                rows["lab_host_network_receive_bytes_per_second"].append((dict(b, iface=n["iface"]), n.get("rx_bps")))
                rows["lab_host_network_transmit_bytes_per_second"].append((dict(b, iface=n["iface"]), n.get("tx_bps")))
            for d in rt.get("disk") or []:
                rows["lab_host_disk_read_bytes_per_second"].append((dict(b, device=d["dev"]), d.get("read_bps")))
                rows["lab_host_disk_write_bytes_per_second"].append((dict(b, device=d["dev"]), d.get("write_bps")))
            det = {}
            for dd in ((hs.get("rt") or {}).get("active") or {}).values():
                det[(dd["kind"], dd["severity"])] = det.get((dd["kind"], dd["severity"]), 0) + 1
            for (k, sev), n in sorted(det.items()):
                rows["labxdr_detections"].append((dict(b, kind=k, severity=sev), n))
            for g in s.get("gpus", []):
                gl = dict(b, gpu=g.get("index"), name=g.get("name"))
                rows["lab_gpu_temperature_celsius"].append((gl, g.get("temp")))
                rows["lab_gpu_utilization_ratio"].append((gl, None if g.get("util") is None else g["util"] / 100))
                rows["lab_gpu_memory_used_bytes"].append((gl, None if g.get("mem_used") is None else g["mem_used"] * 1048576))
                rows["lab_gpu_memory_total_bytes"].append((gl, None if g.get("mem_total") is None else g["mem_total"] * 1048576))
                rows["lab_gpu_power_watts"].append((gl, g.get("power")))
                rows["lab_gpu_fan_ratio"].append((gl, None if g.get("fan") is None else g["fan"] / 100))
        # findings: union over the host's reports (several audited homes report the same host-wide finding once)
        per = {}
        for p in ctl.store.latest_reports():
            doc = read_json(p, {})
            for f in doc.get("findings", []):
                per.setdefault(p.parent.name, {})[f["id"]] = f["severity"]
        for host, fs in sorted(per.items()):
            for sev in ("HIGH", "MED", "LOW", "INFO"):
                rows["labxdr_findings"].append(({"host": host, "severity": sev}, sum(1 for s in fs.values() if s == sev)))
        for host, n in sorted((st["cycle"].get("cve_matches") or {}).items()):
            rows["labxdr_cve_matches"].append(({"host": host}, n))
        counts, pending, verify = {}, 0, {}
        for r in st["actions"].values():
            k = (r["action"]["host"], r["state"])
            counts[k] = counts.get(k, 0) + 1
            pending += r["state"] == "awaiting"
            if r.get("verify"):
                verify[r["verify"]] = verify.get(r["verify"], 0) + 1
        for (host, state), n in sorted(counts.items()):
            rows["labxdr_actions"].append(({"host": host, "state": state}, n))
        rows["labxdr_approvals_pending"].append(({}, pending))
        for v, n in sorted(verify.items()):
            rows["labxdr_verify"].append(({"outcome": v}, n))
        for key, n in sorted((st.get("exec") or {}).items()):
            verb, res = key.split("|", 1)
            rows["labxdr_executions_total"].append(({"verb": verb, "result": res}, n))
        c, cy = st["counters"], st["cycle"]
        for key, n in sorted(c.items()):
            if key.startswith("det|"):
                rows["labxdr_detections_raised_total"].append(({"kind": key[4:]}, n))
        act = getattr(ctl, "activity", None)
        if act:
            for k, n in sorted(act.counts.items()):
                rows["labxdr_activity_total"].append(({"kind": k}, n))
            if act.loki_url:
                rows["labxdr_loki_queue"].append(({}, len(act.queue)))
                rows["labxdr_loki_pushed_total"].append(({}, act.stats["pushed"]))
                rows["labxdr_loki_dropped_total"].append(({}, act.stats["dropped"]))
                rows["labxdr_loki_errors_total"].append(({}, act.stats["errors"]))
        rows["labxdr_cycles_total"].append(({}, c.get("cycles", 0)))
        rows["labxdr_cycle_errors_total"].append(({}, c.get("cycle_errors", 0)))
        rows["labxdr_chat_errors_total"].append(({}, c.get("chat_errors", 0)))
        rows["labxdr_alerts_relayed_total"].append(({}, c.get("alerts_relayed", 0)))
        rows["labxdr_auth_failures_total"].append(({}, c.get("auth_failures", 0)))
        if cy.get("last_ok"):
            rows["labxdr_cycle_last_success_timestamp_seconds"].append(({}, cy["last_ok"]))
            rows["labxdr_cycle_duration_seconds"].append(({}, cy.get("last_duration", 0)))
    out = []
    for name, (typ, help_) in HELP.items():
        if not rows[name]:
            continue
        out.append(f"# HELP {name} {help_}")
        out.append(f"# TYPE {name} {typ}")
        for labels, v in rows[name]:
            _line(out, name, labels, v)
    return "\n".join(out) + "\n"


def _backup_rows(rows, cfg, host, hs):
    from .backup import MODES, desired
    rep = hs.get("backup") or {}
    want = desired(cfg, host)
    sched = rep.get("scheduled") or {}
    if not rep and not any(want.values()):
        return
    for m in MODES:
        lab = {"host": host, "mode": m}
        rows["lab_backup_enabled"].append((lab, 1 if want[m] else 0))
        rows["lab_backup_scheduled"].append((lab, 1 if m in sched else 0))
        last = (rep.get("last") or {}).get(m) or {}
        if last.get("time"):
            rows["lab_backup_last_ok"].append((lab, 1 if last.get("ok") else 0))
            rows["lab_backup_last_run_timestamp_seconds"].append((lab, last["time"]))
            rows["lab_backup_last_bytes"].append((lab, last.get("bytes", 0)))
        ok_t = (rep.get("last_success") or {}).get(m)
        if ok_t:
            rows["lab_backup_last_success_timestamp_seconds"].append((lab, ok_t))

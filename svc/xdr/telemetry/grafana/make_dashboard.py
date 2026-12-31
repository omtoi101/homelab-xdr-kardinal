#!/usr/bin/env python3
"""Regenerate the Grafana dashboards (run after changing panels: python3 svc/xdr/telemetry/grafana/make_dashboard.py).

  dashboards/lab-xdr.json       overview: fleet, hardware, inference, security, remediation
  dashboards/lab-activity.json  activity: the readable activity log (Loki), every service across the swarm over time,
                                per-host timelines (one repeated row per host), process health (forks, pids, OOM)
  dashboards/lab-hosts.json     every client, one section each: status, CPU, memory, temperatures, GPU, disks,
                                network, disk I/O, top services (a new host gets its section by itself)
  dashboards/lab-server.json    the server itself (the host running the lab stack, found by its labxdr container):
                                its hardware, and CPU / memory of every lab container on it
The test suite checks every lab_/labxdr_ metric used here is one labxdr actually exports."""
import json, os

PROM = {"type": "prometheus", "uid": "lab-prometheus"}
LOKI = {"type": "loki", "uid": "lab-loki"}
OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "dashboards")


class Board:
    def __init__(self):
        self.panels, self.y, self.pid = [], 0, 0

    def nid(self):
        self.pid += 1
        return self.pid

    def row(self, title, repeat=None):
        p = {"type": "row", "title": title, "id": self.nid(), "gridPos": {"h": 1, "w": 24, "x": 0, "y": self.y}, "collapsed": False, "panels": []}
        if repeat:
            p["repeat"] = repeat
        self.panels.append(p)
        self.y += 1

    def put(self, p, w, h, x, ds=PROM):
        p.update({"id": self.nid(), "datasource": ds, "gridPos": {"h": h, "w": w, "x": x, "y": self.y}})
        self.panels.append(p)

    def stat(self, title, expr, x, unit="none", thresholds=None, w=4):
        self.put({"type": "stat", "title": title, "targets": [{"refId": "A", "expr": expr, "datasource": PROM}],
                  "options": {"reduceOptions": {"calcs": ["lastNotNull"]}, "colorMode": "background", "graphMode": "none"},
                  "fieldConfig": {"defaults": {"unit": unit, "thresholds": {"mode": "absolute", "steps": thresholds or [{"color": "green", "value": None}]}}, "overrides": []}}, w, 4, x)

    def ts(self, title, exprs, x, w=12, unit="none", h=8, legend="{{host}}", stack=False, desc=""):
        custom = {"lineWidth": 2, "fillOpacity": 25 if stack else 8, "spanNulls": True}
        if stack:
            custom["stacking"] = {"mode": "normal", "group": "A"}
        self.put({"type": "timeseries", "title": title, "description": desc,
                  "targets": [{"refId": chr(65 + i), "expr": e, "legendFormat": legend, "datasource": PROM} for i, e in enumerate(exprs)],
                  "fieldConfig": {"defaults": {"unit": unit, "custom": custom}, "overrides": []},
                  "options": {"legend": {"displayMode": "table", "placement": "right", "calcs": ["lastNotNull", "max", "mean"], "sortBy": "Max", "sortDesc": True},
                              "tooltip": {"mode": "multi", "sort": "desc"}}}, w, h, x)

    def table(self, title, expr, x, w=12, h=8):
        self.put({"type": "table", "title": title, "targets": [{"refId": "A", "expr": expr, "format": "table", "instant": True, "datasource": PROM}],
                  "transformations": [{"id": "organize", "options": {"excludeByName": {"Time": True, "__name__": True, "job": True, "instance": True}}}],
                  "fieldConfig": {"defaults": {}, "overrides": []}, "options": {"showHeader": True}}, w, h, x)

    def logs(self, title, expr, x=0, w=24, h=12):
        self.put({"type": "logs", "title": title, "targets": [{"refId": "A", "expr": expr, "datasource": LOKI}],
                  "options": {"showTime": True, "wrapLogMessage": True, "sortOrder": "Descending", "enableLogDetails": True, "dedupStrategy": "none",
                              "prettifyLogMessage": False, "showLabels": False, "showCommonLabels": False}}, w, h, x, ds=LOKI)

    def down(self, n):
        self.y += n


def write(name, title, uid, board, templating=None, annotations=None, tags=("lab",)):
    dash = {"title": title, "uid": uid, "tags": list(tags), "timezone": "browser", "schemaVersion": 39, "version": 1, "refresh": "1m",
            "time": {"from": "now-24h", "to": "now"}, "editable": False, "panels": board.panels, "templating": {"list": templating or []},
            "annotations": {"list": annotations or []}, "links": [{"title": "Lab XDR", "url": "/d/lab-xdr", "type": "link"}, {"title": "Lab activity", "url": "/d/lab-activity", "type": "link"},
                      {"title": "Lab hosts", "url": "/d/lab-hosts", "type": "link"}, {"title": "Lab server", "url": "/d/lab-server", "type": "link"}]}
    path = os.path.join(OUT, name)
    with open(path, "w") as fh:
        json.dump(dash, fh, indent=1)
        fh.write("\n")
    print(f"{path}: {len(board.panels)} panels")


red = lambda v: [{"color": "green", "value": None}, {"color": "red", "value": v}]


def overview():
    b = Board()
    b.row("Fleet")
    b.stat("Agents up", "sum(lab_host_up)", 0)
    b.stat("HIGH findings", 'sum(labxdr_findings{severity="HIGH"})', 4, thresholds=red(1))
    b.stat("MED findings", 'sum(labxdr_findings{severity="MED"})', 8, thresholds=[{"color": "green", "value": None}, {"color": "orange", "value": 1}])
    b.stat("Waiting for you", "labxdr_approvals_pending", 12, thresholds=[{"color": "green", "value": None}, {"color": "blue", "value": 1}])
    b.stat("Active detections", "sum(labxdr_detections) or vector(0)", 16, thresholds=red(1))
    b.stat("Last XDR cycle", "time() - labxdr_cycle_last_success_timestamp_seconds", 20, unit="s", thresholds=[{"color": "green", "value": None}, {"color": "red", "value": 10800}])
    b.down(4)
    b.row("Hardware (relayed by labagent)")
    b.ts("CPU busy", ["lab_host_cpu_ratio"], 0, unit="percentunit")
    b.ts("Memory used", ["1 - lab_host_memory_available_bytes / lab_host_memory_total_bytes"], 12, unit="percentunit")
    b.down(8)
    b.ts("GPU temperature", ["lab_gpu_temperature_celsius"], 0, unit="celsius", legend="{{host}} {{name}}")
    b.ts("GPU utilisation", ["lab_gpu_utilization_ratio"], 12, unit="percentunit", legend="{{host}} {{name}}")
    b.down(8)
    b.ts("GPU memory used", ["lab_gpu_memory_used_bytes / lab_gpu_memory_total_bytes"], 0, unit="percentunit", legend="{{host}} {{name}}")
    b.ts("GPU power", ["lab_gpu_power_watts"], 12, unit="watt", legend="{{host}} {{name}}")
    b.down(8)
    b.ts("Disk free", ["lab_host_disk_free_bytes / lab_host_disk_size_bytes"], 0, unit="percentunit", legend="{{host}} {{mount}}")
    b.ts("Temperatures", ["lab_host_temperature_celsius"], 12, unit="celsius", legend="{{host}} {{sensor}}")
    b.down(8)
    b.row("Inference (llama-server --metrics)")
    b.ts("Generated tokens/s", ['sum by (host) (rate(llamacpp:tokens_predicted_total[5m]))'], 0)
    b.ts("Prompt tokens/s", ['sum by (host) (rate(llamacpp:prompt_tokens_total[5m]))'], 12)
    b.down(8)
    b.ts("Requests processing / deferred", ["llamacpp:requests_processing", "llamacpp:requests_deferred"], 0)
    b.ts("KV cache usage", ["llamacpp:kv_cache_usage_ratio"], 12, unit="percentunit")
    b.down(8)
    b.row("Security and remediation")
    b.table("Findings by host", "labxdr_findings > 0", 0)
    b.table("Actions by host and state", "labxdr_actions", 12)
    b.down(8)
    b.ts("Executions per day", ["sum by (verb, result) (increase(labxdr_executions_total[1d]))"], 0, legend="{{verb}} {{result}}")
    b.ts("Agent last poll / audit age", ["labxdr_agent_last_seen_seconds", "labxdr_audit_age_seconds"], 12, unit="s")
    b.down(8)
    b.ts("Rejected agent requests (15m)", ["increase(labxdr_auth_failures_total[15m])"], 0, legend="auth failures")
    b.ts("Fix verification", ["labxdr_verify"], 12, legend="{{outcome}}")
    b.down(8)
    write("lab-xdr.json", "Lab XDR", "lab-xdr", b, tags=("lab", "xdr"))


def activity():
    b = Board()
    H, S = 'host=~"$host"', 'service=~"$service"'
    b.row("Activity log (everything that happened, newest first)")
    b.logs("Activity: agents, audits, findings, detections, containers, units, OOM, approvals, actions",
           '{job="labxdr", host=~"$host"} |~ "(?i)$search"', h=12)
    b.down(12)
    b.stat("Active detections", f"sum(labxdr_detections{{{H}}}) or vector(0)", 0, thresholds=red(1))
    b.stat("HIGH detections", f'sum(labxdr_detections{{{H},severity="HIGH"}}) or vector(0)', 4, thresholds=red(1))
    b.stat("Detections raised (24h)", "sum(increase(labxdr_detections_raised_total[24h])) or vector(0)", 8, thresholds=[{"color": "green", "value": None}, {"color": "orange", "value": 1}])
    b.stat("OOM kills (24h)", f"sum(increase(lab_host_oom_kills_total{{{H}}}[24h])) or vector(0)", 12, thresholds=[{"color": "green", "value": None}, {"color": "orange", "value": 1}])
    b.stat("Failed units", f"sum(lab_host_failed_units{{{H}}}) or vector(0)", 16, thresholds=[{"color": "green", "value": None}, {"color": "orange", "value": 1}])
    b.stat("Loki backlog", "labxdr_loki_queue or vector(0)", 20, thresholds=[{"color": "green", "value": None}, {"color": "orange", "value": 1000}])
    b.down(4)
    b.ts("Detections over time", [f"sum by (host, kind) (labxdr_detections{{{H}}})"], 0, w=12, legend="{{host}} {{kind}}", stack=True)
    b.ts("Activity per kind (entries / 15m)", ["sum by (kind) (increase(labxdr_activity_total[15m]))"], 12, w=12, legend="{{kind}}", stack=True)
    b.down(8)
    b.row("Swarm: every service's usage over time")
    b.ts("Top 15 services by CPU, whole lab", [f'topk(15, sum by (host, service) (lab_service_cpu_cores{{{H},kind!="rest"}}))'], 0, w=24, h=10, unit="none",
         legend="{{host}} / {{service}}", stack=True, desc="cores; a miner or runaway job shows up as a new band that does not go away")
    b.down(10)
    b.ts("Top 15 services by memory", [f'topk(15, sum by (host, service) (lab_service_memory_bytes{{{H},kind!="rest"}}))'], 0, unit="bytes", legend="{{host}} / {{service}}")
    b.ts("CPU by service kind (systemd / docker / CT / VM / user)", [f"sum by (host, kind) (lab_service_cpu_cores{{{H}}})"], 12, legend="{{host}} {{kind}}", stack=True)
    b.down(8)
    b.ts("GPU memory by service", [f"lab_service_gpu_memory_bytes{{{H}}}"], 0, unit="bytes", legend="{{host}} / {{service}}")
    b.ts("Processes by service (top 15)", [f'topk(15, lab_service_processes{{{H},kind!="rest"}})'], 12, legend="{{host}} / {{service}}")
    b.down(8)
    b.row("Selected services ($service)")
    b.ts("CPU", [f"sum by (host, service) (lab_service_cpu_cores{{{H},{S}}})"], 0, w=8, legend="{{host}} / {{service}}")
    b.ts("Memory", [f"sum by (host, service) (lab_service_memory_bytes{{{H},{S}}})"], 8, w=8, unit="bytes", legend="{{host}} / {{service}}")
    b.ts("Processes / threads", [f"sum by (host, service) (lab_service_processes{{{H},{S}}})", f"sum by (host, service) (lab_service_threads{{{H},{S}}})"], 16, w=8,
         legend="{{host}} / {{service}}")
    b.down(8)
    b.row("Process health (fork bombs, runaway loops, OOM)")
    b.ts("New processes per second", [f"lab_host_forks_per_second{{{H}}}"], 0, w=8, desc="a build does this for a minute; a fork bomb does not stop")
    b.ts("Processes vs pid limit", [f"lab_host_processes{{{H}}} / lab_host_pid_limit{{{H}}}"], 8, w=8, unit="percentunit")
    b.ts("OOM kills (per hour)", [f"increase(lab_host_oom_kills_total{{{H}}}[1h])"], 16, w=8)
    b.down(8)
    b.ts("Runnable / blocked processes", [f"lab_host_procs_running{{{H}}}", f"lab_host_procs_blocked{{{H}}}"], 0, w=8)
    b.ts("Context switches per second", [f"lab_host_context_switches_per_second{{{H}}}"], 8, w=8)
    b.ts("Agent scan time", [f"lab_host_scan_milliseconds{{{H}}}"], 16, w=8, unit="ms")
    b.down(8)
    b.row("Host: $host", repeat="host")
    h = 'host="$host"'
    b.ts("CPU and load", [f"lab_host_cpu_ratio{{{h}}}", f"lab_host_load1{{{h}}}"], 0, w=8, legend="{{__name__}}")
    b.ts("Memory used", [f"1 - lab_host_memory_available_bytes{{{h}}} / lab_host_memory_total_bytes{{{h}}}"], 8, w=8, unit="percentunit")
    b.ts("Temperatures (CPU zones + GPU)", [f"lab_host_temperature_celsius{{{h}}}", f"lab_gpu_temperature_celsius{{{h}}}"], 16, w=8, unit="celsius", legend="{{sensor}}{{name}}")
    b.down(8)
    b.ts("Top services by CPU", [f'topk(10, lab_service_cpu_cores{{{h},kind!="rest"}})'], 0, w=8, legend="{{service}}", stack=True)
    b.ts("Network", [f"lab_host_network_receive_bytes_per_second{{{h}}}", f"-lab_host_network_transmit_bytes_per_second{{{h}}}"], 8, w=8, unit="Bps", legend="{{iface}}")
    b.ts("Disk I/O", [f"lab_host_disk_read_bytes_per_second{{{h}}}", f"-lab_host_disk_write_bytes_per_second{{{h}}}"], 16, w=8, unit="Bps", legend="{{device}}")
    b.down(8)
    templ = [
        {"name": "host", "label": "Host", "type": "query", "datasource": PROM, "query": {"query": "label_values(lab_host_up, host)", "refId": "h"},
         "definition": "label_values(lab_host_up, host)", "refresh": 2, "multi": True, "includeAll": True, "current": {"text": "All", "value": "$__all"}, "sort": 1},
        {"name": "service", "label": "Service", "type": "query", "datasource": PROM, "query": {"query": 'label_values(lab_service_cpu_cores{host=~"$host"}, service)', "refId": "s"},
         "definition": 'label_values(lab_service_cpu_cores{host=~"$host"}, service)', "refresh": 2, "multi": True, "includeAll": True, "current": {"text": "All", "value": "$__all"}, "sort": 1},
        {"name": "search", "label": "Log filter (regex)", "type": "textbox", "query": "", "current": {"text": "", "value": ""}},
    ]
    ann = [{"name": "Detections", "datasource": LOKI, "enable": True, "iconColor": "red", "expr": '{job="labxdr", kind="detection", severity=~"HIGH|MED"}', "titleFormat": "{{host}}"},
           {"name": "Actions and approvals", "datasource": LOKI, "enable": True, "iconColor": "blue", "expr": '{job="labxdr", kind=~"action|approval"}', "titleFormat": "{{host}}"},
           {"name": "Agents (online/offline/reboot)", "datasource": LOKI, "enable": False, "iconColor": "orange", "expr": '{job="labxdr", kind="agent"}', "titleFormat": "{{host}}"}]
    write("lab-activity.json", "Lab activity", "lab-activity", b, templ, ann, tags=("lab", "xdr", "activity"))


HOST_TEMPLATE = lambda name, label, query, multi: {
    "name": name, "label": label, "type": "query", "datasource": PROM, "query": {"query": query, "refId": "A"}, "refresh": 2,
    "sort": 1, "multi": multi, "includeAll": multi, "current": {}, "hide": 0}
GB = 1024 ** 3


def hardware(b, h, with_status=True):
    """One host's panels; h is a PromQL label selector value (e.g. "$host")."""
    sel = f'host="{h}"'
    if with_status:
        b.stat("Agent", f'max(lab_host_up{{{sel}}})', 0, thresholds=[{"color": "red", "value": None}, {"color": "green", "value": 1}], w=3)
        b.stat("Uptime", f'max(lab_host_uptime_seconds{{{sel}}})', 3, unit="s", w=3)
        b.stat("CPU", f'max(lab_host_cpu_ratio{{{sel}}})', 6, unit="percentunit", thresholds=[{"color": "green", "value": None}, {"color": "orange", "value": 0.7}, {"color": "red", "value": 0.9}], w=3)
        b.stat("Memory used", f'1 - max(lab_host_memory_available_bytes{{{sel}}}) / max(lab_host_memory_total_bytes{{{sel}}})', 9, unit="percentunit",
               thresholds=[{"color": "green", "value": None}, {"color": "orange", "value": 0.8}, {"color": "red", "value": 0.95}], w=3)
        b.stat("Fullest disk", f'max(1 - lab_host_disk_free_bytes{{{sel}}} / lab_host_disk_size_bytes{{{sel}}})', 12, unit="percentunit",
               thresholds=[{"color": "green", "value": None}, {"color": "orange", "value": 0.8}, {"color": "red", "value": 0.9}], w=3)
        b.stat("Hottest sensor", f'max(lab_host_temperature_celsius{{{sel}}})', 15, unit="celsius",
               thresholds=[{"color": "green", "value": None}, {"color": "orange", "value": 70}, {"color": "red", "value": 85}], w=3)
        b.stat("GPU", f'max(lab_gpu_temperature_celsius{{{sel}}})', 18, unit="celsius",
               thresholds=[{"color": "green", "value": None}, {"color": "orange", "value": 78}, {"color": "red", "value": 90}], w=3)
        b.stat("Failed units", f'max(lab_host_failed_units{{{sel}}})', 21, thresholds=red(1), w=3)
        b.down(4)
    b.ts("CPU usage", [f'lab_host_cpu_ratio{{{sel}}}'], 0, w=8, unit="percentunit", legend="CPU busy", desc="CPU busy ratio between two agent polls")
    b.ts("Memory", [f'lab_host_memory_total_bytes{{{sel}}} - lab_host_memory_available_bytes{{{sel}}}', f'lab_host_memory_total_bytes{{{sel}}}'], 8, w=8, unit="bytes", legend="{{__name__}}")
    b.ts("Temperatures", [f'lab_host_temperature_celsius{{{sel}}}', f'lab_gpu_temperature_celsius{{{sel}}}'], 16, w=8, unit="celsius", legend="{{sensor}}{{name}}")
    b.down(8)
    b.ts("GPU utilisation and fan", [f'lab_gpu_utilization_ratio{{{sel}}}', f'lab_gpu_fan_ratio{{{sel}}}'], 0, w=8, unit="percentunit", legend="{{name}} {{__name__}}")
    b.ts("GPU memory and power", [f'lab_gpu_memory_used_bytes{{{sel}}} / {GB}', f'lab_gpu_power_watts{{{sel}}}'], 8, w=8, legend="{{name}} {{__name__}}",
         desc="memory in GiB, power in watts")
    b.ts("Disk used", [f'1 - lab_host_disk_free_bytes{{{sel}}} / lab_host_disk_size_bytes{{{sel}}}'], 16, w=8, unit="percentunit", legend="{{mount}}")
    b.down(8)
    b.ts("Network", [f'lab_host_network_receive_bytes_per_second{{{sel}}}', f'-lab_host_network_transmit_bytes_per_second{{{sel}}}'], 0, w=8, unit="Bps",
         legend="{{iface}} {{__name__}}", desc="receive up, transmit down")
    b.ts("Disk I/O", [f'lab_host_disk_read_bytes_per_second{{{sel}}}', f'-lab_host_disk_write_bytes_per_second{{{sel}}}'], 8, w=8, unit="Bps",
         legend="{{device}} {{__name__}}", desc="read up, write down")
    b.ts("Busiest services (CPU)", [f'topk(8, lab_service_cpu_cores{{{sel}}})'], 16, w=8, legend="{{service}}", desc="systemd units, containers, CTs/VMs, user:command")
    b.down(8)


def hosts():
    b = Board()
    b.row("$host", repeat="host")
    hardware(b, "$host")
    templ = [HOST_TEMPLATE("host", "Host", "label_values(lab_host_up, host)", True)]
    write("lab-hosts.json", "Lab hosts", "lab-hosts", b, templ, tags=("lab", "hosts"))


def server():
    b = Board()
    b.row("The server: $server (the host running the lab stack)")
    hardware(b, "$server")
    b.row("The lab stack's containers on it")
    lab = 'host="$server", kind="docker", service=~"lab-.*"'
    b.ts("Containers: CPU (cores)", [f'lab_service_cpu_cores{{{lab}}}'], 0, w=12, legend="{{service}}", stack=True)
    b.ts("Containers: memory", [f'lab_service_memory_bytes{{{lab}}}'], 12, w=12, unit="bytes", legend="{{service}}", stack=True)
    b.down(8)
    b.ts("Everything else on the server (CPU, cores)", [f'topk(8, lab_service_cpu_cores{{host="$server", service!~"lab-.*"}})'], 0, w=12, legend="{{service}}")
    b.ts("Everything else on the server (memory)", [f'topk(8, lab_service_memory_bytes{{host="$server", service!~"lab-.*"}})'], 12, w=12, unit="bytes", legend="{{service}}")
    b.down(8)
    templ = [HOST_TEMPLATE("server", "Server", 'label_values(lab_service_cpu_cores{kind="docker", service=~"lab-labxdr-[0-9]+"}, host)', False)]
    write("lab-server.json", "Lab server", "lab-server", b, templ, tags=("lab", "hosts", "server"))


if __name__ == "__main__":
    overview()
    activity()
    hosts()
    server()

#!/usr/bin/env python3
"""Generates dashboards/lab-stack.json, the "Lab stack" Grafana dashboard: every service of the deploy/ compose stack
(state, health, CPU, memory, exits, OOM kills), Prometheus' scrape targets and firing alerts, and the admin panel's
own activity. Edit this file, not the JSON: the admin tests check that every metric used here is exported."""
import json
import os

DS = {"type": "prometheus", "uid": "lab-prometheus"}
_id = [0]


def nid():
    _id[0] += 1
    return _id[0]


def target(expr, legend=None, instant=False):
    t = {"refId": "A", "expr": expr, "datasource": DS}
    if legend:
        t["legendFormat"] = legend
    if instant:
        t["instant"] = True
    return t


def row(title, y):
    return {"type": "row", "title": title, "id": nid(), "collapsed": False, "gridPos": {"h": 1, "w": 24, "x": 0, "y": y}, "panels": []}


def stat(title, expr, x, y, w=4, unit="none", steps=None, desc=""):
    return {"type": "stat", "title": title, "description": desc, "id": nid(), "datasource": DS, "targets": [target(expr)],
            "gridPos": {"h": 4, "w": w, "x": x, "y": y},
            "options": {"reduceOptions": {"calcs": ["lastNotNull"]}, "colorMode": "background", "graphMode": "none"},
            "fieldConfig": {"defaults": {"unit": unit, "thresholds": {"mode": "absolute", "steps": steps or [{"color": "green", "value": None}]}}, "overrides": []}}


def timeline(title, expr, legend, x, y, w=12, h=8, mapping=None):
    return {"type": "state-timeline", "title": title, "id": nid(), "datasource": DS, "targets": [target(expr, legend)],
            "gridPos": {"h": h, "w": w, "x": x, "y": y},
            "options": {"showValue": "never", "mergeValues": True, "rowHeight": 0.8},
            "fieldConfig": {"defaults": {"mappings": mapping or [], "color": {"mode": "thresholds"},
                                         "thresholds": {"mode": "absolute", "steps": [{"color": "red", "value": None}, {"color": "green", "value": 1}]}},
                            "overrides": []}}


def series(title, expr, legend, x, y, w=12, h=8, unit="none", stack=False):
    return {"type": "timeseries", "title": title, "id": nid(), "datasource": DS, "targets": [target(expr, legend)],
            "gridPos": {"h": h, "w": w, "x": x, "y": y},
            "fieldConfig": {"defaults": {"unit": unit, "custom": {"fillOpacity": 10, "stacking": {"mode": "normal" if stack else "none"}}}, "overrides": []},
            "options": {"legend": {"displayMode": "table", "placement": "right", "calcs": ["lastNotNull", "max"]}, "tooltip": {"mode": "multi"}}}


UPDOWN = [{"type": "value", "options": {"0": {"text": "down", "color": "red"}, "1": {"text": "up", "color": "green"}}}]
RED = [{"color": "green", "value": None}, {"color": "red", "value": 1}]


def build():
    p = []
    p.append(row("The stack at a glance", 0))
    p.append(stat("Services running", "count(lab_stack_container_running == 1) or vector(0)", 0, 1, desc="containers of the deploy/ project that run"))
    p.append(stat("Not running", "count(lab_stack_container_running == 0 unless on(service) lab_stack_container_optional == 1) or vector(0)", 4, 1, steps=RED))
    p.append(stat("Unhealthy", "count(lab_stack_container_healthy == 0) or vector(0)", 8, 1, steps=RED))
    p.append(stat("Crashes (1 h)", "sum(increase(lab_stack_container_events_total{event=\"crash\"}[1h])) or vector(0)", 12, 1, steps=RED,
                  desc="non-zero exits; a stop or restart is not a crash"))
    p.append(stat("Alerts firing", "count(ALERTS{alertstate=\"firing\"}) or vector(0)", 16, 1, steps=RED))
    p.append(stat("Scrape targets down", "count(up == 0) or vector(0)", 20, 1, steps=RED))
    p.append(row("Services", 5))
    p.append(timeline("Running", "lab_stack_container_running", "{{service}}", 0, 6, mapping=UPDOWN))
    p.append(timeline("Health check answers", "lab_stack_http_up", "{{service}}", 12, 6, mapping=UPDOWN))
    p.append(series("CPU (cores)", "lab_stack_container_cpu_cores", "{{service}}", 0, 14, unit="none", stack=True))
    p.append(series("Memory", "lab_stack_container_memory_bytes", "{{service}}", 12, 14, unit="bytes", stack=True))
    p.append(series("Memory use of its limit", "lab_stack_container_memory_bytes / lab_stack_container_memory_limit_bytes", "{{service}}", 0, 22, unit="percentunit"))
    p.append(series("Crashes, OOM kills and restarts (per hour)", "increase(lab_stack_container_events_total{event=~\"crash|oom|restart\"}[1h])", "{{service}} {{event}}", 12, 22))
    p.append(row("Monitoring itself", 30))
    p.append(timeline("Prometheus scrape targets", "up", "{{job}}", 0, 31, mapping=UPDOWN))
    p.append(series("Scrape duration", "scrape_duration_seconds", "{{job}}", 12, 31, unit="s"))
    p.append(row("Admin panel", 39))
    p.append(series("Changes made in the panel (per hour)", "increase(lab_admin_actions_total[1h])", "actions", 0, 40, w=8))
    p.append(series("Settings saved (per hour)", "increase(lab_admin_config_changes_total[1h])", "saves", 8, 40, w=8))
    p.append(series("Sign-ins (per hour)", "increase(lab_admin_logins_total[1h])", "{{result}}", 16, 40, w=8))
    p.append(stat("Audit log intact", "lab_admin_audit_chain_ok", 0, 48, w=6, steps=[{"color": "red", "value": None}, {"color": "green", "value": 1}]))
    p.append(stat("Docker proxy reachable", "lab_stack_docker_up", 6, 48, w=6, steps=[{"color": "red", "value": None}, {"color": "green", "value": 1}]))
    p.append(stat("Settings can be saved", "lab_admin_overrides_writable", 12, 48, w=6, steps=[{"color": "red", "value": None}, {"color": "green", "value": 1}]))
    return {"title": "Lab stack", "uid": "lab-stack", "tags": ["lab", "stack"], "timezone": "browser", "schemaVersion": 39,
            "time": {"from": "now-24h", "to": "now"}, "refresh": "1m", "editable": False, "panels": p,
            "description": "Every service of the deploy/ compose stack, as the admin panel sees it, plus Prometheus' own health."}


if __name__ == "__main__":
    out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "dashboards", "lab-stack.json")
    with open(out, "w") as fh:
        json.dump(build(), fh, indent=1, sort_keys=True)
        fh.write("\n")
    print(out)

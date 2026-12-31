"""Resources: storage, RAM and bloat. The agent measures (labagent Resources.scan every resources.scan_minutes, plus the
disk / memory / per-service numbers of every poll); this keeps a small hourly history per host and turns both into
recommendations: what is eating the disk, whether it can go and how, when a disk will be full, which service holds
memory while idle or keeps growing, stale swap.

A recommendation: {id, host, area, severity, title, detail, bytes (what it would free, or null), risk, how}.
  risk  safe     caches and rebuildable data: the command loses nothing you need
        review   probably unused, but look first (unused images, old kernels, big files, a model nobody loaded lately)
        careful  holds data (volumes, VM disks): only you know
Nothing here deletes anything. MED and HIGH become lab.audit/1 findings (area "resources") in
reports/<host>/_resources.json, so they reach "Needs you" and the digest like runtime detections; the rest is on the
console's Resources page (GET /api/v1/resources).
"""
import hashlib, math, re, time

GIB = 1 << 30
DEFAULTS = {
    "enabled": True,
    "scan_minutes": 360,            # the agent's bloat scan (it only measures)
    "sample_minutes": 60,           # history resolution
    "disk_days": 14, "mem_hours": 48,
    "min_bytes": 500 << 20,         # smaller reclaimable places are not worth a line
    "forecast_days": 7, "warn_days": 14, "high_days": 3, "min_fit": 0.6,
    "disk_hot_ratio": 0.85,         # above this, a safe fix becomes MED (it is what you want to run now)
    "idle_bytes": GIB, "idle_ram_ratio": 0.10, "idle_cores": 0.02, "idle_hours": 24,
    "leak_bytes": 500 << 20, "leak_ratio": 0.5, "leak_hours": 12, "leak_fit": 0.8,
    "swap_ratio": 0.5,
    "big_age_days": 90,
}
RISK = ("safe", "review", "careful")
AREAS = {   # area: (risk, title, how on Linux)
    "docker.images": ("review", "unused Docker images", "docker image prune -a --filter until=720h  (keeps images in use; `docker image prune` alone removes only dangling ones)"),
    "docker.buildcache": ("safe", "Docker build cache", "docker builder prune"),
    "docker.containers": ("review", "stopped Docker containers", "docker ps -a --filter status=exited; docker container prune"),
    "docker.volumes": ("careful", "Docker volumes no container uses", "docker volume ls -f dangling=true; inspect each, then docker volume rm NAME (it deletes data)"),
    "docker.logs": ("review", "a container's log", "cap it: \"log-opts\": {\"max-size\": \"50m\", \"max-file\": \"3\"} in /etc/docker/daemon.json (or the service's compose `logging:`), then recreate the container"),
    "journal": ("safe", "systemd journal", "journalctl --vacuum-size=500M  (and SystemMaxUse=500M in /etc/systemd/journald.conf)"),
    "logs": ("review", "rotated logs in /var/log", "check logrotate keeps few enough; old ones: find /var/log -type f \\( -name '*.gz' -o -name '*.[0-9]' \\) -mtime +30 -delete"),
    "apt": ("safe", "apt package cache", "apt-get clean"),
    "coredumps": ("review", "core dumps", "coredumpctl list; then remove what you will not debug from /var/lib/systemd/coredump"),
    "tmp": ("review", "temp files older than 7 days", "find /tmp /var/tmp -xdev -type f -mtime +7 -delete  (stop anything using them first)"),
    "kernels": ("review", "old kernels", "apt autoremove --purge  (keeps the running kernel and one fallback)"),
    "cache.pip": ("safe", "pip cache", "pip cache purge"),
    "cache.npm": ("safe", "npm cache", "npm cache clean --force"),
    "cache.uv": ("safe", "uv cache", "uv cache clean"),
    "cache.yarn": ("safe", "yarn cache", "yarn cache clean"),
    "cache.pnpm": ("safe", "pnpm store", "pnpm store prune"),
    "cache.go-build": ("safe", "Go build cache", "go clean -cache"),
    "cache.torch": ("review", "PyTorch hub cache", "remove unused models from ~/.cache/torch/hub"),
    "cache.huggingface": ("review", "Hugging Face cache", "hf cache scan, then hf cache delete (pick the revisions you no longer use)"),
    "cache.ms-playwright": ("safe", "Playwright browsers", "npx playwright uninstall --all  (reinstalls on next use)"),
    "cache.puppeteer": ("safe", "Puppeteer browsers", "rm -rf ~/.cache/puppeteer  (reinstalls on next use)"),
    "cache.bazel": ("safe", "Bazel cache", "bazel clean --expunge"),
    "cache.pypoetry": ("safe", "Poetry cache", "poetry cache clear --all ."),
    "cache.thumbnails": ("safe", "thumbnail cache", "rm -rf ~/.cache/thumbnails"),
    "cache.other": ("review", "other caches in ~/.cache", "du -sh ~/.cache/* | sort -h; remove what belongs to programs you no longer use"),
    "trash": ("safe", "Trash", "gio trash --empty"),
    "hf.model": ("review", "a cached Hugging Face model", "hf cache delete  (pick it), if you no longer load it from the cache"),
    "hf.orphans": ("safe", "Hugging Face blobs no cached model links to", "hf cache scan shows them as detached; hf cache delete, or remove them from hub/blobs"),
    "win.temp": ("safe", "Temp folders", "Settings > System > Storage > Temporary files (or cleanmgr /sageset:1 then /sagerun:1)"),
    "win.update": ("review", "Windows Update downloads", "Dism /Online /Cleanup-Image /StartComponentCleanup; then Disk Cleanup > Windows Update Cleanup"),
    "win.recycle": ("review", "Recycle Bin", "Clear-RecycleBin -Force  (PowerShell, as the owner)"),
    "win.vhdx": ("review", "WSL / Docker Desktop virtual disk", "they never shrink on their own: wsl --shutdown, then Optimize-VHD -Path FILE -Mode Full (Hyper-V) or diskpart: select vdisk file=FILE, compact vdisk"),
}
SEVS = ("INFO", "LOW", "MED", "HIGH")
LABEL = re.compile(r"[^A-Za-z0-9 _.,:;@+()/\\~=-]")


def _num(x, lo=0, hi=1e18):
    return float(x) if isinstance(x, (int, float)) and not isinstance(x, bool) and lo <= x <= hi else None


def _lab(x, n=160):
    return LABEL.sub("", str(x or ""))[:n]


def clean(r):
    """The agent's scan is untrusted input: known areas, bounded numbers, short labels."""
    if not isinstance(r, dict):
        return None
    items = []
    for i in (r.get("items") or [])[:80]:
        if not isinstance(i, dict) or i.get("area") not in AREAS or not _num(i.get("bytes")):
            continue
        it = {"area": i["area"], "place": _lab(i.get("place")), "bytes": int(i["bytes"]), "mount": _lab(i.get("mount"), 60),
              "reclaimable": int(_num(i.get("reclaimable")) or 0) if i.get("reclaimable") is not None else None,
              "files": int(_num(i.get("files"), 0, 1e9) or 0), "truncated": bool(i.get("truncated"))}
        if _num(i.get("age_days"), 0, 1e5) is not None:
            it["age_days"] = int(i["age_days"])
        if i.get("unused"):
            it["unused"] = True
        if isinstance(i.get("active"), str):
            it["active"] = _lab(i["active"], 8)
        items.append(it)
    big = [{"place": _lab(b.get("place")), "bytes": int(b["bytes"]), "age_days": int(_num(b.get("age_days"), 0, 1e5) or 0), "mount": _lab(b.get("mount"), 60)}
           for b in (r.get("big") or [])[:20] if isinstance(b, dict) and _num(b.get("bytes"))]
    return {"at": int(_num(r.get("at"), 0, 4e9) or time.time()), "items": items, "big": big, "truncated": bool(r.get("truncated")),
            "scan_ms": int(_num(r.get("scan_ms"), 0, 1e8) or 0)}


def fit(points):
    """Least squares over [(t, y)]: (slope per second, r^2); (None, 0) with fewer than 3 points or no spread."""
    n = len(points)
    if n < 3:
        return None, 0.0
    mt = sum(p[0] for p in points) / n
    my = sum(p[1] for p in points) / n
    sxx = sum((p[0] - mt) ** 2 for p in points)
    syy = sum((p[1] - my) ** 2 for p in points)
    sxy = sum((p[0] - mt) * (p[1] - my) for p in points)
    if sxx <= 0:
        return None, 0.0
    slope = sxy / sxx
    r2 = (sxy * sxy) / (sxx * syy) if syy > 0 else 1.0
    return slope, r2


def size(b):
    b = float(b or 0)
    for u in ("B", "KB", "MB", "GB", "TB"):
        if b < 1024 or u == "TB":
            return f"{b:.0f} {u}" if u in ("B", "KB") else f"{b:.1f} {u}"
        b /= 1024


class Resources:
    def __init__(self, cfg):
        self.cfg = dict(DEFAULTS, **(cfg.get("resources") or {}))

    # -- history (called on every poll, under the store lock)
    def sample(self, hs, stats, now=None):
        now = now or time.time()
        h = hs.setdefault("res_hist", {"at": 0, "disk": {}, "svc": {}})
        if now - h.get("at", 0) < self.cfg["sample_minutes"] * 60 * 0.95:
            return False
        h["at"] = now
        keep_d, keep_m = now - self.cfg["disk_days"] * 86400, now - self.cfg["mem_hours"] * 3600
        for d in stats.get("disks") or []:
            if d.get("mount") and d.get("free") is not None and d.get("size"):
                h["disk"].setdefault(d["mount"], []).append([int(now), d["free"], d["size"]])
        for m in list(h["disk"]):
            h["disk"][m] = [p for p in h["disk"][m] if p[0] >= keep_d][-int(self.cfg["disk_days"] * 24 * 1.1):]
            if not h["disk"][m]:
                del h["disk"][m]
        svcs = sorted(((stats.get("runtime") or {}).get("services") or []), key=lambda s: -(s.get("mem") or 0))
        for s in [s for s in svcs if s.get("kind") not in ("rest", "kernel") and s.get("name")][:30]:
            h["svc"].setdefault(s["name"], []).append([int(now), s.get("mem") or 0, s.get("cpu")])
        for n in list(h["svc"]):
            h["svc"][n] = [p for p in h["svc"][n] if p[0] >= keep_m][-int(self.cfg["mem_hours"] * 1.1):]
            if not h["svc"][n]:
                del h["svc"][n]
        if len(h["svc"]) > 60:      # services that came and went: keep the 60 with the newest samples
            for n in sorted(h["svc"], key=lambda n: h["svc"][n][-1][0])[:-60]:
                del h["svc"][n]
        return True

    def forecast(self, hs, now=None):
        """{mount: days until full} for disks filling steadily (fit over forecast_days, >= 24 h of samples)."""
        now = now or time.time()
        out = {}
        for m, pts in ((hs.get("res_hist") or {}).get("disk") or {}).items():
            pts = [p for p in pts if p[0] >= now - self.cfg["forecast_days"] * 86400]
            if len(pts) < 12 or pts[-1][0] - pts[0][0] < 86400:
                continue
            slope, r2 = fit([(p[0], p[1]) for p in pts])
            if slope is None or slope >= 0 or r2 < self.cfg["min_fit"]:
                continue
            drop = pts[0][1] - pts[-1][1]
            steps = [a[1] - b[1] for a, b in zip(pts, pts[1:])]
            if drop <= 0 or max(steps) > 0.5 * drop:
                continue            # one big copy is an event, not a trend: the forecast needs a steady fill
            out[m] = round(pts[-1][1] / -slope / 86400, 1)
        return out

    # -- recommendations
    def recommend(self, host, hs, now=None):
        now = now or time.time()
        c, out = self.cfg, []
        s = hs.get("stats") or {}
        disks = {d["mount"]: d for d in s.get("disks") or [] if d.get("mount") and d.get("size")}
        used = {m: 1 - (d.get("free") or 0) / d["size"] for m, d in disks.items()}
        hot = {m for m, u in used.items() if u >= c["disk_hot_ratio"]}

        def add(area, sev, title, detail, nbytes, risk, how, key=""):
            rid = hashlib.sha256(f"{host}|res|{area}|{key}".encode()).hexdigest()[:12]
            out.append({"id": rid, "host": host, "area": area, "severity": sev, "title": title, "detail": detail,
                        "bytes": int(nbytes) if nbytes else None, "risk": risk, "how": how})

        for m, days in sorted(self.forecast(hs, now).items()):
            if days < c["warn_days"]:
                d = disks.get(m) or {}
                add("disk.forecast", "HIGH" if days < c["high_days"] else "MED", f"{m} will be full in about {days:g} day(s)",
                    f"{size(d.get('free'))} free of {size(d.get('size'))}, shrinking steadily over the last {c['forecast_days']} days. "
                    "The reclaimable places below are the first things to look at.", None, "review",
                    "find what grows: du -xh --max-depth=2 " + m + " | sort -h | tail -20", m)
        for m in sorted(hot):
            if not any(r["area"] == "disk.forecast" and r["title"].startswith(m + " ") for r in out):
                d = disks[m]
                add("disk.full", "MED" if used[m] < 0.95 else "HIGH", f"{m} is {used[m] * 100:.0f}% full",
                    f"{size(d.get('free'))} free of {size(d.get('size'))}.", None, "review", "du -xh --max-depth=2 " + m + " | sort -h | tail -20", m)

        scan = hs.get("resources") or {}
        for it in scan.get("items") or []:
            risk, title, how = AREAS[it["area"]]
            rec = it.get("reclaimable")
            if it["area"] == "journal":
                rec = max(0, it["bytes"] - (500 << 20))
            if it["area"] == "hf.model" and not it.get("unused") and (it.get("age_days") or 0) < c["big_age_days"]:
                continue            # a model in use is not bloat
            if it["area"] == "cache.huggingface":
                continue            # measured as a whole, recommended per model (hf.model / hf.orphans): never counted twice
            if not rec or rec < c["min_bytes"]:
                continue
            on_hot = it.get("mount") in hot
            sev = "MED" if on_hot and risk == "safe" and rec >= GIB else "LOW" if on_hot or rec >= 5 * GIB else "INFO"
            detail = f"{it['place']}: {size(it['bytes'])}" + (f", {size(rec)} of it can go" if rec != it["bytes"] else "")
            if it.get("age_days") is not None:
                detail += f", last used {it['age_days']} day(s) ago" if it["area"] == "hf.model" else ""
            if it.get("unused"):
                detail += " (no files left in its snapshots: nothing can load it)"
            if on_hot:
                detail += f"; {it['mount']} is {used[it['mount']] * 100:.0f}% full"
            if it.get("truncated"):
                detail += " (scan stopped early: at least this much)"
            add(it["area"], sev, title, detail, rec, risk, how, it["place"])
        for it in scan.get("items") or []:     # informative, nothing to reclaim directly
            if it["area"] == "win.vhdx" and it["bytes"] >= 20 * GIB:
                add("win.vhdx", "INFO", AREAS["win.vhdx"][1], f"{it['place']}: {size(it['bytes'])} (only compacting shows how much is free inside)",
                    None, "review", AREAS["win.vhdx"][2], it["place"])

        groups = {}
        for b in scan.get("big") or []:
            groups.setdefault((b["place"].rsplit("/", 1)[-1].lower(), b["bytes"] // (1 << 20)), []).append(b)
        for (name, _), bs in sorted(groups.items()):
            if len(bs) > 1:
                add("dupes", "LOW", f"the same file {len(bs)} times", f"{bs[0]['place'].rsplit('/', 1)[-1]} ({size(bs[0]['bytes'])} each): "
                    + ", ".join(b["place"] for b in bs[:5]), bs[0]["bytes"] * (len(bs) - 1), "review",
                    "compare them (sha256sum), keep one and point the others at it (a symlink or one models dir)", name)
        for b in scan.get("big") or []:
            if b["age_days"] >= c["big_age_days"] and not any(len(v) > 1 and b in v for v in groups.values()):
                add("big", "INFO", "a large file not changed in a while", f"{b['place']}: {size(b['bytes'])}, unchanged for {b['age_days']} days",
                    b["bytes"], "review", "keep it, move it to the fileserver, or delete it", b["place"])

        self._memory(host, hs, s, add, now)
        out.sort(key=lambda r: (-SEVS.index(r["severity"]), -(r["bytes"] or 0), r["title"]))
        return out

    def _memory(self, host, hs, s, add, now):
        c = self.cfg
        total, avail = s.get("mem_total") or 0, s.get("mem_avail")
        st, sf = s.get("swap_total") or 0, s.get("swap_free")
        if st and sf is not None and total and avail is not None:
            su = (st - sf) / st
            if su >= c["swap_ratio"] and avail / total >= 0.3:
                add("swap.stale", "INFO", f"{su * 100:.0f}% of swap in use while RAM has room", f"{size(st - sf)} swapped out, {size(avail)} RAM available: "
                    "pages swapped out under an old peak. Harmless, but slow when touched.", None, "safe",
                    "when the host is quiet: swapoff -a && swapon -a  (needs the swapped amount free in RAM)")
            elif su >= c["swap_ratio"] and avail / total < 0.10:
                add("swap.pressure", "MED", "memory pressure: swap busy and little RAM left", f"{size(st - sf)} in swap, {size(avail)} RAM available.",
                    None, "review", "see the top memory holders below; stop or limit one (docker update --memory / systemd MemoryMax=)")
        for name, pts in ((hs.get("res_hist") or {}).get("svc") or {}).items():
            recent = [p for p in pts if p[0] >= now - c["idle_hours"] * 3600]
            cpus = [p[2] for p in recent if p[2] is not None]
            if len(recent) >= 12 and cpus and recent[-1][0] - recent[0][0] >= c["idle_hours"] * 3600 * 0.75:
                mem = sum(p[1] for p in recent) / len(recent)
                if mem >= max(c["idle_bytes"], c["idle_ram_ratio"] * total) and sum(cpus) / len(cpus) < c["idle_cores"]:
                    low = total and avail is not None and avail / total < 0.15
                    add("mem.idle", "LOW" if low else "INFO", f"{name} holds {size(mem)} while idle",
                        f"under {c['idle_cores'] * 100:.0f}% of a core on average for {c['idle_hours']} h. "
                        + ("RAM is short on this host." if low else ""), int(mem), "review",
                        "stop it when unused (or let it unload: llama-server/ollama keep_alive, a systemd socket unit)", name)
            grow = [p for p in pts if p[0] >= now - c["mem_hours"] * 3600]
            if len(grow) >= 8 and grow[-1][0] - grow[0][0] >= c["leak_hours"] * 3600:
                slope, r2 = fit([(p[0], p[1]) for p in grow])
                first, last = grow[0][1], grow[-1][1]
                if slope and slope > 0 and r2 >= c["leak_fit"] and last - first >= c["leak_bytes"] and first and (last - first) / first >= c["leak_ratio"]:
                    hours = (grow[-1][0] - grow[0][0]) / 3600
                    add("mem.growth", "MED", f"{name} keeps growing: {size(first)} to {size(last)} in {hours:.0f} h",
                        f"a steady climb (fit r2 {r2:.2f}), about {size(slope * 3600)} per hour: a leak, or a cache without a limit.", None, "review",
                        "restart it at a quiet time, and give it a limit (docker update --memory / systemd MemoryMax=)", name)

    # -- what the console and the metrics read
    def view(self, host, hs, now=None):
        now = now or time.time()
        s = hs.get("stats") or {}
        recs = self.recommend(host, hs, now)
        fc = self.forecast(hs, now)
        top = sorted([x for x in ((s.get("runtime") or {}).get("services") or []) if x.get("kind") not in ("rest", "kernel")], key=lambda x: -(x.get("mem") or 0))[:8]
        scan = hs.get("resources") or {}
        return {"host": host, "scan_at": scan.get("at"), "scan_ms": scan.get("scan_ms"), "scan_truncated": scan.get("truncated"),
                "disks": [dict(d, days_to_full=fc.get(d["mount"])) for d in s.get("disks") or []],
                "mem_total": s.get("mem_total"), "mem_avail": s.get("mem_avail"), "swap_total": s.get("swap_total"), "swap_free": s.get("swap_free"),
                "top_mem": [{"name": x["name"], "kind": x.get("kind"), "mem": x.get("mem"), "cpu": x.get("cpu")} for x in top],
                "places": sorted(scan.get("items") or [], key=lambda i: -i["bytes"])[:40],
                "reclaimable": sum(r["bytes"] or 0 for r in recs if r["risk"] in ("safe", "review") and not r["area"].startswith(("mem.", "big"))),
                "recommendations": recs}

    @staticmethod
    def findings(recs):
        return sorted(({"id": r["id"], "severity": r["severity"], "area": "resources", "text": f"{r['title']}: {r['detail']}"[:400], "fix": r["how"][:300]}
                       for r in recs if r["severity"] in ("MED", "HIGH")), key=lambda f: f["id"])

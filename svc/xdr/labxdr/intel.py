"""Threat intelligence for runtime detections: known-bad addresses and file reputations, from free sources.

Addresses. Blocklists are downloaded (no key) and matched here, in the lab; no address the hosts talk to is ever sent
out. abuse.ch Feodo Tracker (botnet C2 servers) and Spamhaus DROP (hijacked netblocks run by criminals).

Files. Only for executables a detection already flagged (temp-dir binaries, miners, reverse shells, disguised
processes), and only their hashes: a file is never uploaded anywhere.
  - Team Cymru Malware Hash Registry, over DNS (no key): known malware or not.
  - CIRCL hashlookup (no key): a file it knows from NSRL or a distribution's packages is known-good (a false positive).
  - VirusTotal (free key, LABXDR_VT_KEY; 4 lookups a minute are allowed, so at most one every 16 s here).
  - abuse.ch MalwareBazaar (free key, LABXDR_ABUSECH_KEY): the malware family.
Lookups run on a background thread with a cache in data_dir/intel.json; a detection never waits for one (the next poll
picks the answer up).
"""
import ipaddress, json, os, queue, socket, threading, time, urllib.error, urllib.parse, urllib.request
from pathlib import Path

UA = {"User-Agent": "labxdr-intel/1 (homelab)", "Accept": "application/json"}


class Intel:
    def __init__(self, cfg, data_dir, opener=None, resolver=None, clock=time.time):
        self.c = cfg.get("intel") or {}
        self.on = bool(self.c.get("enabled", True))
        self.path = Path(data_dir) / "intel.json"
        self.open = opener or (lambda req, timeout: urllib.request.urlopen(req, timeout=timeout))
        self.resolve = resolver or socket.gethostbyname
        self.clock = clock
        self.lock = threading.Lock()
        self.q = queue.Queue(maxsize=500)
        self.cache, self.nets, self.feed_at, self.feed_err = {}, [], 0.0, {}
        self.vt_next = 0.0
        self._load()
        self.thread = None

    # ------------------------------------------------------------ state
    def _load(self):
        try:
            d = json.loads(self.path.read_text())
        except (OSError, ValueError):
            return
        self.cache = d.get("hashes") or {}
        self.feed_at = float(d.get("feed_at") or 0)
        self._set_nets(d.get("nets") or [])

    def _save(self):
        with self.lock:
            d = {"hashes": self.cache, "feed_at": self.feed_at, "nets": [[str(n), f, l] for n, f, l in self.nets]}
        try:
            tmp = self.path.with_suffix(".tmp")
            tmp.write_text(json.dumps(d))
            os.replace(tmp, self.path)
        except OSError:
            pass

    def _set_nets(self, rows):
        nets = []
        for n, feed, label in rows:
            try:
                nets.append((ipaddress.ip_network(n, strict=False), feed, label))
            except ValueError:
                continue
        nets.sort(key=lambda x: x[0].prefixlen, reverse=True)       # the most specific entry names the match
        with self.lock:
            self.nets = nets

    def start(self):
        if self.on and self.thread is None:
            self.thread = threading.Thread(target=self._run, name="intel", daemon=True)
            self.thread.start()

    # ------------------------------------------------------------ queries (never block)
    def ip_listed(self, ip):
        """(feed, label) when `ip` is on a blocklist, else None."""
        if not self.on:
            return None
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            return None
        with self.lock:
            for net, feed, label in self.nets:
                if a.version == net.version and a in net:
                    return feed, label
        return None

    def hash_verdict(self, sha256, md5=None):
        """{"verdict": malicious|known_good|unknown, "detail": text} from the cache, or None (a lookup is queued)."""
        if not self.on or not sha256:
            return None
        with self.lock:
            hit = self.cache.get(sha256)
        ttl = float(self.c.get("hash_ttl_hours", 24)) * 3600
        if hit and self.clock() - hit.get("at", 0) < ttl:
            return hit
        try:
            self.q.put_nowait((sha256, md5))
        except queue.Full:
            pass
        return hit

    def status(self):
        with self.lock:
            return {"enabled": self.on, "feed_entries": len(self.nets), "feeds_at": self.feed_at, "feed_errors": dict(self.feed_err),
                    "hashes_cached": len(self.cache), "virustotal": bool(self._key("vt_key_env")), "malwarebazaar": bool(self._key("abusech_key_env"))}

    # ------------------------------------------------------------ background work
    def _key(self, name):
        return os.environ.get(self.c.get(name) or "", "").strip()

    def _run(self):
        while True:
            try:
                if self.clock() - self.feed_at > float(self.c.get("refresh_hours", 12)) * 3600:
                    self.refresh_feeds()
                try:
                    sha256, md5 = self.q.get(timeout=60)
                except queue.Empty:
                    continue
                self.lookup(sha256, md5)
            except Exception:                    # the thread must outlive any one bad answer
                time.sleep(30)

    def _get(self, url, headers=None, data=None, timeout=20):
        req = urllib.request.Request(url, data=data, headers=dict(UA, **(headers or {})), method="POST" if data else "GET")
        with self.open(req, timeout) as r:
            return r.read(32 << 20)

    def refresh_feeds(self):
        rows, errs = [], {}
        feeds = self.c.get("feeds") or {}
        if feeds.get("feodo"):
            try:
                for e in json.loads(self._get(feeds["feodo"])):
                    if isinstance(e, dict) and e.get("ip_address"):
                        rows.append([e["ip_address"], "Feodo Tracker", f"{e.get('malware') or 'botnet'} C2"])
            except (urllib.error.URLError, OSError, ValueError) as e:
                errs["feodo"] = str(e)[:120]
        for key in ("spamhaus_drop_v4", "spamhaus_drop_v6"):
            if not feeds.get(key):
                continue
            try:
                for line in self._get(feeds[key]).decode("utf-8", "replace").splitlines():
                    try:
                        e = json.loads(line)
                    except ValueError:
                        continue
                    if isinstance(e, dict) and e.get("cidr"):
                        rows.append([e["cidr"], "Spamhaus DROP", f"hijacked or criminal network {e.get('sblid', '')}".strip()])
            except (urllib.error.URLError, OSError) as e:
                errs[key] = str(e)[:120]
        if rows or not self.nets:
            self._set_nets(rows)
        with self.lock:
            self.feed_at, self.feed_err = self.clock(), errs
        self._save()
        return len(rows)

    def lookup(self, sha256, md5=None):
        """Ask each source in turn; the first definite answer wins. Malicious beats known-good."""
        found, good = [], []
        if md5 and self.c.get("cymru", True):
            try:
                if self.resolve(f"{md5}.malware.hash.cymru.com") == "127.0.0.2":
                    found.append("Team Cymru MHR: known malware")
            except (socket.gaierror, OSError):
                pass                                # NXDOMAIN: not in the registry
        key = self._key("abusech_key_env")
        if key:
            try:
                d = json.loads(self._get("https://mb-api.abuse.ch/api/v1/", {"Auth-Key": key},
                                         urllib.parse.urlencode({"query": "get_info", "hash": sha256}).encode()))
                if d.get("query_status") == "ok" and d.get("data"):
                    found.append(f"MalwareBazaar: {(d['data'][0] or {}).get('signature') or 'known malware'}")
            except (urllib.error.URLError, OSError, ValueError, KeyError, IndexError, TypeError):
                pass
        key = self._key("vt_key_env")
        if key and self.clock() >= self.vt_next:
            self.vt_next = self.clock() + 16
            try:
                d = json.loads(self._get(f"https://www.virustotal.com/api/v3/files/{sha256}", {"x-apikey": key}))
                st = ((d.get("data") or {}).get("attributes") or {}).get("last_analysis_stats") or {}
                bad, total = int(st.get("malicious", 0)), sum(int(v) for v in st.values() if isinstance(v, int))
                if bad >= int(self.c.get("vt_min_engines", 3)):
                    found.append(f"VirusTotal: {bad}/{total} engines")
                elif total and not bad:
                    good.append(f"VirusTotal: 0/{total} engines")
            except urllib.error.HTTPError as e:
                e.close()                          # 404: VirusTotal has never seen it
            except (urllib.error.URLError, OSError, ValueError, TypeError):
                pass
        if not found and self.c.get("circl", True):
            try:
                d = json.loads(self._get(f"https://hashlookup.circl.lu/lookup/sha256/{sha256}"))
                if d.get("KnownMalicious"):
                    found.append(f"CIRCL hashlookup: known malicious ({d['KnownMalicious']})")
                else:
                    good.append(f"CIRCL hashlookup: known file {d.get('FileName') or d.get('ProductName') or ''}".strip())
            except urllib.error.HTTPError as e:
                e.close()                          # 404: not a known file
            except (urllib.error.URLError, OSError, ValueError):
                pass
        v = {"at": self.clock(), "verdict": "malicious" if found else "known_good" if good else "unknown", "detail": "; ".join(found or good)[:200]}
        with self.lock:
            self.cache[sha256] = v
            if len(self.cache) > 5000:
                for k in sorted(self.cache, key=lambda k: self.cache[k].get("at", 0))[:1000]:
                    self.cache.pop(k, None)
        self._save()
        return v

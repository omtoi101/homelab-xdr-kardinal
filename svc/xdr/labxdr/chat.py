"""Where humans are told and asked. stdlib only: plain REST, no websocket, no public endpoint needed.

  discord  bot token: posts the request, adds ✅/❌, and polls the reactions; only user ids in `approvers` count
  slack    bot token (chat:write, reactions:read, reactions:write): same flow with :white_check_mark: / :x:
  webhook  Discord or Slack incoming webhook: notify only, approve with `labxdr approve ID --code CODE` on the controller
  console  stdout / a file: notify only (tests, first runs)

An approval is a reaction by an allowlisted user id on the bot's own message. If an approver reacts both ✅ and ❌,
it counts as rejected. The bot's own reactions never count.
"""
import json, os, re, time, urllib.error, urllib.parse, urllib.request

SEV_COLOR = {"HIGH": 0xE5484D, "MED": 0xF5A524, "LOW": 0x3E9BF5, "INFO": 0x8B8D98}
UA = "DiscordBot (labxdr, 1.0)"


class ChatError(Exception):
    pass


def _http(method, url, headers=None, body=None, timeout=20, tries=3):
    data = None if body is None else json.dumps(body).encode()
    h = {"User-Agent": UA, "Accept": "application/json"}
    if data is not None:
        h["Content-Type"] = "application/json; charset=utf-8"
    h.update(headers or {})
    for attempt in range(tries):
        req = urllib.request.Request(url, data=data, method=method, headers=h)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                raw = r.read()
                return r.status, (json.loads(raw) if raw.strip() else {})
        except urllib.error.HTTPError as e:
            try:
                raw = e.read()
            finally:
                e.close()                   # the error holds the response (and its socket) open until closed
            if e.code == 429 and attempt < tries - 1:
                try:
                    wait = float(json.loads(raw or b"{}").get("retry_after", 0)) or float(e.headers.get("Retry-After", 1))
                except (ValueError, TypeError):
                    wait = 1.0
                time.sleep(min(max(wait, 0.05), 10))
                continue
            try:
                return e.code, json.loads(raw)
            except ValueError:
                return e.code, {"error": raw[:200].decode(errors="replace")}
        except (urllib.error.URLError, OSError) as e:
            if attempt < tries - 1:
                time.sleep(0.5 * (attempt + 1))
                continue
            raise ChatError(f"{method} {urllib.parse.urlsplit(url).netloc}: {getattr(e, 'reason', e)}")
    raise ChatError("rate limited")


def clean(text, n=1000):
    """Finding text comes from audited hosts: never let it ping anyone or break formatting."""
    t = str(text or "").replace("@everyone", "@​everyone").replace("@here", "@​here")
    t = re.sub(r"<[@#!&][^>]*>", "<mention removed>", t)
    return shorten(t, n)


def shorten(t, n):
    """At most n characters, cut between words and marked as cut."""
    if len(t) <= n:
        return t
    cut = t[: n - 1]
    if not t[n - 1].isspace():
        i = max(cut.rfind(" "), cut.rfind("\n"))
        cut = cut[:i] if i > n * 0.6 else cut         # one long word (a path, a URL): cut inside it
    return cut.rstrip() + "…"


def chunks(text, size=1900, most=5):
    """The text as messages of at most `size` characters, split between lines (a longer line is shortened). Past `most`
    messages the rest is left out, which the last one says; the text's last line (the console link) is always kept."""
    out, cur = [], ""
    for line in str(text).split("\n"):
        line = shorten(line, size)
        if cur and len(cur) + 1 + len(line) > size:
            out.append(cur)
            cur = line
        else:
            cur = f"{cur}\n{line}" if cur else line
    out.append(cur)
    if len(out) > most:
        end = "\n… more in the console\n" + shorten(out[-1].rsplit("\n", 1)[-1], 300)
        out = out[: most - 1] + [shorten(out[most - 1], size - len(end)) + end]
    return [c for c in out if c.strip()]


def describe(rec):
    """Plain-text pieces of an approval request, shared by every backend."""
    a, f, ai = rec["action"], rec.get("finding") or {}, rec.get("triage") or {}
    args = ", ".join(f"{k}={v}" for k, v in sorted((a.get("args") or {}).items()) if k not in ("home",)) or "-"
    title = f"[tier {a['tier']}] {a['host']}: {a['verb']}" + (" (ROLLBACK)" if rec.get("kind") == "rollback" else "")
    lines = [("Finding", f"{f.get('severity', '?')} {f.get('area', '')}: {clean(f.get('text', ''), 900)}"), ("Change", clean(args, 1000)),
             ("Why", clean(a.get("rationale", ""), 900)), ("Rollback", clean(a.get("rollback") or "none recorded", 600))]
    if ai:
        lines.append(("AI triage (advisory, cannot change the action)", clean(f"priority {ai.get('priority')}/5, risk {ai.get('risk')}, suggests {ai.get('recommend')}: {ai.get('note', '')}", 600)))
    url = rec.get("console_url") or ""
    if rec.get("reactable", True):
        lines.append(("Approve", f"react ✅ to run it once, ❌ to reject (urgent) · or decide in the console{': ' + url if url else ''} · code {rec['code']} · expires {rec.get('expires_utc', '?')}"))
    else:
        lines.append(("Decide", f"in the console{': ' + url if url else ''} ({'Lab changes' if rec.get('lane') == 'lab' else 'Needs you'}) · expires {rec.get('expires_utc', '?')} · CLI code {rec['code']}"))
    return title, lines


class Backend:
    can_approve = False

    def request(self, rec):          # -> ref dict (stored in the record)
        raise NotImplementedError

    def check(self, ref):            # -> ("approved"|"rejected", user_id) or None
        return None

    def reply(self, ref, text):
        self.notify(text)

    def notify(self, text):
        raise NotImplementedError


class Console(Backend):
    def __init__(self, cfg):
        self.file = cfg.get("file")

    def _out(self, text):
        if self.file:
            with open(self.file, "a", encoding="utf-8") as fh:
                fh.write(text.rstrip() + "\n")
        else:
            print(text, flush=True)

    def request(self, rec):
        title, lines = describe(rec)
        self._out(f"APPROVAL NEEDED {rec['action']['id']}: {title}\n" + "\n".join(f"  {k}: {v}" for k, v in lines)
                  + f"\n  -> labxdr approve {rec['action']['id']} --code {rec['code']}")
        return {"backend": "console"}

    def notify(self, text):
        self._out(text)


class Webhook(Console):
    def __init__(self, cfg):
        self.url = os.environ.get(cfg.get("url_env", ""), "")
        self.kind = cfg.get("kind", "discord")
        if not self.url:
            raise ChatError(f"webhook backend: set {cfg.get('url_env')}")

    def _out(self, text):
        for part in chunks(clean(text, 60000), 1900 if self.kind == "discord" else 3000):
            body = {"content": part, "allowed_mentions": {"parse": []}} if self.kind == "discord" else {"text": _slack_escape(part)}
            code, resp = _http("POST", self.url, body=body)
            if code >= 300:
                raise ChatError(f"webhook answered HTTP {code}")


class Discord(Backend):
    can_approve = True
    OK, NO = "✅", "❌"

    def __init__(self, cfg):
        self.api = cfg.get("api", "https://discord.com/api/v10").rstrip("/")
        self.channel = str(cfg.get("channel_id", ""))
        self.token = os.environ.get(cfg.get("token_env", ""), "")
        self.approvers = {str(x) for x in cfg.get("approvers", [])}
        if not (self.token and self.channel and self.approvers):
            raise ChatError("discord backend needs channel_id, approvers and the bot token in " + str(cfg.get("token_env")))
        self._me = None

    def _h(self):
        return {"Authorization": "Bot " + self.token}

    def me(self):
        if self._me is None:
            code, r = _http("GET", f"{self.api}/users/@me", self._h())
            if code != 200:
                raise ChatError(f"discord /users/@me HTTP {code}: check the bot token")
            self._me = str(r.get("id"))
        return self._me

    def _post(self, body):
        body.setdefault("allowed_mentions", {"parse": []})
        code, r = _http("POST", f"{self.api}/channels/{self.channel}/messages", self._h(), body)
        if code >= 300:
            raise ChatError(f"discord post HTTP {code}: {str(r)[:200]}")
        return r

    def request(self, rec):
        title, lines = describe(rec)
        sev = (rec.get("finding") or {}).get("severity", "INFO")
        emb = {"title": clean(title, 250), "color": SEV_COLOR.get(sev, 0x8B8D98),
               "fields": [{"name": k[:256], "value": shorten(v or "-", 1024), "inline": False} for k, v in lines],
               "footer": {"text": f"labxdr · action {rec['action']['id']} · only approvers count"}}
        urgent = rec.get("reactable", True)
        if not urgent:
            emb["footer"] = {"text": f"labxdr · action {rec['action']['id']} · decide in the console"}
        if rec.get("console_url"):
            emb["url"] = rec["console_url"]
        m = self._post({"content": f"{'🔴 Urgent: approval needed' if urgent and sev == 'HIGH' else 'Approval needed' if urgent else 'Waiting for your decision'}: {clean(title, 200)}", "embeds": [emb]})
        mid = str(m.get("id"))
        for e in ((self.OK, self.NO) if urgent else ()):
            _http("PUT", f"{self.api}/channels/{self.channel}/messages/{mid}/reactions/{urllib.parse.quote(e)}/@me", self._h())
        return {"backend": "discord", "channel": self.channel, "message": mid}

    def _users(self, mid, emoji):
        code, r = _http("GET", f"{self.api}/channels/{self.channel}/messages/{mid}/reactions/{urllib.parse.quote(emoji)}?limit=100", self._h())
        if code == 404:
            raise ChatError("message deleted")
        if code != 200 or not isinstance(r, list):
            return set()
        return {str(u.get("id")) for u in r}

    def check(self, ref):
        me = self.me()
        no = (self._users(ref["message"], self.NO) - {me}) & self.approvers
        if no:
            return "rejected", sorted(no)[0]
        ok = (self._users(ref["message"], self.OK) - {me}) & self.approvers
        return ("approved", sorted(ok)[0]) if ok else None

    def reply(self, ref, text):
        self._post({"content": clean(text, 1900), "message_reference": {"message_id": ref.get("message"), "fail_if_not_exists": False}})

    def notify(self, text):
        for part in chunks(clean(text, 60000)):
            self._post({"content": part})


def _slack_escape(t):
    return t.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


class Slack(Backend):
    can_approve = True
    OK, NO = "white_check_mark", "x"

    def __init__(self, cfg):
        self.api = cfg.get("api", "https://slack.com/api").rstrip("/")
        self.channel = str(cfg.get("channel", ""))
        self.token = os.environ.get(cfg.get("token_env", ""), "")
        self.approvers = {str(x) for x in cfg.get("approvers", [])}
        if not (self.token and self.channel and self.approvers):
            raise ChatError("slack backend needs channel, approvers and the bot token in " + str(cfg.get("token_env")))
        self._me = None

    def _call(self, method, body=None, query=None):
        url = f"{self.api}/{method}" + ("?" + urllib.parse.urlencode(query) if query else "")
        code, r = _http("POST" if body is not None else "GET", url, {"Authorization": "Bearer " + self.token}, body)
        if code >= 300 or not r.get("ok"):
            raise ChatError(f"slack {method}: {r.get('error', code)}")
        return r

    def me(self):
        if self._me is None:
            self._me = str(self._call("auth.test", {}).get("user_id"))
        return self._me

    def request(self, rec):
        title, lines = describe(rec)
        text = f"*{_slack_escape(clean(title, 200))}*\n" + "\n".join(f"*{_slack_escape(k)}:* {_slack_escape(v)}" for k, v in lines)
        r = self._call("chat.postMessage", {"channel": self.channel, "text": text[:3900], "unfurl_links": False, "unfurl_media": False})
        ts = r["ts"]
        ch = r.get("channel", self.channel)
        for e in (self.OK, self.NO):
            try:
                self._call("reactions.add", {"channel": ch, "timestamp": ts, "name": e})
            except ChatError:
                pass
        return {"backend": "slack", "channel": ch, "ts": ts}

    def check(self, ref):
        try:
            r = self._call("reactions.get", query={"channel": ref["channel"], "timestamp": ref["ts"], "full": "true"})
        except ChatError as e:
            if "message_not_found" in str(e):
                raise ChatError("message deleted")
            raise
        me = self.me()
        reacts = {x.get("name"): set(map(str, x.get("users", []))) for x in (r.get("message") or {}).get("reactions", [])}
        no = (reacts.get(self.NO, set()) - {me}) & self.approvers
        if no:
            return "rejected", sorted(no)[0]
        ok = (reacts.get(self.OK, set()) - {me}) & self.approvers
        return ("approved", sorted(ok)[0]) if ok else None

    def reply(self, ref, text):
        self._call("chat.postMessage", {"channel": ref["channel"], "thread_ts": ref["ts"], "text": _slack_escape(clean(text, 3000))})

    def notify(self, text):
        for part in chunks(clean(text, 60000), 3900):
            self._call("chat.postMessage", {"channel": self.channel, "text": _slack_escape(part)})


def make(cfg):
    c = cfg["chat"]
    kind = c.get("backend", "console")
    cls = {"discord": Discord, "slack": Slack, "webhook": Webhook, "console": Console}.get(kind)
    if not cls:
        raise ChatError(f"unknown chat backend {kind!r}")
    return cls(c.get(kind, {}))

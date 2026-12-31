"""Log -> tl;dr with the fewest tokens that still carry the essential facts.

Stages, cheapest first:
  1. redact secrets, strip ANSI/progress redraws, collapse repeated lines          (no model)
  2. keep only essential lines: first failures, last outcome lines, warning kinds  (no model)
  3. if that fits `llm_threshold` tokens, print it                                 (zero model calls)
  4. else the SMALLEST enabled endpoint whose context budget fits the whole thing writes the tl;dr (one call)
  5. else map (small endpoint, one call per chunk, capped) then reduce (one call)
  6. any endpoint failing -> next candidate; none left -> deterministic output. It never fails a pipeline.
"""
import hashlib
import math
import os
import re
import time

from . import config, llama, usage

ANSI = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07]*\x07")
NUMS = re.compile(r"0x[0-9a-f]+|[0-9a-f]{8,}|\d+", re.I)
STRONG = re.compile(
    r"\b(error|err|fail(?:ed|ure|ing)?|fatal|exception|traceback|panic|denied|refused|"
    r"time[d ]?-?out|critical|segfault|oom|killed|cannot|can't|unable|"
    r"exit(?:ed)?(?: with)?(?: code| status)?[ :=]*[1-9])\b", re.I)
WEAK = re.compile(r"\bwarn(?:ing)?\b", re.I)

REDACT = [
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)", re.S), "<private-key>"),
    (re.compile(r"(?i)\b(authorization\s*[:=]\s*)(?:bearer\s+|basic\s+|token\s+)?[A-Za-z0-9._~+/=-]{8,}"), r"\1<redacted>"),
    (re.compile(r"(?i)\b(bearer\s+)[A-Za-z0-9._~+/=-]{12,}"), r"\1<redacted>"),
    (re.compile(r"https://(?:discord(?:app)?\.com/api/webhooks|hooks\.slack\.com/services)/\S+"), "<webhook>"),
    (re.compile(r"(?i)\b([a-z][a-z0-9+.-]*://)[^\s/:@]+:[^\s/@]+@"), r"\1<creds>@"),
    (re.compile(r"(?i)\b([a-z0-9_.-]*(?:api[_-]?key|secret|token|passw(?:or)?d|pwd|credential|access[_-]?key)[a-z0-9_.-]*"
                r"\s*[:=]\s*)(\"[^\"]{4,}\"|'[^']{4,}'|[^\s,;\"']{8,})"), r"\1<redacted>"),
    (re.compile(r"\b(?:sk|pk|ghp|gho|ghs|ghu|github_pat|xox[abpr]|AKIA|AIza|hf|glpat)[-_A-Za-z0-9]{16,}"), "<token>"),
    (re.compile(r"\b[A-Fa-f0-9]{40,}\b"), "<hex>"),
    (re.compile(r"\b[A-Za-z0-9+/]{48,}={0,2}"), "<blob>"),
]
OVERHEAD = 220                  # tokens reserved for the system prompt + instructions of every call
MIN_BUDGET = 600                # an endpoint that can take less than this per prompt is not worth a call
WIDTH = 300

SYS = "You write terse log digests for an engineer. Facts only. No preamble, no markdown headers, no speculation."
ASK = ("In at most {words} words: 1) outcome: ok, fail or unknown; 2) first failure and probable cause; "
       "3) other distinct problems; 4) up to 3 `L<n>` refs worth reading. Quote nothing over 10 words.")
SINGLE_USER = "Log {name} ({total} lines, {errors} error lines, {warns} warnings). Essential lines follow (L<n> = line number).\n" + ASK + "\n/no_think\n\n{body}"
MAP_USER = ("Log excerpt, part {i} of {n}. List ONLY errors, failures, anomalies or state changes, one per line as "
            "`L<n>: <max 15 words>`. Max 8 lines. Reply NONE if nothing.\n/no_think\n\n{body}")
REDUCE_USER = "Notes from {n} parts of log {name} ({total} lines, {errors} error lines, {warns} warnings).\n" + ASK + "\n/no_think\n\n{body}"


# ───────────────────────── stage 1: clean ─────────────────────────
def redact(text):
    for rx, rep in REDACT:
        text = rx.sub(rep, text)
    return text


def split_lines(text):
    text = ANSI.sub("", text)
    return [ln.split("\r")[-1].rstrip() for ln in text.split("\n")]


def collapse(lines):
    """[[lineno, text, repeats, key], ...]; blanks dropped; consecutive lines equal after number normalisation merged."""
    out = []
    for i, ln in enumerate(lines, 1):
        if not ln.strip():
            continue
        key = NUMS.sub("#", ln)
        if out and out[-1][3] == key:
            out[-1][2] += 1
        else:
            out.append([i, ln, 1, key])
    return out


# ───────────────────────── stage 2: essential lines ─────────────────────────
def build_items(entries):
    """-> (items, errors, warns). item = (prio, lineno, rendered). Lower prio = more essential."""
    n = len(entries)
    prio, suffix = {}, {}

    def mark(i, p):
        if 0 <= i < n and (i not in prio or p < prio[i]):
            prio[i] = p

    groups, errors, warns = {}, 0, 0
    for i, e in enumerate(entries):
        if STRONG.search(e[1]):
            groups.setdefault(("S", e[3]), []).append(i)
            errors += e[2]
        elif WEAK.search(e[1]):
            groups.setdefault(("W", e[3]), []).append(i)
            warns += e[2]
    for (kind, _), idxs in groups.items():
        total = sum(entries[i][2] for i in idxs)
        if total > 1:
            suffix[idxs[0]] = " (x%d in log)" % total
        if kind == "S":
            mark(idxs[0], 0)
            mark(idxs[0] - 1, 5)
            mark(idxs[0] + 1, 5)
            if len(idxs) > 1:
                mark(idxs[-1], 3)
        else:
            mark(idxs[0], 4)
    for i in range(max(0, n - 6), n):
        mark(i, 1)                                  # how it ended
    for i in range(min(3, n)):
        mark(i, 2)                                  # what it was
    items = []
    for i in sorted(prio):
        no, ln, rep, _ = entries[i]
        ln = ln if len(ln) <= WIDTH else ln[:WIDTH - 1] + "…"
        note = suffix.get(i, "") or (" (+%d similar)" % (rep - 1) if rep > 1 else "")
        items.append((prio[i], no, "L%d: %s%s" % (no, ln, note)))
    return items, errors, warns


def item_tokens(items):
    return sum(llama.est_tokens(r) + 1 for _, _, r in items)


def select_items(items, cap):
    """The most essential items that fit `cap` tokens, in line order."""
    if item_tokens(items) <= cap:
        return sorted(items, key=lambda x: x[1])
    keep, used = [], 0
    for it in sorted(items, key=lambda x: (x[0], x[1])):
        t = llama.est_tokens(it[2]) + 1
        if used + t <= cap:
            keep.append(it)
            used += t
    return sorted(keep, key=lambda x: x[1])


def select(items, cap):
    """-> (rendered lines, omitted count)."""
    sel = select_items(items, cap)
    return [r for _, _, r in sel], len(items) - len(sel)


def chunk(lines, budget):
    out, cur, used = [], [], 0
    for ln in lines:
        t = llama.est_tokens(ln) + 1
        if cur and used + t > budget:
            out.append(cur)
            cur, used = [], 0
        cur.append(ln)
        used += t
    if cur:
        out.append(cur)
    return out


# ───────────────────────── stage 3-6: planning and model calls ─────────────────────────
class _Fail(Exception):
    def __init__(self, ep, err):
        Exception.__init__(self, "%s: %s" % (ep["name"], err))
        self.ep = ep
        self.err = err


def _budget(ctx_eff, use_pct, out_tokens):
    return int(ctx_eff * use_pct) - out_tokens - OVERHEAD


def _human(n):
    for u in ("B", "KB", "MB", "GB"):
        if n < 1024 or u == "GB":
            return "%d%s" % (n, u) if u == "B" else "%.1f%s" % (n, u)
        n /= 1024.0


def _cap_words(text, words):
    w = text.split()
    lim = int(words * 1.4)
    return text if len(w) <= lim else " ".join(w[:lim]) + " …"


class Runner:
    def __init__(self, cfg, chat_fn=None, probe_fn=None, log=None, record=True):
        self.cfg, self.chat_fn, self.probe_fn = cfg, chat_fn or llama.chat, probe_fn or llama.probe
        self.log, self.record = log or (lambda s: None), record
        self.calls, self.max_prompt = [], {}                      # per-run accounting, also asserted in tests

    # -- one guarded model call --
    def call(self, ep, ctx_eff, role, system, user, out_tokens):
        need = llama.est_tokens(system) + llama.est_tokens(user) + out_tokens
        if need > ctx_eff:                                         # hard guard: never send what cannot fit
            raise _Fail(ep, "refusing to send %d tokens into %d ctx" % (need, ctx_eff))
        t0 = time.time()
        try:
            text, u = self.chat_fn(ep, system, user, out_tokens, timeout=self.cfg.settings["timeout"])
            ok, err = True, ""
        except llama.LlamaError as e:
            text, u, ok, err = "", {}, False, e
        ms = int((time.time() - t0) * 1000)
        if self.record:
            usage.record("call", endpoint=ep["name"], role=role, ok=ok, ms=ms,
                         prompt_tokens=u.get("prompt_tokens") or llama.est_tokens(system + user),
                         completion_tokens=u.get("completion_tokens") or 0, kind_err=getattr(err, "kind", ""))
        self.calls.append((ep["name"], role))
        self.max_prompt[ep["name"]] = max(self.max_prompt.get(ep["name"], 0), need)
        if not ok:
            raise _Fail(ep, err) if not isinstance(err, llama.LlamaError) or err.kind != "overflow" else _Overflow(ep, err)
        return text

    def candidates(self, force, probes):
        """Usable endpoints with their per-prompt token budget, smallest budget first (config order breaks ties)."""
        s, cands = self.cfg.settings, []
        for order, ep in enumerate(self.cfg.endpoints):
            if force:
                if ep["name"] not in force:
                    continue
            elif not ep["enabled"]:
                continue
            if ep["name"] not in probes:
                probes[ep["name"]] = self.probe_fn(ep)
            p = probes[ep["name"]]
            if not p["ok"]:
                self.log("skip %s: %s" % (ep["name"], p.get("error") or p["state"]))
                continue
            ctx_eff = min(ep["ctx"], p["n_ctx"]) if p.get("n_ctx") else ep["ctx"]
            b = _budget(ctx_eff, s["use_pct"], 2 * s["words"] + 30)
            if b < MIN_BUDGET:
                self.log("skip %s: ctx %d too small for a useful prompt" % (ep["name"], ctx_eff))
                continue
            cands.append({"ep": ep, "ctx": ctx_eff, "budget": b, "order": order})
        cands.sort(key=lambda c: (c["budget"], c["order"]))
        return cands

    def llm_digest(self, items, name, total_lines, errors, warns, words, force, dead, probes, omitted0=0):
        """-> (text, mode). Raises _Fail/_NoPlan."""
        s = self.cfg.settings
        cands = [c for c in self.candidates(force, probes) if c["ep"]["name"] not in dead]
        if not cands:
            raise _NoPlan("no enabled endpoint is reachable")
        total = item_tokens(items)
        fmt = dict(name=name, total=total_lines, errors=errors, warns=warns, words=words)
        out_final = int(words * 2.0) + 30
        # single call: the smallest endpoint that can take everything
        for c in cands:
            if "reduce" in c["ep"]["roles"] and c["budget"] >= total:
                lines, _ = select(items, c["budget"])
                body = "\n".join(lines) + _omit_note(omitted0)
                self.log("single call -> %s (%d of %d budget tokens)" % (c["ep"]["name"], total, c["budget"]))
                return self._guarded(c, "reduce", SYS, SINGLE_USER.format(body=body, **fmt), out_final), "single:" + c["ep"]["name"]
        # map -> reduce
        mappers = [c for c in cands if "map" in c["ep"]["roles"]]
        reducers = [c for c in cands if "reduce" in c["ep"]["roles"]]
        if not mappers or not reducers:
            raise _NoPlan("no endpoint with the needed role (map/reduce)")
        mapper = None
        for c in mappers:                                           # smallest mapper that stays within max_chunks
            if int(math.ceil(total / float(c["budget"]))) <= s["max_chunks"]:
                mapper = c
                break
        omitted = omitted0
        if mapper is None:                                          # too big even so: biggest mapper, keep the most essential
            mapper = mappers[-1]
            lines, om = select(items, mapper["budget"] * s["max_chunks"])
            omitted += om
        else:
            lines, _ = select(items, 10 ** 9)
        parts = chunk(lines, mapper["budget"])
        cap = mapper["budget"] * s["max_chunks"]
        while len(parts) > s["max_chunks"]:                         # bin-packing slack: tighten until the call cap holds
            cap = int(cap * 0.9)
            lines, om = select(items, cap)
            omitted = omitted0 + om
            parts = chunk(lines, mapper["budget"])
        notes = []
        for i, part in enumerate(parts, 1):
            res = self._guarded(mapper, "map", SYS, MAP_USER.format(i=i, n=len(parts), body="\n".join(part)), 200)
            if res.strip().upper().rstrip(".") != "NONE" and res.strip():
                notes.append(res.strip())
        body = "\n".join(notes) or "NONE: no part reported anything notable"
        if omitted:
            body += _omit_note(omitted)
        need = llama.est_tokens(body)
        red = next((c for c in reducers if c["budget"] >= need), reducers[-1])
        out = self._guarded(red, "reduce", SYS, REDUCE_USER.format(n=len(parts), body=body, **fmt), out_final)
        return out, "map:%s(%d)>reduce:%s" % (mapper["ep"]["name"], len(parts), red["ep"]["name"])

    def _guarded(self, c, role, system, user, out_tokens):
        try:
            return self.call(c["ep"], c["ctx"], role, system, user, out_tokens)
        except _Overflow:
            # server's real window is smaller than we believed: retry once with half the body, then give up on it
            head, _, body = user.partition("\n\n")
            lines = body.split("\n")
            half = lines[:len(lines) // 4] + ["[... truncated to fit context ...]"] + lines[-(len(lines) // 4):]
            return self.call(c["ep"], c["ctx"], role, system, head + "\n\n" + "\n".join(half), out_tokens)


def _omit_note(n):
    return "\n[%d lower-priority lines omitted to keep the prompt small]" % n if n else ""


class _NoPlan(Exception):
    pass


class _Overflow(_Fail):
    pass


def digest(text, cfg, name="log", words=None, force=None, no_llm=False, fresh=False, dry=False,
           chat_fn=None, probe_fn=None, log=None, use_cache=True, record=True):
    """Main entry. -> dict(text, llm_calls, mode, raw_bytes, out_bytes, calls, max_prompt, cached)."""
    s = cfg.settings
    words = words or s["words"]
    raw_bytes = len(text.encode("utf-8", "replace"))
    text = redact(text)
    lines = split_lines(text)
    entries = collapse(lines)
    items, errors, warns = build_items(entries)
    total = item_tokens(items)
    run = Runner(cfg, chat_fn, probe_fn, log, record)
    head = "log: %s  lines=%d errors=%d warnings=%d" % (name, len(lines), errors, warns)

    def finish(body, mode, llm_calls, cached=False, note=""):
        out = body.rstrip() + "\n[tldr raw=%s out=%s llm=%d mode=%s%s%s]" % (
            _human(raw_bytes), "%dB", llm_calls, mode, " cached" if cached else "", note)
        out_b = len(out.encode("utf-8"))
        out = out.replace("out=%dB", "out=%s" % _human(out_b), 1)
        if record:
            usage.record("run", raw_bytes=raw_bytes, out_bytes=out_b, llm_calls=llm_calls, mode=mode, cached=cached)
        return {"text": out, "llm_calls": llm_calls, "mode": mode, "raw_bytes": raw_bytes, "out_bytes": out_b,
                "calls": run.calls, "max_prompt": run.max_prompt, "cached": cached, "errors": errors, "warnings": warns,
                "lines": len(lines), "essential_tokens": total}

    def deterministic(why):
        sel, omitted = select(items, s["llm_threshold"])
        body = head + "\n" + "\n".join(sel)
        if omitted:
            body += "\n[%d lower-priority essential lines omitted]" % omitted
        return finish(body, "det", 0, note=" (%s)" % why if why else "")

    if not items:
        return finish(head + "\n(empty log)", "det", 0)
    if no_llm:
        return deterministic("--no-llm")
    if total <= s["llm_threshold"]:
        return deterministic("")

    llm_items = select_items(items, s["max_in"])               # minimal usage: only the most essential lines ever leave
    omitted0 = len(items) - len(llm_items)
    key = hashlib.sha256(("%s|%d|%s|%d|" % (name, words, ",".join(sorted(force or [])), s["max_in"])
                          + "\n".join(r for _, _, r in llm_items)).encode("utf-8", "replace")).hexdigest()[:32]
    cdir = os.path.join(config.home(), "cache")
    cpath = os.path.join(cdir, key + ".txt")
    if use_cache and not fresh and not dry and os.path.isfile(cpath):
        try:
            with open(cpath, encoding="utf-8") as f:
                return finish(f.read(), "cache", 0, cached=True)
        except OSError:
            pass
    if dry:
        cands = run.candidates(force, {})
        total = item_tokens(llm_items)
        info = ["plan (dry run): %d essential tokens (max_in %d, %d lines held back) vs threshold %d" % (
            total, s["max_in"], omitted0, s["llm_threshold"])]
        for c in cands:
            info.append("  %-10s ctx %-6d budget/prompt %-6d roles %s" % (c["ep"]["name"], c["ctx"], c["budget"], "+".join(c["ep"]["roles"])))
        if not cands:
            info.append("  no usable endpoint -> deterministic output")
        else:
            one = next((c for c in cands if "reduce" in c["ep"]["roles"] and c["budget"] >= total), None)
            info.append("  -> single call on %s" % one["ep"]["name"] if one else
                        "  -> map/reduce, about %d map calls on the smallest fitting endpoint" % max(1, int(math.ceil(total / float(cands[0]["budget"])))))
        return finish("\n".join(info), "dry", 0)

    dead, probes = set(), {}
    while True:
        try:
            body, mode = run.llm_digest(llm_items, name, len(lines), errors, warns, words, force, dead, probes, omitted0)
            break
        except _Overflow as e:
            dead.add(e.ep["name"])
            (log or (lambda x: None))("%s: context overflow twice, trying another endpoint" % e.ep["name"])
        except _Fail as e:
            dead.add(e.ep["name"])
            (log or (lambda x: None))("endpoint failed (%s), trying another" % e)
        except _NoPlan as e:
            return deterministic("model step skipped: %s" % e)
    body = _cap_words(body.strip(), words) if body.strip() else "(model returned nothing)"
    full = head + "\n" + body
    if use_cache:
        try:
            os.makedirs(cdir, mode=0o700, exist_ok=True)
            with open(cpath, "w", encoding="utf-8") as f:
                f.write(full)
            _prune(cdir)
        except OSError:
            pass
    return finish(full, mode, len(run.calls))


def _prune(cdir, keep=200, days=7):
    try:
        fs = sorted((os.path.getmtime(os.path.join(cdir, f)), f) for f in os.listdir(cdir))
        for mt, f in fs[:-keep] + [x for x in fs if x[0] < time.time() - days * 86400]:
            try:
                os.unlink(os.path.join(cdir, f))
            except OSError:
                pass
    except OSError:
        pass

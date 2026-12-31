#!/usr/bin/env python3
"""labtools: log clipping and cheap-tier digests for the lab agent mesh. Python 3.8+, stdlib only.

  labtools clip [FILE|-]            clip a log from a file or stdin (full log is saved, ref printed)
  labtools clip run -- CMD ARGS...  run a command, clip its combined output, keep its exit code
  labtools slice ID START END       print raw lines START..END of a saved log (max 200)
  labtools digest ID|FILE           have the cheapest tiers read the whole log; print <=150-word digest + refs
  labtools ask TIER --why stuck|review|human [FILE|-]
                                    escalate a brief to a Claude tier: size-capped, answer-capped, audited
  labtools packet BASE..HEAD        build a compact review packet from git for the Claude review gate

Why: managers (desktop brain, Claude) should never receive raw logs. Everything is passed as
`log:<id>` refs plus a few hundred bytes of clipped/digested text; the raw log stays on disk.

Env:
  LAB_LOG_DIR     where raw logs / digests live          (default /var/tmp/lab-logs, mode 0700)
  OMNIROUTE_URL   gateway root                           (default http://127.0.0.1:20128)
  OMNIROUTE_KEY   gateway API key (digest only)
  LAB_MAP_MODEL   chunk-reader tier                      (default t0-fast)
  LAB_REDUCE_MODEL final-digest tier                     (default t1-long)
  OMNIROUTE_ESCALATE_KEY  key allowed to call Claude tiers (`ask`); falls back to OMNIROUTE_KEY
"""
import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request

LOG_DIR = os.environ.get("LAB_LOG_DIR", "/var/tmp/lab-logs")
BASE_URL = os.environ.get("OMNIROUTE_URL", "http://127.0.0.1:20128").rstrip("/")
API_KEY = os.environ.get("OMNIROUTE_KEY", "")
MAP_MODEL = os.environ.get("LAB_MAP_MODEL", "t0-fast")
REDUCE_MODEL = os.environ.get("LAB_REDUCE_MODEL", "t1-long")
RETENTION_DAYS = 7

ANSI = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07]*\x07")
NUMS = re.compile(r"0x[0-9a-f]+|[0-9a-f]{8,}|\d+", re.I)
STRONG = re.compile(
    r"\b(error|err|fail(?:ed|ure|ing)?|fatal|exception|traceback|panic|denied|refused|"
    r"time[d ]?-?out|critical|segfault|oom|killed|cannot|can't|unable|"
    r"exit(?:ed)?(?: with)?(?: code| status)?[ :=]*[1-9])\b",
    re.I,
)
WEAK = re.compile(r"\bwarn(?:ing)?\b", re.I)


# ───────────────────────── storage ─────────────────────────
def _ensure_dir():
    os.makedirs(LOG_DIR, mode=0o700, exist_ok=True)


def _prune():
    cutoff = time.time() - RETENTION_DAYS * 86400
    try:
        for name in os.listdir(LOG_DIR):
            p = os.path.join(LOG_DIR, name)
            if os.path.isfile(p) and os.path.getmtime(p) < cutoff:
                os.remove(p)
    except OSError:
        pass


def save_raw(text):
    _ensure_dir()
    _prune()
    lid = "L-" + hashlib.sha1(text.encode("utf-8", "replace")).hexdigest()[:6]
    path = os.path.join(LOG_DIR, lid + ".log")
    if not os.path.exists(path):
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8", errors="replace") as f:
            f.write(text)
    return lid, path


def load_raw(ref):
    """ref is a log id (L-abc123), a path, or log:L-abc123."""
    ref = ref.replace("log:", "", 1)
    path = ref if os.path.isfile(ref) else os.path.join(LOG_DIR, ref + ".log")
    if not os.path.isfile(path):
        sys.exit("labtools: no such log: " + ref)
    with open(path, encoding="utf-8", errors="replace", newline="") as f:  # keep \r: line numbers must match clip
        text = f.read()
    if os.path.isfile(ref):  # plain file given: register it so it gets a stable id
        lid, path = save_raw(text)
        return lid, path, text
    return os.path.basename(path)[:-4], path, text


# ───────────────────────── clipping ─────────────────────────
def split_lines(text):
    text = ANSI.sub("", text)
    # progress bars redraw with \r: keep only the last frame of each physical line
    return [ln.split("\r")[-1].rstrip() for ln in text.split("\n")]


def collapse(lines):
    """Drop blanks; merge consecutive lines identical after number/hex normalisation.
    Returns [[orig_lineno, text, repeat_count, key], ...]"""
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


def fmt_entry(e, width, total_of_key=0):
    n, ln, rep, _ = e
    if len(ln) > width:
        ln = ln[: width - 1] + "…"
    note = ""
    if rep > 1:
        note = " (+%d similar)" % (rep - 1)
    elif total_of_key > 3:
        note = " (x%d in log)" % total_of_key
    return "%6d: %s%s" % (n, ln, note)


def human(n):
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return "%d%s" % (n, unit) if unit == "B" else "%.1f%s" % (n, unit)
        n /= 1024.0


def clip_text(text, head=8, tail=20, salient=24, max_bytes=4000, width=200, extra=None):
    """Return (clipped_text, total_lines, shown_entries)."""
    lines = split_lines(text)
    total = len(lines)
    entries = collapse(lines)
    extra_re = re.compile(extra, re.I) if extra else None
    key_total = {}
    for e in entries:
        key_total[e[3]] = key_total.get(e[3], 0) + e[2]

    def pick_mid(h, t, s):
        """Errors outrank warnings. Per repeated pattern keep first 2 + last 1 occurrence of an
        error, and only the first occurrence of a warning, so floods can't crowd out other errors."""
        strong, weak = {}, {}
        for i in range(h, len(entries) - t):
            line, key = entries[i][1], entries[i][3]
            if STRONG.search(line) or (extra_re and extra_re.search(line)):
                strong.setdefault(key, []).append(i)
            elif WEAK.search(line):
                weak.setdefault(key, []).append(i)
        sel = sorted({i for idx in strong.values() for i in (idx[:2] + idx[-1:])})
        if len(sel) > s:  # first errors are usually the root cause; last ones show the end state
            sel = sel[: s - s // 3] + sel[-(s // 3):]
        room = s - len(sel)
        if room > 0:
            sel = sorted(set(sel) | set(sorted(v[0] for v in weak.values())[:room]))
        return sel

    def render(h, t, s):
        n = len(entries)
        if n <= h + t:
            keep = list(range(n))
        else:
            keep = sorted(set(range(h)) | set(pick_mid(h, t, s)) | set(range(n - t, n)))
        out, prev = [], -1
        for i in keep:
            if prev != -1 and i != prev + 1:
                skipped = entries[i][0] - entries[prev][0] - 1
                out.append("        … %d lines omitted" % max(skipped, 1))
            out.append(fmt_entry(entries[i], width, key_total[entries[i][3]]))
            prev = i
        return "\n".join(out), len(keep)

    h, t, s = head, tail, salient
    body, shown = render(h, t, s)
    while len(body.encode("utf-8", "replace")) > max_bytes and (h > 3 or t > 5 or s > 4):
        h, t, s = max(3, h - 1), max(5, t - 2), max(4, s - 2)
        body, shown = render(h, t, s)
    return body, total, shown


def header(lid, total, raw_bytes, shown, path, extra=""):
    return "[log:%s lines=%d size=%s shown=%d%s raw=%s]" % (
        lid, total, human(raw_bytes), shown, extra, path)


def cmd_clip(args):
    if args.target and args.target[0] == "run":
        argv = args.target[1:]
        if argv and argv[0] == "--":
            argv = argv[1:]
        if not argv:
            sys.exit("usage: labtools clip run -- CMD ARGS...")
        t0 = time.time()
        try:
            p = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                               timeout=args.timeout)
            out, rc = p.stdout, p.returncode
        except subprocess.TimeoutExpired as e:
            out, rc = (e.stdout or b"") + b"\n[labtools] killed: timeout %ds\n" % args.timeout, 124
        except FileNotFoundError:
            sys.exit("labtools: command not found: " + argv[0])
        text = out.decode("utf-8", "replace")
        extra = " exit=%d dur=%.1fs" % (rc, time.time() - t0)
    else:
        rc, extra = 0, ""
        src = args.target[0] if args.target else "-"
        if src == "-":
            text = sys.stdin.buffer.read().decode("utf-8", "replace")
        else:
            with open(src, encoding="utf-8", errors="replace", newline="") as f:
                text = f.read()
    lid, path = save_raw(text)
    body, total, shown = clip_text(text, args.head, args.tail, args.salient, args.max_bytes,
                                   extra=args.keep)
    print(header(lid, total, len(text.encode("utf-8", "replace")), shown, path, extra))
    print(body)
    print("[next: labtools slice %s START END | labtools digest %s]" % (lid, lid))
    return rc


def cmd_slice(args):
    lid, path, text = load_raw(args.ref)
    lines = text.split("\n")
    a, b = max(1, args.start), min(len(lines), args.end)
    b = min(b, a + 199)
    for i in range(a, b + 1):
        ln = ANSI.sub("", lines[i - 1].split("\r")[-1]).rstrip()
        print("%6d: %s" % (i, ln[:300]))
    if args.end > b:
        print("[slice capped at 200 lines; ask for the next range]")


# ───────────────────────── digest (cheap tiers read the log) ─────────────────────────
def chat(model, system, user, max_tokens, timeout=600, key=None):
    body = json.dumps({
        "model": model,
        "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
        "max_tokens": max_tokens,
        "temperature": 0.1,
        "stream": False,
    }).encode()
    headers = {"Content-Type": "application/json"}
    key = key or API_KEY
    if key:
        headers["Authorization"] = "Bearer " + key
    req = urllib.request.Request(BASE_URL + "/v1/chat/completions", body, headers)
    last = None
    for attempt in range(2):
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                data = json.load(r)
            return (data["choices"][0]["message"].get("content") or "").strip()
        except urllib.error.HTTPError as e:
            last = "HTTP %d: %s" % (e.code, e.read()[:200].decode("utf-8", "replace"))
            if e.code < 500:
                break
        except (urllib.error.URLError, TimeoutError, ValueError, KeyError) as e:
            last = str(e)
        time.sleep(2)
    sys.exit("labtools: model call failed (%s): %s" % (model, last))


def chunks(entries, chunk_chars):
    cur, size, first = [], 0, None
    for e in entries:
        line = fmt_entry(e, 400)
        if cur and size + len(line) > chunk_chars:
            yield first, cur[-1][0], "\n".join(x[1] for x in cur)
            cur, size, first = [], 0, None
        if first is None:
            first = e[0]
        cur.append((e[0], line))
        size += len(line) + 1
    if cur:
        yield first, cur[-1][0], "\n".join(x[1] for x in cur)


MAP_SYS = "You scan log chunks. Output only terse facts. No preamble."
MAP_USER = (
    "Log chunk (lines {a}-{b} of {total}). List ONLY errors, failures, anomalies or notable state "
    "changes, one per line as `L<line>: <max 15 words>`. Max 8 items. If nothing notable, reply NONE.\n"
    "/no_think\n\n{chunk}"
)
RED_SYS = "You write terse engineering digests. No preamble, no markdown headers."
RED_USER = (
    "Source: log {lid} ({total} lines). Below are {kind}. Write a digest of at most {words} words:\n"
    "1) outcome: ok or fail; 2) first failure and probable root cause; "
    "3) up to 3 line refs `L<n>` worth reading next. Quote nothing longer than 10 words.\n"
    "/no_think\n\n{notes}"
)


def cmd_digest(args):
    lid, path, text = load_raw(args.ref)
    dpath = os.path.join(LOG_DIR, lid + ".digest.md")
    if os.path.isfile(dpath) and not args.fresh:
        print(open(dpath, encoding="utf-8").read().rstrip())
        print("[cached digest; --fresh to redo]")
        return
    lines = split_lines(text)
    total = len(lines)
    entries = collapse(lines)
    packed = "\n".join(fmt_entry(e, 400) for e in entries)
    n_chunks = 0
    if len(packed) <= args.chunk_chars:
        notes, kind = packed, "the (de-duplicated) log"
    else:
        found = []
        for a, b, chunk in chunks(entries, args.chunk_chars):
            n_chunks += 1
            res = chat(MAP_MODEL, MAP_SYS,
                       MAP_USER.format(a=a, b=b, total=total, chunk=chunk), 200)
            if res.strip().upper() != "NONE":
                found.append(res.strip())
            print("[digest: chunk %d lines %d-%d done]" % (n_chunks, a, b), file=sys.stderr)
        notes = "\n".join(found) or "NONE (no chunk reported anything notable)"
        kind = "notes extracted from %d chunks" % n_chunks
    out = chat(REDUCE_MODEL, RED_SYS,
               RED_USER.format(lid=lid, total=total, kind=kind, words=args.words, notes=notes),
               int(args.words * 2.2))
    footer = "[digest:%s chunks=%d map=%s reduce=%s raw=%s]" % (
        lid, n_chunks, MAP_MODEL if n_chunks else "-", REDUCE_MODEL, path)
    result = out.rstrip() + "\n" + footer
    _ensure_dir()
    with open(dpath, "w", encoding="utf-8") as f:
        f.write(result + "\n")
    print(result)


# ───────────────────────── escalation to Claude ─────────────────────────
def cmd_ask(args):
    if args.tier.endswith("apex") and args.why != "human":
        sys.exit("labtools ask: the apex tier is for explicit human requests only (--why human)")
    brief = sys.stdin.read() if args.file in (None, "-") else open(args.file, encoding="utf-8").read()
    if len(brief) > args.max_in_chars and not args.force:
        sys.exit("labtools ask: brief is %d chars (cap %d, ~%d tokens). Send refs + a digest + <=40 lines "
                 "of evidence, not raw content. (--force overrides; don't.)"
                 % (len(brief), args.max_in_chars, args.max_in_chars // 4))
    system = ("You are a senior engineer consulted by a team of smaller local agents. Answer in at most %d "
              "words. No preamble, no restating the question; lead with the decision or root cause." % args.words)
    key = os.environ.get("OMNIROUTE_ESCALATE_KEY") or API_KEY
    out = chat(args.tier, system, brief, int(args.words * 2.2), key=key)
    _ensure_dir()
    with open(os.path.join(LOG_DIR, "escalations.jsonl"), "a", encoding="utf-8") as f:
        f.write(json.dumps({"ts": int(time.time()), "tier": args.tier, "why": args.why,
                            "in_chars": len(brief), "out_chars": len(out)}) + "\n")
    print(out)
    print("[ask tier=%s why=%s in=%dc out=%dc]" % (args.tier, args.why, len(brief), len(out)))


RISKY = re.compile(r"(auth|secret|token|\.env|key|docker|compose|iptables|nft|firewall|systemd|"
                   r"migrat|\.sql|deploy|terraform|ansible|sudoers|\.ya?ml$)", re.I)


def cmd_packet(args):
    def git(*a):
        p = subprocess.run(["git"] + list(a), stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if p.returncode:
            sys.exit("labtools packet: git %s failed: %s" % (" ".join(a), p.stderr.decode()[:200]))
        return p.stdout.decode("utf-8", "replace")
    stat = git("diff", "--stat", args.range).strip()
    names = git("diff", "--name-only", args.range).split()
    diff = ANSI.sub("", git("diff", "-U1", "--no-color", args.range)).split("\n")
    risky = [n for n in names if RISKY.search(n)]
    print("REVIEW %s" % args.range)
    print("stat:\n" + stat)
    print("risk-paths: " + (", ".join(risky) or "none"))
    print("checks: " + (args.checks or "(fill in: tests, lint, local reviewer verdict + what it already fixed)"))
    print("diff (-U1, first %d of %d lines):" % (min(len(diff), args.max_lines), len(diff)))
    print("\n".join(diff[: args.max_lines]))
    if len(diff) > args.max_lines:
        print("[+%d diff lines omitted: name the files you want to see]" % (len(diff) - args.max_lines))
    print("ask: blocking issues only, ranked, max 8 bullets; no style nits.")


# ───────────────────────── cli ─────────────────────────
def main():
    ap = argparse.ArgumentParser(prog="labtools", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)

    c = sub.add_parser("clip", help="clip a log (file, stdin, or `run -- cmd`)")
    c.add_argument("target", nargs=argparse.REMAINDER)
    c.add_argument("--head", type=int, default=8)
    c.add_argument("--tail", type=int, default=20)
    c.add_argument("--salient", type=int, default=24, help="max error/warn lines from the middle")
    c.add_argument("--max-bytes", type=int, default=4000)
    c.add_argument("--keep", help="extra regex whose matching lines are always kept")
    c.add_argument("--timeout", type=int, default=600, help="for `run`")
    c.set_defaults(fn=cmd_clip)

    s = sub.add_parser("slice", help="print raw lines START..END of a saved log")
    s.add_argument("ref")
    s.add_argument("start", type=int)
    s.add_argument("end", type=int)
    s.set_defaults(fn=cmd_slice)

    d = sub.add_parser("digest", help="cheap tiers read the full log; print a short digest")
    d.add_argument("ref")
    d.add_argument("--words", type=int, default=150)
    d.add_argument("--chunk-chars", type=int, default=16000, help="~4k tokens; fits a 14k ctx")
    d.add_argument("--fresh", action="store_true")
    d.set_defaults(fn=cmd_digest)

    a = sub.add_parser("ask", help="escalate a brief to a Claude tier (size-capped, audited)")
    a.add_argument("tier", help="combo name, e.g. t3-haiku, t3-sonnet")
    a.add_argument("--why", required=True, choices=["stuck", "review", "human"])
    a.add_argument("file", nargs="?", help="brief file, or - / omitted for stdin")
    a.add_argument("--words", type=int, default=200, help="answer cap")
    a.add_argument("--max-in-chars", type=int, default=12000, help="~3k tokens")
    a.add_argument("--force", action="store_true")
    a.set_defaults(fn=cmd_ask)

    k = sub.add_parser("packet", help="compact git review packet for the Claude review gate")
    k.add_argument("range", help="e.g. main..HEAD")
    k.add_argument("--max-lines", type=int, default=400)
    k.add_argument("--checks", help="one line: tests/lint/local-reviewer results")
    k.set_defaults(fn=cmd_packet)

    args = ap.parse_args()
    rc = args.fn(args)
    sys.exit(rc or 0)


if __name__ == "__main__":
    main()

"""Minimal llama-server client: health/props probe and one chat call. llama-server speaks the OpenAI chat dialect."""
import json
import re
import time
import urllib.error
import urllib.request

from . import config

THINK = re.compile(r"<think>.*?</think>", re.S)


class LlamaError(Exception):
    """kind: overflow (prompt too big for the server's ctx) | auth | net | http"""
    def __init__(self, msg, kind="http"):
        Exception.__init__(self, msg)
        self.kind = kind


def est_tokens(text):
    """Deliberately pessimistic (3 chars/token). Logs full of paths, hex and ids tokenise worse than prose."""
    return len(text) // 3 + 1


def _open(url, key, body, timeout):
    headers = {"Content-Type": "application/json"}
    if key:
        headers["Authorization"] = "Bearer " + key
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data, headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read().decode("utf-8", "replace") or "{}")
    except urllib.error.HTTPError as e:
        text = e.read()[:400].decode("utf-8", "replace")
        low = text.lower()
        if e.code in (401, 403):
            raise LlamaError("HTTP %d: API key required or wrong (set the env var named in key_env)" % e.code, "auth")
        if e.code == 400 and ("context" in low or "exceed" in low):
            raise LlamaError("prompt exceeds the server's context window", "overflow")
        raise LlamaError("HTTP %d: %s" % (e.code, re.sub(r"\s+", " ", text)[:160]), "http")
    except (urllib.error.URLError, TimeoutError, OSError, ValueError) as e:
        reason = getattr(e, "reason", e)
        raise LlamaError("unreachable: %s" % reason, "net")


def probe(ep, timeout=3.0):
    """Returns {ok, state, n_ctx, ms, error}. state: up | auth | down. /health is public in llama-server, /props needs the key."""
    base = config.effective_url(ep)
    key = config.api_key(ep)
    t0 = time.time()
    res = {"ok": False, "state": "down", "n_ctx": None, "ms": None, "error": ""}
    try:
        _open(base + "/health", key, None, timeout)
    except LlamaError as e:
        if e.kind != "auth":
            res["error"] = str(e)
            return res
    try:
        props = _open(base + "/props", key, None, timeout)
        n = (props.get("default_generation_settings") or {}).get("n_ctx") or props.get("n_ctx")
        res["n_ctx"] = int(n) if n else None
        res.update(ok=True, state="up")
    except LlamaError as e:
        if e.kind == "auth":
            res.update(state="auth", error=str(e))
        elif e.kind == "http":                      # /props missing on some builds: server is up, ctx unknown
            res.update(ok=True, state="up")
        else:
            res["error"] = str(e)
    res["ms"] = int((time.time() - t0) * 1000)
    return res


def chat(ep, system, user, max_tokens, timeout=120):
    """One non-streaming completion. Returns (text, usage dict)."""
    body = {"model": ep.get("model") or "lab-tldr", "max_tokens": int(max_tokens), "temperature": 0.1,
            "stream": False, "cache_prompt": True,
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}]}
    last = None
    for attempt in range(2):
        try:
            data = _open(config.effective_url(ep) + "/v1/chat/completions", config.api_key(ep), body, timeout)
            msg = ((data.get("choices") or [{}])[0].get("message") or {}).get("content") or ""
            msg = THINK.sub("", msg)
            msg = re.sub(r"^.*?</think>", "", msg, flags=re.S).strip()      # template that eats the opening tag
            return msg, data.get("usage") or {}
        except LlamaError as e:
            last = e
            if e.kind != "net":
                raise
            time.sleep(1.5)
    raise last

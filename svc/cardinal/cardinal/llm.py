"""The cardinal's one model client: OmniRoute's OpenAI-compatible API, by tier.

A tier is an ordered list of OmniRoute combos (each combo has its own fallbacks inside OmniRoute). The cardinal asks the
cheapest tier that can do a job: `fast` for yes/no relevance and short reports, `plan` for fix plans, and `escalate`
(Claude through OmniRoute) only for a HIGH case the local tiers failed on twice, within a daily call cap. What goes to
`escalate` has home paths and addresses masked. Token use is counted per tier and day from each answer's `usage`.
"""
import json, re, time, urllib.error, urllib.request

from .config import secret


class Unavailable(Exception):
    pass


def mask(text):
    text = re.sub(r"/home/[^/\s\"']+", "~", text)
    text = re.sub(r"(?i)[A-Z]:\\{1,2}Users\\{1,2}[^\\\s\"']+", "~", text)
    return re.sub(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", "<ip>", text)


class Client:
    def __init__(self, cfg, usage):
        self.c = cfg["ai"]
        self.usage = usage                    # {day: {tier: {calls, fails, in, out}}}: owned by the engine's state
        self.calls = 0                        # this pass

    def budget_left(self):
        return self.calls < int(self.c["max_calls_per_pass"])

    def escalations_today(self):
        return (self.usage.get(_day()) or {}).get("escalate", {}).get("calls", 0)

    def ask(self, tier, system, user, max_tokens=None):
        """(text, model) from the first combo of `tier` that answers. Raises Unavailable when none does or the pass's
        call budget is spent."""
        models = list(self.c["tiers"].get(tier) or [])
        if not models:
            raise Unavailable(f"no models in tier {tier}")
        if tier == "escalate":
            if self.escalations_today() >= int(self.c["escalate_daily_calls"]):
                raise Unavailable("escalation budget for today is spent")
            user = mask(user)
        user = user[: int(self.c["max_input_chars"])]
        tried = []
        for model in models:
            if not self.budget_left():
                raise Unavailable("call budget for this pass is spent" + (f" ({'; '.join(tried)})" if tried else ""))
            self.calls += 1
            row = self.usage.setdefault(_day(), {}).setdefault(tier, {"calls": 0, "fails": 0, "in": 0, "out": 0})
            row["calls"] += 1
            try:
                text, u = self._chat(model, system, user, max_tokens or int(self.c["max_tokens"]))
            except Unavailable as e:
                row["fails"] += 1
                tried.append(f"{model}: {e}")
                continue
            row["in"] += int(u.get("prompt_tokens") or 0)
            row["out"] += int(u.get("completion_tokens") or 0)
            text = re.sub(r"<think>.*?</think>", "", text or "", flags=re.S).strip()
            if text:
                return text, model
            row["fails"] += 1
            tried.append(f"{model}: empty answer")
        raise Unavailable("; ".join(tried)[:400])

    def _chat(self, model, system, user, max_tokens):
        key = secret(self.c["key_env"])
        body = {"model": model, "temperature": 0.1, "max_tokens": int(max_tokens), "stream": False,
                "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}]}
        req = urllib.request.Request(self.c["base"].rstrip("/") + "/chat/completions", data=json.dumps(body).encode(), method="POST",
                                     headers={"Content-Type": "application/json", **({"Authorization": "Bearer " + key} if key else {})})
        try:
            with urllib.request.urlopen(req, timeout=float(self.c["timeout"])) as r:  # noqa: S310 (configured URL)
                d = json.loads(r.read(4 * 1024 * 1024))
        except urllib.error.HTTPError as e:
            with e:
                raise Unavailable({401: "key refused", 403: "key refused", 404: "unknown model", 429: "rate limited"}.get(e.code, f"HTTP {e.code}"))
        except (urllib.error.URLError, OSError) as e:
            raise Unavailable(f"unreachable: {getattr(e, 'reason', e)}")
        except ValueError:
            raise Unavailable("not JSON")
        try:
            msg = (d.get("choices") or [{}])[0].get("message") or {}
            return str(msg.get("content") or ""), (d.get("usage") if isinstance(d.get("usage"), dict) else {})
        except (AttributeError, IndexError, TypeError):
            raise Unavailable("odd answer")


def json_lines(text):
    """Every JSON object in a model's answer (one per line, or a JSON array, or objects inside prose)."""
    out = []
    text = re.sub(r"```(?:json)?", "", text or "")
    try:
        d = json.loads(text)
        if isinstance(d, list):
            return [x for x in d if isinstance(x, dict)]
        if isinstance(d, dict):
            return [d]
    except ValueError:
        pass
    for m in re.finditer(r"\{(?:[^{}]|\{(?:[^{}]|\{[^{}]*\})*\})*\}", text):
        try:
            d = json.loads(m.group(0))
        except ValueError:
            continue
        if isinstance(d, dict):
            out.append(d)
    return out


def _day(t=None):
    return time.strftime("%Y-%m-%d", time.gmtime(t or time.time()))

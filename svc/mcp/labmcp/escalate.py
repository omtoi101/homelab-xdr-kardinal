"""Graded, budgeted Claude escalation: the lab's brain decides how hard a question is, Claude answers it at the
cheapest tier that fits, and a daily budget keeps Claude a sparing resource (svc/gateway/ROUTING.md).

  difficulty (graded locally by t2-brain, 1-5)     tier
  1-3, or why=check/summary                        t3-haiku   (an audit check, a summary, verifying an answer)
  4-5 and why=stuck/review/hard                    t3-sonnet  (effort capped at medium by OmniRoute itself)

Nothing goes above Sonnet. The grader is a local model: the question only leaves the lab for the tier that answers.
Grading that fails (local models down or busy) falls back to haiku, the cheap side. The ledger (one JSON line per
call, no prompt text) counts calls and estimated dollars per UTC day; OmniRoute's per-key cap is the hard limit
behind it.
"""
import datetime
import json
import os
import re
import threading

from .backends import BackendError, env, redact

WHYS = ("check", "summary", "stuck", "review", "hard")
GRADE_PROMPT = """You grade how hard a question is for an AI model, so it is sent to the cheapest model that can answer it.
Scale: 1 trivial lookup or rewording; 2 routine check, summary or explanation; 3 needs care but is standard work
(review a config, check an audit summary against its findings); 4 hard: subtle multi-step reasoning, an unfamiliar
system, a bug two attempts did not fix; 5 very hard: deep design or security reasoning across many parts.
Answer with JSON only: {"difficulty": N, "reason": "<= 12 words"}"""
MAX_CHARS = 12000          # ~3K tokens: the brief ROUTING.md asks for (question, context, what was tried, evidence)


def _price(name, default):
    try:
        a, b = (float(x) for x in env(name, default).split(","))
        return a, b
    except ValueError:
        return tuple(float(x) for x in default.split(","))


class Escalator:
    def __init__(self, lab, state_dir=None):
        self.lab = lab
        self.grader = env("LAB_MCP_GRADER", "t2-brain")
        self.tiers = {"haiku": env("LAB_MCP_HAIKU", "t3-haiku"), "sonnet": env("LAB_MCP_SONNET", "t3-sonnet")}
        self.price = {"haiku": _price("LAB_MCP_PRICE_HAIKU", "0.1,0.5"), "sonnet": _price("LAB_MCP_PRICE_SONNET", "2,10")}   # $/Mtok in,out
        self.daily_usd = float(env("LAB_MCP_CLAUDE_DAILY_USD", "1.5"))
        self.daily_calls = int(env("LAB_MCP_CLAUDE_DAILY_CALLS", "20"))
        self.max_out = {"haiku": 2048, "sonnet": 4096}
        self.ledger = os.path.join(state_dir or env("LAB_MCP_STATE", "/var/lib/lab-mcp"), "escalations.jsonl")
        self.lock = threading.Lock()                  # held only for budget bookkeeping, never across a model call
        self.inflight = 0

    # ---- budget ----
    def today(self):
        day = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d")
        calls, usd = 0, 0.0
        try:
            with open(self.ledger, encoding="utf-8") as fh:
                for line in fh:
                    try:
                        e = json.loads(line)
                    except ValueError:
                        continue
                    if str(e.get("ts", "")).startswith(day) and e.get("tier") in self.tiers and e.get("ok"):   # a failed call spent nothing
                        calls += 1
                        usd += float(e.get("usd") or 0)
        except FileNotFoundError:
            pass
        return {"day": day, "calls": calls, "usd": round(usd, 4), "calls_left": max(0, self.daily_calls - calls),
                "usd_left": round(max(0.0, self.daily_usd - usd), 4)}

    def _log(self, entry):
        os.makedirs(os.path.dirname(self.ledger), exist_ok=True)
        entry = dict(entry, ts=datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
        with open(self.ledger, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, sort_keys=True) + "\n")

    def cost(self, tier, usage):
        pin, pout = self.price[tier]
        return round((int(usage.get("prompt_tokens") or 0) * pin + int(usage.get("completion_tokens") or 0) * pout) / 1e6, 5)

    # ---- grading ----
    def grade(self, question):
        """(difficulty 1-5 or None, reason). Local model only; never raises."""
        try:
            text, _, model = self.lab.chat(self.grader, [{"role": "system", "content": GRADE_PROMPT},
                                                         {"role": "user", "content": question[:4000] + "\n/no_think"}],
                                           max_tokens=400, timeout=120, temperature=0)
        except BackendError as e:
            return None, f"grader unavailable ({str(e)[:80]})"
        text = re.sub(r"<think>[\s\S]*?</think>", "", text)
        m = re.search(r"\{[^{}]*\"difficulty\"[^{}]*\}", text)
        try:
            d = json.loads(m.group(0)) if m else {}
            n = int(d.get("difficulty"))
        except (ValueError, TypeError, AttributeError):
            return None, "grader gave no grade"
        return max(1, min(5, n)), str(d.get("reason") or "")[:120]

    @staticmethod
    def pick(why, difficulty, cap):
        tier = "haiku"
        if why in ("stuck", "review", "hard") and (difficulty or 0) >= 4:
            tier = "sonnet"
        if cap == "haiku":
            tier = "haiku"
        return tier

    # ---- the tool ----
    def run(self, question, why, context="", tried="", cap=None, client="?"):
        if why not in WHYS:
            return {"error": f"why must be one of {', '.join(WHYS)}"}
        brief = "\n\n".join(p for p in (f"QUESTION:\n{question.strip()}", f"CONTEXT:\n{context.strip()}" if context.strip() else "",
                                        f"ALREADY TRIED:\n{tried.strip()}" if tried.strip() else "") if p)
        if len(brief) > MAX_CHARS:
            return {"error": f"brief is {len(brief)} chars, over {MAX_CHARS}: send the question, 3 bullets of context, what was "
                             "tried and <= 40 lines of evidence (a local model can digest long logs first: ask_local log-parse)"}
        brief = redact(brief)
        with self.lock:                                   # reserve a slot; calls running now count against the budget
            budget = self.today()
            if budget["calls_left"] - self.inflight <= 0 or budget["usd_left"] <= 0:
                return {"error": "today's Claude budget is spent", "budget": budget,
                        "hint": "answer locally (ask_local t2-brain) or wait for 00:00 UTC; the limits are LAB_MCP_CLAUDE_DAILY_*"}
            self.inflight += 1
        try:
            difficulty, reason = (None, "") if why in ("check", "summary") else self.grade(brief)
            tier = self.pick(why, difficulty, cap)
            sysmsg = ("You are consulted by the lab's local AI agents when they need a check or are stuck. Answer the "
                      "question directly and concisely (<= 250 words unless code is required). Say what is wrong and what "
                      "to do; skip pleasantries. If the context is insufficient, say exactly what is missing.")
            try:
                text, usage, model = self.lab.chat(self.tiers[tier], [{"role": "system", "content": sysmsg}, {"role": "user", "content": brief}],
                                                   max_tokens=self.max_out[tier], timeout=300)
            except BackendError as e:
                with self.lock:
                    self._log({"client": client, "why": why, "difficulty": difficulty, "tier": tier, "ok": False, "usd": 0, "chars": len(brief)})
                return {"error": str(e), "tier": tier, "difficulty": difficulty, "budget": budget}
            usd = self.cost(tier, usage)
            with self.lock:
                self._log({"client": client, "why": why, "difficulty": difficulty, "tier": tier, "ok": True, "usd": usd, "chars": len(brief),
                           "tokens_in": usage.get("prompt_tokens"), "tokens_out": usage.get("completion_tokens")})
                after = self.today()
            return {"answer": text, "tier": self.tiers[tier], "model": model, "difficulty": difficulty, "grade_reason": reason,
                    "usd_estimate": usd, "budget": after}
        finally:
            with self.lock:
                self.inflight -= 1

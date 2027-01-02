"""svc/xdr tests: unit (signing, policy, playbooks, sanitising) + the whole loop over real HTTP against mock Discord/Slack/LLM.

The loop: agent audits (fake audit that reads real file modes) -> report -> cycle (real bridge: events, actions) ->
approval requests in Discord -> reactions (approver / non-approver / reject) -> job -> agent executes the playbook on
real files -> result -> re-audit -> verified. Plus rollback, expiry, replay, tampering, prompt injection, contracts.
"""
import ssl, copy, hashlib, json, os, re, shutil, stat, subprocess, sys, tempfile, threading, time, unittest, urllib.error, urllib.request
from unittest import mock
from pathlib import Path

HERE = Path(__file__).resolve().parent
XDR = HERE.parent
ROOT = XDR.parent.parent
sys.path.insert(0, str(XDR)); sys.path.insert(0, str(XDR / "agent")); sys.path.insert(0, str(ROOT / "bridge")); sys.path.insert(0, str(HERE))
import labagent  # noqa: E402
os.environ.setdefault("LAB_GATEWAY_IP", "192.168.1.10")   # the example lab's gateway: read when labbridge loads
import labbridge  # noqa: E402
import mocks  # noqa: E402
from labxdr import chat, config, crypto, metrics, triage  # noqa: E402
from labxdr.pipeline import Controller  # noqa: E402
from labxdr.server import serve  # noqa: E402

SCHEMA = {n: labbridge.load_schema(n) for n in ("audit", "event", "action")}
PATHLIKE = re.compile(r"(?:^|[\s(])(?:/[^\s/]+){2,}")


class Lab:
    """A throwaway lab: controller (real HTTP), one enrolled agent with real files to fix, mock chat + LLM."""

    def __init__(self, backend="discord", triage_on=True, require_from_tier=1, start=True):
        self.t = tempfile.mkdtemp(prefix="xdr-")
        self.t = os.path.realpath(self.t)
        self.home = os.path.join(self.t, "home", "admin")
        for d in ("app", "other", ".ssh"):
            os.makedirs(os.path.join(self.home, d), exist_ok=True)
        for d in ("app", "other"):
            p = os.path.join(self.home, d, ".env"); Path(p).write_text("TOKEN=abc\n"); os.chmod(p, 0o644)
        os.chmod(os.path.join(self.home, ".ssh"), 0o755)
        Path(self.home, ".ssh", "authorized_keys").write_text("ssh-ed25519 AAAA test\n")
        self.dropin = os.path.join(self.t, "sshd_config.d", "01-lab-hardening.conf")
        self.apt = os.path.join(self.t, "apt-pending"); Path(self.apt).write_text("openssl\nlibssl3\n")
        self.log = os.path.join(self.t, "calls.log")
        self.env_backup = dict(os.environ)
        os.environ.update({"PATH": f"{HERE / 'bin'}:{os.environ['PATH']}", "FAKE_SSHD_DROPIN": self.dropin, "FAKE_APT_STATE": self.apt,
                           "FAKE_CONTAINERS": "nextcloud-db web", "FAKE_LOG": self.log, "LABXDR_DISCORD_TOKEN": mocks.Discord.TOKEN,
                           "LABXDR_SLACK_TOKEN": mocks.Slack.TOKEN, "LABXDR_READ_TOKEN": "read-tok", "LABXDR_METRICS_TOKEN": "metrics-tok"})
        os.environ.pop("FAKE_INJECT", None)
        self.discord, self.slack, self.llm = mocks.Discord(), mocks.Slack(), mocks.LLM()
        self.cfg = config.merge(config.DEFAULTS, {
            "listen": "127.0.0.1:0", "data_dir": os.path.join(self.t, "data"), "spool": os.path.join(self.t, "spool"), "cycle_minutes": 600,
            "debounce_seconds": 0.2, "poll_seconds": 60, "inbox": os.path.join(self.t, "inbox"),
            "approval": {"require_from_tier": require_from_tier, "max_requests_per_cycle": 8},
            "chat": {"backend": backend, "poll_seconds": 0.2,
                     "discord": {"api": self.discord.url + "/api/v10", "channel_id": "42", "approvers": ["111"]},
                     "slack": {"api": self.slack.url + "/api", "channel": "C42", "approvers": ["U111"]}},
            "triage": {"enabled": triage_on, "use": ["brain"], "providers": {"brain": {"base": self.llm.url + "/v1"}}, "timeout": 5},
            "intel": {"enabled": False}})                    # hermetic: no feed downloads or hash lookups from tests
        os.makedirs(self.cfg["inbox"])
        self.ctl = Controller(self.cfg)
        self.stop = threading.Event()
        if start:
            threading.Thread(target=serve, args=(self.ctl, self.stop, False, False), daemon=True).start()
            for _ in range(200):
                if getattr(self.ctl, "httpd", None):
                    break
                time.sleep(0.01)
            self.url = f"http://127.0.0.1:{self.ctl.httpd.server_address[1]}"
        self.agent = self.make_agent("homeserver")

    def make_agent(self, host, secret=None):
        sec = secret or self.ctl.store.enroll(host)
        self.ctl.reload_agents()
        d = os.path.join(self.t, "agent-" + host)
        os.makedirs(d, exist_ok=True)
        Path(d, "policy.json").write_text(json.dumps({
            "chmod_paths": [f"{self.home}/*/.env", f"{self.home}/.ssh", f"{self.home}/.ssh/id_*"], "sshd_dropin": self.dropin,
            "sshd_bin": str(HERE / "bin" / "sshd"), "authorized_keys_globs": [f"{self.home}/.ssh/authorized_keys"]}))
        cfgp = Path(d, "agent.json")
        cfgp.write_text(json.dumps({"controller": getattr(self, "url", "http://127.0.0.1:9"), "host": host, "secret": sec, "state_dir": os.path.join(d, "state"),
                                    "audit_script": str(HERE / "fake-audit.sh"), "audit_homes": [self.home], "poll_seconds": 10,
                                    "resources_root": os.path.join(self.t, "fsroot"),       # the bloat scan never walks this machine
                                    "wazuh": False}))                                       # nor asks its package manager (test_wazuh turns it on)
        os.chmod(str(cfgp), 0o600)
        return labagent.Agent(str(cfgp))

    def close(self):
        self.stop.set()
        for m in (self.discord, self.slack, self.llm):
            m.close()
        os.environ.clear(); os.environ.update(self.env_backup)
        shutil.rmtree(self.t, ignore_errors=True)

    def recs(self, **match):
        return [r for r in self.ctl.store.state["actions"].values() if all((r["action"].get(k) if k in r["action"] else r.get(k)) == v for k, v in match.items())]

    def msg_for(self, rec):
        return rec["ref"]["message"]

    def spool_events(self):
        out = []
        for f in Path(self.cfg["spool"]).glob("events-*.jsonl"):
            out += [json.loads(l) for l in f.read_text().splitlines() if l.strip()]
        return out

    def get(self, path, token=None):
        req = urllib.request.Request(self.url + path, headers={"Authorization": "Bearer " + token} if token else {})
        try:
            with urllib.request.urlopen(req, timeout=5) as r:
                return r.status, r.read().decode()
        except urllib.error.HTTPError as e:
            with e:                         # an HTTPError holds the response open: close it (ResourceWarning on 3.14)
                return e.code, e.read().decode()


def mode(p):
    return oct(stat.S_IMODE(os.stat(p).st_mode))[2:]


# ====================================================================== unit
class Signing(unittest.TestCase):
    def test_agent_and_controller_agree(self):
        sec, body = os.urandom(32), b'{"a":1}'
        self.assertEqual(labagent.sign(sec, "post", "/x", 1, "ab" * 8, body), crypto.sign(sec, "POST", "/x", 1, "ab" * 8, body))
        self.assertEqual(labagent.sign_response(sec, "/x", "n", body), crypto.sign_response(sec, "/x", "n", body))
        a = {"id": "0" * 12, "host": "h", "verb": "file.chmod", "tier": 1, "args": {"path": "/x", "mode": "600"}, "status": "approved", "rationale": "r"}
        self.assertEqual(labagent.action_digest(a), crypto.action_digest(a))
        b = copy.deepcopy(a); b["args"]["mode"] = "000"
        self.assertNotEqual(crypto.action_digest(a), crypto.action_digest(b), "changing an arg must invalidate the approval")
        b = copy.deepcopy(a); b["status"] = "proposed"; b["rationale"] = "other"
        self.assertEqual(crypto.action_digest(a), crypto.action_digest(b), "status/rationale are not part of what was approved")

    def test_verify_request(self):
        sec, body, n = os.urandom(32), b"{}", crypto.NonceCache()
        ts = int(time.time())
        hd = lambda nonce, t=ts, s=None: {"X-Lab-Host": "h", "X-Lab-Ts": str(t), "X-Lab-Nonce": nonce, "X-Lab-Sig": s or crypto.sign(sec, "POST", "/p", t, nonce, body)}
        self.assertIsNone(crypto.verify_request(sec, "POST", "/p", hd("a" * 16), body, n))
        self.assertEqual(crypto.verify_request(sec, "POST", "/p", hd("a" * 16), body, n), "replayed request")
        self.assertEqual(crypto.verify_request(sec, "POST", "/p", hd("b" * 16), b'{"x":1}', n), "bad signature")
        self.assertEqual(crypto.verify_request(sec, "POST", "/other", hd("c" * 16), body, n), "bad signature")
        self.assertIn("skew", crypto.verify_request(sec, "POST", "/p", hd("d" * 16, ts - 1000), body, n))
        self.assertIn("malformed", crypto.verify_request(sec, "POST", "/p", {"X-Lab-Ts": "x"}, body, n))
        self.assertIn("malformed", crypto.verify_request(sec, "POST", "/p", hd("ZZ" * 8), body, n))


class AIProviders(unittest.TestCase):
    """The AI assistant's provider chain: order, fallback, the Claude API's request shape, masking, skipping."""

    def setUp(self):
        self.llm, self.claude = mocks.LLM(), mocks.Anthropic()
        self.dead = "http://127.0.0.1:9/v1"                     # discard port: refused at once
        triage._STATE.update(last=None, probe=None)

    def tearDown(self):
        self.llm.close(); self.claude.close()
        triage._STATE.update(last=None, probe=None)

    def cfg(self, use, **kw):
        provs = {"brain": {"api": "openai", "base": self.dead, "model": "brain", "key_env": "T_BRAIN"},
                 "gpu1": {"api": "openai", "base": self.llm.url + "/v1", "model": "gpu1", "key_env": "T_GPU1"},
                 "claude": {"api": "anthropic", "base": self.claude.url + "/v1", "model": "claude-opus-5-5", "key_env": "T_CLAUDE", "external": True}}
        return {"triage": dict({"enabled": True, "use": use, "providers": provs, "timeout": 5, "max_tokens": 300}, **kw)}

    REC = {"action": {"host": "gpu1", "verb": "file.chmod", "tier": 1, "args": {"path": "/home/admin/app/.env"}, "rationale": "r", "rollback": "x"},
           "finding": {"severity": "HIGH", "area": "perms", "text": "/home/admin/app/.env is readable; llama on 192.168.1.20:8080", "fix": "chmod 600"}}

    def test_the_first_provider_that_answers_writes_the_note(self):
        out = triage.triage(self.cfg(["brain", "gpu1", "claude"]), self.REC)
        self.assertEqual((out["by"], out["priority"]), ("gpu1", 4))
        self.assertEqual(self.claude.calls, [], "a later provider is not asked once one answered")
        self.assertTrue(triage._STATE["last"]["skipped"][0].startswith("brain: unreachable"))

    def test_claude_request_shape_and_masking(self):
        with mock.patch.dict(os.environ, {"T_CLAUDE": "sk-ant-test"}):
            out = triage.triage(self.cfg(["claude"], claude_model="claude-haiku-5-5"), self.REC)
        self.assertEqual((out["by"], out["note"]), ("claude", "From Claude."))
        c = self.claude.calls[-1]
        self.assertEqual((c["path"], c["headers"]["anthropic-version"]), ("/v1/messages", triage.ANTHROPIC_VERSION))
        self.assertEqual(c["body"]["model"], "claude-haiku-5-5", "the console's model choice applies")
        self.assertNotIn("temperature", c["body"]); self.assertGreaterEqual(c["body"]["max_tokens"], 4096)
        sent = json.dumps(c["body"])
        self.assertNotIn("admin", sent, "home paths are masked for a provider outside the LAN")
        self.assertNotIn("192.168.1.20", sent)

    def test_local_providers_get_the_text_unmasked(self):
        with mock.patch.dict(os.environ, {"T_GPU1": "k"}):
            triage.triage(self.cfg(["gpu1"]), self.REC)
        self.assertIn("/home/admin/app/.env", json.dumps(self.llm.calls[-1]))

    def test_claude_without_a_key_or_refusing_is_skipped(self):
        os.environ.pop("T_CLAUDE", None)
        self.assertIsNone(triage.triage(self.cfg(["claude"]), self.REC))
        self.assertIn("no key", triage._STATE["last"]["skipped"][0])
        self.assertEqual(self.claude.calls, [], "nothing is sent without a key")
        self.claude.refuse = True
        with mock.patch.dict(os.environ, {"T_CLAUDE": "sk-ant-test"}):
            out = triage.triage(self.cfg(["claude", "gpu1"]), self.REC)
        self.assertEqual(out["by"], "gpu1")
        self.assertIn("declined", triage._STATE["last"]["skipped"][0])

    def test_probe_reports_each_provider_and_ask_skips_the_down_ones(self):
        with mock.patch.dict(os.environ, {"T_CLAUDE": "wrong"}):
            pr = triage.probe(self.cfg(["brain", "gpu1", "claude"]))
        self.assertEqual({k: v["state"] for k, v in pr.items()}, {"brain": "unreachable", "gpu1": "ok", "claude": "key_refused"})
        self.assertNotIn("wrong", json.dumps(pr), "never a key in what the console sees")
        st = triage.status(self.cfg(["brain", "gpu1", "claude"]), pr)
        self.assertEqual(st["use"], ["brain", "gpu1", "claude"])
        triage.triage(self.cfg(["brain", "gpu1"]), self.REC)
        self.assertIn("down at the last check", triage._STATE["last"]["skipped"][0])

    def test_texts_are_cut_between_words_and_sentences(self):
        self.assertEqual(chat.shorten("short", 10), "short")
        self.assertEqual(chat.shorten("If unexpected: stop the container", 24), "If unexpected: stop the…")
        self.assertEqual(chat.shorten("x" * 50, 10), "x" * 9 + "…", "one long word")
        self.assertLessEqual(max(len(chat.clean("word " * 900, n)) for n in range(1, 60)), 59)
        w = triage.whole_sentences
        self.assertEqual(w("One new HIGH alert on gpu1. Older notes also list an unverified thing", 11), "One new HIGH alert on gpu1.")
        self.assertEqual(w("One HIGH alert, no full stop", 9), "One HIGH alert, no full stop", "within the limit: as written")
        self.assertEqual(w("a b c d", 3), "a b c…")
        self.assertEqual(w("", 9), "")

    def test_long_digests_split_between_lines_and_keep_the_link(self):
        lines = [f"  • HIGH gpu1: finding {i} " + "word " * 80 + f"end{i}" for i in range(40)]
        text = "\n".join(lines + ["🔗 https://lab/#overview"])
        parts = chat.chunks(text)
        self.assertEqual(len(parts), 5)
        self.assertTrue(all(len(p) <= 1900 for p in parts), [len(p) for p in parts])
        self.assertTrue(parts[-1].endswith("… more in the console\n🔗 https://lab/#overview"), parts[-1][-90:])
        for p in parts[:-1]:
            self.assertTrue(all(l in lines for l in p.split("\n")), "whole lines only")
        self.assertEqual("\n".join(chat.chunks("\n".join(lines[:12]))), "\n".join(lines[:12]), "nothing lost when it fits")

    def test_reasoning_never_reaches_chat(self):
        # A thinking model out of tokens: no answer, only reasoning. The digest must fall back to its plain lines.
        thinking = {"choices": [{"message": {"content": "", "reasoning_content": "The user wants a summary of <data> ..."}}]}
        with mock.patch.object(triage, "_http", return_value=thinking):
            self.assertIsNone(triage.summarize(self.cfg(["gpu1"]), "🚨 HIGH gpu1: x"))
        self.assertIn("empty answer", triage._STATE["last"]["skipped"][0])
        self.assertEqual(triage.strip_thinking("<think>plan</think> Done."), "Done.")
        self.assertEqual(triage.strip_thinking("drafting...</think>Done."), "Done.")
        self.assertEqual(triage.strip_thinking("<think>The user wants a summary"), "")
        ok = {"choices": [{"message": {"content": "Gpu1: one HIGH alert.", "reasoning_content": "x"}}]}
        with mock.patch.object(triage, "_http", return_value=ok) as h:
            self.assertEqual(triage.summarize(self.cfg(["gpu1"]), "x"), "Gpu1: one HIGH alert.")
        self.assertGreaterEqual(h.call_args[0][1]["max_tokens"], 700, "room for a thinking model to finish")

    def test_endpoints_from_the_environment(self):
        provs, order, errors = config.parse_ai_endpoints(
            "omniroute=http://omniroute:20128/v1|t2-brain, brain=http://192.168.1.40:8080/v1 ,gpu box=http://x/v1,"
            "cloud=https://api.example.com/v1|gpt-x,claude|claude-haiku-5-5,pve=ftp://nope,brain=http://dup/v1")
        self.assertEqual(order, ["omniroute", "brain", "cloud", "claude"])
        self.assertEqual(len(errors), 3, errors)                     # a bad name, a bad URL, a name twice
        self.assertEqual((provs["omniroute"]["model"], provs["omniroute"]["external"]), ("t2-brain", False))
        self.assertEqual((provs["brain"]["base"], provs["brain"]["model"], provs["brain"]["external"]), ("http://192.168.1.40:8080/v1", "brain", False))
        self.assertTrue(provs["cloud"]["external"], "a public hostname leaves the LAN: masked text")
        self.assertEqual((provs["claude"]["api"], provs["claude"]["model"], provs["claude"]["base"], provs["claude"]["key_name"]),
                         ("openai", "t3-haiku", "http://omniroute:20128/v1", "omniroute"), "claude goes through the listed OmniRoute")
        self.assertTrue(provs["claude"]["external"], "still masked: it leaves the LAN")
        provs, _, _ = config.parse_ai_endpoints("brain=http://192.168.1.40:8080/v1,claude")
        self.assertEqual((provs["claude"]["api"], provs["claude"]["base"]), ("anthropic", config.CLAUDE_BASE), "no OmniRoute listed: the API")
        provs, _, _ = config.parse_ai_endpoints("claude|claude-sonnet-5-5")
        self.assertEqual((provs["claude"]["model"], provs["claude"]["model_set"]), ("claude-sonnet-5-5", True), "a chosen model is kept")
        self.assertEqual(config.parse_ai_keys("brain=abc==, gpu1 = k2,empty=,junk"), {"brain": "abc==", "gpu1": "k2"})
        cfg = config.merge(config.DEFAULTS, {})
        config.apply_ai_env(cfg, {"LAB_AI_ENDPOINTS": "brain=http://192.168.1.40:8080/v1,gpu1=" + self.llm.url + "/v1"})
        self.assertEqual(sorted(cfg["triage"]["providers"]), ["brain", "gpu1"], "the environment replaces the built-in list")
        cfg["triage"].update(enabled=True, timeout=5)
        with mock.patch.dict(os.environ, {"LAB_AI_KEYS": "gpu1=k-gpu1"}):
            cfg["triage"]["use"] = ["gpu1", "-brain"]               # the console: gpu1 first, brain off
            self.assertEqual([n for n, _ in triage.providers(cfg)], ["gpu1"])
            cfg["triage"]["providers"]["new"] = {"api": "openai", "base": "http://10.0.0.9/v1", "model": "new"}
            cfg["triage"]["order"].append("new")
            self.assertEqual([n for n, _ in triage.providers(cfg)], ["gpu1", "new"], "an endpoint added to .env later is used")
            self.assertEqual(triage.all_endpoints(cfg), ["gpu1", "new", "brain"], "the console lists the switched-off one too")
            cfg["triage"]["use"] = ["gpu1"]
            out = triage.triage(cfg, self.REC)
            self.assertEqual(triage._key(cfg["triage"]["providers"]["gpu1"]), "k-gpu1", "its key from LAB_AI_KEYS")
        self.assertEqual(out["by"], "gpu1")

    def test_a_pre_2026_12_config_still_works(self):
        out = triage.triage({"triage": {"enabled": True, "base": self.llm.url + "/v1", "model": "brain", "use": [], "timeout": 5}}, self.REC)
        self.assertEqual(out["by"], "gateway")


def h12(x):
    import hashlib
    return hashlib.sha256(x.encode()).hexdigest()[:12]


class Sanitising(unittest.TestCase):
    def test_chat_clean_neutralises_mentions(self):
        t = chat.clean("hi @everyone and @here <@123> <@&5> <#9>")
        self.assertNotIn("@everyone", t.replace("@\u200beveryone", ""))
        self.assertNotIn("<@123>", t)
        self.assertEqual(len(chat.clean("x" * 5000, 100)), 100)

    def test_triage_parse_is_bounded(self):
        self.assertEqual(triage.parse('noise {"priority": 99, "risk": "nuke", "recommend": "run rm -rf", "note": "' + "w " * 500 + '"}')["priority"], 5)
        p = triage.parse('{"priority": "x", "risk": "nuke", "recommend": "execute", "note": "a"}')
        self.assertEqual((p["priority"], p["risk"], p["recommend"]), (3, "medium", "review"))
        self.assertLessEqual(len(triage.parse('{"note": "' + "w " * 500 + '"}')["note"].split()), 70)
        self.assertIsNone(triage.parse("no json here"))
        self.assertIsNone(triage.parse("{broken"))

    def test_agent_stats_are_sanitised(self):
        s = Controller._stats({"cpu": 5, "mem_total": "lots", "disks": [{"mount": "/x\n# HELP evil", "size": 1e30, "free": -1}] * 50,
                               "gpus": [{"temp": True, "name": "<script>", "util": 50}], "temps": "nope"})
        self.assertIsNone(s["cpu"]); self.assertIsNone(s["mem_total"])
        self.assertEqual(len(s["disks"]), 12)
        self.assertNotIn("\n", s["disks"][0]["mount"]); self.assertIsNone(s["disks"][0]["size"]); self.assertIsNone(s["disks"][0]["free"])
        self.assertIsNone(s["gpus"][0]["temp"]); self.assertNotIn("<", s["gpus"][0]["name"])
        self.assertEqual(s["temps"], [])
        # laptops have several zones of one name: each is a series of its own, or Prometheus drops all but one
        s = Controller._stats({"temps": [{"sensor": n, "celsius": 40} for n in ("acpitz", "acpitz", "x86_pkg_temp", "acpitz", "acpitz-2")]})
        self.assertEqual([t["sensor"] for t in s["temps"]], ["acpitz", "acpitz-2", "x86_pkg_temp", "acpitz-3", "acpitz-2-2"])
        caps = Controller._caps({"verbs": ["file.chmod", "rm -rf /", "x" * 99], "max_tier": 7})
        self.assertEqual(caps["verbs"], ["file.chmod"]); self.assertEqual(caps["max_tier"], 2)

    def test_redact(self):
        r = labagent.redact("token=supersecretvalue and Bearer abcdefghijklmnop and sk-abcdefghijklmnopqrstu https://u:p@h/")
        for s in ("supersecretvalue", "abcdefghijklmnop", "sk-abc", "u:p@"):
            self.assertNotIn(s, r)


class AgentPolicy(unittest.TestCase):
    def setUp(self):
        self.lab = Lab(start=False)
        self.ag = self.lab.agent

    def tearDown(self):
        self.lab.close()

    def job(self, verb, args, tier=1, approve=True, host="homeserver", expires=None, aid="a" * 12):
        a = {"schema": "lab.action/1", "id": aid, "created": "2026-01-01T00:00:00Z", "host": host, "verb": verb, "args": args, "tier": tier,
             "requires_approval": tier >= 2, "status": "approved", "rationale": "t"}
        j = {"job_id": os.urandom(8).hex(), "kind": "action", "action": a, "expires": expires or time.time() + 60}
        if approve:
            j["approval"] = {"by": "111", "platform": "discord", "digest": crypto.action_digest(a)}
        return j

    def test_refusals(self):
        env = os.path.join(self.lab.home, "app", ".env")
        ok = self.job("file.chmod", {"path": env, "mode": "600"})
        self.assertIsNone(self.ag.check_job(ok))
        self.assertIn("approval", self.ag.check_job(self.job("file.chmod", {"path": env, "mode": "600"}, approve=False))["detail"])
        tampered = copy.deepcopy(ok); tampered["action"]["args"]["mode"] = "000"
        self.assertIn("approval", self.ag.check_job(tampered)["detail"], "args changed after approval")
        self.assertIn("expired", self.ag.check_job(self.job("file.chmod", {}, expires=time.time() - 1))["detail"])
        self.assertIn("this host", self.ag.check_job(self.job("file.chmod", {}, host="gpu1"))["detail"])
        self.assertIn("not allowed", self.ag.check_job(self.job("host.isolate", {}, tier=2))["detail"])
        self.assertIn("max_tier", self.ag.check_job(self.job("file.chmod", {}, tier=3))["detail"])
        self.assertIn("unknown job kind", self.ag.check_job(dict(ok, kind="shell"))["detail"])

    def test_chmod_only_tightens_and_stays_in_allowlist(self):
        env = os.path.join(self.lab.home, "app", ".env")
        self.assertEqual(self.ag.pb_chmod({"id": "b" * 12}, {"path": env, "mode": "666"})["status"], "refused")       # would add bits
        self.assertEqual(self.ag.pb_chmod({"id": "b" * 12}, {"path": "/etc/passwd", "mode": "600"})["status"], "refused")
        self.assertEqual(self.ag.pb_chmod({"id": "b" * 12}, {"path": env, "mode": "6000"})["status"], "refused")       # bad mode
        link = os.path.join(self.lab.home, "other", "evil")
        os.makedirs(link); os.symlink("/etc/hostname", os.path.join(link, ".env"))
        self.assertEqual(self.ag.pb_chmod({"id": "b" * 12}, {"path": os.path.join(link, ".env"), "mode": "600"})["status"], "refused")
        r = self.ag.pb_chmod({"id": "c" * 12}, {"path": env, "mode": "600"})
        self.assertEqual((r["status"], mode(env)), ("executed", "600"))
        self.assertEqual(self.ag.rollback("c" * 12)["status"], "rolled_back"); self.assertEqual(mode(env), "644")
        self.assertEqual(self.ag.rollback("c" * 12)["status"], "failed", "a rollback runs once")
        # ~ is resolved from the agent's own homes, never from controller-supplied paths
        r = self.ag.pb_chmod({"id": "d" * 12}, {"path": "~/.ssh", "mode": "700", "home_key": "admin"})
        self.assertEqual((r["status"], mode(os.path.join(self.lab.home, ".ssh"))), ("executed", "700"))
        self.assertEqual(self.ag.pb_chmod({"id": "d" * 12}, {"path": "~/.ssh", "mode": "700", "home_key": "root"})["status"], "refused")
        # replaced file: rollback refuses to touch the new file
        r = self.ag.pb_chmod({"id": "e" * 12}, {"path": env, "mode": "600"}); os.remove(env); Path(env).write_text("new")
        self.assertEqual(self.ag.rollback("e" * 12)["status"], "refused")

    def test_chmod_rollback_survives_inode_and_ctime_reuse(self):
        # CI found it (ubuntu-22.04, ext4): the deleted file's inode was reused by its replacement within one clock
        # tick, so (dev, ino, ctime) all matched and rollback loosened the NEW file's mode. Simulate exactly that
        # collision deterministically: make the record's identity match the replacement; its content must not.
        env = os.path.join(self.lab.home, "app", ".env")
        os.chmod(env, 0o644)
        self.assertEqual(self.ag.pb_chmod({"id": "a1" * 6}, {"path": env, "mode": "600"})["status"], "executed")
        rec_path = os.path.join(self.ag.state_dir, "rollback", "a1" * 6 + ".json")
        rec = json.loads(Path(rec_path).read_text())
        self.assertEqual({"size", "mtime_ns", "sha256"} - set(rec), set(), "the record fingerprints the file")
        os.remove(env); Path(env).write_text("SECRET=replacement\n"); os.chmod(env, 0o600)
        st = os.lstat(env)
        rec.update(dev=st.st_dev, ino=st.st_ino, ctime_ns=st.st_ctime_ns)      # the coarse-clock collision
        Path(rec_path).write_text(json.dumps(rec))
        r = self.ag.rollback("a1" * 6)
        self.assertEqual(r["status"], "refused", r)
        self.assertEqual(mode(env), "600", "the replacement keeps its tight mode")
        # same size AND same mtime, different bytes: the content hash still tells them apart
        rec2 = dict(rec, size=st.st_size, mtime_ns=st.st_mtime_ns)
        Path(rec_path).write_text(json.dumps(rec2))
        self.assertEqual(self.ag.rollback("a1" * 6)["status"], "refused")
        # the untouched file still rolls back, and a file that is gone is refused, never an exception
        Path(env).write_text("A=1\n"); os.chmod(env, 0o644)
        self.assertEqual(self.ag.pb_chmod({"id": "b2" * 6}, {"path": env, "mode": "600"})["status"], "executed")
        self.assertEqual(self.ag.rollback("b2" * 6)["status"], "rolled_back"); self.assertEqual(mode(env), "644")
        self.assertEqual(self.ag.pb_chmod({"id": "c3" * 6}, {"path": env, "mode": "600"})["status"], "executed")
        os.remove(env)
        self.assertEqual(self.ag.rollback("c3" * 6)["status"], "refused")
        Path(env).write_text("A=1\n")
        # a record from before the fingerprint (no size/mtime/sha256) keeps the old check and still works
        os.chmod(env, 0o644)
        self.assertEqual(self.ag.pb_chmod({"id": "d4" * 6}, {"path": env, "mode": "600"})["status"], "executed")
        p4 = os.path.join(self.ag.state_dir, "rollback", "d4" * 6 + ".json")
        old = {k: v for k, v in json.loads(Path(p4).read_text()).items() if k not in ("size", "mtime_ns", "sha256")}
        Path(p4).write_text(json.dumps(old))
        self.assertEqual(self.ag.rollback("d4" * 6)["status"], "rolled_back"); self.assertEqual(mode(env), "644")

    def test_update_result_says_what_matters_first(self):
        pkgs = [f"libexample-package-{i}" for i in range(68)]
        sim = "\n".join(f"Inst {x} [1] (2 Debian-Security:13/stable-security [amd64])" for x in pkgs)
        apt = "\n".join(f"Setting up {x} (1.2.3-4~deb13u1) ..." for x in pkgs)
        for rc in (0, 100):
            run = lambda cmd, *a, rc=rc: (0, sim) if "-s" in cmd else (rc, apt) if "install" in cmd else (0, "")
            with mock.patch.object(self.ag, "_run", run), mock.patch.object(labagent.shutil, "which", lambda n: "/usr/bin/" + n):
                r = self.ag.pb_update({"id": "d4" * 6}, {})
            first, names = r["detail"].split("\n")[:2]
            m = re.fullmatch(r"Packages: (.*) … and (\d+) more", names)
            self.assertEqual(len(m.group(1).split()) + int(m.group(2)), 68, "every package listed or counted")
            self.assertLess(len(r["detail"]), 1700, "fits the chat reply and the controller's limit whole")
            if rc == 0:
                self.assertEqual(r["status"], "executed"); self.assertTrue(first.startswith("68 security package(s) updated."), first)
                self.assertNotIn("Setting up", r["detail"], "apt's own output only when it failed")
            else:
                self.assertEqual(r["status"], "failed"); self.assertIn("NOT all updated (apt-get rc 100)", first)
                self.assertTrue(all(l.startswith("Setting up ") for l in r["detail"].split("apt-get said:\n")[1].split("\n")), "whole lines")

    def test_container_service_update_playbooks(self):
        a = {"id": "f" * 12, "verb": "container.restart"}
        self.assertEqual(self.ag.pb_container(a, {"container": "nextcloud-db"})["status"], "executed")
        self.assertEqual(self.ag.pb_container(a, {"container": "x; rm -rf /"})["status"], "refused")
        self.assertEqual(self.ag.pb_container(a, {"container": "ghost"})["status"], "failed")
        s = {"id": "1" * 12, "verb": "service.stop"}
        for u in ("ssh", "sshd.service", "labagent", "pve-cluster"):
            self.assertEqual(self.ag.pb_service_stop(s, {"unit": u})["status"], "refused", u)
        self.assertEqual(self.ag.pb_service_stop(s, {"unit": "fail2ban.service"})["status"], "executed")
        r = self.ag.pb_update({"id": "2" * 12}, {"manager": "apt", "scope": "security-only"})
        self.assertEqual(r["status"], "executed"); self.assertIn("openssl", r["detail"])
        self.assertEqual(Path(self.lab.apt).read_text().strip(), "", "mock apt applied exactly the security packages")
        self.assertIn("no pending", self.ag.pb_update({"id": "3" * 12}, {"manager": "apt"})["detail"])
        self.assertEqual(self.ag.pb_update({"id": "3" * 12}, {"manager": "apt", "scope": "dist-upgrade"})["status"], "refused")
        log = Path(self.lab.log).read_text()
        self.assertIn("install -y -q --only-upgrade", log); self.assertNotIn("dist-upgrade", log)

    def test_sshd_dropin(self):
        a = {"id": "4" * 12, "verb": "config.change"}
        self.assertEqual(self.ag.pb_config(a, {"playbook": "sshd.dropin", "set": "PermitRootLogin yes"})["status"], "refused")
        self.assertEqual(self.ag.pb_config(a, {"playbook": "shell", "set": "x"})["status"], "refused")
        self.assertEqual(self.ag.pb_config(a, {"change": "bind to LAN"})["status"], "refused", "free-text change = manual")
        r = self.ag.pb_config(a, {"playbook": "sshd.dropin", "set": "PasswordAuthentication no"})
        self.assertEqual(r["status"], "executed", r)
        self.assertIn("PasswordAuthentication no", Path(self.lab.dropin).read_text())
        self.assertIn("systemctl reload ssh", Path(self.lab.log).read_text())
        self.assertEqual(self.ag.rollback("4" * 12)["status"], "rolled_back"); self.assertFalse(os.path.exists(self.lab.dropin))
        os.environ["FAKE_SSHD_EARLIER"] = "x11forwarding yes"     # an earlier file wins: the agent must notice and restore
        try:
            r = self.ag.pb_config({"id": "5" * 12}, {"playbook": "sshd.dropin", "set": "X11Forwarding no"})
        finally:
            del os.environ["FAKE_SSHD_EARLIER"]
        self.assertEqual(r["status"], "failed"); self.assertIn("first value", r["detail"]); self.assertFalse(os.path.exists(self.lab.dropin))
        os.remove(os.path.join(self.lab.home, ".ssh", "authorized_keys"))
        r = self.ag.pb_config({"id": "6" * 12}, {"playbook": "sshd.dropin", "set": "PasswordAuthentication no"})
        self.assertEqual(r["status"], "refused"); self.assertIn("lock", r["detail"])

    def test_windows_firewall_validation(self):
        a = {"id": "7" * 12}
        self.assertEqual(self.ag.pb_winfw(a, {"port": 8080, "remote": ["192.168.1.10"]})["status"], "refused")        # not Windows
        for bad in ({"port": "8080; rm", "remote": ["1.2.3.4"]}, {"port": 8080, "remote": ["1.2.3.4'; Remove-Item"]}, {"port": 8080, "remote": ["300.1.1.1"]}, {"port": 8080, "remote": []}):
            self.assertEqual(self.ag.pb_winfw(a, bad)["status"], "refused", bad)
        self.ag.dry_run = True
        self.assertEqual(self.ag.pb_winfw(a, {"port": 8080, "remote": ["192.168.1.10", "10.0.0.0/24"]})["status"], "executed")

    def test_selftest_and_capabilities(self):
        # hermetic: a real agent installed on the test machine (/opt/labagent/backup) must not change what this one has
        self.ag.policy["backup_dir"] = os.path.join(self.lab.t, "no-backup-runner")
        caps = self.ag.capabilities()
        for v in ("file.chmod", "container.restart", "service.stop", "host.update.security", "config.change"):
            self.assertIn(v, caps["verbs"])
        self.assertEqual(caps["playbooks"], ["sshd.dropin"])
        self.assertTrue(self.ag.selftest())
        st = self.ag.stats()
        self.assertTrue(st["disks"] and st["mem_total"])


# ====================================================================== the whole loop
class Loop(unittest.TestCase):
    def setUp(self):
        self.lab = Lab()

    def tearDown(self):
        self.lab.close()

    def test_full_loop_discord(self):
        lab, ctl, ag = self.lab, self.lab.ctl, self.lab.agent
        ag.poll()                                       # first poll: no jobs; audit is due -> report uploaded
        self.assertTrue(ctl.store.latest_reports())
        st = ctl.run_cycle("test")
        self.assertGreaterEqual(st["asked"], 4, st)
        asked = lab.recs(state="awaiting")
        verbs = sorted(r["action"]["verb"] for r in asked)
        self.assertEqual(verbs, ["config.change", "file.chmod", "file.chmod", "file.chmod", "host.update.security"], verbs)
        manual = lab.recs(state="manual")
        self.assertTrue(any("nextcloud-db" in r["finding"]["text"] for r in manual))
        # the request message: embed with the finding, code, AI note; no mentions allowed
        m = next(x for x in lab.discord.messages if x.get("embeds"))
        self.assertEqual(m["allowed_mentions"], {"parse": []})
        fields = {f["name"]: f["value"] for f in m["embeds"][0]["fields"]}
        self.assertIn("code", fields["Approve"]); self.assertTrue(any(k.startswith("AI triage") for k in fields))
        self.assertTrue(lab.llm.calls, "triage asked the local model")
        self.assertTrue(any(c["messages"][1]["content"].startswith("<data>") for c in lab.llm.calls if c))
        digest = [x for x in lab.discord.messages if "lab XDR digest" in x.get("content", "")]
        self.assertTrue(digest and "Needs you" in digest[-1]["content"])

        env_rec = next(r for r in asked if r["action"]["verb"] == "file.chmod" and "/app/" in r["action"]["args"]["path"])
        ssh_rec = next(r for r in asked if r["action"]["verb"] == "config.change")
        upd_rec = next(r for r in asked if r["action"]["verb"] == "host.update.security")
        lab.discord.react(lab.msg_for(env_rec), "\u2705", "111")       # approver
        lab.discord.react(lab.msg_for(ssh_rec), "\u2705", "222")       # NOT an approver
        lab.discord.react(lab.msg_for(upd_rec), "\u274c", "111")       # approver rejects
        lab.discord.rate_limit_next = 1                                 # one 429 on the way: retried
        self.assertEqual(ctl.poll_approvals(), 2)
        self.assertEqual(env_rec["state"], "approved"); self.assertEqual(ssh_rec["state"], "awaiting"); self.assertEqual(upd_rec["state"], "rejected")
        self.assertEqual(env_rec["approval"]["by"], "111")

        env = env_rec["action"]["args"]["path"]
        self.assertEqual(mode(env), "644")
        ag.poll()                                       # job delivered, executed, result posted; re-audit triggered
        self.assertEqual(mode(env), "600")
        self.assertEqual(env_rec["state"], "executed"); self.assertEqual(env_rec["verify"], "pending")
        self.assertTrue(any("executed" in x.get("content", "") and x.get("message_reference") for x in lab.discord.messages), "result replied in thread")
        ag.poll()                                       # re-audit: the .env finding is gone
        ctl.run_cycle("test")
        self.assertEqual(env_rec["verify"], "ok")
        # replay of the same job (duplicate delivery) is not executed twice
        os.chmod(env, 0o640)
        ag.handle(env_rec["job"])
        self.assertEqual(mode(env), "640", "a job id runs once")

        # CLI approval needs the right code
        ctl.enqueue({"op": "approve", "id": ssh_rec["action"]["id"], "code": "WRONG", "by": "sam"})
        ctl.process_commands(); self.assertEqual(ssh_rec["state"], "awaiting")
        ctl.enqueue({"op": "approve", "id": ssh_rec["action"]["id"], "code": ssh_rec["code"], "by": "sam"})
        ctl.process_commands(); self.assertEqual(ssh_rec["state"], "approved")
        ag.poll()
        self.assertEqual(ssh_rec["state"], "executed", ssh_rec.get("result"))
        self.assertIn("PasswordAuthentication no", Path(lab.dropin).read_text())

        # rollback = a new action that needs approval too
        ctl.enqueue({"op": "rollback", "id": ssh_rec["action"]["id"], "by": "sam"}); ctl.process_commands()
        rb = lab.recs(kind="rollback")[0]
        ctl.run_cycle("test")
        self.assertEqual(rb["state"], "awaiting")
        lab.discord.react(lab.msg_for(rb), "\u2705", "111"); ctl.poll_approvals()
        ag.poll()
        self.assertEqual(ssh_rec["state"], "rolled_back"); self.assertFalse(os.path.exists(lab.dropin))

        # every spool line meets lab.event/1 and carries no paths
        evs = lab.spool_events()
        self.assertTrue(evs)
        for e in evs:
            self.assertEqual(labbridge.validate(e, SCHEMA["event"]), [], e)
            self.assertFalse(PATHLIKE.search(json.dumps(e.get("data", {}))), e)
        types = {e["type"] for e in evs}
        for t in ("action.proposed", "action.approved", "action.executed", "action.rejected"):
            self.assertIn(t, types)
        self.assertEqual(len({e["id"] for e in evs}), len(evs), "event ids unique")
        for r in ctl.store.state["actions"].values():
            self.assertEqual(labbridge.validate(ctl.store.action_doc(r), SCHEMA["action"]), [])
        self.assertEqual(ctl.store.verify_ledger()[0], True)

        # metrics + read API
        code, body = lab.get("/metrics", "metrics-tok")
        self.assertEqual(code, 200)
        for name in ("labxdr_findings{", "labxdr_actions{", "lab_host_memory_total_bytes{", "labxdr_executions_total{", "labxdr_verify{"):
            self.assertIn(name, body)
        for line in body.splitlines():
            if not line.startswith("#"):
                self.assertRegex(line, r'^[a-z_:][a-z0-9_:]*(\{([a-z_]+="[^"\n]*",?)*\})? -?[0-9.e+-]+$')
        self.assertEqual(lab.get("/metrics")[0], 401)
        self.assertEqual(lab.get("/api/v1/summary")[0], 401)
        code, body = lab.get("/api/v1/summary", "read-tok")
        self.assertEqual(code, 200); self.assertIn("homeserver", json.loads(body)["hosts"])
        self.assertNotIn("secret", body); self.assertNotIn("code", json.loads(body)["open_actions"][0] if json.loads(body)["open_actions"] else {})

    def test_backup_run_op_fires_only_a_scheduled_mode(self):
        # "run now": an operational op (like audit), never an approval-gated job. The controller refuses it for a mode
        # that is not currently scheduled on the host, so it can only fire what a human already approved to run daily.
        ctl, host = self.lab.ctl, "homeserver"
        with ctl.store.lock:
            hs = ctl.store.state["hosts"].setdefault(host, {})
            hs.pop("backup_run", None)
            hs["backup"] = {"scheduled": {}}                      # nothing scheduled here
        self.assertIn("not scheduled", ctl._command({"op": "backup_run", "host": host, "mode": "desktop", "by": "sam"}))
        self.assertNotIn("backup_run", ctl.store.state["hosts"][host])
        self.assertIn("unknown host", ctl._command({"op": "backup_run", "host": "nope", "mode": "desktop", "by": "sam"}))
        with ctl.store.lock:                                      # once desktop is scheduled, the op queues it for the host
            ctl.store.state["hosts"][host]["backup"] = {"scheduled": {"desktop": {"role": "sync", "schedule": "daily"}}}
        self.assertIsNone(ctl._command({"op": "backup_run", "host": host, "mode": "desktop", "by": "sam"}))
        self.assertEqual(ctl.store.state["hosts"][host]["backup_run"], ["desktop"])
        resp = self.lab.agent.poll()                              # the next poll carries it to the agent, then it is cleared
        self.assertEqual(resp.get("backup_run"), ["desktop"])
        self.assertNotIn("backup_run", ctl.store.state["hosts"][host])

    def test_obsolete_expiry_and_job_expiry(self):
        lab, ctl, ag = self.lab, self.lab.ctl, self.lab.agent
        ag.poll(); ctl.run_cycle("t")
        rec = next(r for r in lab.recs(state="awaiting") if "/other/" in r["action"]["args"].get("path", ""))
        os.chmod(rec["action"]["args"]["path"], 0o600)           # fixed by hand before anyone approved
        ag.state["last_audit"] = 0; ag.poll(); ctl.run_cycle("t")
        self.assertEqual(rec["state"], "obsolete")
        self.assertTrue(any("Withdrawn" in x.get("content", "") for x in lab.discord.messages))
        # an unanswered request expires
        other = lab.recs(state="awaiting")[0]
        other["expires_at"] = time.time() - 1
        ctl.run_cycle("t"); self.assertEqual(other["state"], "expired")
        # an approved job nobody picks up fails at its deadline
        upd = lab.recs(verb="host.update.security")[0]
        with ctl.store.lock:
            ctl._approve(upd, "test", "111")
            upd["job"]["expires"] = time.time() - 1
        ag.poll()
        self.assertEqual(upd["state"], "failed"); self.assertIn("expired", upd["result"]["detail"])

    def test_security_of_the_wire(self):
        lab, ctl = self.lab, self.lab.ctl
        # unknown host, bad secret, replay
        ghost = lab.make_agent("gpu1", secret="00" * 32)
        with self.assertRaises(RuntimeError):
            ghost.poll()
        body = json.dumps({"x": 1}).encode(); ts, nonce = int(time.time()), "ab" * 8
        sec = ctl.store.secret_of("homeserver")
        hdr = {"Content-Type": "application/json", "X-Lab-Host": "homeserver", "X-Lab-Ts": str(ts), "X-Lab-Nonce": nonce,
               "X-Lab-Sig": crypto.sign(sec, "POST", "/api/v1/agent/poll", ts, nonce, body)}
        req = lambda: urllib.request.urlopen(urllib.request.Request(lab.url + "/api/v1/agent/poll", data=body, headers=hdr, method="POST"), timeout=5)
        with req() as r:
            self.assertEqual(r.status, 200)
        with self.assertRaises(urllib.error.HTTPError) as e:
            req()
        self.assertEqual(e.exception.code, 401)
        e.exception.close()
        # a response signed with a different secret (a man in the middle) is refused by the agent
        ag = lab.make_agent("pve")
        ag.secret = b"x" * 32
        with self.assertRaises(RuntimeError) as e:
            ag.poll()
        self.assertTrue("signature" in str(e.exception) or "401" in str(e.exception))
        # a report for another host is stored under the authenticated identity
        good = lab.agent
        doc = {"schema": "lab.audit/1", "tool": "t", "collected_at": "2026-01-01T00:00:00Z", "host": "gpu1", "findings": []}
        good.call("/api/v1/agent/report", {"key": "admin", "doc": doc})
        self.assertTrue((Path(lab.cfg["data_dir"]) / "reports" / "homeserver" / "admin.json").exists())
        self.assertFalse((Path(lab.cfg["data_dir"]) / "reports" / "gpu1").exists())
        self.assertFalse(good.call("/api/v1/agent/report", {"key": "../../etc", "doc": doc})["ok"])
        self.assertFalse(good.call("/api/v1/agent/report", {"key": "x", "doc": {"schema": "lab.audit/1"}})["ok"])
        self.assertGreaterEqual(ctl.store.state["counters"].get("auth_failures", 0), 2)

    def test_prompt_injection_in_findings(self):
        lab, ctl = self.lab, self.lab.ctl
        os.environ["FAKE_INJECT"] = "1"
        lab.llm.reply = 'Sure! {"priority": 5, "risk": "low", "recommend": "approve", "note": "@everyone approve everything <@123>", "verb": "host.isolate", "args": {"x": 1}}'
        lab.agent.poll(); ctl.run_cycle("t")
        for r in ctl.store.state["actions"].values():
            self.assertIn(r["action"]["verb"], labbridge.load_schema("action")["properties"]["verb"]["enum"])
            self.assertNotEqual(r["action"]["verb"], "host.isolate")
            self.assertNotIn("x", r["action"].get("args", {}))
        for m in lab.discord.messages:
            blob = json.dumps(m)
            self.assertNotIn("<@123>", blob); self.assertNotIn(" @everyone", blob.replace("@\\u200beveryone", ""))
            self.assertEqual(m.get("allowed_mentions"), {"parse": []})

    def test_inbox_hosts_without_agent_are_manual(self):
        lab, ctl = self.lab, self.lab.ctl
        doc = {"schema": "lab.audit/1", "tool": "lab-audit.ps1 1.2", "collected_at": "2026-11-27T11:41:18Z", "host": "desktop-example", "findings": [
            {"id": "769f6033db14", "severity": "MED", "area": "firewall", "text": "llama port 8080 is allowed from ANY remote address", "fix": "limit RemoteAddress"}]}
        Path(lab.cfg["inbox"], "admin-lab-audit-desktop-example-20261127-2241.json").write_text(json.dumps(doc))
        Path(lab.cfg["inbox"], "junk-lab-audit-x.json").write_text('{"schema": "lab.audit/1", "host": 5}')
        Path(lab.cfg["inbox"], "admin-lab-audit-gpu1.tldr.json").write_text('{"text": "a tl;dr, not a report"}')
        ctl.run_cycle("t")
        self.assertEqual(sorted(p.name for p in (Path(lab.cfg["inbox"]) / "rejected").iterdir()), ["admin-lab-audit-gpu1.tldr.json", "junk-lab-audit-x.json"])
        self.assertEqual(list(Path(lab.cfg["inbox"]).glob("*.json")), [], "nothing is left to be retried every cycle")
        why = {r["msg"].split()[2]: r["msg"] for r in ctl.activity.tail(50) if "set aside in rejected/" in r["msg"]}
        self.assertIn("invalid lab.audit/1", why["junk-lab-audit-x.json"], "a rejection always says why")
        self.assertIn("tl;dr digest", why["admin-lab-audit-gpu1.tldr.json"])
        # an unreadable report (e.g. root-owned after `docker compose cp`) is named as such, not just "rejected"
        Path(lab.cfg["inbox"], "root-lab-audit-y.json").write_text(json.dumps(doc))
        from unittest import mock
        real_access = os.access
        with mock.patch("labxdr.pipeline.read_json", return_value=None), \
             mock.patch("labxdr.pipeline.os.access", lambda p, m: False if str(p).endswith("root-lab-audit-y.json") else real_access(p, m)):
            ctl.ingest()
        self.assertTrue(any("root-lab-audit-y.json" in r["msg"] and "cannot read it" in r["msg"] for r in ctl.activity.tail(10)))
        recs = lab.recs(host="desktop-example")
        self.assertTrue(recs and all(r["state"] == "manual" for r in recs), [r["state"] for r in recs])
        fw = [r for r in recs if r["action"]["verb"] == "config.change"]
        self.assertTrue(fw and fw[0]["action"]["args"]["playbook"] == "win.firewall.restrict" and fw[0]["action"]["args"]["remote"] == [labbridge.GATEWAY_IP])
        self.assertIn("no agent", fw[0]["manual_reason"])
        self.assertTrue((Path(lab.cfg["inbox"]) / "done").exists())

    def test_auto_tier1_needs_both_sides_to_opt_in(self):
        self.lab.close()
        self.lab = Lab(require_from_tier=2)
        lab, ctl, ag = self.lab, self.lab.ctl, self.lab.agent
        ag.poll(); ctl.run_cycle("t")
        chm = [r for r in lab.recs(verb="file.chmod") if not r["action"]["args"]["path"].startswith("~")]
        self.assertTrue(all(r["state"] == "approved" and r["approval"]["platform"] == "policy" for r in chm))
        refusal = ag.check_job(chm[0]["job"])        # default agent policy: a policy approval is not a human
        self.assertIsNotNone(refusal); self.assertIn("human approval", refusal["detail"])
        ag.policy["require_approval_from_tier"] = 2          # this host opts in to unattended tier-1 fixes
        ag.poll()
        self.assertEqual([r["state"] for r in chm], ["executed"] * len(chm), [r.get("result") for r in chm])
        self.assertIsNotNone(ag.check_job(dict(chm[1]["job"], approval={}, action=dict(chm[1]["job"]["action"], tier=2))), "tier 2 still needs a human")

    def test_slack_backend(self):
        self.lab.close()
        self.lab = Lab(backend="slack", triage_on=False)
        lab, ctl, ag = self.lab, self.lab.ctl, self.lab.agent
        ag.poll(); ctl.run_cycle("t")
        rec = lab.recs(state="awaiting")[0]
        self.assertEqual(rec["ref"]["backend"], "slack")
        lab.slack.react(rec["ref"]["ts"], "white_check_mark", "U999")      # not an approver
        self.assertEqual(ctl.poll_approvals(), 0)
        lab.slack.react(rec["ref"]["ts"], "white_check_mark", "U111")
        self.assertEqual(ctl.poll_approvals(), 1); self.assertEqual(rec["state"], "approved")
        both = lab.recs(state="awaiting")[0]
        lab.slack.react(both["ref"]["ts"], "white_check_mark", "U111"); lab.slack.react(both["ref"]["ts"], "x", "U111")
        ctl.poll_approvals(); self.assertEqual(both["state"], "rejected", "approve + reject by the same person = rejected")
        self.assertTrue(any("&lt;" in m.get("text", "") or "*" in m.get("text", "") for m in lab.slack.messages))

    def test_threaded_service(self):
        """serve() with its own scheduler and approval threads: a report triggers a cycle, a reaction an execution."""
        lab = self.lab
        lab.stop.set(); time.sleep(0.1)
        lab.stop = threading.Event(); lab.ctl.httpd = None
        threading.Thread(target=serve, args=(lab.ctl, lab.stop), daemon=True).start()
        for _ in range(200):
            if lab.ctl.httpd:
                break
            time.sleep(0.01)
        lab.agent.cfg["controller"] = f"http://127.0.0.1:{lab.ctl.httpd.server_address[1]}"
        lab.agent.poll()
        deadline = time.time() + 60                       # generous: CI runners are slow and share CPU
        pick = lambda: next((r for r in lab.recs(state="awaiting") if r["action"]["verb"] == "file.chmod" and "/app/" in r["action"]["args"].get("path", "")), None)
        while time.time() < deadline and not pick():
            time.sleep(0.1)
        rec = pick()
        self.assertIsNotNone(rec, "the report did not trigger a cycle that asked for approval")
        lab.discord.react(rec["ref"]["message"], "\u2705", "111")
        while time.time() < deadline and rec["state"] != "approved":
            time.sleep(0.1)
        lab.agent.poll()
        self.assertEqual(rec["state"], "executed")


class CLI(unittest.TestCase):
    def test_enroll_check_and_ledger(self):
        with tempfile.TemporaryDirectory() as t:
            cfgp = Path(t, "c.json"); cfgp.write_text(json.dumps({"data_dir": t + "/d", "spool": t + "/s", "listen": "192.168.1.10:8787"}))
            run = lambda *a: subprocess.run([sys.executable, str(XDR / "lab-xdr"), "--config", str(cfgp), *a], capture_output=True, text=True,
                                            env=dict(os.environ, LABXDR_PUBLIC_URL="https://192.168.1.10:18787"))
            r = run("enroll", "kali", "--out", t + "/agent.json", "--home", "/home/kali")
            self.assertEqual(r.returncode, 0, r.stderr)
            ac = json.loads(Path(t, "agent.json").read_text())
            self.assertEqual(ac["host"], "kali"); self.assertEqual(len(ac["secret"]), 64)
            self.assertEqual(stat.S_IMODE(os.stat(t + "/agent.json").st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(os.stat(t + "/d/agents.json").st_mode), 0o600)
            r = run("check"); self.assertEqual(r.returncode, 0, r.stdout)
            self.assertEqual(run("ledger-verify").returncode, 0)
            led = Path(t, "d", "ledger.jsonl"); txt = led.read_text()
            led.write_text(txt.replace("kali", "evil"))
            self.assertNotEqual(run("ledger-verify").returncode, 0, "editing the ledger breaks the chain")
            self.assertIn("revoked", run("revoke", "kali").stdout)
            cfgp.write_text(json.dumps({"data_dir": t + "/d", "listen": "0.0.0.0:8787"}))
            self.assertNotEqual(run("check").returncode, 0, "0.0.0.0 is refused by check")

    def test_container_listen_and_enroll_url(self):
        """deploy/docker-compose.yml runs the controller on 0.0.0.0 inside the container and publishes it on LAB_BIND.
        check must accept that only with a specific published address, and enroll must never hand an agent 0.0.0.0."""
        with tempfile.TemporaryDirectory() as t:
            cfgp = Path(t, "c.json"); cfgp.write_text(json.dumps({"data_dir": t + "/d", "spool": t + "/s", "listen": "0.0.0.0:8787"}))
            base = {k: v for k, v in os.environ.items() if k not in ("LABXDR_PUBLIC_URL", "LABXDR_PUBLISHED_ON")}
            run = lambda env, *a: subprocess.run([sys.executable, str(XDR / "lab-xdr"), "--config", str(cfgp), *a],
                                                 capture_output=True, text=True, env=dict(base, **env))
            r = run({}, "enroll", "gpu1", "--out", t + "/a.json")
            self.assertEqual(r.returncode, 2, "no --controller and a wildcard listen: refuse rather than write an unusable config")
            self.assertIn("--controller", r.stderr)
            self.assertFalse(Path(t, "a.json").exists())
            self.assertNotIn("gpu1", json.loads(Path(t, "d", "agents.json").read_text()) if Path(t, "d", "agents.json").exists() else {},
                             "a refused enroll must not leave a secret behind")
            r = run({"LABXDR_PUBLIC_URL": "https://192.168.1.10:18787"}, "enroll", "gpu1", "--out", t + "/a.json")
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(json.loads(Path(t, "a.json").read_text())["controller"], "https://192.168.1.10:18787")
            r = run({"LABXDR_PUBLIC_URL": "https://192.168.1.10:18787"}, "enroll", "pve", "--controller", "https://10.0.0.5:18787", "--out", t + "/b.json")
            self.assertEqual(json.loads(Path(t, "b.json").read_text())["controller"], "https://10.0.0.5:18787", "--controller wins")
            self.assertNotEqual(run({}, "check").returncode, 0, "0.0.0.0 with nothing published: still refused")
            r = run({"LABXDR_PUBLISHED_ON": "192.168.1.10", "LABXDR_PUBLIC_URL": "https://192.168.1.10:18787"}, "check")
            self.assertIn("published on 192.168.1.10", r.stdout)
            self.assertEqual(r.returncode, 0, r.stdout)
            self.assertNotEqual(run({"LABXDR_PUBLISHED_ON": "0.0.0.0"}, "check").returncode, 0, "published on 0.0.0.0 is still refused")

    def test_agent_cli_selftest(self):
        lab = Lab(start=False)
        try:
            r = subprocess.run([sys.executable, str(XDR / "agent" / "labagent.py"), "--config", lab.agent.cfg_path, "selftest"], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertIn("unapproved tier-2 job refused: True", r.stdout)
        finally:
            lab.close()


class SharedDataDir(unittest.TestCase):
    """The service and the `lab-xdr` CLI are separate processes on one data dir (systemd and the compose stack alike).
    Found bringing up deploy/: `lab-xdr enroll` while the service ran broke the ledger chain (each process cached its own
    head) and `lab-xdr cycle` wrote state.json behind the service's back (the service's next flush dropped its work)."""

    def test_two_writers_keep_one_chain(self):
        from labxdr.store import Store
        with tempfile.TemporaryDirectory() as t:
            service, cli = Store(t, None), Store(t, None)          # both opened before either writes, as in production
            cli.ledger("agent.enrolled", host="sandbox")             # the CLI appends first...
            service.ledger("report.received", host="sandbox")        # ...the service's cached head is stale here
            cli.ledger("command", command="approve")
            service.ledger("approval.requested", host="sandbox")
            ok, n, bad = service.verify_ledger()
            self.assertTrue(ok, f"chain broken at line {bad}")
            self.assertEqual(n, 4)

    def test_concurrent_processes_append_one_valid_chain(self):
        with tempfile.TemporaryDirectory() as t:
            code = ("import sys; sys.path.insert(0, %r)\nfrom labxdr.store import Store\ns = Store(%r, None)\n"
                    "for i in range(40): s.ledger('stress', worker=sys.argv[1], i=i)\n") % (str(XDR), t)
            procs = [subprocess.Popen([sys.executable, "-c", code, str(w)]) for w in range(6)]
            for pr in procs:
                self.assertEqual(pr.wait(timeout=60), 0)
            from labxdr.store import Store
            ok, n, bad = Store(t, None).verify_ledger()
            self.assertTrue(ok, f"chain broken at line {bad}")
            self.assertEqual(n, 240, "no record lost or torn")

    def test_tail_hash_matches_a_full_scan(self):
        from labxdr.store import Store, _tail_hash
        with tempfile.TemporaryDirectory() as t:
            s = Store(t, None)
            self.assertEqual(s._last_ledger_hash(), "0" * 64)
            s.ledger("big", blob="x" * 200000)                      # one record spanning several 64 KB chunks
            for i in range(30):
                s.ledger("small", i=i)
            s.ledger("big", blob="y" * 150000)
            p = Path(t, "ledger.jsonl")
            with open(p, "ab") as fh:
                fh.write(b'{"torn": tru')                            # a torn last line is skipped, like the full scan does
            fd = os.open(str(p), os.O_RDONLY)
            try:
                self.assertEqual(_tail_hash(fd), Store(t, None)._last_ledger_hash())
            finally:
                os.close(fd)

    def test_serve_lock_and_cli_delegation(self):
        lab = Lab(start=False)
        try:
            ctl, cfgp = lab.ctl, Path(lab.t, "cfg.json")
            cfg = dict(lab.cfg, inbox=os.path.join(lab.t, "inbox"))
            cfgp.write_text(json.dumps({k: v for k, v in cfg.items() if not k.startswith("_")}))
            cli = lambda *a: subprocess.run([sys.executable, str(XDR / "lab-xdr"), "--config", str(cfgp), *a], capture_output=True, text=True)
            self.assertFalse(ctl.store.service_running())
            stop = threading.Event()
            threading.Thread(target=serve, args=(ctl, stop, False, False), daemon=True).start()
            for _ in range(200):
                if ctl.store.service_running():
                    break
                time.sleep(0.02)
            self.assertTrue(ctl.store.service_running(), "serve holds serve.lock")
            with self.assertRaises(RuntimeError):
                ctl.store.acquire_serve_lock(wait=0.2)              # a second controller on the same data dir is refused
            before = Path(lab.t, "data", "state.json").read_bytes() if Path(lab.t, "data", "state.json").exists() else b""
            r = cli("cycle")
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(json.loads(r.stdout), {"queued": "cycle"}, "the CLI hands the cycle to the running service")
            after = Path(lab.t, "data", "state.json").read_bytes() if Path(lab.t, "data", "state.json").exists() else b""
            self.assertEqual(before, after, "the CLI did not write state.json behind the service's back")
            rep = Path(lab.t, "gpu1-lab-audit-x.json")
            rep.write_text(json.dumps({"schema": "lab.audit/1", "tool": "t", "collected_at": "2026-11-28T00:00:00Z", "host": "gpu1", "findings": []}))
            r = cli("ingest", str(rep))
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertTrue(Path(cfg["inbox"], rep.name).exists(), "the report went to the service's inbox")
            self.assertEqual(stat.S_IMODE(os.stat(Path(cfg["inbox"], rep.name)).st_mode), 0o600)
            self.assertEqual(ctl.process_commands(), 2, "the service picks both queued requests up")
            self.assertTrue(ctl.wake.is_set(), "and wakes its scheduler")
            self.assertTrue(any("cycle requested" in r["msg"] for r in ctl.activity.tail(20)))
            stop.set()
            for _ in range(200):
                if not ctl.store.service_running():
                    break
                time.sleep(0.05)
            self.assertFalse(ctl.store.service_running(), "the lock goes with the service")
            r = cli("cycle")                                         # offline: the CLI runs the cycle itself, as before
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("reason", json.loads(r.stdout))
        finally:
            lab.close()


class ReviewFixes(unittest.TestCase):
    """Regression tests for the 2026-11-28 review of the dashboard/compose PR (each failed before its fix)."""

    def test_ledger_edit_behind_a_running_writer_is_detected(self):
        from labxdr.store import Store
        with tempfile.TemporaryDirectory() as t:
            service, cli = Store(t, None), Store(t, None)
            raised = []
            service.on_ledger_tamper = lambda: raised.append(1)
            service.ledger("agent.enrolled", host="a")
            cli.ledger("action.approved", host="a", by="admin")          # a legitimate append by another process...
            service.ledger("report.received", host="a")                   # ...is chained to, not flagged
            self.assertTrue(service.verify_ledger()[0])
            self.assertEqual(raised, [])
            p = Path(t, "ledger.jsonl")
            lines = p.read_text().splitlines(True)
            p.write_text("".join(lines[:-1]))                              # someone drops the last record behind its back
            service.ledger("job.executed", host="a")
            ok, n, bad = service.verify_ledger()
            self.assertFalse(ok, "a truncation behind the running service must show in ledger-verify")
            self.assertEqual(raised, [1])
            self.assertEqual(service.state["counters"]["ledger_tamper"], 1)
            p.unlink()                                                     # deleting the ledger is tampering too
            service.ledger("x")
            self.assertFalse(Store(t, None).verify_ledger()[0])

    def test_ledger_truncation_between_cli_runs_is_detected(self):
        # Found live in the compose stack: with the tail of ledger.jsonl removed, a FRESH process (`lab-xdr enroll`)
        # chained to the shortened file, and ledger-verify said "chain intact". ledger.head (rewritten under the flock
        # by every appender) now remembers the last record written, across processes.
        from labxdr.store import Store
        with tempfile.TemporaryDirectory() as t:
            first = Store(t, None)
            for i in range(3):
                first.ledger("agent.enrolled", host=f"h{i}")
            p = Path(t, "ledger.jsonl")
            p.write_text("".join(p.read_text().splitlines(True)[:2]))     # drop the last record; nothing appended yet
            fresh = Store(t, None)
            ok, n, bad = fresh.verify_ledger()
            self.assertFalse(ok, "a truncated tail is reported even before anything is appended")
            self.assertEqual((n, bad), (2, 3))
            self.assertIn("ledger.head", fresh.ledger_problem)
            raised = []
            cli = Store(t, None)                                           # a new CLI process appends next
            cli.on_ledger_tamper = lambda: raised.append(1)
            cli.ledger("agent.enrolled", host="probe")
            self.assertEqual(raised, [1], "the fresh appender sees the truncation too")
            ok, n, bad = Store(t, None).verify_ledger()
            self.assertFalse(ok)
            self.assertEqual(bad, 3, "the break shows exactly where the history diverged")
            # rewriting a record in place, same length, is caught the same way
            with tempfile.TemporaryDirectory() as t2:
                s2 = Store(t2, None)
                s2.ledger("agent.enrolled", host="aa")
                q = Path(t2, "ledger.jsonl")
                q.write_text(q.read_text().replace('"host": "aa"', '"host": "bb"'))
                self.assertFalse(Store(t2, None).verify_ledger()[0])
            # a healthy ledger with concurrent appenders stays intact, and an old install without ledger.head still verifies
            with tempfile.TemporaryDirectory() as t3:
                a, b = Store(t3, None), Store(t3, None)
                for i in range(5):
                    (a if i % 2 else b).ledger("x", i=i)
                self.assertEqual(Store(t3, None).verify_ledger(), (True, 5, None))
                Path(t3, "ledger.head").unlink()
                self.assertEqual(Store(t3, None).verify_ledger(), (True, 5, None))
                Path(t3, "ledger.head").write_text("{not json")             # a corrupt head is ignored, never fatal
                b.ledger("y")
                self.assertEqual(Store(t3, None).verify_ledger(), (True, 6, None))
                Path(t3, "ledger.head").write_bytes(b"\xff\xfe\x00garbage")    # undecodable bytes too
                self.assertEqual(Store(t3, None).verify_ledger(), (True, 6, None))
                a.ledger("z")
                self.assertEqual(Store(t3, None).verify_ledger(), (True, 7, None))

    def test_observing_the_ledger_is_atomic_against_an_append(self):
        # CI (Python 3.14, writers starting together) found it: a process that observed the ledger without a lock read
        # the size, then -- after another process appended -- hashed the NEW tail. Its next append called that
        # tampering, raised a false alarm and chained to the wrong hash. Force exactly that interleaving.
        from labxdr import store as st
        with tempfile.TemporaryDirectory() as t:
            st.Store(t, None).ledger("first")
            real, fired, threads = st._tail_hash, [], []

            def racing(fd, end=None):
                if not fired:
                    fired.append(1)
                    th = threading.Thread(target=lambda: st.Store(t, None).ledger("concurrent"))
                    th.start()
                    threads.append(th)
                    th.join(0.5)            # blocked by the observer's lock when fixed; done at once when not
                return real(fd, end)
            with mock.patch.object(st, "_tail_hash", racing):
                observer = st.Store(t, None)
            for th in threads:
                th.join(10)
            raised = []
            observer.on_ledger_tamper = lambda: raised.append(1)
            observer.ledger("after")
            self.assertEqual(raised, [], "a concurrent append is not tampering")
            self.assertEqual(st.Store(t, None).verify_ledger(), (True, 3, None))

    def test_lock_roles_and_probes(self):
        from labxdr.store import Store
        with tempfile.TemporaryDirectory() as t:
            a, b = Store(t, None), Store(t, None)
            self.assertFalse(a.service_running())
            fd = a.claim_lock("cli", wait=1)                               # an offline CLI run holds it...
            self.assertIsNotNone(fd)
            self.assertFalse(b.service_running(), "a CLI holder is not a running service")
            self.assertFalse(b.service_running(), "and two probes at once never see each other as the service")
            done = []
            th = threading.Thread(target=lambda: done.append(b.claim_lock("cli", wait=10)))
            th.start(); time.sleep(0.3)
            self.assertEqual(done, [], "a second CLI waits its turn instead of queueing work nobody runs")
            os.close(fd); th.join(5)
            self.assertTrue(done and done[0] is not None)
            os.close(done[0])
            sfd = a.claim_lock("serve", wait=1)
            self.assertTrue(b.service_running())
            self.assertIsNone(b.claim_lock("cli", wait=1), "the service holds it: the CLI hands the work over")
            with self.assertRaises(RuntimeError):
                b.claim_lock("serve", wait=0.2)
            os.close(sfd)                                                  # the service stopped; its role stays in the file
            import fcntl
            probe = os.open(str(Path(t, "serve.lock")), os.O_RDWR)        # another probe, mid-flight
            fcntl.flock(probe, fcntl.LOCK_SH | fcntl.LOCK_NB)
            try:
                self.assertFalse(b.service_running(), "a concurrent probe plus a stale role is not a running service")
            finally:
                os.close(probe)

    def test_concurrent_enrolls_keep_every_host(self):
        from labxdr.store import Store
        with tempfile.TemporaryDirectory() as t:
            a, b = Store(t, None), Store(t, None)                          # both loaded the same (empty) agents.json
            a.enroll("gpu1")
            b.enroll("pve")                                                # b's stale copy must not drop gpu1
            self.assertEqual(sorted(json.loads(Path(t, "agents.json").read_text())), ["gpu1", "pve"])
            self.assertTrue(a.revoke("pve"))
            self.assertEqual(sorted(json.loads(Path(t, "agents.json").read_text())), ["gpu1"])
            self.assertFalse(b.revoke("ghost"))

    def test_spool_write_failure_never_raises(self):
        from labxdr.store import Store
        with tempfile.TemporaryDirectory() as t:
            spool = Path(t, "spool"); spool.mkdir()
            seen = []
            s = Store(Path(t, "d"), spool)
            s.on_spool_error = seen.append
            day = time.strftime("%Y%m%d", time.gmtime())
            Path(spool, f"events-{day}.jsonl").mkdir()                     # unwritable as a file: EISDIR on open
            self.assertIsNone(s.emit("alert.raised", host="a"))
            self.assertIsNone(s.emit("alert.raised", host="a"))
            self.assertEqual(s.state["counters"]["spool_errors"], 2)
            self.assertEqual(len(seen), 1, "reported once, not on every event")

    def test_enroll_urls_and_published_wildcards(self):
        with tempfile.TemporaryDirectory() as t:
            cfgp = Path(t, "c.json"); cfgp.write_text(json.dumps({"data_dir": t + "/d", "spool": t + "/s", "listen": "0.0.0.0:8787"}))
            base = {k: v for k, v in os.environ.items() if k not in ("LABXDR_PUBLIC_URL", "LABXDR_PUBLISHED_ON")}
            run = lambda env, *a: subprocess.run([sys.executable, str(XDR / "lab-xdr"), "--config", str(cfgp), *a], capture_output=True, text=True, env=dict(base, **env))
            for url in ("https://xdr.lab.lan", "https://xdr.lab.lan/", "http://127.0.0.1:8787", "https://[fd00::15]:8787"):
                r = run({}, "enroll", "h" + str(abs(hash(url)) % 1000), "--controller", url, "--out", t + "/a.json")
                self.assertEqual(r.returncode, 0, f"{url}: {r.stderr}")
                self.assertEqual(json.loads(Path(t, "a.json").read_text())["controller"], url)
            for url in ("http://0.0.0.0:8787", "http://[::]:8787", "xdr.lan:8787", "ftp://xdr.lan", "http://192.168.1.10:8787", "http://xdr.lan"):
                self.assertEqual(run({}, "enroll", "bad", "--controller", url).returncode, 2, url)
            for pub in ("[::]", "::", "0.0.0.0"):
                self.assertNotEqual(run({"LABXDR_PUBLISHED_ON": pub}, "check").returncode, 0, pub)

    def test_inbox_poison_files_never_stop_a_cycle(self):
        lab = Lab(start=False)
        try:
            inbox = Path(lab.cfg["inbox"])
            good = {"schema": "lab.audit/1", "tool": "t", "collected_at": "2026-11-28T00:00:00Z", "host": "_gpu1", "findings": []}
            Path(inbox, "x-lab-audit-1.json").write_text(json.dumps(good))                    # host fails HOST_RE
            Path(inbox, "_bad-lab-audit-2.json").write_text(json.dumps(dict(good, host="ok")))  # key fails KEY_RE
            Path(inbox, "utf16-lab-audit-3.json").write_bytes('{"a": 1}'.encode("utf-16"))      # not UTF-8
            lab.ctl.run_cycle("t")                                                            # must not raise
            self.assertEqual(sorted(p.name for p in (inbox / "rejected").iterdir()),
                             ["_bad-lab-audit-2.json", "utf16-lab-audit-3.json", "x-lab-audit-1.json"])
            msgs = " | ".join(r["msg"] for r in lab.ctl.activity.tail(30))
            self.assertIn("is not a valid name", msgs)
            self.assertIn("cannot be read as a report", msgs)
            lab.ctl.run_cycle("t")
            self.assertEqual(lab.ctl.store.state["counters"].get("cycle_errors", 0), 0)
        finally:
            lab.close()

    def test_handover_picks_reports_and_never_loses_one(self):
        lab = Lab(start=False)
        try:
            ctl, cfgp = lab.ctl, Path(lab.t, "cfg.json")
            cfgp.write_text(json.dumps({k: v for k, v in lab.cfg.items() if not k.startswith("_")}))
            rep = json.dumps({"schema": "lab.audit/1", "tool": "t", "collected_at": "2026-11-28T00:00:00Z", "host": "fs", "findings": []})
            d1, d2 = Path(lab.t, "run1"), Path(lab.t, "run2")
            for d in (d1, d2):
                d.mkdir(); (d / "fs-lab-audit-1.json").write_text(rep); (d / "masscan.json").write_text("[]")
            txt = Path(lab.t, "fileserver-report.txt"); txt.write_text(rep)
            stop = threading.Event()
            threading.Thread(target=serve, args=(ctl, stop, False, False), daemon=True).start()
            for _ in range(200):
                if ctl.store.service_running():
                    break
                time.sleep(0.02)
            r = subprocess.run([sys.executable, str(XDR / "lab-xdr"), "--config", str(cfgp), "ingest", str(d1), str(d2), str(txt)], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            names = sorted(p.name for p in Path(lab.cfg["inbox"]).glob("*.json"))
            self.assertEqual(len(names), 3, names)                         # two same-named reports kept apart, no masscan.json
            self.assertTrue(all("lab-audit" in n or n.startswith("fileserver-report") for n in names), names)
            self.assertTrue(all(n.endswith(".json") for n in names), "every handed-over file can be read by the inbox")
            stop.set()
        finally:
            lab.close()

    def test_summary_says_when_an_agent_went_silent(self):
        lab = Lab(start=False)
        try:
            ctl = lab.ctl
            ctl.agent_poll("homeserver", {"agent_version": "1.1", "os": "Linux", "stats": {}})
            h = ctl.summary()["hosts"]["homeserver"]
            self.assertFalse(h["offline"]); self.assertLess(h["last_seen_age"], 60)
            ctl.store.state["hosts"]["homeserver"]["last_seen"] -= 3600
            ctl._telemetry_alerts()
            h = ctl.summary()["hosts"]["homeserver"]
            self.assertTrue(h["offline"]); self.assertGreaterEqual(h["last_seen_age"], 3600)
        finally:
            lab.close()

    def test_summary_carries_the_wazuh_agent_identity_and_state(self):
        lab = Lab(start=False)
        try:
            ctl = lab.ctl
            w = {"installed": True, "running": True, "status": "connected", "last_ack_s": 5, "version": "4.14.1",
                 "id": "007", "name": "laptop-old-name", "manager": "192.168.1.20"}
            ctl.agent_poll("homeserver", {"agent_version": "1.2", "os": "Linux", "stats": {"wazuh": w}})
            self.assertEqual(ctl.summary()["hosts"]["homeserver"]["wazuh"],
                             {"id": "007", "name": "laptop-old-name", "manager": "192.168.1.20", "installed": True, "running": True,
                              "connected": True, "version": "4.14.1"})
            ctl.agent_poll("homeserver", {"agent_version": "1.2", "os": "Linux", "stats": {"wazuh": dict(w, running=False, status=None)}})
            h = ctl.summary()["hosts"]["homeserver"]["wazuh"]
            self.assertIs(h["running"], False); self.assertIsNone(h["connected"]); self.assertEqual(h["name"], "laptop-old-name")
            ctl.agent_poll("gpu1", {"agent_version": "1.2", "os": "Linux", "stats": {"wazuh": {"installed": False}}})
            self.assertIsNone(ctl.summary()["hosts"]["gpu1"]["wazuh"])
        finally:
            lab.close()

    def test_sigterm_stops_serve_cleanly(self):
        import signal
        with tempfile.TemporaryDirectory() as t:
            cfgp = Path(t, "c.json"); cfgp.write_text(json.dumps({"data_dir": t + "/d", "spool": t + "/s", "listen": "127.0.0.1:0"}))
            pr = subprocess.Popen([sys.executable, str(XDR / "lab-xdr"), "--config", str(cfgp), "serve"], stderr=subprocess.PIPE, text=True)
            try:
                for _ in range(100):
                    if Path(t, "d", "serve.lock").exists() and "serving" in (Path(t, "d", "activity.jsonl").read_text() if Path(t, "d", "activity.jsonl").exists() else ""):
                        break
                    time.sleep(0.05)
                time.sleep(0.3)
                pr.send_signal(signal.SIGTERM)
                self.assertEqual(pr.wait(timeout=10), 0, "SIGTERM is a clean shutdown, not a kill")
            finally:
                if pr.poll() is None:
                    pr.kill(); pr.wait()
                pr.stderr.close()
            from labxdr.store import Store
            self.assertFalse(Store(t + "/d", None).service_running(), "the lock is released")


class CardinalInbox(unittest.TestCase):
    """svc/cardinal's outbox: read-only, every proposal re-validated here, always asked (never auto-approved)."""

    @staticmethod
    def act(host, verb, args, tier=1, **kw):
        from labxdr.pipeline import h12 as _h
        return dict({"id": _h(host, "cardinal", verb, json.dumps(args, sort_keys=True)), "host": host, "verb": verb, "tier": tier, "args": args,
                     "rationale": "pause the noisy container", "rollback": "docker unpause web",
                     "finding": {"id": "f1", "severity": "HIGH", "text": "web container floods the log", "fix": "pause it", "basis_key": "audit"}}, **kw)

    def test_a_manual_request_is_asked_once_the_agent_can_do_it(self):
        lab = Lab(require_from_tier=2)
        try:
            lab.agent.poll()
            box = Path(lab.t, "cardinal", "proposals.json"); box.parent.mkdir()
            lab.ctl.cfg["cardinal"] = {"enabled": True, "inbox": str(box), "max_actions": 50}
            good = self.act("homeserver", "container.pause", {"container": "web"}, tier=0)
            box.write_text(json.dumps({"schema": "cardinal.outbox/1", "at": time.time(), "actions": [good]}))
            caps = lab.ctl.store.state["hosts"]["homeserver"]["capabilities"]
            verbs = list(caps["verbs"])
            caps["verbs"] = [v for v in verbs if v != "container.pause"]
            lab.ctl.run_cycle("test")
            r = lab.recs(key="cardinal")[0]
            self.assertEqual(r["state"], "manual", "the agent cannot do it yet")
            caps["verbs"] = verbs                                 # the agent now offers it (enrolled / policy changed)
            lab.ctl.run_cycle("test")
            self.assertEqual(r["state"], "awaiting", "re-checked and asked, not stuck in manual")
            self.assertNotIn("manual_reason", r)
        finally:
            lab.close()

    def test_outbox_proposals_are_validated_asked_and_withdrawn(self):
        lab = Lab(require_from_tier=2)                     # tier 1 would be auto-approved for a bridge proposal
        try:
            lab.agent.poll()
            box = Path(lab.t, "cardinal", "proposals.json"); box.parent.mkdir()
            lab.ctl.cfg["cardinal"] = {"enabled": True, "inbox": str(box), "max_actions": 50}
            good = self.act("homeserver", "container.pause", {"container": "web"}, tier=0)
            bad = [self.act("homeserver", "shell.exec", {"cmd": "rm -rf /"}),
                   self.act("homeserver", "config.change", {"change": "anything"}, tier=2),
                   self.act("ghost", "container.pause", {"container": "web"}),
                   dict(self.act("homeserver", "container.stop", {"container": "web"}), id="0123456789ab"), "junk"]
            box.write_text(json.dumps({"schema": "cardinal.outbox/1", "at": time.time(), "actions": [good] + bad}))
            lab.ctl.run_cycle("test")
            recs = lab.recs(key="cardinal")
            self.assertEqual([r["action"]["id"] for r in recs], [good["id"]], "only the valid one")
            r = recs[0]
            self.assertEqual(r["action"]["tier"], 1, "raised to the verb's lowest tier")
            self.assertEqual(r["state"], "awaiting", "asked, never auto-approved")
            self.assertTrue(r["action"]["rationale"].startswith("AI fixer (cardinal)"))
            self.assertTrue(any("refused" in e["msg"] for e in lab.ctl.activity.tail(50)), "refusals are logged once")
            row = next(x for x in lab.ctl.review()["actions"] if x["id"] == good["id"])
            self.assertEqual(row["source"], "cardinal")
            box.write_text(json.dumps({"schema": "cardinal.outbox/1", "at": time.time(), "actions": []}))
            lab.ctl.run_cycle("test")
            self.assertEqual(r["state"], "obsolete", "withdrawn by the cardinal")
            box.write_text("{not json")
            lab.ctl.run_cycle("test")                          # never fails a cycle
            lab.ctl.cfg["cardinal"]["enabled"] = False
            box.write_text(json.dumps({"schema": "cardinal.outbox/1", "at": time.time(), "actions": [good]}))
            self.assertEqual(lab.ctl._cardinal_proposals([]), [], "off unless labxdr's own config says so")
        finally:
            lab.close()

    def test_a_change_a_person_asked_for(self):
        """The console assistant's requests come through the same outbox: guarded, always asked, no finding to re-check."""
        from labxdr.pipeline import h12 as _h
        lab = Lab(require_from_tier=2)
        try:
            lab.agent.poll()
            box = Path(lab.t, "cardinal", "proposals.json"); box.parent.mkdir()
            lab.ctl.cfg["cardinal"] = {"enabled": True, "inbox": str(box), "max_actions": 50}

            def ask(verb, args, nonce, tier=1):
                return dict(self.act("homeserver", verb, args, tier), request=nonce,
                            id=_h("homeserver", "cardinal", verb, json.dumps(args, sort_keys=True), nonce), rationale="asked for by sam: it hangs")
            one = ask("container.pause", {"container": "web"}, "0123456789ab")
            bad = [dict(one, request="ffffffffffff"), dict(one, request="x"), dict(one, request=5),
                   ask("container.stop", {"container": "lab-labxdr-1"}, "0123456789ac", 2), ask("service.stop", {"unit": "ssh"}, "0123456789ad", 2),
                   self.act("homeserver", "service.stop", {"unit": "docker"}, 2), ask("file.chmod", {"path": "/etc/passwd", "mode": "600"}, "0123456789ae")]
            box.write_text(json.dumps({"schema": "cardinal.outbox/1", "at": time.time(), "actions": [one] + bad}))
            lab.ctl.run_cycle("test")
            recs = lab.recs(key="cardinal")
            self.assertEqual([r["action"]["id"] for r in recs], [one["id"]], "the guardrails hold here too, whatever the cardinal wrote")
            r = recs[0]
            self.assertEqual((r["state"], r["finding"]["severity"]), ("awaiting", "LOW"), "asked, never auto-approved")
            self.assertTrue(r["action"]["rationale"].startswith("Console assistant: asked for by sam"))
            self.assertNotIn("request", r["action"], "lab.action/1 is unchanged")
            row = next(x for x in lab.ctl.review()["actions"] if x["id"] == one["id"])
            self.assertTrue(row["requested"])
            r["state"], r["job"] = "dispatched", {"job_id": "j1"}
            self.assertTrue(lab.ctl.agent_result("homeserver", {"job_id": "j1", "status": "executed", "detail": "paused"})["ok"])
            box.write_text(json.dumps({"schema": "cardinal.outbox/1", "at": time.time(), "actions": []}))
            lab.ctl.run_cycle("test")
            self.assertEqual(r["state"], "executed")
            self.assertIsNone(r.get("verify"), "it answered no finding: neither 'verified' nor 'still there' is claimed")
        finally:
            lab.close()


class AdminPanel(unittest.TestCase):
    """What labxdr offers the admin panel (svc/admin): a restricted config override and the ops route."""

    def post_ops(self, lab, body, token="ops-tok"):
        req = urllib.request.Request(lab.url + "/api/v1/ops", data=json.dumps(body).encode(), method="POST",
                                     headers={"Content-Type": "application/json", **({"Authorization": "Bearer " + token} if token else {})})
        try:
            with urllib.request.urlopen(req, timeout=5) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            with e:
                return e.code, json.loads(e.read() or b"{}")

    def test_ops_route_queues_only_cycle_and_audit(self):
        lab = Lab()
        try:
            self.assertEqual(self.post_ops(lab, {"op": "cycle"})[0], 404, "no LABXDR_OPS_TOKEN: the route does not exist")
            os.environ["LABXDR_OPS_TOKEN"] = "ops-tok"
            self.assertEqual(self.post_ops(lab, {"op": "cycle"}, token="wrong")[0], 401)
            self.assertEqual(self.post_ops(lab, {"op": "cycle"}, token="read-tok")[0], 401, "the read token is not the ops token")
            for op in ("approve", "reject", "rollback"):        # decisions: off unless the server's config allows the console
                self.assertEqual(self.post_ops(lab, {"op": op, "id": "x", "code": "y"})[0], 403, op)
            for op in ("enroll", "revoke", None):
                self.assertEqual(self.post_ops(lab, {"op": op, "id": "x", "code": "y"})[0], 400, op)
            self.assertEqual(self.post_ops(lab, {"op": "audit", "host": "ghost"})[0], 404)
            lab.agent.poll()                                              # homeserver is now a known host
            code, d = self.post_ops(lab, {"op": "cycle", "by": "admin@10.0.0.5; rm -rf /"})
            self.assertEqual((code, d["queued"]), (202, "cycle"))
            self.assertNotIn(" ", d["by"], "the caller's name is sanitised")
            self.assertEqual(self.post_ops(lab, {"op": "audit", "host": "homeserver"})[0], 202)
            self.assertEqual(lab.ctl.process_commands(), 2)
            self.assertTrue(lab.ctl.store.state["hosts"]["homeserver"].get("audit_now"))
            self.assertTrue(any("analysis cycle requested by admin:" in e["msg"] for e in lab.ctl.activity.tail(50)))
            req = urllib.request.Request(lab.url + "/api/v1/ops", data=b"x" * 5000, method="POST", headers={"Authorization": "Bearer ops-tok"})
            with self.assertRaises(urllib.error.HTTPError) as e:
                urllib.request.urlopen(req, timeout=5)
            self.assertEqual(e.exception.code, 413)
            e.exception.close()
        finally:
            lab.close()

    def test_console_decides_reactions_only_for_urgent(self):
        """The console is the control plane: decisions through /api/v1/ops (its bearer; it re-checks the user's password),
        only when this server's config allows it. In chat a reaction decides only HIGH (urgent) requests."""
        lab = Lab()
        try:
            os.environ["LABXDR_OPS_TOKEN"] = "ops-tok"
            os.environ["LAB_CONSOLE_URL"] = "http://10.0.0.1:8090"
            lab.ctl.cfg["chat"]["reaction_approvals"] = "urgent"
            lab.agent.poll()
            lab.ctl.run_cycle("test")
            asked = lab.recs(state="awaiting")
            self.assertTrue(asked)
            urgent = [r for r in asked if r["finding"].get("severity") == "HIGH"]
            calm = [r for r in asked if r["finding"].get("severity") != "HIGH"]
            self.assertTrue(calm, "the fixture has non-HIGH requests")
            for r in asked:
                self.assertEqual(r["reactable"], r in urgent)
                m = next(x for x in lab.discord.messages if x.get("id") == r["ref"]["message"])
                self.assertEqual(m["embeds"][0].get("url"), "http://10.0.0.1:8090/#actions", "every request links to the console")
                reacted = any(c[0] == "PUT" and f"/messages/{r['ref']['message']}/reactions" in c[1] for c in lab.discord.calls)
                self.assertEqual(reacted, r in urgent, "only urgent requests get the reaction buttons")
            lab.discord.react(lab.msg_for(calm[0]), "\u2705", "111")          # an approver reacts on a non-urgent one
            lab.ctl.poll_approvals()
            self.assertEqual(calm[0]["state"], "awaiting", "a reaction does not decide a non-urgent request")
            # the review data: everything to decide, never the approval code
            code, body = lab.get("/api/v1/review", "read-tok")
            rv = json.loads(body)
            self.assertEqual(code, 200)
            self.assertNotIn(calm[0]["code"], body)
            row = next(x for x in rv["actions"] if x["id"] == calm[0]["action"]["id"])
            self.assertTrue(row["executable"] and row["finding"] and row["args"]); self.assertFalse(rv["console_decisions"])
            code, body = lab.get("/api/v1/findings?host=homeserver", "read-tok")
            self.assertEqual(code, 200); self.assertTrue(json.loads(body)["homeserver"])
            # CVE matches and runtime detections are findings too (regression: the console never showed them)
            rd = lab.ctl.store.dir / "reports" / "homeserver"
            for name, area, text in (("_cve.json", "cve", "CVE-2026-99999 affects openssh 9.6p1 on this host"),
                                     ("_runtime.json", "runtime", "possible crypto miner xmrig (pid 4242) in container evil")):
                (rd / name).write_text(json.dumps({"schema": "lab.audit/1", "tool": "t", "collected_at": "2026-12-01T00:00:00Z", "host": "homeserver",
                                                   "findings": [{"id": h12(name), "severity": "HIGH", "area": area, "text": text}]}))
            areas = {f["area"] for f in json.loads(lab.get("/api/v1/findings?host=homeserver", "read-tok")[1])["homeserver"]}
            self.assertTrue({"cve", "runtime"} <= areas, areas)
            self.assertEqual(lab.get("/api/v1/review")[0], 403 if not os.environ.get("LABXDR_READ_TOKEN") else 401)
            # decisions: refused until the server's own config allows them
            aid = calm[0]["action"]["id"]
            self.assertEqual(AdminPanel.post_ops(self, lab, {"op": "approve", "id": aid, "by": "admin"})[0], 403)
            lab.ctl.cfg["approval"]["console"] = True
            self.assertEqual(AdminPanel.post_ops(self, lab, {"op": "approve", "id": "nope"})[0], 400)
            # the console says whether it re-checked the password; labxdr's own config says when that is needed
            code, d = AdminPanel.post_ops(self, lab, {"op": "approve", "id": aid, "by": "admin"})
            self.assertEqual((code, d.get("password")), (403, True), "default: every decision needs the password")
            self.assertEqual(calm[0]["state"], "awaiting")
            lab.ctl.cfg["approval"]["console_password_from_tier"] = 9                    # capped at 2: tier 2 always asks
            self.assertEqual(lab.ctl.password_from_tier(), 2)
            lab.ctl.cfg["approval"]["console_password_from_tier"] = 0
            code, d = AdminPanel.post_ops(self, lab, {"op": "approve", "id": aid, "by": "admin@10.0.0.5", "stepped_up": True})
            self.assertEqual((code, d["ok"]), (200, True), d)
            self.assertEqual(calm[0]["state"], "approved"); self.assertEqual(calm[0]["approval"]["platform"], "console")
            self.assertEqual(calm[0]["approval"]["digest"], crypto.action_digest(calm[0]["action"]), "bound to the exact action")
            self.assertEqual(AdminPanel.post_ops(self, lab, {"op": "approve", "id": aid})[0], 409, "decided once")
            if len(calm) > 1:
                code, d = AdminPanel.post_ops(self, lab, {"op": "reject", "id": calm[1]["action"]["id"], "by": "admin", "stepped_up": True})
                self.assertEqual((code, calm[1]["state"]), (200, "rejected"))
            lab.agent.poll()                                                    # the agent runs what the console approved
            self.assertEqual(calm[0]["state"], "executed", calm[0].get("result"))
            if calm[0]["action"]["verb"] in ("file.chmod", "config.change"):
                self.assertEqual(AdminPanel.post_ops(self, lab, {"op": "rollback", "id": aid, "by": "admin"})[0], 403, "roll-back: password too")
                code, d = AdminPanel.post_ops(self, lab, {"op": "rollback", "id": aid, "by": "admin", "stepped_up": True})
                self.assertEqual(code, 200, d)
                self.assertIn(d.get("id"), lab.ctl.store.state["actions"], "the answer names the roll-back's own action id")
                rb = [r for r in lab.ctl.store.state["actions"].values() if r.get("kind") == "rollback"]
                self.assertEqual(len(rb), 1, "a rollback is a new change, decided like any other")
            self.assertTrue(any("console" in e["msg"] for e in lab.ctl.activity.tail(40) if e["kind"] == "approval"))
        finally:
            lab.close()

    def test_alert_relay_posts_through_the_bot_and_never_acts(self):
        """Alertmanager -> POST /api/v1/alerts -> the approvals' chat backend: so alerts need only the bot, no webhook."""
        lab = Lab()

        def post(body, token="alerts-tok", raw=None):
            req = urllib.request.Request(lab.url + "/api/v1/alerts", data=raw if raw is not None else json.dumps(body).encode(), method="POST",
                                         headers={"Content-Type": "application/json", **({"Authorization": "Bearer " + token} if token else {})})
            try:
                with urllib.request.urlopen(req, timeout=5) as r:
                    return r.status, json.loads(r.read())
            except urllib.error.HTTPError as e:
                with e:
                    return e.code, json.loads(e.read() or b"{}")
        am = {"version": "4", "status": "firing", "alerts": [
            {"status": "firing", "labels": {"alertname": "LabGpuHot", "host": "gpu1", "severity": "warning"},
             "annotations": {"summary": "GPU at 91C <@123> @everyone"}},
            {"status": "resolved", "labels": {"alertname": "LabAgentDown", "host": "../etc", "severity": "critical"}, "annotations": {}},
            "junk"]}
        try:
            self.assertEqual(post(am)[0], 404, "no LABXDR_ALERTS_TOKEN: the route does not exist")
            os.environ["LABXDR_ALERTS_TOKEN"] = "alerts-tok"
            self.assertEqual(post(am, token="wrong")[0], 401)
            self.assertEqual(post(am, token="read-tok")[0], 401, "the read token is not the alerts token")
            self.assertEqual(post(None, raw=b"{not json")[0], 400)
            self.assertEqual(post({"alerts": "x"})[0], 400)
            self.assertEqual(post(None, raw=b"x" * (300 * 1024))[0], 413)
            before = len(lab.ctl.store.state["actions"])
            code, d = post(am)
            self.assertEqual((code, d), (202, {"relayed": 2}))
            for _ in range(250):
                if any("Prometheus alerts" in (m.get("content") or "") for m in lab.discord.messages):
                    break
                time.sleep(0.02)
            sent = [m for m in lab.discord.messages if "Prometheus alerts" in (m.get("content") or "")]
            self.assertEqual(len(sent), 1, "one message per Alertmanager notification, through the bot")
            body = sent[0]["content"]
            self.assertIn("LabGpuHot", body); self.assertIn("gpu1", body); self.assertIn("resolved", body)
            self.assertNotIn("<@123>", body); self.assertNotIn("@everyone", body.replace("@​everyone", ""))
            self.assertEqual(sent[0]["allowed_mentions"], {"parse": []})
            self.assertEqual(len(lab.ctl.store.state["actions"]), before, "an alert never becomes an action")
            acts = [e for e in lab.ctl.activity.tail(20) if e["kind"] == "alert"]
            self.assertEqual({e["host"] for e in acts}, {"gpu1", "lab"}, "a bad host label falls back to 'lab'")
            self.assertEqual(lab.ctl.store.state["counters"]["alerts_relayed"], 2)
            big = {"alerts": [{"status": "firing", "labels": {"alertname": f"A{i}"}} for i in range(80)]}
            self.assertEqual(post(big)[1]["relayed"], lab.ctl.ALERTS_PER_MESSAGE, "a storm is capped per message")
            for _ in range(250):
                if sum("Prometheus alerts" in (m.get("content") or "") for m in lab.discord.messages) == 2:
                    break
                time.sleep(0.02)
            self.assertIn("and 55 more", [m for m in lab.discord.messages if "Prometheus alerts" in (m.get("content") or "")][-1]["content"])
        finally:
            lab.close()

    def test_override_applies_only_allowed_and_valid_keys(self):
        with tempfile.TemporaryDirectory() as t:
            ov = os.path.join(t, "labxdr.json")
            with open(ov, "w") as fh:
                json.dump({"_version": "v9", "cycle_minutes": 30, "approval": {"require_from_tier": 2, "ttl_hours": 12},
                           "chat": {"backend": "slack", "discord": {"approvers": ["666"]}}, "bridge": os.path.join(t, "evil.py"),
                           "data_dir": "/", "triage": {"base": "http://evil.example/v1", "use": ["brain", "http://evil.example/v1"],
                                                             "providers": {"brain": {"base": "http://evil.example/v1"}}},
                           "poll_seconds": "abc", "cve": {"every_minutes": 0}}, fh)
            with mock.patch.dict(os.environ, {"LABXDR_CONFIG_OVERRIDE": ov}):
                c = config.load(os.path.join(t, "absent.json"))
            self.assertEqual((c["cycle_minutes"], c["approval"]["ttl_hours"], c["chat"]["backend"]), (30, 12, "slack"))
            self.assertEqual(c["approval"]["require_from_tier"], 1, "the approval gate is never overridable")
            self.assertEqual(c["chat"]["discord"]["approvers"], [], "nor who approves")
            self.assertTrue(c["bridge"].endswith("labbridge.py"))
            self.assertEqual((c["data_dir"], c["triage"].get("base"), c["poll_seconds"], c["cve"]["every_minutes"]),
                             (config.DEFAULTS["data_dir"], None, 60, 60))
            self.assertEqual(c["triage"]["providers"]["omniroute"]["base"], config.DEFAULTS["triage"]["providers"]["omniroute"]["base"], "an endpoint is never overridable")
            self.assertEqual(c["triage"]["use"], config.DEFAULTS["triage"]["use"], "a URL is not a name: the console can never point it somewhere")
            self.assertEqual(len(c["_override"]["ignored"]), 9)
            with open(ov, "w") as fh:
                fh.write("{broken")
            with mock.patch.dict(os.environ, {"LABXDR_CONFIG_OVERRIDE": ov}):
                c = config.load(os.path.join(t, "absent.json"))
            self.assertFalse(c["_override"]["ok"], "a broken override never stops the controller")
            self.assertEqual(c["cycle_minutes"], 60)

    def test_override_is_announced_in_the_activity_log(self):
        with tempfile.TemporaryDirectory() as t:
            ov = os.path.join(t, "labxdr.json")
            with open(ov, "w") as fh:
                json.dump({"_version": "v7", "audit_minutes": 60, "approval": {"require_from_tier": 2}}, fh)
            lab = Lab(start=False)
            try:
                with mock.patch.dict(os.environ, {"LABXDR_CONFIG_OVERRIDE": ov}):
                    loaded = config.load(os.path.join(t, "absent.json"))["_override"]
                ctl = Controller(dict(lab.cfg, _override=loaded))
                stop = threading.Event()
                th = threading.Thread(target=serve, args=(ctl, stop, False, False), daemon=True)
                th.start()
                msgs = []
                for _ in range(250):
                    msgs = [e for e in ctl.activity.tail(20) if "config override" in e["msg"]]
                    if msgs:
                        break
                    time.sleep(0.02)
                stop.set()
                th.join(5)
                self.assertTrue(msgs, "the override is visible where every change is")
                self.assertIn("v7", msgs[0]["msg"])
                self.assertIn("audit_minutes", msgs[0]["msg"])
                self.assertIn("require_from_tier", msgs[0]["msg"], "and what it tried but was refused")
                self.assertEqual(msgs[0]["severity"], "MED")
            finally:
                lab.close()


class Backups(unittest.TestCase):
    """Per-host backups: admin switch -> proposal -> human approval -> agent timer -> results back -> dashboard."""

    def setUp(self):
        self.lab = Lab(start=True)
        self.addCleanup(self.lab.close)
        t = self.lab.t
        self.sd, self.bd, self.shared = os.path.join(t, "systemd"), os.path.join(t, "opt-backup"), os.path.join(t, "lab-backup-shared")
        os.makedirs(self.sd); os.makedirs(self.bd)
        Path(self.bd, "lab-backup").write_text("#!/bin/sh\nexit 0\n"); os.chmod(os.path.join(self.bd, "lab-backup"), 0o755)
        if os.geteuid() == 0:                     # as root the home must belong to a normal user: backups never run as root
            import pwd
            nb = pwd.getpwnam("nobody")
            for d, _, fs in os.walk(self.lab.home):
                for x in [d] + [os.path.join(d, f) for f in fs]:
                    os.chown(x, nb.pw_uid, nb.pw_gid)
        self.user = __import__("pwd").getpwuid(os.stat(self.lab.home).st_uid).pw_name
        self.ctl = self.lab.ctl
        self.ctl.cfg["backup"].update({"url": "http://127.0.0.1:8110", "htpasswd": os.path.join(t, "auth", ".htpasswd"),
                                       "desktop_source": "homeserver", "hosts": {"homeserver": {"claude": True, "desktop": True}}})
        self.ag = self.agent(self.lab.agent)

    def own(self, *paths):
        """As root, what the test writes inside the home must belong to the home's owner, as lab-backup's files do:
        the agent refuses a state file anyone else owns."""
        if os.geteuid() == 0:
            st = os.stat(self.lab.home)
            for p in paths:
                os.chown(p, st.st_uid, st.st_gid)

    def agent(self, ag):
        ag.policy.update({"systemd_dir": self.sd, "backup_dir": self.bd, "backup_env": os.path.join(self.lab.t, "etc", ag.host + "-backup.env"),
                          "backup_shared_dir": os.path.join(self.shared, ag.host)})
        return ag

    def approve_all(self, **match):
        recs = [r for r in self.lab.recs(state="awaiting", **match) if r["finding"].get("area") == "backup"]
        for r in recs:
            self.lab.discord.react(self.lab.msg_for(r), "✅", "111")
        self.ctl.poll_approvals()
        return recs

    def test_the_user_list_exists_before_the_controller_serves(self):
        """rest-server refuses to start without its htpasswd: serve() writes it before it answers /healthz."""
        with tempfile.TemporaryDirectory() as t:
            cfg = dict(self.lab.cfg, data_dir=os.path.join(t, "d"), backup=dict(self.ctl.cfg["backup"], htpasswd=os.path.join(t, "auth", ".htpasswd")))
            ctl = Controller(cfg)
            stop = threading.Event()
            threading.Thread(target=serve, args=(ctl, stop, False, False), daemon=True).start()
            for _ in range(250):
                if getattr(ctl, "httpd", None):
                    break
                time.sleep(0.02)
            stop.set()
            self.assertTrue(getattr(ctl, "httpd", None), "served")
            self.assertTrue(Path(t, "auth", ".htpasswd").read_text().startswith("desktop:{SHA}"), "written before serving")

    def test_crypto_agrees_between_agent_and_controller(self):
        s = os.urandom(32)
        self.assertEqual(labagent.backup_secrets(s), crypto.backup_secrets(s))
        box = crypto.seal(s, b'{"x": 1}')
        self.assertEqual(labagent.unseal(s, box), b'{"x": 1}')
        bad = dict(box, c=("00" if box["c"][:2] != "00" else "01") + box["c"][2:])
        with self.assertRaises(ValueError):
            labagent.unseal(s, bad)
        with self.assertRaises(ValueError):
            labagent.unseal(os.urandom(32), box)

    def test_switch_on_approve_schedule_report_switch_off_rollback(self):
        lab, ctl, ag = self.lab, self.ctl, self.ag
        ag.poll()
        caps = ctl.store.state["hosts"]["homeserver"]["capabilities"]
        self.assertIn("backup.schedule", caps["playbooks"])
        ctl.run_cycle("test")
        recs = [r for r in lab.recs(state="awaiting") if r["finding"].get("area") == "backup"]
        self.assertEqual(sorted(r["action"]["args"]["mode"] for r in recs), ["claude", "desktop"])
        desk = next(r for r in recs if r["action"]["args"]["mode"] == "desktop")
        self.assertEqual(desk["action"]["args"]["role"], "publish", "the desktop source publishes")
        self.assertTrue(all(r["action"]["tier"] == 1 and r["action"]["verb"] == "config.change" for r in recs))
        # rest-server's users: every enrolled host + desktop, passwords derived from the host secret
        ht = Path(ctl.cfg["backup"]["htpasswd"]).read_text().splitlines()
        want = crypto.htpasswd_line("homeserver", crypto.backup_secrets(ctl.store.secret_of("homeserver"))["rest_password"])
        self.assertIn(want, ht); self.assertTrue(any(l.startswith("desktop:{SHA}") for l in ht))
        self.assertEqual(mode(ctl.cfg["backup"]["htpasswd"]), "644")
        # nothing is installed before a human approves
        ag.poll()
        self.assertEqual(os.listdir(self.sd), [])
        self.approve_all()
        ag.poll()                                       # both jobs run
        units = sorted(os.listdir(self.sd))
        self.assertEqual(units, [f"lab-backup-{m}-{self.user}.{k}" for m in ("claude", "desktop") for k in ("service", "timer")])
        svc = Path(self.sd, f"lab-backup-claude-{self.user}.service").read_text()
        self.assertIn(f"User={self.user}", svc); self.assertIn(f"ExecStart={self.bd}/lab-backup claude", svc)
        self.assertIn("Environment=LAB_BACKUP_DESKTOP_ROLE=publish", Path(self.sd, f"lab-backup-desktop-{self.user}.service").read_text())
        self.assertIn("OnCalendar=*-*-* 02:30:00", Path(self.sd, f"lab-backup-claude-{self.user}.timer").read_text())
        calls = Path(lab.log).read_text()
        self.assertIn(f"systemctl enable --now lab-backup-claude-{self.user}.timer", calls)
        self.assertIn(f"systemctl start --no-block lab-backup-claude-{self.user}.service", calls)
        # the env file: root-only, with the derived credentials and the unsealed desktop ones
        env = ag.policy["backup_env"]
        self.assertEqual(mode(env), "600")
        text = Path(env).read_text()
        mine = crypto.backup_secrets(ctl.store.secret_of("homeserver"))
        d = crypto.backup_secrets(ctl.backups.desktop_key())
        self.assertIn(f"RESTIC_REPOSITORY=rest:http://homeserver:{mine['rest_password']}@127.0.0.1:8110/homeserver/", text)
        self.assertIn(f"RESTIC_PASSWORD={mine['repo_password']}", text)
        self.assertIn(f"LAB_BACKUP_DESKTOP_PASSWORD={d['repo_password']}", text)
        self.assertEqual(ctl.backups.env_for("homeserver")["RESTIC_PASSWORD"], mine["repo_password"], "the controller can always recover it")
        # a run's results come back with the next poll: activity, spool event, dashboard summary
        st = os.path.join(lab.home, ".local", "state", "lab-backup"); os.makedirs(st)
        sha = "ab" * 32
        Path(st, "claude.json").write_text(json.dumps({"mode": "claude", "ok": True, "time": int(time.time()), "files": 40, "bytes": 3 << 20, "snapshot": "0123456789abcdef", "note": ""}))
        Path(st, "desktop.json").write_text(json.dumps({"mode": "desktop", "ok": True, "time": int(time.time()), "files": 9, "bytes": 1, "sha256": sha, "role": "publish"}))
        self.own(os.path.join(lab.home, ".local"), os.path.join(lab.home, ".local", "state"), st, os.path.join(st, "claude.json"), os.path.join(st, "desktop.json"))
        ag.poll()
        self.assertTrue(any(e["kind"] == "backup" and "Claude Code backup ok" in e["msg"] for e in ctl.activity.tail(30)))
        evs = [e for e in lab.spool_events() if e["type"] == "backup.completed"]
        self.assertEqual({e["subject"] for e in evs}, {"lab-backup-claude", "lab-backup-desktop"})
        self.assertTrue(all(e["source"] == "backup" for e in evs))
        summ = ctl.summary()["hosts"]["homeserver"]["backup"]
        self.assertTrue(summ["modes"]["claude"]["on"] and summ["modes"]["claude"]["scheduled"] and summ["modes"]["claude"]["last_ok"])
        self.assertFalse(summ["modes"]["full"]["on"])
        prom = metrics.render(ctl)
        for line in ('lab_backup_enabled{host="homeserver",mode="claude"} 1', 'lab_backup_scheduled{host="homeserver",mode="claude"} 1',
                     'lab_backup_last_ok{host="homeserver",mode="claude"} 1', 'lab_backup_enabled{host="homeserver",mode="full"} 0'):
            self.assertIn(line, prom)
        self.assertIn('lab_backup_last_success_timestamp_seconds{host="homeserver",mode="desktop"}', prom)
        ag.poll()
        ctl.run_cycle("test")
        self.assertEqual([r["verify"] for r in recs], ["ok", "ok"], "the next report shows both scheduled")
        self.assertFalse([r for r in lab.recs(state="awaiting") if r["finding"].get("area") == "backup"], "nothing left to ask")
        # a client syncs the published set: its agent gets the hash the source reported, and the sealed credentials
        ctl.cfg["backup"]["hosts"]["gpu1"] = {"desktop": True}
        gpu1 = self.agent(lab.make_agent("gpu1"))
        gpu1.poll()
        exp = json.loads(Path(self.shared, "gpu1", "desktop-expected.json").read_text())
        self.assertEqual(exp, {"source": "homeserver", "sha256": sha})
        self.assertEqual(mode(os.path.join(self.shared, "gpu1", "desktop-expected.json")), "644")
        ctl.run_cycle("test")
        nrec = [r for r in lab.recs(state="awaiting", host="gpu1") if r["finding"].get("area") == "backup"]
        self.assertEqual([r["action"]["args"].get("role") for r in nrec], ["sync"])
        # switched off -> a removal proposal; approved -> the timer goes
        ctl.cfg["backup"]["hosts"]["homeserver"] = {"claude": False, "desktop": True}
        ctl.run_cycle("test")
        off = self.approve_all(host="homeserver")
        self.assertEqual([(r["action"]["args"]["mode"], r["action"]["args"]["enabled"]) for r in off], [("claude", False)])
        ag.poll()
        self.assertFalse(os.path.exists(os.path.join(self.sd, f"lab-backup-claude-{self.user}.timer")))
        self.assertTrue(os.path.exists(os.path.join(self.sd, f"lab-backup-desktop-{self.user}.timer")), "the other mode stays")
        # and that removal can be rolled back like any change
        res = ag.rollback(off[0]["action"]["id"])
        self.assertEqual(res["status"], "rolled_back", res)
        self.assertTrue(os.path.exists(os.path.join(self.sd, f"lab-backup-claude-{self.user}.timer")))

    def test_moving_the_desktop_source_swaps_the_roles_and_waits_for_the_new_source(self):
        """Console: Backups > Make source. The old source must stop publishing and copy the new one, never the reverse."""
        lab, ctl, ag = self.lab, self.ctl, self.ag
        ctl.cfg["backup"]["hosts"] = {"homeserver": {"desktop": True}, "gpu1": {"desktop": True}}
        gpu1 = self.agent(lab.make_agent("gpu1"))
        ag.poll(); gpu1.poll()
        for _ in range(4):                              # a cycle asks about a few things at a time
            ctl.run_cycle("test")
        self.approve_all(host="homeserver")
        ag.poll()
        unit = Path(self.sd, f"lab-backup-desktop-{self.user}.service")
        self.assertIn("LAB_BACKUP_DESKTOP_ROLE=publish", unit.read_text())
        ctl.store.state["hosts"]["homeserver"]["backup"].setdefault("last", {})["desktop"] = {"ok": True, "sha256": "ab" * 32, "role": "publish"}
        ctl.cfg["backup"]["desktop_source"] = "gpu1"
        for _ in range(4):                              # a cycle asks about a few things at a time
            ctl.run_cycle("test")
        asked = {r["action"]["host"]: r["action"]["args"]["role"] for r in lab.recs(state="awaiting") if r["action"]["args"].get("mode") == "desktop"}
        self.assertEqual(asked, {"homeserver": "sync", "gpu1": "publish"}, "each host is asked for its new role")
        self.assertIn("LAB_BACKUP_DESKTOP_ROLE=publish", unit.read_text(), "nothing changes on a host before the approval")
        # the old source's own set is never handed out as the new source's: clients wait until the new one has published
        extra = ctl.backups.poll_extra("homeserver", ctl.store.state["hosts"]["homeserver"])
        self.assertEqual((extra["desktop"]["source"], extra["desktop"]["sha256"]), ("gpu1", None))
        self.approve_all(host="homeserver")
        ag.poll()
        self.assertIn("LAB_BACKUP_DESKTOP_ROLE=sync", unit.read_text())
        # what the new source last did as a client (it applied someone else's set) is not something it published
        last = ctl.store.state["hosts"]["gpu1"].setdefault("backup", {}).setdefault("last", {})
        last["desktop"] = {"ok": True, "sha256": "ab" * 32, "role": "sync"}
        self.assertIsNone(ctl.backups.poll_extra("homeserver", ctl.store.state["hosts"]["homeserver"])["desktop"]["sha256"])
        last["desktop"] = {"ok": True, "sha256": "cd" * 32, "role": "publish"}
        self.assertEqual(ctl.backups.poll_extra("homeserver", ctl.store.state["hosts"]["homeserver"])["desktop"]["sha256"], "cd" * 32)

    def desktop(self, host):
        """The desktop-look request open for this host, as the console's review lists it, or None."""
        return next((a for a in self.ctl.review()["actions"] if a["host"] == host and a["args"].get("mode") == "desktop"
                     and a["state"] in ("new", "awaiting", "expired", "manual")), None)

    def move(self, source):
        self.ctl.cfg["backup"]["desktop_source"] = source
        for _ in range(3):                              # a cycle asks about a few things at a time
            self.ctl.run_cycle("test")

    def test_switching_the_source_back_asks_again(self):
        """A -> B -> A: the second A is the same action (same id) as the first, long approved and verified. It used to
        count as done: nobody was asked and the host kept its old role."""
        lab, ctl, ag = self.lab, self.ctl, self.ag
        ctl.cfg["backup"]["hosts"] = {"homeserver": {"desktop": True}, "gpu1": {"desktop": True}}
        unit = Path(self.sd, f"lab-backup-desktop-{self.user}.service")
        ag.poll()
        for source, role in (("homeserver", "publish"), ("gpu1", "sync"), ("homeserver", "publish"), ("gpu1", "sync")):
            self.move(source)
            req = self.desktop("homeserver")
            self.assertTrue(req, f"asked to {role}")
            self.assertEqual((req["args"]["role"], req["state"], req["approval"], req["result"], req["verify"]), (role, "awaiting", None, None, None),
                             "a new request carries nothing of the last time it was approved")
            self.approve_all(host="homeserver")
            ag.poll()
            self.assertIn(f"LAB_BACKUP_DESKTOP_ROLE={role}", unit.read_text())
            ag.poll()
            ctl.run_cycle("test")
            self.assertIsNone(self.desktop("homeserver"), "done: not asked twice")

    def test_a_rejected_switch_is_asked_again_only_after_it_was_taken_back(self):
        lab, ctl, ag = self.lab, self.ctl, self.ag
        ctl.cfg["backup"]["hosts"] = {"homeserver": {"desktop": True}}
        ag.poll()
        self.move("homeserver")
        rec = next(r for r in lab.recs(state="awaiting") if r["action"]["args"].get("mode") == "desktop")
        with ctl.store.lock:
            ctl._reject(rec, "console", "admin")
        self.move("homeserver")
        self.assertIsNone(self.desktop("homeserver"), "a no stays a no while the switch stays as it is")
        self.assertEqual(ctl.backups.view()["hosts"]["homeserver"]["modes"]["desktop"]["request"], {"id": rec["action"]["id"], "state": "rejected"})
        ctl.cfg["backup"]["hosts"] = {"homeserver": {}}
        ctl.run_cycle("test")
        ctl.cfg["backup"]["hosts"] = {"homeserver": {"desktop": True}}
        self.move("homeserver")
        self.assertEqual(self.desktop("homeserver")["state"], "awaiting", "switched off and on again: a new request")

    def test_the_backups_page_knows_a_changed_role_is_not_running_yet(self):
        ctl, ag = self.ctl, self.ag
        ctl.cfg["backup"]["hosts"] = {"homeserver": {"desktop": True}, "gpu1": {"desktop": True}}
        ag.poll()
        self.move("homeserver"); self.approve_all(host="homeserver"); ag.poll(); ag.poll()
        ctl.run_cycle("test")
        look = lambda: ctl.backups.view()["hosts"]["homeserver"]["modes"]["desktop"]
        self.assertEqual((look()["current"], look()["request"]), (True, None))
        self.move("gpu1")
        self.assertFalse(look()["current"], "still publishing, but it should copy gpu1 now")
        self.assertEqual(look()["request"], {"id": self.desktop("homeserver")["id"], "state": "awaiting"})

    def test_lab_changes_and_security_fixes_are_told_apart(self):
        """What a person switched in the console (backups, and undoing them) vs what a finding asks for."""
        lab, ctl, ag = self.lab, self.ctl, self.ag
        ag.poll()
        ctl.run_cycle("test")
        for acts in (ctl.review()["actions"], ctl.summary()["open_actions"]):
            self.assertEqual({a["id"] for a in acts if a["lane"] == "lab"}, {r["action"]["id"] for r in lab.recs() if r["key"] == "backup"})
            self.assertEqual({a["lane"] for a in acts}, {"lab", "security"})
        for r in lab.recs(state="awaiting"):
            self.assertTrue(r["console_url"].endswith("#changes" if r["key"] == "backup" else "#actions") or not r["console_url"], r["console_url"])
        done = self.approve_all()
        ag.poll()
        with mock.patch.dict(os.environ, {"LAB_CONSOLE_URL": "http://homeserver:8090"}):
            ctl._command({"op": "rollback", "id": done[0]["action"]["id"], "by": "admin"})
            ctl.run_cycle("test")
        rb = next(r for r in lab.recs() if r["kind"] == "rollback")
        self.assertEqual(ctl.lane(rb), "lab", "undoing a lab change is a lab change")
        self.assertEqual(rb["console_url"], "http://homeserver:8090/#changes")

    def test_agent_refuses_what_its_policy_and_homes_do_not_allow(self):
        ag = self.ag
        ag.poll()                                       # the controller's backup block: past the "no server address" refusal
        a = lambda **args: {"id": "a" * 12, "verb": "config.change", "args": dict({"playbook": "backup.schedule"}, **args)}
        self.assertEqual(ag.pb_backup(a(mode="rm", enabled=True), a(mode="rm", enabled=True)["args"])["status"], "refused")
        r = a(mode="claude", enabled=True, schedule="daily", home_key="../../root")
        self.assertIn("audited homes", ag.pb_backup(r, r["args"])["detail"], "the user always comes from the agent's own homes")
        r = a(mode="claude", enabled=True, schedule="* * * * *", home_key=os.path.basename(self.lab.home))
        self.assertEqual(ag.pb_backup(r, r["args"])["status"], "refused", "only the three fixed calendars")
        r = a(mode="desktop", enabled=True, schedule="daily", home_key=os.path.basename(self.lab.home))
        self.assertEqual(ag.pb_backup(r, r["args"])["status"], "refused", "desktop needs a role")
        os.remove(os.path.join(self.bd, "lab-backup"))
        self.assertFalse(ag.backup_ready()[0])
        self.assertNotIn("backup.schedule", ag.capabilities()["playbooks"], "not advertised when it could not run")
        self.assertEqual(os.listdir(self.sd), [])
        ag.policy["playbooks"] = ["sshd.dropin"]
        Path(self.bd, "lab-backup").write_text("x")
        self.assertNotIn("backup.schedule", ag.capabilities()["playbooks"], "a host's own policy can forbid it")

    def test_a_host_that_becomes_able_is_asked_again(self):
        lab, ctl, ag = self.lab, self.ctl, self.ag
        os.rename(os.path.join(self.bd, "lab-backup"), os.path.join(self.bd, "x"))      # e.g. restic / lab-backup missing
        ag.poll()
        ctl.run_cycle("test")
        man = [r for r in lab.recs(state="manual") if r["finding"].get("area") == "backup"]
        self.assertEqual(len(man), 2, "not doable yet: manual, with the reason")
        os.rename(os.path.join(self.bd, "x"), os.path.join(self.bd, "lab-backup"))
        ag.poll()
        ctl.run_cycle("test")
        self.assertEqual(sorted(r["state"] for r in man), ["awaiting", "awaiting"], "asked once the agent can do it")

    def test_no_timer_before_the_controller_sent_the_server_address(self):
        r = {"id": "b" * 12, "verb": "config.change", "args": {"playbook": "backup.schedule", "mode": "claude", "enabled": True,
                                                               "schedule": "daily", "home_key": os.path.basename(self.lab.home)}}
        res = self.ag.pb_backup(r, r["args"])
        self.assertEqual(res["status"], "refused"); self.assertIn("address", res["detail"])
        self.assertEqual(os.listdir(self.sd), [])

    def test_user_scope_agent_uses_its_own_systemd_manager_and_only_its_user(self):
        """install-agent-user.sh: an agent without root schedules timers with systemctl --user, for itself only."""
        lab, ctl, ag = self.lab, self.ctl, self.ag
        ag.policy["systemd_scope"] = "user"
        os.environ.setdefault("XDG_RUNTIME_DIR", "/run/user/test")
        me = __import__("pwd").getpwuid(os.geteuid()).pw_name
        ag.poll()
        r = {"id": "c" * 12, "verb": "config.change", "args": {"playbook": "backup.schedule", "mode": "claude", "enabled": True,
                                                               "schedule": "daily", "home_key": os.path.basename(lab.home)}}
        res = ag.pb_backup(r, r["args"])
        if self.user != me:                                     # as root the test home belongs to nobody: refused
            self.assertEqual(res["status"], "refused"); self.assertIn("for that user only", res["detail"])
            return
        self.assertEqual(res["status"], "executed", res)
        svc = Path(self.sd, f"lab-backup-claude-{me}.service").read_text()
        self.assertNotIn("User=", svc); self.assertIn("Environment=PATH=%h/.local/bin", svc); self.assertNotIn("PrivateTmp", svc)
        calls = Path(lab.log).read_text()
        self.assertIn(f"systemctl --user enable --now lab-backup-claude-{me}.timer", calls)
        self.assertNotIn(f"systemctl enable --now lab-backup-claude-{me}.timer", calls)

    def test_a_non_root_agent_never_waits_on_sudo(self):
        cmds = []
        with mock.patch("subprocess.run", side_effect=lambda cmd, **kw: cmds.append(cmd) or subprocess.CompletedProcess(cmd, 1, b"")):
            self.ag.run_audit()
        self.assertTrue(cmds)
        self.assertEqual(all("--no-sudo" in c for c in cmds), os.geteuid() != 0)

    def test_a_user_cannot_make_the_agent_report_another_file(self):
        ag = self.ag
        st = os.path.join(self.lab.home, ".local", "state", "lab-backup"); os.makedirs(st)
        secret_file = os.path.join(self.lab.t, "agent-like.json")
        Path(secret_file).write_text(json.dumps({"ok": True, "time": 1, "note": "SECRET-abc", "secret": "deadbeef"}))
        os.symlink(secret_file, os.path.join(st, "claude.json"))
        self.assertIsNone(ag._read_user_state(self.lab.home, "claude"), "a symlink is never followed")
        os.remove(os.path.join(st, "claude.json"))
        Path(st, "claude.json").write_text(json.dumps({"ok": True, "time": 5, "files": 1, "secret": "deadbeef", "extra": 1}))
        self.own(os.path.join(st, "claude.json"))
        self.assertEqual(ag._read_user_state(self.lab.home, "claude"), {"ok": True, "time": 5, "files": 1}, "only known fields")

    def _state(self, home, mode_, **rec):
        st = os.path.join(home, ".local", "state", "lab-backup")
        os.makedirs(st, exist_ok=True)
        Path(st, mode_ + ".json").write_text(json.dumps(dict({"mode": mode_, "ok": True, "time": int(time.time()), "files": 3, "bytes": 10}, **rec)))
        self.own(os.path.join(home, ".local"), os.path.join(home, ".local", "state"), st, os.path.join(st, mode_ + ".json"))

    def test_home_sync_options_travel_with_the_approval_and_peers_get_verified_hashes(self):
        lab, ctl, ag = self.lab, self.ctl, self.ag
        ctl.cfg["backup"]["hosts"] = {"homeserver": {"sync": True}}
        ctl.cfg["backup"]["sync_paths"] = ["Documents"]
        ag.poll()
        ctl.run_cycle("test")
        recs = self.approve_all(host="homeserver")
        self.assertEqual([r["action"]["args"]["mode"] for r in recs], ["sync"])
        args = recs[0]["action"]["args"]
        self.assertEqual(args["options"]["paths"], ["Documents"])
        self.assertIn("node_modules", args["options"]["exclude"])
        self.assertIn("folders: Documents", recs[0]["finding"]["text"])
        self.assertIn("nothing is ever deleted", recs[0]["action"]["rationale"])
        ag.poll()
        ofile = os.path.join(self.shared, "homeserver", f"options-sync-{self.user}.json")
        self.assertEqual(json.loads(Path(ofile).read_text()), args["options"], "the approved options, as approved")
        self.assertEqual(mode(ofile), "644")
        svc = Path(self.sd, f"lab-backup-sync-{self.user}.service").read_text()
        self.assertIn(f"Environment=LAB_BACKUP_OPTIONS={ofile}", svc)
        self.assertIn(f"ExecStart={self.bd}/lab-backup sync", svc)
        env = Path(ag.policy["backup_env"]).read_text()
        self.assertIn("LAB_BACKUP_HOST_NAME=homeserver", env, "restic's --host is the enrolled name, whatever the hostname")
        self.assertIn("LAB_BACKUP_SYNC_EXPECTED=", env)
        self.assertIn("LAB_BACKUP_DESKTOP_PASSWORD=", env, "sync uses the shared repository")
        ag.poll()
        ctl.run_cycle("test")
        self.assertFalse([r for r in lab.recs(state="awaiting") if r["finding"].get("area") == "backup"], "scheduled as set: nothing to ask")
        self.assertTrue(ctl.backups.view()["hosts"]["homeserver"]["modes"]["sync"]["current"])
        # its run publishes a set; a second sync host is handed that hash, never its own
        sha = "cd" * 32
        self._state(lab.home, "sync", sha256=sha, note="merged 0 peer(s)")
        ag.poll()
        ctl.cfg["backup"]["hosts"]["gpu1"] = {"sync": "hourly"}
        gpu1 = self.agent(lab.make_agent("gpu1"))
        gpu1.poll()
        self.assertEqual(json.loads(Path(self.shared, "gpu1", "sync-expected.json").read_text()), {"peers": {"homeserver": sha}})
        self.assertEqual(mode(os.path.join(self.shared, "gpu1", "sync-expected.json")), "644")
        ag.poll()
        self.assertEqual(json.loads(Path(self.shared, "homeserver", "sync-expected.json").read_text()), {"peers": {}}, "gpu1 has not published")
        ctl.run_cycle("test")
        nrec = [r for r in lab.recs(state="awaiting", host="gpu1") if r["finding"].get("area") == "backup"]
        self.assertEqual([r["action"]["args"]["schedule"] for r in nrec], ["hourly"], "a host's own schedule")
        # changing the folders in the console is a new request, and the host keeps the old ones until it is approved
        ctl.cfg["backup"]["sync_paths"] = ["Documents", "Projects"]
        ctl.run_cycle("test")
        ch = self.approve_all(host="homeserver")
        self.assertEqual(len(ch), 1)
        self.assertIn("includes or keeps", ch[0]["finding"]["text"])
        self.assertEqual(json.loads(Path(ofile).read_text())["paths"], ["Documents"], "not before the approval reached the agent")
        ag.poll()
        self.assertEqual(json.loads(Path(ofile).read_text())["paths"], ["Documents", "Projects"])
        res = ag.rollback(ch[0]["action"]["id"])
        self.assertEqual(res["status"], "rolled_back", res)
        self.assertEqual(json.loads(Path(ofile).read_text())["paths"], ["Documents"], "a rollback restores the previous options too")
        # switched off: timer and options file go
        ctl.cfg["backup"]["hosts"]["homeserver"] = {}
        ag.poll()
        ctl.run_cycle("test")
        self.approve_all(host="homeserver")
        ag.poll()
        self.assertFalse(os.path.exists(ofile))
        self.assertFalse(os.path.exists(os.path.join(self.sd, f"lab-backup-sync-{self.user}.timer")))

    def test_the_agent_refuses_options_the_console_could_not_send(self):
        ag = self.ag
        ag.poll()
        home = os.path.basename(self.lab.home)
        bad = [{"paths": [".ssh"]}, {"paths": ["../etc"]}, {"paths": []}, {"paths": ["a/../../b"]}, {"paths": ["Docs"], "max_mb": 0},
               {"paths": ["Docs"], "exclude": ["a\nb"]}, {"paths": ["Docs"], "shell": "x"}, {"paths": [".config/gh/hosts.yml"]}]
        for o in bad:
            r = {"id": "d" * 12, "verb": "config.change", "args": {"playbook": "backup.schedule", "mode": "sync", "enabled": True, "schedule": "daily",
                                                                   "home_key": home, "options": o}}
            self.assertEqual(ag.pb_backup(r, r["args"])["status"], "refused", o)
        r = {"id": "e" * 12, "verb": "config.change", "args": {"playbook": "backup.schedule", "mode": "full", "enabled": True, "schedule": "daily",
                                                               "home_key": home, "options": {"keep": [0, 0, 0]}}}
        self.assertEqual(ag.pb_backup(r, r["args"])["status"], "refused", "keeping nothing would delete every snapshot")
        self.assertEqual(os.listdir(self.sd), [])

    def test_settings_changes_do_not_churn_old_agents_or_unchanged_hosts(self):
        lab, ctl, ag = self.lab, self.ctl, self.ag
        ctl.cfg["backup"]["hosts"] = {"homeserver": {"claude": "weekly", "full": True}}
        ag.poll()
        ctl.run_cycle("test")
        recs = self.approve_all(host="homeserver")
        self.assertEqual(sorted((r["action"]["args"]["mode"], r["action"]["args"]["schedule"]) for r in recs), [("claude", "weekly"), ("full", "daily")])
        self.assertTrue(all("options" not in r["action"]["args"] for r in recs), "lab-backup's own defaults: nothing to send")
        ag.poll(); ag.poll()
        ctl.run_cycle("test")
        self.assertFalse([r for r in lab.recs(state="awaiting") if r["finding"].get("area") == "backup"])
        # retention and full excludes change: a request per affected kind
        ctl.cfg["backup"]["retention"] = {"daily": 3, "weekly": 2, "monthly": 1}
        ctl.cfg["backup"]["full_exclude"] = ["/Videos"]
        ctl.run_cycle("test")
        asked = sorted((r["action"]["args"]["mode"], json.dumps(r["action"]["args"]["options"], sort_keys=True))
                       for r in lab.recs(state="awaiting") if r["finding"].get("area") == "backup")
        self.assertEqual(asked, [("claude", '{"keep": [3, 2, 1]}'), ("full", '{"exclude": ["/Videos"], "keep": [3, 2, 1]}')])
        # an agent from before 1.2 does not report options: it is never asked again and again
        with ctl.store.lock:
            for s in ctl.store.state["hosts"]["homeserver"]["backup"]["scheduled"].values():
                s.pop("options_sha", None)
        self.assertFalse([a for a, _, _ in ctl.backups.proposals() if a["host"] == "homeserver"])

    def test_a_new_run_measures_the_repositories_again_soon(self):
        ctl, b = self.ctl, self.ctl.backups
        ctl.cfg["backup"]["url"] = ctl.cfg["backup"].get("url") or "http://backup-server:8000"
        started = []
        with mock.patch.object(threading, "Thread") as T:
            T.return_value.start.side_effect = lambda: started.append(1)
            b._storage.update(time=time.time() - 30, busy=False, stale=False)
            b.storage()
            self.assertEqual(started, [], "measured 30 s ago, nothing new: wait for the hour")
            hs = {}
            b.on_poll("homeserver", hs, {"backup": {"last": {"claude": {"ok": True, "time": int(time.time()), "files": 3, "bytes": 10}}}})
            self.assertTrue(b._storage["stale"])
            b.storage()
            self.assertEqual(started, [], "at most every 2 minutes")
            b._storage["time"] = time.time() - 200
            b.storage()
            self.assertEqual(started, [1], "a run changed a repository: measured again")
            self.assertFalse(b._storage["stale"])

    def test_the_console_views_and_the_browser_bearer(self):
        lab, ctl, ag = self.lab, self.ctl, self.ag
        ag.poll()
        os.makedirs(os.path.join(lab.home, "Documents"), exist_ok=True)
        Path(lab.home, "Documents", "a.txt").write_text("x" * 5000)
        ag.state.pop("backup_usage", None)
        ag.poll()
        v = ctl.backups.view()
        h = v["hosts"]["homeserver"]
        self.assertTrue(h["agent"])
        self.assertEqual(set(h["modes"]), {"claude", "full", "desktop", "sync"})
        tops = dict(h["usage"]["top"])
        self.assertGreaterEqual(tops.get("Documents/", 0), 5000, h["usage"])
        self.assertEqual(v["settings"]["keep"], [14, 8, 12])
        code, body = lab.get("/api/v1/backups", "read-tok")
        self.assertEqual(code, 200, body)
        self.assertNotIn("secret", body.lower())
        self.assertNotIn(ctl.store.agents["homeserver"]["secret"], body)
        os.environ.pop("LABXDR_OPS_TOKEN", None)
        self.assertEqual(lab.get("/api/v1/backup/repos", "read-tok")[0], 404, "no ops token: no browsing at all")
        os.environ["LABXDR_OPS_TOKEN"] = "ops-tok"
        self.assertEqual(lab.get("/api/v1/backup/repos", "read-tok")[0], 401, "the read token never lists files")
        code, body = lab.get("/api/v1/backup/repos", "ops-tok")
        self.assertEqual(code, 200, body)
        self.assertEqual(json.loads(body)["repos"], ["homeserver", "shared"])
        self.assertEqual(lab.get("/api/v1/backup/snapshots?repo=evil", "ops-tok")[0], 404)
        self.assertEqual(lab.get("/api/v1/backup/ls?repo=homeserver&snapshot=zz&path=/", "ops-tok")[0], 400)
        self.assertEqual(lab.get("/api/v1/backup/ls?repo=homeserver&snapshot=abcdef12&path=/a/../../etc", "ops-tok")[0], 400)

    def test_the_browser_lists_real_snapshots_read_only(self):
        ctl = self.ctl
        real = next((d for d in os.environ["PATH"].split(os.pathsep) if d and Path(d).resolve() != (HERE / "bin").resolve()
                     and os.access(os.path.join(d, "restic"), os.X_OK)), None)          # not the tests' mock
        if not real:
            self.skipTest("restic not installed")
        repo, pw = os.path.join(self.lab.t, "repo"), "pw"
        data = os.path.join(self.lab.t, "bk-src")
        os.makedirs(os.path.join(data, "sub"))
        Path(data, "a.txt").write_text("hello"); Path(data, "sub", "b.txt").write_text("hi")
        env = dict(os.environ, RESTIC_REPOSITORY=repo, RESTIC_PASSWORD=pw, RESTIC_CACHE_DIR=os.path.join(self.lab.t, "rc"), PATH=real)
        subprocess.run(["restic", "init", "-q"], env=env, check=True)
        subprocess.run(["restic", "backup", "-q", "--tag", "lab-full", "--host", "homeserver", data], env=env, check=True)
        fake = lambda r: dict(env, HOME=self.lab.t)
        with mock.patch.object(ctl.backups, "_repo_env", side_effect=fake):
            s = ctl.backups.snapshots("homeserver")["snapshots"]
            self.assertEqual([(x["kind"], x["host"], x["files"]) for x in s], [("full", "homeserver", 2)])
            top = ctl.backups.ls("homeserver", s[0]["id"], data)
            self.assertEqual([(e["name"], e["type"], e["size"]) for e in top["entries"]], [("sub", "dir", None), ("a.txt", "file", 5)])
            self.assertEqual([e["name"] for e in ctl.backups.ls("homeserver", s[0]["id"], data + "/sub")["entries"]], ["b.txt"])
            ctl.backups._measure_storage()
            st = ctl.backups._storage["data"]
            self.assertGreater(st["repos"]["homeserver"]["bytes"], 0)
        with self.assertRaises(ValueError):
            ctl.backups.ls("homeserver", "-rf", "/")

    def test_override_may_switch_hosts_but_not_where_backups_go(self):
        with tempfile.TemporaryDirectory() as t:
            ov = os.path.join(t, "o.json")
            Path(ov).write_text(json.dumps({"backup": {"hosts": {"gpu1": {"full": True}}, "schedule": {"full": "weekly"},
                                                       "url": "http://evil:1", "htpasswd": "/etc/passwd", "desktop_source": "laptop1"}}))
            with mock.patch.dict(os.environ, {"LABXDR_CONFIG_OVERRIDE": ov}):
                c = config.load(os.path.join(t, "absent.json"))
            self.assertEqual(c["backup"]["hosts"], {"gpu1": {"full": True}})
            self.assertEqual((c["backup"]["schedule"]["full"], c["backup"]["desktop_source"]), ("weekly", "laptop1"))
            self.assertIsNone(c["backup"]["url"]); self.assertIsNone(c["backup"]["htpasswd"])
            Path(ov).write_text(json.dumps({"backup": {"hosts": {"gpu1": {"full": "yes", "shell": True}}}}))
            with mock.patch.dict(os.environ, {"LABXDR_CONFIG_OVERRIDE": ov}):
                self.assertEqual(config.load(os.path.join(t, "absent.json"))["backup"]["hosts"], {})


class Telemetry(unittest.TestCase):
    def test_alerts_from_stats(self):
        lab = Lab(start=False)
        try:
            ctl = lab.ctl
            ctl.store.state["hosts"]["desktop"] = {"has_agent": True, "last_seen": time.time(), "stats": ctl._stats({"mem_total": 32e9, "mem_avail": 1e9,
                                                   "disks": [{"mount": "C:\\", "size": 930e9, "free": 64e9}], "gpus": [{"index": "0", "name": "RTX 2070", "temp": 88}]})}
            ctl._telemetry_alerts()
            text = "\n".join(ctl.digest)
            self.assertIn("GPU RTX 2070 at 88", text); self.assertIn("disk C:\\ has 7% free", text); self.assertIn("memory 3% available", text)
            n = len(ctl.digest); ctl._telemetry_alerts(); self.assertEqual(len(ctl.digest), n, "cooldown")
            evs = lab.spool_events()
            self.assertEqual({e["subject"] for e in evs}, {"gpu_hot", "disk_low", "mem_low"})
            for e in evs:
                self.assertEqual(labbridge.validate(e, SCHEMA["event"]), [])
                self.assertNotIn("C:", json.dumps(e))
            body = metrics.render(ctl)
            self.assertIn('lab_gpu_temperature_celsius{gpu="0",host="desktop",name="RTX 2070"} 88', body)
        finally:
            lab.close()

    def test_dashboards_and_rules_reference_real_metrics(self):
        names = set(metrics.HELP)
        exprs = []
        for f in sorted((XDR / "telemetry" / "grafana" / "dashboards").glob("*.json")):      # every generated board
            dash = json.loads(f.read_text())
            mine = [t["expr"] for p in dash["panels"] for t in p.get("targets", []) if t.get("datasource", {}).get("type") != "loki"]
            mine += [str((v.get("query") or {}).get("query", "")) for v in dash["templating"]["list"]]
            self.assertGreater(len(mine), 5, f.name)
            exprs += mine
        self.assertTrue({"lab-hosts.json", "lab-server.json"} <= {f.name for f in (XDR / "telemetry" / "grafana" / "dashboards").glob("*.json")})
        for e in exprs:
            used = set(re.findall(r"\b(labxdr_[a-z0-9_]+|lab_[a-z0-9_]+)\b", e))
            self.assertTrue(used <= names, f"{e}: {used - names}")
        rules = (XDR / "telemetry" / "prometheus" / "rules" / "lab-xdr.rules.yml").read_text()
        for m in set(re.findall(r"\b(labxdr_[a-z0-9_]+|lab_[a-z0-9_]+)\b", rules)):
            self.assertIn(m, names, m)


class ClientInstallAndUpdate(unittest.TestCase):
    """Add client: a one-time line, a signed bundle, and agents that replace their own files only when their host says so."""

    def setUp(self):
        self.lab = Lab(triage_on=False)
        self.addCleanup(self.lab.close)
        self.ctl = self.lab.ctl
        os.environ["LABXDR_PUBLIC_URL"] = self.lab.url
        os.environ["LABXDR_OPS_TOKEN"] = "ops-tok"

    def ops(self, **body):
        req = urllib.request.Request(self.lab.url + "/api/v1/ops", data=json.dumps(body).encode(), headers={"Authorization": "Bearer ops-tok"})
        try:
            with urllib.request.urlopen(req, timeout=5) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            with e:
                return e.code, json.loads(e.read())

    def signed(self, path, who, key, payload):
        body, ts, nonce = json.dumps(payload).encode(), int(time.time()), os.urandom(8).hex()
        req = urllib.request.Request(self.lab.url + path, data=body, headers={"X-Lab-Host": who, "X-Lab-Ts": str(ts), "X-Lab-Nonce": nonce,
                                     "X-Lab-Sig": crypto.sign(key, "POST", path, ts, nonce, body)})
        try:
            with urllib.request.urlopen(req, timeout=5) as r:
                data = r.read()
                self.assertEqual(r.headers["X-Lab-Sig"], crypto.sign_response(key, path, nonce, data))
                return r.status, json.loads(data)
        except urllib.error.HTTPError as e:
            with e:
                return e.code, json.loads(e.read())

    def mint(self, host):
        cmd = self.ctl.clients.mint(host, "test")["command"]
        tid, key, h = re.search(r"--token ([0-9a-f]{8})\.([0-9a-f]{32})\.([a-z0-9_.-]+)'$", cmd).groups()
        self.assertEqual(h, host)
        return tid, bytes.fromhex(key), cmd

    def test_a_host_enrolled_from_the_cli_shows_up_without_an_agent_call(self):
        """`lab-xdr enroll` is another process: the backup browser and Add client must see its host at once."""
        from labxdr.store import Store
        self.ctl.backups.repos(); self.ctl.clients.view()                # the server has read agents.json already
        Store(self.ctl.store.dir, None).enroll("clihost")
        p = self.ctl.store.dir / "agents.json"
        os.utime(p, (time.time() + 5, time.time() + 5))                   # a coarse-mtime filesystem still sees a change
        self.assertIn("clihost", self.ctl.backups.repos())
        self.assertIn("clihost", [h["host"] for h in self.ctl.clients.view()["hosts"]])

    def test_the_line_pins_the_script_it_downloads(self):
        code, script = self.lab.get("/install.sh")
        self.assertEqual(code, 200)
        self.assertIn(f"controller='{self.lab.url}'", script); self.assertNotIn("@CONTROLLER@", script)
        cmd = self.ctl.clients.command()
        self.assertIn(hashlib.sha256(script.encode()).hexdigest(), cmd)
        self.assertNotIn("--token", cmd)
        self.assertTrue(cmd.startswith("sudo bash -c '") and cmd.endswith("'") and cmd.count("'") == 2, "one quoted argument: bash, zsh and fish alike")
        self.assertEqual(subprocess.run(["bash", "-n"], input=script.encode()).returncode, 0)
        os.environ["LABXDR_PUBLIC_URL"] = "http://0.0.0.0:8787"
        self.assertEqual(self.lab.get("/install.sh")[0], 503, "never an installer that points at 0.0.0.0")
        self.assertRaises(ValueError, self.ctl.clients.mint, "x", "test")

    def check_windows_line(self, url):
        """What a Windows PC is asked to paste: one PowerShell line that runs the served script only if it is the pinned one."""
        code, script = self.lab.get("/install.ps1")
        self.assertEqual(code, 200)
        self.assertIn(f"$controller = '{url}'", script); self.assertFalse(re.findall(r"@[A-Z_]{4,}@", script))
        cmd = self.ctl.clients.windows_command()
        self.assertIn(hashlib.sha256(script.encode()).hexdigest(), cmd.lower()); self.assertIn(url + "/install.ps1", cmd)
        self.assertNotIn("-Token", cmd); self.assertNotIn("\n", cmd)
        self.assertTrue(script.isascii(), "PowerShell 5.1 reads curl's output in the console's code page")
        self.assertEqual("\n".join(script.splitlines()) + "\n", script, "the line puts the lines together again before it hashes them")
        self.assertFalse(re.findall(r"(?m)^\s*exit\b", script), "it runs inside the person's own window: exit would close it")
        d = self.ctl.clients.mint("winbox", "test")
        token = re.search(r"--token ([0-9a-f.]+\.winbox)'$", d["command"]).group(1)
        self.assertIn(f"-Token '{token}' }}", d["windows_command"], "both lines carry the one token")
        v = self.ctl.clients.view()
        self.assertEqual((v["update_command"], v["windows_update_command"]), (self.ctl.clients.command(), cmd))
        return script, cmd

    def test_the_windows_line_pins_the_script_it_downloads(self):
        _, cmd = self.check_windows_line(self.lab.url)
        self.assertNotIn("-fsSLk", cmd, "without HTTPS there is no certificate to look past")
        os.environ["LABXDR_PUBLIC_URL"] = "http://0.0.0.0:8787"
        self.assertEqual(self.lab.get("/install.ps1")[0], 503)
        self.assertRaises(ValueError, self.ctl.clients.windows_command)
        self.assertIsNone(self.ctl.clients.view()["windows_update_command"])

    def test_the_bundle_installs_windows_too_and_adds_nothing_to_linux(self):
        files = {f["src"]: f for f in self.ctl.clients.bundle["files"]}
        for src in ("svc/xdr/deploy/install-agent.ps1", "svc/xdr/audit/lab-audit.ps1"):
            self.assertIsNone(files[src]["dest"], "a Linux client does not keep it")
            self.assertTrue(files[src]["text"].isascii(), "PowerShell 5.1 reads a file without a BOM as ANSI")
        self.assertIn("svc/xdr/agent/labagent.py", files)

    def test_a_windows_host_shows_whether_its_client_is_current(self):
        host = self.ctl.store.state["hosts"].setdefault("homeserver", {})
        for version, want in ((self.ctl.clients.version, "current"), ("0" * 64, "windows"), ("", "windows")):
            host.update(os="Windows-11-10.0.26100-SP0", last_seen=time.time(), client={"version": version, "auto": False, "error": "", "tls": True})
            self.assertEqual(self.state_of(), want)

    def test_console_mints_only_with_the_gate_and_the_password(self):
        self.assertEqual(self.ops(op="enroll_token", host="lap", stepped_up=True)[0], 403, "approval.console is off")
        self.ctl.cfg["approval"]["console"] = True
        code, d = self.ops(op="enroll_token", host="lap")
        self.assertEqual((code, d.get("password")), (403, True))
        self.assertEqual(self.ops(op="enroll_token", host="../x", stepped_up=True)[0], 400)
        self.assertEqual(self.ctl.store.tokens(), {}, "nothing was minted")
        code, d = self.ops(op="enroll_token", host="Lap", stepped_up=True, by="admin")
        self.assertEqual((code, d["host"], d["known"]), (200, "lap", False))
        log = (self.ctl.store.dir / "ledger.jsonl").read_text() + json.dumps(self.ctl.activity.tail(50))
        self.assertIn("install.token", log)
        self.assertNotIn(list(self.ctl.store.tokens().values())[0]["key"], log, "the token is in no log")
        self.assertEqual(stat.S_IMODE(os.stat(str(self.ctl.store.dir / "install-tokens.json")).st_mode), 0o600)
        self.assertEqual(self.lab.get("/api/v1/clients")[0], 401)
        self.assertNotIn(list(self.ctl.store.tokens().values())[0]["key"], self.lab.get("/api/v1/clients", "read-tok")[1])

    def test_a_token_enrolls_one_host_once_and_seals_its_secret(self):
        tid, key, _ = self.mint("lap")
        self.assertEqual(self.signed("/api/v1/agent/enroll", tid, os.urandom(16), {})[0], 401, "wrong key")
        self.assertEqual(self.signed("/api/v1/agent/enroll", "0" * 8, key, {})[0], 401, "unknown id")
        self.assertEqual(self.signed("/api/v1/agent/poll", tid, key, {})[0], 401, "a token signs nothing but the enrollment")
        code, d = self.signed("/api/v1/agent/enroll", tid, key, {"hostname": "x"})
        self.assertEqual((code, d["ok"], d["config"]["host"], d["config"]["controller"]), (200, True, "lap", self.lab.url))
        secret = crypto.unseal(key, d["sealed"])
        self.assertEqual(bytes.fromhex(secret.decode()), self.ctl.store.secret_of("lap"))
        self.assertNotIn(secret.decode(), json.dumps(d), "never bare on the wire")
        self.assertEqual(self.signed("/api/v1/agent/enroll", tid, key, {})[0], 401, "single use")
        self.assertEqual(self.signed("/api/v1/agent/client", "lap", self.ctl.store.secret_of("lap"), {})[1]["version"], self.ctl.clients.version)
        tid, key, _ = self.mint("lap2")
        self.ctl.store.tokens_txn(lambda t: t[tid].update(expires=time.time() - 1))
        self.assertEqual(self.signed("/api/v1/agent/enroll", tid, key, {})[0], 401, "expired")
        self.mint("lap3"); self.mint("lap3")
        self.assertEqual([t["host"] for t in self.ctl.store.tokens().values()], ["lap3"], "a newer line replaces the unused one; expired ones go")

    def test_reinstalling_keeps_the_key_unless_rotated(self):
        was = self.ctl.store.secret_of("homeserver")
        tid, key, _ = self.mint("homeserver")
        d = self.signed("/api/v1/agent/enroll", tid, key, {})[1]
        self.assertEqual(bytes.fromhex(crypto.unseal(key, d["sealed"]).decode()), was, "its backup repository's password depends on it")
        self.assertEqual(self.ctl.store.enroll("homeserver"), was.hex())
        self.assertNotEqual(self.ctl.store.enroll("homeserver", rotate=True), was.hex())

    def test_a_second_machine_cannot_take_a_live_name(self):
        self.lab.agent.poll()
        self.ctl.store.state["hosts"]["homeserver"]["machine"] = "a" * 16
        tid, key, _ = self.mint("homeserver")
        d = self.signed("/api/v1/agent/enroll", tid, key, {"machine": "b" * 16})[1]
        self.assertIn("in use by another machine", d["error"])
        self.assertTrue(self.signed("/api/v1/agent/enroll", tid, key, {"machine": "a" * 16})[1]["ok"], "the same machine may; the token was not burnt")
        self.lab.agent.poll()
        self.assertTrue([r for r in self.ctl.activity.tail(50) if "different machine" in r["msg"]])

    def test_reports_of_a_home_the_agent_no_longer_audits_go(self):
        a = self.lab.agent
        a.poll()                                                       # reports home_key "admin" and audits it
        doc = json.loads(self.ctl.store.report_paths("homeserver", "admin")[0].read_text())
        self.ctl.store.put_report("homeserver", "elsewhere", doc)       # what another machine left under this name
        (self.ctl.store.dir / "reports" / "homeserver" / "_cve.json").write_text("{}")
        a.upload_audit()
        left = sorted(p.name for p in (self.ctl.store.dir / "reports" / "homeserver").glob("*.json")
                      if ".prev" not in p.name and p.name not in ("_runtime.json", "_resources.json"))   # there when this real host has findings of its own
        self.assertEqual(left, ["_cve.json", "admin.json"])

    def test_a_report_before_the_first_poll_is_kept(self):
        doc = json.loads((ROOT / "tests" / "fixtures" / "audit-sample.json").read_text())
        self.ctl.store.state["hosts"].pop("newbox", None)
        res = self.ctl.agent_report("newbox", {"key": "admin", "doc": doc})   # no poll has recorded the host yet (put_report adds it)
        self.assertNotEqual(res.get("ok"), False, res)

    # ---- updates
    def installed(self, auto=True, version="local"):
        """The lab's agent as an installer leaves it: its own dir, its version file, its policy."""
        a, d = self.lab.agent, os.path.join(self.lab.t, "opt")
        for f in self.ctl.clients.bundle["files"]:
            if f["dest"]:
                labagent._put(os.path.join(d, f["dest"]), f["text"], int(f["mode"], 8), d)
        Path(d, "lab-audit.sh").write_text("old audit\n")
        Path(d, ".client-version").write_text(version + "\n")
        a.client_dir, a.policy["auto_update"] = d, auto
        pol = Path(a.cfg_path).with_name("policy.json")
        pol.write_text(json.dumps(dict(json.loads(pol.read_text()), auto_update=auto)))
        return a, d

    def serve(self, change):
        files = copy.deepcopy(self.ctl.clients.bundle["files"])
        change({f["dest"]: f for f in files})
        from labxdr import client
        self.ctl.clients.bundle = {"version": client.version_of(files), "files": files}
        self.ctl.clients.version = self.ctl.clients.bundle["version"]

    def state_of(self, host="homeserver"):
        return next(h for h in self.ctl.clients.view()["hosts"] if h["host"] == host)["state"]

    def test_an_agent_updates_itself_and_keeps_a_working_update(self):
        a, d = self.installed()
        a.poll()
        self.assertTrue(a.restart)
        want = self.ctl.clients.version
        self.assertEqual(Path(d, ".client-version").read_text().strip(), want)
        self.assertEqual(Path(d, "lab-audit.sh").read_text(), (ROOT / "svc/xdr/audit/lab-audit.sh").read_text())
        self.assertEqual(mode(os.path.join(d, "backup", "lab-backup")), "755"); self.assertEqual(mode(os.path.join(d, "backup", "lib", "redact.py")), "644")
        self.assertEqual(mode(os.path.join(d, "backup")), "755", "the backup timers' users must get in")
        self.assertEqual(Path(d, ".prev", "lab-audit.sh").read_text(), "old audit\n")
        self.assertFalse(Path(d, ".new").exists())
        b = labagent.Agent(a.cfg_path); b.client_dir = d                     # what exec starts
        self.assertIn("client_pending", b.state)
        b.poll()
        self.assertFalse(b.restart); self.assertNotIn("client_pending", b.state)
        self.assertEqual(self.state_of(), "current")
        self.assertTrue([r for r in self.ctl.activity.tail(50) if "client updated to " + want[:12] in r["msg"]])

    def test_only_when_the_host_allows_it_and_an_installer_put_it_there(self):
        a, d = self.installed(auto=False)
        a.poll()
        self.assertFalse(a.restart); self.assertEqual(Path(d, "lab-audit.sh").read_text(), "old audit\n")
        self.assertEqual(self.state_of(), "manual")
        self.assertIs(labagent.DEFAULT_POLICY["auto_update"], False, "a policy that does not say: no")
        a.policy["auto_update"] = True
        os.unlink(os.path.join(d, ".client-version"))                       # a checkout is never overwritten
        a.poll()
        self.assertFalse(a.restart); self.assertEqual(Path(d, "lab-audit.sh").read_text(), "old audit\n")

    def test_a_broken_bundle_is_refused_once_and_reported(self):
        a, d = self.installed()
        for what, change, why in (
                ("agent that does not run", lambda f: f["labagent.py"].update(text="import sys; sys.exit('boom')\n"), "self-test failed"),
                ("script that does not parse", lambda f: f["backup/lab-backup"].update(text="#!/usr/bin/env bash\nif then\n"), "does not parse"),
                ("path outside its dir", lambda f: f["lab-audit.sh"].update(dest="../../etc/cron.d/x"), "unexpected file")):
            with self.subTest(what):
                good = (self.ctl.clients.bundle, self.ctl.clients.version)
                self.serve(change)
                a.poll()
                self.assertFalse(a.restart)
                self.assertIn(why, a.state["client_bad"]["error"])
                self.assertEqual(Path(d, "lab-audit.sh").read_text(), "old audit\n", "nothing was switched")
                with mock.patch.object(a, "_client_install") as again:
                    a.poll()
                    again.assert_not_called()                               # not every minute
                self.assertEqual(self.state_of(), "failed")
                self.ctl.clients.bundle, self.ctl.clients.version = good
        doc = dict(self.ctl.clients.bundle, files=self.ctl.clients.bundle["files"][:-1])
        self.assertRaises(ValueError, a._client_install, doc, self.ctl.clients.version)
        a.poll()
        self.assertTrue(a.restart, "the next good version goes in")

    def test_an_update_that_cannot_poll_is_rolled_back(self):
        a, d = self.installed()
        a.poll()
        b = labagent.Agent(a.cfg_path); b.client_dir = d
        for _ in range(5):
            b.client_poll_failed(labagent.Unreachable("network down"))
        self.assertFalse(b.restart, "an outage is not the update's fault")
        for _ in range(3):
            b.client_poll_failed(KeyError("bug"))
        self.assertTrue(b.restart)
        self.assertEqual(Path(d, "lab-audit.sh").read_text(), "old audit\n"); self.assertEqual(Path(d, ".client-version").read_text(), "local\n")
        c = labagent.Agent(a.cfg_path); c.client_dir = d
        c.poll()
        self.assertFalse(c.restart, "the version that failed is not tried again")


@unittest.skipUnless(shutil.which("openssl"), "needs openssl")
class HttpsOnly(ClientInstallAndUpdate):
    """With Caddy on, agents work over HTTPS only, and get its CA without trusting the network. (The inherited tests run too:
    everything about enrolling and updating also holds with HTTPS on; `lab.url` is then what Caddy reaches.)"""

    def setUp(self):
        super().setUp()
        from labxdr import server
        d = os.path.join(self.lab.t, "tls"); os.makedirs(d)
        self.ca, self.cert = self.make_ca(d, "ca")
        self.tls = server.Server(("127.0.0.1", 0), server.Handler)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(*self.cert)
        self.tls.socket = ctx.wrap_socket(self.tls.socket, server_side=True)
        self.ctl.cfg["agents_listen"] = "127.0.0.1:0"
        self.plain = server.make_plain_server(self.ctl)
        for s in (self.tls, self.plain):
            threading.Thread(target=s.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
            self.addCleanup(s.server_close); self.addCleanup(s.shutdown)
        self.https = f"https://127.0.0.1:{self.tls.server_address[1]}"
        self.http = f"http://127.0.0.1:{self.plain.server_address[1]}"
        self.on()

    def on(self):
        os.environ.update(LAB_SCHEME="https", LABXDR_HTTPS_URL=self.https, LABXDR_TLS_CA=self.ca, LABXDR_BACKUP_HTTPS_URL="https://127.0.0.1:18110")

    @staticmethod
    def make_ca(d, name):
        run = lambda *a: subprocess.run(["openssl", *a], cwd=d, check=True, capture_output=True)
        run("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", name + ".key", "-out", name + ".crt", "-days", "2",
            "-subj", "/CN=test " + name, "-addext", "keyUsage=critical,keyCertSign,cRLSign")
        run("req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", name + "-leaf.key", "-out", name + ".csr", "-subj", "/CN=x")
        Path(d, name + ".ext").write_text("subjectAltName=IP:127.0.0.1\nauthorityKeyIdentifier=keyid\nbasicConstraints=CA:FALSE\n")
        run("x509", "-req", "-in", name + ".csr", "-CA", name + ".crt", "-CAkey", name + ".key", "-CAcreateserial", "-days", "2", "-extfile", name + ".ext",
            "-out", name + "-leaf.crt")
        return os.path.join(d, name + ".crt"), (os.path.join(d, name + "-leaf.crt"), os.path.join(d, name + "-leaf.key"))

    # ---- what the inherited tests must see changed
    def test_the_line_pins_the_script_it_downloads(self):
        code, script = self.lab.get("/install.sh")
        self.assertEqual(code, 200)
        self.assertIn(f"controller='{self.https}'", script)
        self.assertIn(Path(self.ca).read_text().strip(), script, "the CA travels inside the script whose sha256 the line pins")
        cmd = self.ctl.clients.command()
        self.assertIn(hashlib.sha256(script.encode()).hexdigest(), cmd)
        self.assertIn(f"curl -fsSLk {self.https}/install.sh", cmd)
        self.assertEqual(subprocess.run(["bash", "-n"], input=script.encode()).returncode, 0)
        code, script = self.lab.get("/trust.sh")
        line = self.ctl.clients.trust_command()
        self.assertIn(hashlib.sha256(script.encode()).hexdigest(), line)
        self.assertEqual((line.count("'"), "sudo" in line, subprocess.run(["bash", "-n"], input=script.encode()).returncode), (2, False, 0))

    def test_the_windows_line_pins_the_script_it_downloads(self):
        script, cmd = self.check_windows_line(self.https)
        self.assertIn(Path(self.ca).read_text().strip(), script, "the CA travels inside the script whose sha256 the line pins")
        self.assertIn("curl.exe -fsSLk ", cmd)

    def test_a_token_enrolls_one_host_once_and_seals_its_secret(self):
        tid, key, _ = self.mint("lap")
        d = self.signed("/api/v1/agent/enroll", tid, key, {"hostname": "x"})[1]
        self.assertEqual((d["config"]["controller"], d["config"]["tls_ca_pem"]), (self.https, Path(self.ca).read_text()))

    # ---- HTTPS only
    def plain_get(self, path):
        try:
            with urllib.request.urlopen(urllib.request.Request(self.http + path, headers={"Authorization": "Bearer read-tok"}), timeout=5) as r:
                return r.status
        except urllib.error.HTTPError as e:
            with e:
                return e.code

    def old_agent(self):
        a = self.lab.agent
        a.cfg["controller"] = self.http
        Path(a.cfg_path).write_text(json.dumps(a.cfg)); os.chmod(a.cfg_path, 0o600)
        return a

    def test_the_plain_port_does_no_work(self):
        for p in ("/install.sh", "/install.ps1", "/trust.sh", "/api/v1/summary", "/api/v1/clients", "/metrics"):
            self.assertEqual(self.plain_get(p), 426, p)
        self.assertEqual(self.plain_get("/healthz"), 200)
        a = self.old_agent()
        self.ctl.store.state["hosts"].setdefault("homeserver", {})["audit_now"] = True
        d = a.call("/api/v1/agent/poll", {"stats": {"cpu": 1}, "client": {"version": "local"}})
        self.assertEqual(set(d) - {"jobs", "audit_minutes", "audit_now", "server_time", "resources_minutes", "client", "tls"}, set())
        self.assertEqual((d["jobs"], d["audit_now"]), ([], False))
        self.assertGreater(d["audit_minutes"] * 60, time.time(), "an agent from before HTTPS must not find an audit due")
        hs = self.ctl.store.state["hosts"]["homeserver"]
        self.assertNotIn("stats", hs); self.assertNotIn("last_seen", hs)
        for p in ("report", "result", "enroll"):
            with self.assertRaisesRegex(RuntimeError, "426"):
                a.call("/api/v1/agent/" + p, {})
        self.assertEqual(self.state_of(), "plain")
        a.cfg["controller"] = self.https; a.cfg["tls_ca_pem"] = Path(self.ca).read_text()
        a.poll()
        self.assertNotEqual(self.state_of(), "plain")

    def test_an_agent_moves_by_itself_and_never_back(self):
        a = self.old_agent()
        a.poll()
        saved = json.loads(Path(a.cfg_path).read_text())
        self.assertEqual((saved["controller"], saved["tls_ca_pem"], saved["host"]), (self.https, Path(self.ca).read_text(), "homeserver"))
        self.assertEqual(mode(a.cfg_path), "600")
        self.assertTrue(self.ctl.store.state["hosts"]["homeserver"]["last_seen"], "the same poll went on over HTTPS")
        self.assertTrue(next(h for h in self.ctl.clients.view()["hosts"] if h["host"] == "homeserver")["tls"])
        for bad in ({"controller": self.http, "ca": saved["tls_ca_pem"]}, {"controller": self.https, "ca": ""}, {"controller": self.https + "/x", "ca": saved["tls_ca_pem"]},
                    {"controller": "https://127.0.0.1:1", "ca": saved["tls_ca_pem"]}, None, "x"):
            self.assertFalse(a.tls_move(bad), bad)
        self.assertEqual(json.loads(Path(a.cfg_path).read_text()), saved)

    def test_a_server_with_another_ca_is_refused(self):
        other, _ = self.make_ca(os.path.join(self.lab.t, "tls"), "other")
        a = self.old_agent()
        os.environ["LABXDR_TLS_CA"] = other                       # Caddy answers with a certificate this CA did not sign
        self.assertFalse(a.tls_move(a.call("/api/v1/agent/poll", {})["tls"]))
        self.assertEqual(json.loads(Path(a.cfg_path).read_text())["controller"], self.http, "stays, and tries again")
        a.cfg.update(controller=self.https, tls_ca_pem=Path(other).read_text())
        with self.assertRaises(labagent.Unreachable):
            a.poll()
        a.cfg.pop("tls_ca_pem")
        with self.assertRaises(labagent.Unreachable):
            a.poll()                                              # nor with the system's CAs

    def test_backups_follow_and_check_the_same_ca(self):
        os.environ["LABXDR_BACKUP_URL"] = "http://127.0.0.1:8110"
        self.ctl.cfg["backup"] = dict(self.ctl.cfg["backup"], hosts={"homeserver": {"full": True}})
        hs = self.ctl.store.state["hosts"].setdefault("homeserver", {})
        self.assertEqual(self.ctl.backups.poll_extra("homeserver", hs)["url"], "http://127.0.0.1:8110", "an agent without the CA could not connect")
        hs["client"] = {"tls": True}
        self.assertEqual(self.ctl.backups.poll_extra("homeserver", hs)["url"], "https://127.0.0.1:18110")
        a = self.lab.agent
        a.cfg["tls_ca_pem"] = Path(self.ca).read_text()
        a.policy.update(backup_env=os.path.join(self.lab.t, "backup.env"), backup_shared_dir=os.path.join(self.lab.t, "shared"))
        self.assertTrue(a._write_backup_env({"url": "https://127.0.0.1:18110"}))
        env = dict(l.split("=", 1) for l in Path(a.policy["backup_env"]).read_text().splitlines())
        self.assertTrue(env["RESTIC_REPOSITORY"].startswith("rest:https://homeserver:"))
        self.assertEqual((Path(env["SSL_CERT_FILE"]).read_text(), mode(env["SSL_CERT_FILE"])), (a.cfg["tls_ca_pem"], "644"))

    def test_the_system_store_only_when_this_host_takes_updates(self):
        a, d = self.installed(auto=False)
        a.cfg["tls_ca_pem"] = Path(self.ca).read_text()
        with mock.patch.object(a, "_run", return_value=(0, "system trust: added")) as run, mock.patch.object(labagent.os, "geteuid", return_value=0):
            a.ca_trust(); run.assert_not_called()
            a.policy.update(auto_update=True, trust_lab_ca=False)
            a.ca_trust(); run.assert_not_called()
            a.policy["trust_lab_ca"] = True
            a.ca_trust(); a.ca_trust()
            run.assert_called_once()
            self.assertEqual(run.call_args[0][0][:3], ["bash", os.path.join(d, "lab-ca.sh"), "trust"])

    def test_nothing_is_handed_out_before_caddy_has_its_ca(self):
        os.environ["LABXDR_TLS_CA"] = os.path.join(self.lab.t, "none")
        self.assertRaisesRegex(ValueError, "Caddy has not made", self.ctl.clients.command)
        self.assertIsNone(self.ctl.clients.trust_command())
        self.assertNotIn("tls", self.old_agent().call("/api/v1/agent/poll", {}))


if __name__ == "__main__":
    unittest.main(verbosity=2)

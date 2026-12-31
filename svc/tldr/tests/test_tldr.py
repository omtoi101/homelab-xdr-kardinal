"""lab-tldr tests: stdlib unittest, mock llama servers with hard context limits. Run: bash tests/run_tests.sh"""
import json
import os
import pty
import select
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)

from lab_tldr import config, llama, reduce, tui, usage  # noqa: E402
from mock_llama import Mock  # noqa: E402

SECRETS = ["sk-ABCDEF0123456789abcdefXYZ", "ghp_0123456789abcdefghijABCDEFGH", "https://discord.com/api/webhooks/123/SECRETHOOKTOKEN",
           "AKIAABCDEFGHIJKLMNOP"]
PASSWORD = "hunter2hunter2"            # only detectable next to a key name, e.g. password=...


def word(i):
    s = ""
    for _ in range(4):
        s += chr(ord("g") + i % 20)
        i //= 20
    return s


def distinct_errors(n):
    """n distinct error lines (letters only, so number normalisation cannot merge them) in a noisy build log."""
    out = ["== build start =="]
    for i in range(n):
        out.append("compiling unit_%d ok" % i)
        out.append("ERROR: module %s failed to link symbol %s in object %s" % (word(i), word(i * 7 + 3), word(i * 13 + 5)))
    out.append("== build failed: exit 2 ==")
    return "\n".join(out)


def big_log():
    random_lines = []
    for i in range(30000):
        if i % 500 == 0:
            random_lines.append("\x1b[32mdownloading\x1b[0m [%s]  %d%%\r" % ("#" * (i // 500), i // 300))
        if i in (7000, 15500, 23999):
            random_lines.append("ERROR: linker failed at step %d: undefined symbol foo_%d" % (i, i))
        elif i % 7 == 0:
            random_lines.append("warning: deprecated call in module_%d.c line %d" % (i, i * 3))
        else:
            random_lines.append("compiling unit_%d.o ok in %dms" % (i, i % 97))
    return "== build start ==\n" + "\n".join(random_lines) + "\n== build failed: exit 2 =="


def write(path, text):
    with open(path, "w") as f:
        f.write(text)


def read(path):
    with open(path) as f:
        return f.read()


# The tool ships without endpoints; the tests use a lab of three: a small one, a large one, and one that is off.
LAB = [{"name": n, "url": "http://192.168.1.%d:8080" % ip, "enabled": on, "ctx": ctx, "roles": ["map", "reduce"],
        "key_env": "LAB_TLDR_KEY_" + n.upper(), "model": "", "note": ""}
       for n, ip, on, ctx in (("gpu1", 20, True, 14000), ("pve", 30, True, 64000), ("desktop", 40, False, 32000))]


class Base(unittest.TestCase):
    def setUp(self):
        self.home = tempfile.mkdtemp(prefix="tldr-test-")
        shipped, config.DEFAULT_ENDPOINTS = config.DEFAULT_ENDPOINTS, LAB
        self.addCleanup(setattr, config, "DEFAULT_ENDPOINTS", shipped)
        config.Config(os.path.join(self.home, "config.json")).save()          # what the CLI runs in a subprocess read
        self._env = dict(os.environ)
        for k in list(os.environ):
            if k.startswith(("LAB_TLDR_", "XDG_")):
                del os.environ[k]
        os.environ["LAB_TLDR_HOME"] = self.home
        self.mocks = []

    def tearDown(self):
        for m in self.mocks:
            m.stop()
        os.environ.clear()
        os.environ.update(self._env)
        shutil.rmtree(self.home, ignore_errors=True)

    def mock(self, *a, **k):
        m = Mock(*a, **k)
        self.mocks.append(m)
        return m

    def cfg(self, gpu1=None, pve=None, desktop=None, **settings):
        c = config.Config(os.path.join(self.home, "config.json"))
        for name, m in (("gpu1", gpu1), ("pve", pve), ("desktop", desktop)):
            c.update(name, url=m.url if m else "http://127.0.0.1:9")      # port 9: refused
        for k, v in settings.items():
            c.set_setting(k, v)
        return c

    def digest(self, text, cfg, **kw):
        kw.setdefault("use_cache", False)
        return reduce.digest(text, cfg, **kw)


class Cleaning(Base):
    def test_redaction_removes_planted_secrets_but_keeps_metrics(self):
        blob = "\n".join([
            "Authorization: Bearer abcdefghij0123456789", "api_key=" + PASSWORD, "token: " + SECRETS[0],
            "pushing with " + SECRETS[1], "hook " + SECRETS[2], "aws " + SECRETS[3],
            "db postgres://admin:s3cretpw@db:5432/x", "-----BEGIN RSA PRIVATE KEY-----\nMIIabc\n-----END RSA PRIVATE KEY-----",
            "n_tokens = 512, tok/s = 24.1, n_ctx = 80128"])
        out = reduce.redact(blob)
        for s in SECRETS + [PASSWORD, "abcdefghij0123456789", "s3cretpw", "MIIabc"]:
            self.assertNotIn(s, out)
        self.assertIn("n_tokens = 512", out)
        self.assertIn("n_ctx = 80128", out)

    def test_big_log_reduces_to_essentials(self):
        text = big_log()
        entries = reduce.collapse(reduce.split_lines(text))
        items, errors, warns = reduce.build_items(entries)
        rendered = "\n".join(r for _, _, r in items)
        self.assertLess(len(rendered), 4000)
        self.assertLess(len(rendered) * 50, len(text))
        self.assertIn("linker failed at step 7000", rendered)             # first and last of a repeated error + the count
        self.assertIn("linker failed at step 23999", rendered)
        self.assertIn("(x3 in log)", rendered)
        self.assertIn("build failed: exit 2", rendered)
        self.assertNotIn("\x1b", rendered)
        self.assertEqual(errors, 4)            # 3 ERROR lines + the final 'build failed: exit 2'
        self.assertGreater(warns, 4000)

    def test_small_log_costs_zero_model_calls(self):
        n = self.mock(14000)
        r = self.digest("start\nERROR: boom\nend\n", self.cfg(gpu1=n))
        self.assertEqual(r["llm_calls"], 0)
        self.assertEqual(n.records, [])
        self.assertIn("ERROR: boom", r["text"])

    def test_empty_log(self):
        self.assertEqual(self.digest("", self.cfg())["llm_calls"], 0)


class ContextRespect(Base):
    def test_medium_log_uses_only_smallest_fitting_endpoint_gpu1(self):
        gpu1, pve = self.mock(14000), self.mock(64000)
        r = self.digest(distinct_errors(120), self.cfg(gpu1, pve))
        self.assertEqual(r["mode"], "single:gpu1", r["text"])
        self.assertEqual(len(gpu1.records), 1)
        self.assertEqual(pve.records, [], "pve must stay quiet when gpu1's budget fits")
        rec = gpu1.records[0]
        self.assertLessEqual(rec["prompt_tokens"] + rec["max_tokens"], 14000)
        self.assertLessEqual(rec["prompt_tokens"], 14000 * 0.5 + 50)
        self.assertIn("outcome: fail", r["text"])
        self.assertNotIn("hidden reasoning", r["text"])

    def test_large_log_maps_on_pve_chunks_within_context_and_reduces_small(self):
        gpu1, pve = self.mock(14000), self.mock(80000)
        c = self.cfg(gpu1, pve)
        c.update("pve", ctx=80000)
        c.set_setting("max_in", 200000)
        r = self.digest(distinct_errors(3500), c)
        self.assertTrue(r["mode"].startswith("map:pve"), r["text"])
        for m in (gpu1, pve):
            for rec in m.records:
                self.assertLessEqual(rec["prompt_tokens"] + rec["max_tokens"], m.n_ctx, "context overflow")
        self.assertGreaterEqual(len(pve.records), 1)
        self.assertLessEqual(len([x for x in pve.records if x["role"] == "map"]), 6)
        self.assertLessEqual(r["llm_calls"], 7)
        self.assertLess(r["out_bytes"], 2500)

    def test_log_too_big_for_gpu1_is_one_call_on_pve_not_a_map_storm(self):
        gpu1, pve = self.mock(14000), self.mock(64000)
        r = self.digest(distinct_errors(700), self.cfg(gpu1, pve, max_in=30000))
        self.assertEqual(r["mode"], "single:pve", r["text"])
        self.assertEqual(gpu1.records, [])
        self.assertEqual(len(pve.records), 1)
        rec = pve.records[0]
        self.assertLessEqual(rec["prompt_tokens"] + rec["max_tokens"], 64000)
        self.assertLessEqual(rec["prompt_tokens"], 64000 * 0.5 + 50)

    def test_gpu1_alone_maps_in_chunks_within_14k_then_reduces(self):
        gpu1 = self.mock(14000)
        r = self.digest(distinct_errors(700), self.cfg(gpu1=gpu1, max_in=30000))
        self.assertTrue(r["mode"].startswith("map:gpu1"), r["text"])
        self.assertTrue(all(x["prompt_tokens"] + x["max_tokens"] <= 14000 for x in gpu1.records))
        self.assertLessEqual(r["llm_calls"], 7)
        self.assertGreaterEqual(r["llm_calls"], 3)

    def test_default_max_in_keeps_even_a_huge_log_to_one_small_gpu1_call(self):
        gpu1, pve = self.mock(14000), self.mock(80000)
        r = self.digest(distinct_errors(3500), self.cfg(gpu1, pve))
        self.assertEqual(r["mode"], "single:gpu1", r["text"])
        self.assertEqual((len(gpu1.records), pve.records), (1, []))
        self.assertLessEqual(gpu1.records[0]["prompt_tokens"], 6000 * 3 / 2.5 + 400)  # tool counts 3 chars/token, mock 2.5
        self.assertLess(gpu1.records[0]["prompt_tokens"] + gpu1.records[0]["max_tokens"], 14000 * 0.6)
        self.assertIn("lower-priority lines omitted", gpu1.records[0]["prompt"])

    def test_live_n_ctx_smaller_than_configured_is_respected(self):
        small = self.mock(4096)                                    # server really runs 4K though config says 14K
        r = self.digest(distinct_errors(300), self.cfg(gpu1=small, max_in=100000))
        for rec in small.records:
            self.assertLessEqual(rec["prompt_tokens"] + rec["max_tokens"], 4096)
        self.assertNotIn("model step skipped", r["text"] if r["llm_calls"] else "")

    def test_overflow_when_server_hides_n_ctx_shrinks_then_falls_back(self):
        liar = self.mock(3000, hide_ctx=True)                      # no /props n_ctx; config says 14K: overflow for real
        r = self.digest(distinct_errors(300), self.cfg(gpu1=liar, max_in=100000))
        self.assertIsNotNone(r["text"])
        self.assertTrue(any(x["prompt_tokens"] + x["max_tokens"] > 3000 for x in liar.records), "test needs a real overflow")
        self.assertIn("[tldr ", r["text"])                         # never raised, always produced output

    def test_max_chunks_caps_calls(self):
        gpu1 = self.mock(14000)
        c = self.cfg(gpu1=gpu1, max_chunks=2, max_in=200000)
        r = self.digest(distinct_errors(3000), c)
        self.assertLessEqual(len([x for x in gpu1.records if x["role"] == "map"]), 2)
        self.assertIn("omitted", "\n".join(x["prompt"] for x in gpu1.records))


class Resilience(Base):
    def test_falls_through_when_gpu1_down(self):
        pve = self.mock(64000)
        r = self.digest(distinct_errors(120), self.cfg(gpu1=None, pve=pve))
        self.assertEqual(r["mode"], "single:pve")

    def test_all_down_gives_deterministic_output_not_a_failure(self):
        r = self.digest(distinct_errors(120), self.cfg())
        self.assertEqual(r["llm_calls"], 0)
        self.assertIn("ERROR: module", r["text"])
        self.assertIn("skipped", r["text"])

    def test_desktop_off_by_default_and_never_called(self):
        d = self.mock(200000)
        c = self.cfg(desktop=d)
        self.assertFalse(c.get("desktop")["enabled"])
        self.digest(distinct_errors(120), c)
        self.assertEqual(d.records, [])

    def test_force_use_desktop_even_if_disabled(self):
        d = self.mock(200000)
        r = self.digest(distinct_errors(120), self.cfg(desktop=d), force=["desktop"])
        self.assertEqual(r["mode"], "single:desktop")

    def test_enabled_desktop_competes_by_budget(self):
        gpu1, d = self.mock(14000), self.mock(200000)
        c = self.cfg(gpu1, None, d)
        c.update("desktop", enabled=True)
        r = self.digest(distinct_errors(120), c)
        self.assertEqual(r["mode"], "single:gpu1")              # still the smallest that fits

    def test_api_key_flow(self):
        n = self.mock(14000, key="gpu1-secret-key-1")
        c = self.cfg(gpu1=n)
        r = self.digest(distinct_errors(120), c)
        self.assertEqual(r["llm_calls"], 0)                      # key unset -> auth state -> skipped
        os.environ["LAB_TLDR_KEY_GPU1"] = "gpu1-secret-key-1"
        r = self.digest(distinct_errors(120), c)
        self.assertEqual(r["mode"], "single:gpu1")
        self.assertNotIn("gpu1-secret-key-1", r["text"])
        self.assertTrue(all("gpu1-secret-key-1" not in x["prompt"] for x in n.records))

    def test_secrets_never_reach_the_model_or_output_or_usage_log(self):
        n = self.mock(14000)
        text = distinct_errors(120) + "\n" + "\n".join("ERROR leaked %s" % s for s in SECRETS)
        r = self.digest(text, self.cfg(gpu1=n))
        for s in SECRETS:
            self.assertNotIn(s, r["text"])
            self.assertTrue(all(s not in x["prompt"] for x in n.records), s)
        log = read(os.path.join(self.home, "usage.jsonl"))
        self.assertNotIn("module", log)
        self.assertNotIn("ERROR", log)

    def test_cache_makes_second_run_free_and_fresh_bypasses(self):
        n = self.mock(14000)
        c = self.cfg(gpu1=n)
        t = distinct_errors(120)
        a = reduce.digest(t, c, record=False)
        b = reduce.digest(t, c, record=False)
        self.assertEqual((a["llm_calls"], b["llm_calls"], b["cached"]), (1, 0, True))
        self.assertEqual(len(n.records), 1)
        reduce.digest(t, c, fresh=True, record=False)
        self.assertEqual(len(n.records), 2)

    def test_dry_run_sends_nothing(self):
        n = self.mock(14000)
        r = self.digest(distinct_errors(300), self.cfg(gpu1=n, max_in=100000), dry=True)
        self.assertEqual(n.records, [])
        self.assertIn("map/reduce", r["text"])
        r = self.digest(distinct_errors(120), self.cfg(gpu1=n), dry=True)
        self.assertIn("single call on gpu1", r["text"])
        self.assertEqual(n.records, [])


class ConfigTests(Base):
    def test_defaults_match_lab_context_budgets(self):
        c = config.Config()
        e = {x["name"]: x for x in c.endpoints}
        self.assertEqual((e["gpu1"]["ctx"], e["gpu1"]["enabled"]), (14000, True))
        self.assertTrue(60000 <= e["pve"]["ctx"] <= 80000)
        self.assertTrue(e["pve"]["enabled"])
        self.assertFalse(e["desktop"]["enabled"])

    def test_roundtrip_and_perms_and_no_secret_fields(self):
        c = config.Config(os.path.join(self.home, "c.json"))
        c.update("desktop", enabled=True, ctx=48000)
        c.save()
        self.assertEqual(oct(os.stat(c.path).st_mode & 0o777), "0o600")
        c2 = config.Config.load(c.path)
        self.assertEqual((c2.get("desktop")["enabled"], c2.get("desktop")["ctx"]), (True, 48000))
        self.assertNotIn("key\"", read(c.path).replace("key_env", ""))

    def test_validation(self):
        c = config.Config()
        for bad in ({"ctx": 10}, {"ctx": "abc"}, {"url": "ftp://x"}, {"roles": []}, {"key_env": "sk-abc123"}):
            with self.assertRaises(ValueError, msg=str(bad)):
                c.update("gpu1", **bad)
        with self.assertRaises(ValueError):
            c.set_setting("use_pct", 5)
        with self.assertRaises(ValueError):
            c.add({"name": "Bad Name", "url": "http://x:1", "ctx": 8000, "roles": ["map"]})
        self.assertEqual(c.update("gpu1", url="http://h:8080/v1/")["url"], "http://h:8080")

    def test_env_file_loading_does_not_override(self):
        p = os.path.join(self.home, "e.env")
        write(p, "# c\nLAB_TLDR_KEY_PVE='from-file'\nexport LAB_TLDR_KEY_GPU1=n1 # inline\nLAB_TLDR_KEY_DESKTOP=d1\n")
        os.environ["LAB_TLDR_ENV"] = p
        os.environ["LAB_TLDR_KEY_DESKTOP"] = "already"
        config.load_env_files()
        self.assertEqual(os.environ["LAB_TLDR_KEY_PVE"], "from-file")
        self.assertEqual(os.environ["LAB_TLDR_KEY_GPU1"], "n1")
        self.assertEqual(os.environ["LAB_TLDR_KEY_DESKTOP"], "already")

    def test_url_env_override(self):
        os.environ["LAB_TLDR_URL_GPU1"] = "http://10.0.0.5:9000/v1"
        self.assertEqual(config.effective_url(config.Config().get("gpu1")), "http://10.0.0.5:9000")

    def test_move(self):
        c = config.Config()
        c.move("pve", -1)
        self.assertEqual([e["name"] for e in c.endpoints], ["pve", "gpu1", "desktop"])


class TuiModel(Base):
    def setUp(self):
        Base.setUp(self)
        self.m = tui.Model(config.Config())

    def keys(self, *ks):
        for k in ks:
            self.m.handle(k)

    def typed(self, s):
        for ch in s:
            self.m.handle(ch)
        self.m.handle("ENTER")

    def saved(self):
        return config.Config.load()

    def test_desktop_off_then_d_turns_it_on_and_off_and_persists(self):
        self.assertFalse(self.m.cfg.get("desktop")["enabled"])
        self.keys("d")
        self.assertTrue(self.saved().get("desktop")["enabled"])
        self.assertIn("desktop is now ON", self.m.status)
        self.keys("d")
        self.assertFalse(self.saved().get("desktop")["enabled"])

    def test_navigation_and_space_toggle(self):
        self.keys("j", " ")
        self.assertFalse(self.saved().get("pve")["enabled"])
        self.keys("G", "ENTER")
        self.assertTrue(self.saved().get("desktop")["enabled"])
        self.keys("g", "UP")
        self.assertEqual(self.m.sel, 0)

    def test_edit_url_ctx_keyenv_roles_model(self):
        self.keys("u")
        self.assertEqual(self.m.mode, "input")
        self.keys("CTRL_U")
        self.typed("http://192.168.1.222:8081")
        self.keys("c", "CTRL_U")
        self.typed("12000")
        self.keys("n", "CTRL_U")
        self.typed("MY_GPU1_KEY")
        self.keys("m")
        self.keys("o")
        self.typed("qwen3")
        e = self.saved().get("gpu1")
        self.assertEqual((e["url"], e["ctx"], e["key_env"], e["roles"], e["model"]),
                         ("http://192.168.1.222:8081", 12000, "MY_GPU1_KEY", ["map"], "qwen3"))

    def test_bad_edit_rejected_and_not_saved(self):
        self.keys("c", "CTRL_U")
        self.typed("7")
        self.assertIn("rejected", self.m.status)
        self.assertEqual(self.m.cfg.get("gpu1")["ctx"], 14000)
        self.keys("n", "CTRL_U")
        self.typed("sk-realkeyvalue123")
        self.assertIn("rejected", self.m.status)

    def test_escape_cancels_input(self):
        self.keys("u", "x", "ESC")
        self.assertEqual((self.m.mode, self.m.status), ("list", "cancelled"))

    def test_add_remove_with_confirm(self):
        self.keys("a")
        self.typed("lab2 http://192.168.1.50:8080 16000")
        e = self.saved().get("lab2")
        self.assertEqual((e["enabled"], e["ctx"]), (False, 16000))
        self.keys("x", "n")
        self.assertEqual(len(self.saved().endpoints), 4)
        self.keys("x", "y")
        self.assertEqual(len(self.saved().endpoints), 3)

    def test_reorder(self):
        self.keys("j", "[")
        self.assertEqual([e["name"] for e in self.saved().endpoints][:2], ["pve", "gpu1"])
        self.keys("]")
        self.assertEqual([e["name"] for e in self.saved().endpoints][:2], ["gpu1", "pve"])

    def test_settings_prompt(self):
        self.keys("S")
        self.typed("words=80")
        self.assertEqual(self.saved().settings["words"], 80)
        self.keys("S")
        self.typed("use_pct=3")
        self.assertIn("rejected", self.m.status)

    def test_probe_selected_and_all(self):
        n = self.mock(14000)
        self.m.cfg.update("gpu1", url=n.url)
        self.keys("p")
        self.assertTrue(self.m.probes["gpu1"]["ok"])
        self.assertEqual(self.m.probes["gpu1"]["n_ctx"], 14000)
        self.keys("P")
        self.assertIn("probed 2", self.m.status)
        rows = "\n".join(t for _, t in self.m.render(24, 120))
        self.assertIn("up n_ctx=14000", rows)

    def test_run_file_and_dry(self):
        n = self.mock(14000)
        self.m.cfg.update("gpu1", url=n.url)
        self.m.cfg.update("pve", enabled=False)
        p = os.path.join(self.home, "x.log")
        write(p, distinct_errors(120))
        self.keys("R", "CTRL_U")
        self.typed(p)
        self.assertEqual(self.m.mode, "view")
        self.assertIn("outcome: fail", "\n".join(self.m.view_lines))
        self.keys("q")
        self.keys("R", "CTRL_U")
        self.typed("?" + p)
        self.assertIn("plan (dry run)", "\n".join(self.m.view_lines))

    def test_help_stats_env_views_and_scroll(self):
        self.keys("?")
        self.assertEqual(self.m.mode, "view")
        self.assertIn("SPACE", "\n".join(self.m.view_lines))
        self.keys("j", "PGDN", "G", "g", "q")
        self.assertEqual(self.m.mode, "list")
        self.keys("L")
        self.assertIn("usage", self.m.view_lines[0])
        self.keys("q", "E")
        self.assertTrue(any("LAB_TLDR_KEY_GPU1" in l for l in self.m.view_lines))

    def test_render_fits_any_size_and_marks_state(self):
        for h, w in ((24, 80), (10, 40), (3, 20), (50, 200)):
            rows = self.m.render(h, w)
            self.assertEqual(len(rows), h)
            self.assertTrue(all(len(t) < max(w, 2) for _, t in rows))
        rows = "\n".join(t for _, t in self.m.render(24, 120))
        self.assertIn("[ ] desktop", rows)
        self.assertIn("[x] gpu1", rows)

    def test_quit(self):
        self.assertFalse(self.m.handle("q"))
        self.assertTrue(self.m.done)


def run_cli(args, home, env=None, stdin=None, timeout=60):
    e = dict(os.environ, LAB_TLDR_HOME=home, PYTHONDONTWRITEBYTECODE="1")
    e.update(env or {})
    return subprocess.run([sys.executable, os.path.join(ROOT, "lab-tldr")] + args, input=stdin, capture_output=True,
                          text=True, env=e, timeout=timeout)


class Cli(Base):
    def test_endpoints_enable_set_flow(self):
        r = run_cli(["endpoints"], self.home)
        self.assertEqual(r.returncode, 0)
        self.assertRegex(r.stdout, r"off\s+desktop")
        self.assertRegex(r.stdout, r"ON\s+gpu1")
        self.assertEqual(run_cli(["enable", "desktop"], self.home).returncode, 0)
        r = run_cli(["set", "desktop", "--ctx", "48000", "--url", "http://10.1.1.1:8080", "--key-env", "MY_KEY", "--setting", "words=90"], self.home)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertRegex(run_cli(["endpoints"], self.home).stdout, r"ON\s+desktop\s+http://10.1.1.1:8080\s+ctx 48000")
        self.assertEqual(run_cli(["set", "desktop", "--ctx", "5"], self.home).returncode, 2)
        self.assertEqual(run_cli(["enable", "nope"], self.home).returncode, 2)
        self.assertEqual(run_cli(["disable", "desktop"], self.home).returncode, 0)
        self.assertRegex(run_cli(["endpoints"], self.home).stdout, r"off\s+desktop")

    def test_run_stdin_end_to_end_with_env_url_and_dotenv_key(self):
        n = self.mock(14000, key="k-gpu1-123")
        envf = os.path.join(self.home, "my.env")
        write(envf, "LAB_TLDR_KEY_GPU1=k-gpu1-123\n")
        env = {"LAB_TLDR_URL_GPU1": n.url, "LAB_TLDR_URL_PVE": "http://127.0.0.1:9", "LAB_TLDR_ENV": envf}
        r = run_cli(["run", "-", "--json"], self.home, env, stdin=distinct_errors(150))
        self.assertEqual(r.returncode, 0, r.stderr)
        j = json.loads(r.stdout)
        self.assertEqual((j["mode"], j["llm_calls"]), ("single:gpu1", 1))
        self.assertLess(j["out_bytes"], 700)
        self.assertEqual(len(n.records), 1)
        r = run_cli(["stats"], self.home)
        self.assertIn("gpu1", r.stdout)

    def test_bare_file_arg_and_dry_run(self):
        p = os.path.join(self.home, "b.log")
        write(p, "ok\nERROR bad\n")
        r = run_cli([p], self.home)
        self.assertEqual(r.returncode, 0)
        self.assertIn("ERROR bad", r.stdout)
        n = self.mock(14000)
        r = run_cli(["run", p, "--dry-run"], self.home, {"LAB_TLDR_URL_GPU1": n.url})
        self.assertEqual(r.returncode, 0)

    def test_wrap_keeps_exit_code(self):
        r = run_cli(["wrap", "--no-llm", "--", "bash", "-c", "echo hi; echo 'ERROR nope' >&2; exit 3"], self.home)
        self.assertEqual(r.returncode, 3)
        self.assertIn("ERROR nope", r.stdout)
        self.assertIn("[exit code 3]", r.stdout)

    def test_use_flag_rejects_unknown_endpoint(self):
        r = run_cli(["run", "-", "--use", "ghost"], self.home, stdin="x\n")
        self.assertEqual(r.returncode, 2)

    def test_probe_cmd_and_note_when_server_ctx_smaller(self):
        n = self.mock(8000)
        r = run_cli(["probe", "gpu1"], self.home, {"LAB_TLDR_URL_GPU1": n.url})
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("n_ctx=8000", r.stdout)
        self.assertIn("smaller value is used", r.stdout)
        self.assertEqual(run_cli(["probe", "gpu1"], self.home, {"LAB_TLDR_URL_GPU1": "http://127.0.0.1:9"}).returncode, 1)

    def test_config_cmd_never_prints_key_values(self):
        r = run_cli(["config"], self.home, {"LAB_TLDR_KEY_GPU1": "topsecretvalue99"})
        self.assertNotIn("topsecretvalue99", r.stdout + r.stderr)
        self.assertIn("key set:LAB_TLDR_KEY_GPU1", r.stdout)

    def test_no_curses_degrades_cleanly(self):
        """Windows Python has no curses: the TUI must explain itself, not raise ImportError."""
        from lab_tldr import cli
        real = cli._have_curses
        try:
            cli._have_curses = lambda: False
            import io, contextlib
            err = io.StringIO()
            with contextlib.redirect_stderr(err), mock.patch.object(sys.stdin, "isatty", return_value=True), mock.patch.object(sys.stdout, "isatty", return_value=True):
                rc = cli.cmd_tui(None, None)
            self.assertNotEqual(rc, 0)
            self.assertIn("windows-curses", err.getvalue())
        finally:
            cli._have_curses = real

    def test_tui_refuses_without_tty(self):
        self.assertEqual(run_cli(["tui"], self.home).returncode, 2)


class TuiPty(Base):
    """Run the real curses UI on a pseudo-terminal."""

    def test_curses_ui_toggles_desktop_and_quits_cleanly(self):
        env = dict(os.environ, TERM="xterm", LAB_TLDR_HOME=self.home, COLUMNS="100", LINES="30", PYTHONDONTWRITEBYTECODE="1")
        pid, fd = pty.fork()
        if pid == 0:
            os.execvpe(sys.executable, [sys.executable, os.path.join(ROOT, "lab-tldr"), "tui"], env)
        import fcntl, struct, termios
        fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", 30, 100, 0, 0))
        buf = b""

        def pump(secs):
            nonlocal buf
            end = time.time() + secs
            while time.time() < end:
                r, _, _ = select.select([fd], [], [], 0.1)
                if r:
                    try:
                        d = os.read(fd, 65536)
                    except OSError:
                        return
                    if not d:
                        return
                    buf += d

        pump(1.5)
        self.assertIn(b"lab-tldr", buf)
        self.assertIn(b"desktop", buf)
        os.write(fd, b"d")
        pump(0.8)
        os.write(fd, b"?")
        pump(0.6)
        self.assertIn(b"toggle", buf)
        os.write(fd, b"q")
        pump(0.4)
        os.write(fd, b"q")
        pump(0.8)
        _, status = os.waitpid(pid, 0)
        self.assertEqual(os.WEXITSTATUS(status), 0, buf[-300:])
        self.assertTrue(config.Config.load().get("desktop")["enabled"])


class Docs(unittest.TestCase):
    """Documentation must not drift from the code: keys, commands and hotkeys are all listed."""

    def test_env_example_lists_every_default_key_var(self):
        env = read(os.path.join(ROOT, ".env.example"))
        self.assertEqual(config.DEFAULT_ENDPOINTS, [], "no built-in server: a log never goes to an address nobody configured")
        for v in ("LAB_TLDR_KEY_", "LAB_TLDR_URL_"):
            self.assertIn(v, env)
        self.assertNotRegex(env, r"(?m)^[A-Z_]+=\S")                      # shipped with empty values only

    def test_readme_covers_commands_settings_and_hotkeys(self):
        readme = read(os.path.join(ROOT, "README.md"))
        from lab_tldr import cli
        for c in cli.COMMANDS:
            self.assertIn("`" + c, readme, c)
        for k in config.DEFAULT_SETTINGS:
            self.assertIn("`" + k + "`", readme, k)
        for opt in ("--words", "--use", "--no-llm", "--fresh", "--dry-run", "--max-in", "--use-pct", "--max-chunks", "--json"):
            self.assertIn(opt, readme)
        for hk in ("Space", "`d`", "`u`", "`c`", "`n`", "`o`", "`m`", "`[`", "`a`", "`x`", "`S`", "`p`", "`R`", "`L`", "`E`", "`?`", "`q`", "Ctrl-U"):
            self.assertIn(hk, readme, hk)
        help_text = "\n".join(tui.HELP)
        for hk in ("SPACE", "toggle", "desktop", "probe", "Settings", "[", "ESC"):
            self.assertIn(hk, help_text)

    def test_default_budgets_in_readme_match_code(self):
        readme = read(os.path.join(ROOT, "README.md"))
        c = config.Config()
        for e in c.endpoints:
            b = int(e["ctx"] * c.settings["use_pct"]) - (2 * c.settings["words"] + 30) - reduce.OVERHEAD
            self.assertIn("{:,}".format(b).replace(",", " "), readme, e["name"])

    def test_no_secret_like_values_shipped(self):
        for fn in (".env.example", "README.md"):
            self.assertNotRegex(read(os.path.join(ROOT, fn)), r"sk-[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{20,}")


class UsageLog(Base):
    def test_summary_counts(self):
        usage.record("call", endpoint="gpu1", ok=True, prompt_tokens=100, completion_tokens=20, ms=50)
        usage.record("run", raw_bytes=10000, out_bytes=500, llm_calls=1, cached=False)
        s = "\n".join(usage.summary(7))
        self.assertIn("gpu1", s)
        self.assertIn("95.0% smaller", s)


if __name__ == "__main__":
    unittest.main(verbosity=2)

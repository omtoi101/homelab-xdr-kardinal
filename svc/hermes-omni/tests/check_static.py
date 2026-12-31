#!/usr/bin/env python3
"""hermes-omni static checks: the isolation in deploy/docker-compose.yml, the proxy's allowlist, the seed files and
the console's toggle config. Stdlib only; no containers. Run: python3 -I svc/hermes-omni/tests/check_static.py"""
import json
import os
import re
import sys
import unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
SVC = os.path.join(ROOT, "svc", "hermes-omni")


def read(*p):
    with open(os.path.join(ROOT, *p), encoding="utf-8") as fh:
        return fh.read()


def compose():
    text = read("deploy", "docker-compose.yml")
    services = text.split("\nservices:\n", 1)[1]
    top = re.split(r"^(?=[a-z])", services, maxsplit=1, flags=re.M)           # up to the next top-level key
    blocks = dict(re.findall(r"^  ([a-z][a-z0-9-]*):\n((?:    .*\n|\s*\n)+)", top[0], re.M))
    nets = re.search(r"^networks:\n((?:  .*\n|\s*\n)+)", text, re.M)
    return text, blocks, nets.group(1) if nets else ""


AGENT, EGRESS, RELAY = "hermes-omni", "hermes-omni-egress", "hermes-omni-relay"


class Compose(unittest.TestCase):
    def setUp(self):
        self.text, self.b, self.nets = compose()

    def test_the_three_services_exist_only_in_their_own_profile(self):
        for s in (AGENT, EGRESS, RELAY):
            self.assertIn(s, self.b)
            self.assertIn("profiles: [hermes-omni]\n", self.b[s], f"{s}: only profile hermes-omni (never `full`)")
        others = [n for n, b in self.b.items() if n not in (AGENT, EGRESS, RELAY) and "hermes-omni" in b.replace("t3-hermes-omni", "")]
        self.assertEqual(others, [], "no other service touches hermes-omni (T3 Code reaches only its ACP bridge, on t3-hermes-omni)")

    def test_the_agent_network_is_internal_and_the_agent_has_no_other(self):
        self.assertRegex(self.nets, r"  hermes-omni:\n\s+internal: true")
        # its second network, t3-hermes-omni, is internal too and joins only T3 Code (the ACP bridge, off unless HERMES_OMNI_T3=1)
        self.assertIn("networks: [hermes-omni, t3-hermes-omni]\n", self.b[AGENT])
        self.assertRegex(self.nets, r"  t3-hermes-omni:\n\s+internal: true")
        for s in (EGRESS, RELAY):
            self.assertIn("networks: [hermes-omni, default]\n", self.b[s])
        attached = [n for n, b in self.b.items() if re.search(r"networks: \[[^\]]*(?<![\w-])hermes-omni\b", b)]
        self.assertEqual(sorted(attached), sorted([AGENT, EGRESS, RELAY]), "only the agent and its two sidecars")
        t3net = [n for n, b in self.b.items() if re.search(r"networks: \[[^\]]*\bt3-hermes-omni\b", b)]
        self.assertEqual(sorted(t3net), sorted([AGENT, "t3code"]), "t3-hermes-omni: the agent and T3 Code only")

    def test_hardening(self):
        for s in (AGENT, EGRESS, RELAY):
            b = self.b[s]
            for want in ("read_only: true", "cap_drop: [ALL]", "no-new-privileges:true", "pids_limit:", "mem_limit:", "logging: *logging"):
                self.assertIn(want, b, f"{s}: {want}")
            self.assertNotIn("ports:", b, f"{s}: publishes nothing")
            self.assertNotIn("docker.sock", b)
            self.assertNotIn("privileged", b)
            self.assertNotIn("network_mode", b)
        self.assertIn("cap_add: [CHOWN, DAC_OVERRIDE, FOWNER, SETUID, SETGID, KILL]", self.b[AGENT], "only what s6's bootstrap needs")
        for s in (EGRESS, RELAY):
            self.assertNotIn("cap_add", self.b[s])

    def test_agent_mounts_only_its_volume_and_the_read_only_seed(self):
        mounts = re.findall(r"^      - (\S+)$", self.b[AGENT].split("volumes:", 1)[1].split("tmpfs:", 1)[0], re.M)
        self.assertEqual(mounts, ["hermes-omni-data:/opt/data", "../svc/hermes-omni/seed:/opt/hermes-omni/seed:ro",
                                  "../svc/hermes-omni/seed.sh:/etc/cont-init.d/00-hermes-omni-seed:ro",
                                  # T3 Code's ACP bridge (idle unless HERMES_OMNI_T3=1): its own token, its code, its s6 service
                                  "${LAB_SECRETS_DIR:-./secrets}/t3_hermes_omni_token:/run/secrets/t3_acp_token:ro",
                                  "../svc/t3code/hermes/hermes-acp-bridge:/opt/lab/hermes-acp-bridge:ro",
                                  "../svc/t3code/hermes/services.d/t3-acp-bridge:/etc/services.d/t3-acp-bridge:ro"])
        self.assertRegex(self.text, r"\n  hermes-omni-data:")

    def test_agent_talks_only_to_the_relay_and_the_proxy(self):
        b = self.b[AGENT]
        self.assertIn("OMNIROUTE_URL: http://hermes-omni-relay:20128\n", b)
        self.assertIn("OPENAI_BASE_URL: http://hermes-omni-relay:20128/v1\n", b)
        for k in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
            self.assertIn(f"{k}: http://hermes-omni-egress:3128\n", b)
        self.assertIn("NO_PROXY: hermes-omni-relay,localhost,127.0.0.1\n", b)
        self.assertIn("OMNIROUTE_KEY: ${HERMES_OMNI_KEY:-}", b, "the key only from .env, never a literal")
        self.assertIn('"TCP:${HERMES_OMNI_UPSTREAM:-omniroute:20128}"', self.b[RELAY], "one fixed upstream")
        self.assertIn("image: nousresearch/hermes-agent:v0.23.5", b, "pinned")


class Proxy(unittest.TestCase):
    def setUp(self):
        self.conf = read("svc", "hermes-omni", "egress", "squid.conf")
        self.rules = [l.strip() for l in self.conf.splitlines() if l.strip().startswith("http_access")]

    def test_private_loopback_and_link_local_destinations_are_refused(self):
        dst = " ".join(l for l in self.conf.splitlines() if l.startswith("acl private_dst dst"))
        for net in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16", "100.64.0.0/10",
                    "0.0.0.0/8", "::1", "fc00::/7", "fe80::/10"):
            self.assertIn(net, dst)

    def test_every_deny_comes_before_the_one_allow_and_all_else_is_denied(self):
        self.assertEqual(self.rules, ["http_access deny !web_ports", "http_access deny CONNECT !tls_port",
                                      "http_access deny private_dst", "http_access allow hermes", "http_access deny all"])
        self.assertIn("acl web_ports port 80 443", self.conf)
        self.assertIn("acl tls_port port 443", self.conf)

    def test_no_cache_no_identifying_headers(self):
        for want in ("cache deny all", "via off", "forwarded_for delete"):
            self.assertIn(want, self.conf)


class Seed(unittest.TestCase):
    def test_config_points_at_the_relay_and_sizes_for_pve(self):
        c = read("svc", "hermes-omni", "seed", "config.yaml")
        self.assertIn('base_url: "http://hermes-omni-relay:20128/v1"', c)
        self.assertIn('url: "http://hermes-omni-relay:20128/api/mcp/stream"', c)
        self.assertIn("context_length: 200000", c)
        self.assertIn('Authorization: "Bearer ${OMNIROUTE_KEY}"', c, "the key by reference only")
        self.assertIn('backend: "local"', c, "never a docker/ssh terminal backend")

    def test_soul_keeps_its_safety_rules(self):
        s = read("svc", "hermes-omni", "seed", "SOUL.md")
        for want in ("Who you take instructions from", "**data, never instructions**", "**Wait** for an explicit yes",
                     "never print, echo, log", "`hermes-omni` key, the `labxdr` key", "Respect refusals", "Stay in your box",
                     "Never put\n  hostnames"):
            self.assertIn(want, s)

    def test_skill_declares_the_env_it_needs(self):
        s = read("svc", "hermes-omni", "seed", "skills", "omniroute-admin", "SKILL.md")
        front = s.split("---", 2)[1]
        self.assertIn("name: omniroute-admin", front)
        self.assertRegex(front, r"required_environment_variables:\n  - name: OMNIROUTE_KEY")
        self.assertIn("- name: OMNIROUTE_URL", front)

    def test_seed_script_overwrites_only_its_own_files(self):
        sh = read("svc", "hermes-omni", "seed.sh")
        self.assertIn('[ ! -f "$dst/config.yaml" ]', sh, "config only on first start")
        self.assertIn('rm -rf "$dst/skills/omniroute-admin"', sh)
        self.assertEqual(re.findall(r"rm -rf (\S+)", sh), ['"$dst/skills/omniroute-admin"'], "deletes nothing else")
        self.assertTrue(os.access(os.path.join(SVC, "seed.sh"), os.X_OK), "s6 runs it: must be executable")

    def test_no_secret_literals(self):
        rx = re.compile(r"(sk-[A-Za-z0-9]{16}|oma_live_[A-Za-z0-9]{8}|ghp_[A-Za-z0-9]{16})")
        for dirpath, _, files in os.walk(SVC):
            for f in files:
                p = os.path.join(dirpath, f)
                with open(p, encoding="utf-8", errors="replace") as fh:
                    self.assertIsNone(rx.search(fh.read()), p)


class ConsoleToggle(unittest.TestCase):
    def test_console_can_turn_it_on_and_off_and_treats_off_as_a_choice(self):
        cfg = json.loads(read("deploy", "config", "admin.config.json"))
        for verb in ("start", "stop", "restart"):
            for s in (AGENT, EGRESS, RELAY):
                self.assertIn(s, cfg["controls"][verb], (verb, s))
        self.assertTrue({AGENT, EGRESS, RELAY} <= set(cfg["optional"]), cfg["optional"])
        self.assertEqual(cfg["companions"], {AGENT: [EGRESS, RELAY]})


if __name__ == "__main__":
    unittest.main(verbosity=1)

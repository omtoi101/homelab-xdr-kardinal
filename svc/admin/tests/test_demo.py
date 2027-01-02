"""The demo (../demo.py) starts, fills every page and plays an approval through."""
import os
import sys
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import demo  # noqa: E402


class Demo(unittest.TestCase):
    def setUp(self):
        self.env = mock.patch.dict(os.environ)
        self.env.start()
        self.lab = demo.lab()
        code, d, h = self.lab.req("/api/login", {"username": "admin", "password": demo.PASSWORD})
        self.assertEqual(code, 200, d)
        self.sid, self.csrf = h["Set-Cookie"].split("=", 1)[1].split(";")[0], d["csrf"]

    def tearDown(self):
        self.lab.close()
        self.env.stop()

    def get(self, path):
        code, d, _ = self.lab.req(path, cookie=self.sid)
        self.assertEqual(code, 200, path)
        self.assertIsNot(d.get("available"), False, path)
        return d

    def test_every_page_has_its_data(self):
        self.assertEqual(set(self.get("/api/now")["hosts"]), set(demo.HOSTS))
        for p in ("/api/lab", "/api/xdr/review", "/api/xdr/findings", "/api/xdr/attack", "/api/xdr/resources", "/api/cardinal/tasks", "/api/backups", "/api/activity", "/api/cve"):
            self.get(p)
        ov = self.get("/api/overview")
        self.assertEqual(ov["summary"]["problems"], 0)

    def test_an_approval_goes_through(self):
        aid = demo.ACTIONS[2]["id"]
        code, d, _ = self.lab.req("/api/xdr/decide", {"decision": "approve", "id": aid, "password": demo.PASSWORD}, self.sid, self.csrf)
        self.assertEqual(code, 200, d)
        self.assertEqual(demo.ACTIONS[2]["state"], "dispatched")
        for _ in range(80):
            if demo.ACTIONS[2]["state"] == "executed":
                return
            time.sleep(0.1)
        self.fail("the made-up agent never answered")


if __name__ == "__main__":
    unittest.main()

"""Curses TUI for endpoints. `Model` is pure (keys in, rows out) so it is testable without a terminal."""
import os

from . import config, llama, reduce, usage

HELP = [
    "lab-tldr TUI: endpoints for the log tl;dr agents",
    "",
    "  Move        j / DOWN, k / UP, g / HOME, G / END",
    "  Toggle      SPACE or ENTER or t   enable / disable the selected endpoint",
    "              d                     toggle `desktop` from anywhere (off by default)",
    "  Edit        u URL   c ctx   n key env-var NAME   o model   m roles (map+reduce / map / reduce)",
    "  Order       [ move up   ] move down      (order breaks ties; the smallest fitting endpoint is used first)",
    "  Add/remove  a add endpoint   x remove selected (asks y/n)",
    "  Settings    S  then `key=value`  (use_pct words llm_threshold max_in max_chunks timeout)",
    "  Check       p probe selected   P probe all enabled (shows live n_ctx; the smaller of live/configured is used)",
    "  Run         R reduce a log file and show the tl;dr (--dry plan with `?` prefix: type ?path)",
    "  Info        L usage stats   E env files / key status   ? or h this help",
    "  Quit        q or ESC (changes are saved as you make them)",
    "",
    "  API keys are never typed here: put them in .env (see .env.example); an endpoint stores only the variable NAME.",
    "  In prompts: ENTER accepts, ESC cancels, CTRL-U clears.",
]


class Model:
    def __init__(self, cfg):
        self.cfg = cfg
        self.sel = 0
        self.mode = "list"           # list | input | view
        self.status = "ready. ? for help"
        self.probes = {}
        self.view_title, self.view_lines, self.view_scroll = "", [], 0
        self.prompt, self.buf, self.on_input = "", "", None
        self.confirm = None          # (question, callback) for y/n
        self.last_path = ""
        self.redraw = lambda: None
        self.done = False

    # -- helpers --
    @property
    def ep(self):
        return self.cfg.endpoints[self.sel] if self.cfg.endpoints else None

    def _save(self, msg):
        try:
            self.cfg.save()
            self.status = msg + " (saved)"
        except OSError as e:
            self.status = "cannot save: %s" % e

    def _ask(self, prompt, default, cb):
        self.mode, self.prompt, self.buf, self.on_input = "input", prompt, default, cb

    def _view(self, title, lines):
        self.mode, self.view_title, self.view_lines, self.view_scroll = "view", title, lines, 0

    def _edit(self, **fields):
        e = self.ep
        try:
            self.cfg.update(e["name"], **fields)
        except ValueError as ex:
            self.status = "rejected: %s" % ex
            return
        self._save("%s updated" % e["name"])

    # -- key handling --
    def handle(self, key):
        """key: single printable char or one of UP DOWN HOME END ENTER ESC BACKSPACE PGUP PGDN CTRL_U CTRL_C RESIZE."""
        if key in ("CTRL_C",):
            self.done = True
            return False
        if self.confirm:
            q, cb = self.confirm
            self.confirm = None
            if key in ("y", "Y"):
                cb()
            else:
                self.status = "cancelled"
            return True
        if self.mode == "input":
            return self._key_input(key)
        if self.mode == "view":
            return self._key_view(key)
        return self._key_list(key)

    def _key_input(self, key):
        if key == "ESC":
            self.mode, self.status = "list", "cancelled"
        elif key == "ENTER":
            cb, val = self.on_input, self.buf.strip()
            self.mode = "list"
            cb(val)
        elif key == "BACKSPACE":
            self.buf = self.buf[:-1]
        elif key == "CTRL_U":
            self.buf = ""
        elif len(key) == 1 and key.isprintable():
            self.buf += key
        return True

    def _key_view(self, key):
        n = len(self.view_lines)
        if key in ("q", "ESC", "ENTER", "h"):
            self.mode = "list"
        elif key in ("j", "DOWN"):
            self.view_scroll = min(max(n - 1, 0), self.view_scroll + 1)
        elif key in ("k", "UP"):
            self.view_scroll = max(0, self.view_scroll - 1)
        elif key in ("PGDN", " "):
            self.view_scroll = min(max(n - 1, 0), self.view_scroll + 10)
        elif key == "PGUP":
            self.view_scroll = max(0, self.view_scroll - 10)
        elif key in ("g", "HOME"):
            self.view_scroll = 0
        elif key in ("G", "END"):
            self.view_scroll = max(n - 1, 0)
        return True

    def _key_list(self, key):
        c, n = self.cfg, len(self.cfg.endpoints)
        if key in ("q", "ESC"):
            self.done = True
            return False
        if key in ("?", "h"):
            self._view("help", HELP)
        elif key in ("j", "DOWN") and n:
            self.sel = min(n - 1, self.sel + 1)
        elif key in ("k", "UP") and n:
            self.sel = max(0, self.sel - 1)
        elif key in ("g", "HOME"):
            self.sel = 0
        elif key in ("G", "END") and n:
            self.sel = n - 1
        elif key in (" ", "ENTER", "t") and self.ep:
            e = self.ep
            self._edit(enabled=not e["enabled"])
            if self.status.endswith("(saved)"):
                self.status = "%s is now %s (saved)" % (e["name"], "ON" if self.ep["enabled"] else "off")
        elif key == "d":
            names = [e["name"] for e in c.endpoints]
            if "desktop" not in names:
                self.status = "no endpoint named desktop (press a to add)"
            else:
                self.sel = names.index("desktop")
                d = c.get("desktop")
                self._edit(enabled=not d["enabled"])
                self.status = "desktop is now %s (saved)" % ("ON" if c.get("desktop")["enabled"] else "off")
        elif key == "u" and self.ep:
            self._ask("URL for %s" % self.ep["name"], self.ep["url"], lambda v: self._edit(url=v))
        elif key == "c" and self.ep:
            self._ask("ctx tokens for %s (a bit below the server's --ctx-size)" % self.ep["name"], str(self.ep["ctx"]), lambda v: self._edit(ctx=v))
        elif key == "n" and self.ep:
            self._ask("env var NAME holding the key for %s (blank = no key)" % self.ep["name"], self.ep["key_env"], lambda v: self._edit(key_env=v))
        elif key == "o" and self.ep:
            self._ask("model name for %s (blank = server default)" % self.ep["name"], self.ep["model"], lambda v: self._edit(model=v))
        elif key == "m" and self.ep:
            cyc = [["map", "reduce"], ["map"], ["reduce"]]
            cur = self.ep["roles"]
            nxt = cyc[(cyc.index(cur) + 1) % 3] if cur in cyc else cyc[0]
            self._edit(roles=nxt)
        elif key in ("[", "]") and self.ep:
            self.sel = c.move(self.ep["name"], -1 if key == "[" else 1)
            self._save("order changed")
        elif key == "a":
            self._ask("new endpoint: NAME URL CTX   e.g. lab2 http://192.168.1.50:8080 16000", "", self._add)
        elif key == "x" and self.ep:
            name = self.ep["name"]
            self.confirm = ("remove %s? y/n" % name, lambda: self._remove(name))
            self.status = self.confirm[0]
        elif key == "S":
            self._ask("setting key=value  (%s)" % " ".join(config.SETTING_LIMITS), "", self._setting)
        elif key == "p" and self.ep:
            self._probe([self.ep])
        elif key == "P":
            self._probe([e for e in c.endpoints if e["enabled"]])
        elif key == "R":
            self._ask("log file to reduce (prefix ? for a dry-run plan)", self.last_path, self._run)
        elif key == "L":
            self._view("usage", usage.summary(7))
        elif key == "E":
            self._view("env", self._env_lines())
        return True

    # -- actions --
    def _add(self, v):
        parts = v.split()
        if len(parts) != 3:
            self.status = "need: NAME URL CTX"
            return
        try:
            self.cfg.add({"name": parts[0], "url": parts[1], "ctx": parts[2], "enabled": False, "roles": ["map", "reduce"],
                          "key_env": "LAB_TLDR_KEY_" + parts[0].upper().replace("-", "_")})
        except ValueError as ex:
            self.status = "rejected: %s" % ex
            return
        self.sel = len(self.cfg.endpoints) - 1
        self._save("added %s (off; press SPACE to enable)" % parts[0])

    def _remove(self, name):
        self.cfg.remove(name)
        self.sel = max(0, min(self.sel, len(self.cfg.endpoints) - 1))
        self._save("removed %s" % name)

    def _setting(self, v):
        k, _, val = v.partition("=")
        try:
            self.cfg.set_setting(k.strip(), val.strip())
        except ValueError as ex:
            self.status = "rejected: %s" % ex
            return
        self._save("%s=%s" % (k.strip(), self.cfg.settings[k.strip()]))

    def _probe(self, eps):
        if not eps:
            self.status = "nothing to probe (no endpoint enabled)"
            return
        for e in eps:
            self.status = "probing %s ..." % e["name"]
            self.redraw()
            self.probes[e["name"]] = llama.probe(e)
        bad = [e["name"] for e in eps if not self.probes[e["name"]]["ok"]]
        self.status = "probed %d: %s" % (len(eps), ("down/auth: " + ", ".join(bad)) if bad else "all up")

    def _run(self, v):
        dry = v.startswith("?")
        path = v.lstrip("?").strip()
        if not path:
            self.status = "no file given"
            return
        self.last_path = path
        try:
            with open(os.path.expanduser(path), "rb") as f:
                text = f.read().decode("utf-8", "replace")
        except OSError as ex:
            self.status = "cannot read: %s" % ex
            return
        self.status = "reducing %s ..." % path
        self.redraw()
        r = reduce.digest(text, self.cfg, name=os.path.basename(path), dry=dry)
        self._view("tl;dr " + os.path.basename(path), r["text"].split("\n"))
        self.status = "done: %d model call(s), %s -> %s" % (r["llm_calls"], reduce._human(r["raw_bytes"]), reduce._human(r["out_bytes"]))

    def _env_lines(self):
        used = config.load_env_files()
        out = ["env files loaded: " + (", ".join(used) or "none"),
               "looked in: $LAB_TLDR_ENV, ./.env, %s, <tool dir>/.env" % os.path.join(config.home(), ".env"), "", "API keys (values never shown):"]
        for e in self.cfg.endpoints:
            out.append("  %-9s %-24s %s" % (e["name"], e["key_env"] or "(no key configured)", config.key_state(e)))
        return out

    # -- rendering --
    def render(self, h, w):
        """-> list of (style, text) exactly h rows. Styles: hdr sel dim ok bad None."""
        rows = []
        if self.mode == "view":
            rows.append(("hdr", " %s  (j/k scroll, q back) " % self.view_title))
            body = self.view_lines[self.view_scroll:]
            for ln in body[:max(0, h - 2)]:
                rows.append((None, ln))
        else:
            rows.append(("hdr", " lab-tldr  endpoints   [? help] [space toggle] [d desktop] [R run] [q quit] "))
            rows.append((None, " %-3s %-9s %-30s %-7s %-10s %-12s %s" % ("on", "name", "url", "ctx", "roles", "key", "live")))
            for i, e in enumerate(self.cfg.endpoints):
                p = self.probes.get(e["name"])
                live = "" if p is None else (("up n_ctx=%s" % (p["n_ctx"] or "?")) if p["ok"] else p["state"])
                keyc = "-" if not e["key_env"] else ("key ok" if config.key_state(e) == "set" else "key unset")
                line = " %-3s %-9s %-30s %-7d %-10s %-12s %s" % ("[x]" if e["enabled"] else "[ ]", e["name"],
                                                                config.effective_url(e)[:30], e["ctx"], "+".join(e["roles"]), keyc, live)
                st = "sel" if i == self.sel else (None if e["enabled"] else "dim")
                rows.append((st, line))
            rows.append((None, ""))
            s = self.cfg.settings
            rows.append(("dim", " settings: " + "  ".join("%s=%s" % kv for kv in s.items())))
            e = self.ep
            if e:
                rows.append(("dim", " %s: %s" % (e["name"], e["note"] or "-")))
        while len(rows) < h - 2:
            rows.append((None, ""))
        rows = rows[:max(0, h - 2)]
        if self.mode == "input":
            rows.append(("hdr", " %s " % self.prompt))
            rows.append((None, " > " + self.buf + "_"))
        else:
            rows.append((None, ""))
            rows.append(("bad" if self.status.startswith(("rejected", "cannot", "no ")) else "ok", " " + self.status))
        return [(st, (t if len(t) < w else t[:w - 1])) for st, t in rows[:h]]


def _translate(curses, k):
    m = {curses.KEY_UP: "UP", curses.KEY_DOWN: "DOWN", curses.KEY_HOME: "HOME", curses.KEY_END: "END",
         curses.KEY_NPAGE: "PGDN", curses.KEY_PPAGE: "PGUP", curses.KEY_ENTER: "ENTER", curses.KEY_BACKSPACE: "BACKSPACE",
         curses.KEY_RESIZE: "RESIZE", 10: "ENTER", 13: "ENTER", 27: "ESC", 127: "BACKSPACE", 8: "BACKSPACE",
         21: "CTRL_U", 3: "CTRL_C"}
    if k in m:
        return m[k]
    if 32 <= k < 127:
        return chr(k)
    return None


def main(cfg):
    import curses
    os.environ.setdefault("ESCDELAY", "25")

    def loop(scr):
        try:
            curses.curs_set(0)
        except curses.error:
            pass
        attrs = {None: curses.A_NORMAL, "hdr": curses.A_REVERSE, "sel": curses.A_REVERSE | curses.A_BOLD, "dim": curses.A_DIM}
        if curses.has_colors():
            curses.start_color()
            curses.use_default_colors()
            curses.init_pair(1, curses.COLOR_GREEN, -1)
            curses.init_pair(2, curses.COLOR_RED, -1)
            attrs["ok"], attrs["bad"] = curses.color_pair(1), curses.color_pair(2)
        else:
            attrs["ok"], attrs["bad"] = curses.A_NORMAL, curses.A_BOLD
        scr.keypad(True)
        m = Model(cfg)

        def draw():
            scr.erase()
            h, w = scr.getmaxyx()
            for y, (st, text) in enumerate(m.render(h, w)):
                try:
                    scr.addstr(y, 0, text.ljust(w - 1) if st in ("hdr", "sel") else text, attrs.get(st, 0))
                except curses.error:
                    pass
            scr.refresh()

        m.redraw = draw
        while True:
            draw()
            k = _translate(curses, scr.getch())
            if k and k != "RESIZE" and not m.handle(k):
                break

    curses.wrapper(loop)
    return 0

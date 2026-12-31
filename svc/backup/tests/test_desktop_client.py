"""The receiving side of the desktop sync (lib/desktop_client.py, lab-desktop) and the publisher's link conversion
(lib/desktop_set.py links), on a CachyOS-style set landing on a Manjaro-style home. Hermetic: temp dirs only, PATH
replaced by a fake bin folder, never the real $HOME. (The restic round trip is tests/test_lab_backup.sh.)"""
from __future__ import annotations

import hashlib
import io
import json
import os
import pty
import select
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "lib"))
import desktop_client as dc  # noqa: E402
import desktop_set as ds  # noqa: E402

LD = os.path.join(ROOT, "lab-desktop")
SRC_HOME = "/home/cachy"


def make_set(files: dict, links: dict | None = None, execs=(), meta=None) -> bytes:
    """A desktop.tar the way publish writes it: relative names, plain files and folders, meta and links manifests."""
    buf = io.BytesIO()
    body = dict(files)
    body[dc.META] = json.dumps(meta or {"home": SRC_HOME, "host": "laptop2", "os": "CachyOS Linux"})
    if links:
        body[dc.LINKS] = json.dumps(links)
    with tarfile.open(fileobj=buf, mode="w") as t:
        for rel in sorted(body):
            data = body[rel].encode() if isinstance(body[rel], str) else body[rel]
            ti = tarfile.TarInfo("./" + rel)
            ti.size, ti.mode = len(data), 0o755 if rel in execs else 0o644
            t.addfile(ti, io.BytesIO(data))
    return buf.getvalue()


I3 = f"""set $mod Mod4
exec --no-startup-id /usr/lib/polkit-gnome/polkit-gnome-authentication-agent-1
exec --no-startup-id cachyos-hello
exec_always --no-startup-id {SRC_HOME}/.config/polybar/launch.sh
bindsym $mod+l exec --no-startup-id blurlock
bindsym $mod+Return exec /opt/tabby/tabby
bindsym $mod+b exec --no-startup-id volume-pop up
bindsym $mod+Shift+e exec --no-startup-id i3exit logout, mode "default"
bindsym $mod+t exec --no-startup-id thunar
# exec nothing-here
exec --no-startup-id nonexistent-tool --flag
"""


class Base(unittest.TestCase):
    def setUp(self):
        self.w = tempfile.mkdtemp(prefix="dc-test-")
        self.home = os.path.join(self.w, "home", "sam")         # the Manjaro side
        self.state = os.path.join(self.home, ".local/state/lab-backup")
        self.bin = os.path.join(self.w, "bin")
        os.makedirs(self.home)
        os.makedirs(self.bin)
        for name in ("i3lock", "tabby", "pcmanfm", "i3", "polybar", "picom", "notify-send-not"):
            self.fake(name)
        os.makedirs(os.path.join(self.w, "polkit"))
        self.env = dict(os.environ, HOME=self.home, LAB_DESKTOP_PATH=self.bin, PATH=f"{self.bin}:/usr/bin:/bin",
                        LAB_DESKTOP_OS_RELEASE=os.path.join(self.w, "os-release"))
        with open(self.env["LAB_DESKTOP_OS_RELEASE"], "w") as fh:
            fh.write('NAME="Manjaro Linux"\nID=manjaro\n')
        os.environ.update(LAB_DESKTOP_PATH=self.bin, LAB_DESKTOP_OS_RELEASE=self.env["LAB_DESKTOP_OS_RELEASE"])

    def tearDown(self):
        shutil.rmtree(self.w, ignore_errors=True)

    def fake(self, name):
        p = os.path.join(self.bin, name)
        with open(p, "w") as fh:
            fh.write("#!/bin/sh\nexit 0\n")
        os.chmod(p, 0o755)

    def write(self, rel, text, mode=0o644):
        p = os.path.join(self.home, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w") as fh:
            fh.write(text)
        os.chmod(p, mode)

    def read(self, rel):
        with open(os.path.join(self.home, rel)) as fh:
            return fh.read()

    def pend(self, tar: bytes, source="laptop2"):
        d = dc.pending_dir(self.state)
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, "desktop.tar"), "wb") as fh:
            fh.write(tar)
        with open(os.path.join(d, "pending.json"), "w") as fh:
            json.dump({"sha256": hashlib.sha256(tar).hexdigest(), "source": source, "time": 1}, fh)

    def ld(self, *args, check=True):
        r = subprocess.run([sys.executable, LD, *args], env=self.env, capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=60)
        if check and r.returncode != 0:
            self.fail(f"lab-desktop {args} -> {r.returncode}\n{r.stdout}\n{r.stderr}")
        return r

    def standard_set(self):
        return make_set({
            ".config/i3/config": I3, ".i3/config": I3,
            ".config/polybar/launch.sh": "#!/bin/sh\npolybar main &\n",
            ".config/polybar/config.ini": "[module/vol]\ntype = custom/script\nexec = /usr/bin/pamixer --get-volume\nclick-left = pavucontrol\n",
            ".config/picom/picom.conf": "backend = \"glx\";\n",
            ".config/xborders/config.json": '{"border-width": 2}\n',
            ".config/tabby/config.yaml": "appearance:\n  theme: dark\n",
            ".local/bin/volume-pop": "#!/bin/sh\nexec /usr/local/lib/xborder/xborders --x\n",
            ".bashrc": "alias ll='ls -la'\n",
            ".config/gtk-3.0/settings.ini": "[Settings]\ngtk-theme-name=Not-Installed-Theme\n",
        }, links={".config/rofi/theme.rasi": "../polybar/config.ini", ".icons/default/index.theme": "/usr/share/no/such/file"},
           execs={".config/polybar/launch.sh", ".local/bin/volume-pop"})


class TestPlanAndFixes(Base):
    def plan(self, tar, fixes=True):
        p = os.path.join(self.w, "set.tar")
        with open(p, "wb") as fh:
            fh.write(tar)
        tree = os.path.join(self.w, "tree")
        shutil.rmtree(tree, ignore_errors=True)
        ext = dc.extract(p, tree)
        return dc.plan(tree, self.home, ext, dc.load_spec(), fixes=fixes)

    def item(self, pl, rel):
        return next(i for i in pl["items"] if i.rel == rel)

    def test_fixes_for_this_host(self):
        pl = self.plan(self.standard_set())
        i3 = self.item(pl, ".config/i3/config").data.decode()
        # the source's home is this user's
        self.assertIn(f"{self.home}/.config/polybar/launch.sh", i3)
        self.assertNotIn(SRC_HOME, i3.replace("[lab-desktop]", ""))
        # equivalents: blurlock -> i3lock (installed), thunar -> pcmanfm, a moved absolute path -> where it is here
        self.assertIn(f"bindsym $mod+l exec --no-startup-id {self.bin}/i3lock", i3)
        self.assertIn(f"exec --no-startup-id {self.bin}/pcmanfm", i3)
        self.assertIn(f"bindsym $mod+Return exec {self.bin}/tabby", i3)
        # a ~/.local/bin script the set brings is called by its full path
        self.assertIn(f"exec --no-startup-id {self.home}/.local/bin/volume-pop up", i3)
        # i3exit: the lab fallback, which the set then carries
        self.assertIn(f"{self.home}/.config/lab/i3exit logout, mode \"default\"", i3)
        self.assertTrue(any(i.rel == ".config/lab/i3exit" and i.mode == 0o755 for i in pl["items"]))
        # the other distro's own autostart is commented out, an unknown tool is left alone and reported
        self.assertIn("# [lab-desktop] cachyos-hello belongs to the source's distro", i3)
        self.assertNotIn("\nexec --no-startup-id cachyos-hello", i3)
        self.assertIn("exec --no-startup-id nonexistent-tool --flag", i3)
        self.assertIn("nonexistent-tool", pl["missing"]["i3"])
        # the original stays above each changed line; comments are untouched
        self.assertIn("# [lab-desktop] was (blurlock is not on this host): bindsym $mod+l exec --no-startup-id blurlock", i3)
        self.assertIn("# exec nothing-here", i3)
        # i3 parses each fixed line on its own: no trailing comment ever goes on a command line
        for line in i3.splitlines():
            if not line.lstrip().startswith("#"):
                self.assertNotIn("[lab-desktop]", line)

    def test_polybar_and_scripts(self):
        pl = self.plan(self.standard_set())
        poly = self.item(pl, ".config/polybar/config.ini").data.decode()
        self.assertIn("exec = /usr/bin/pamixer --get-volume", poly)     # missing everywhere: kept, reported
        self.assertEqual(pl["missing"]["polybar"].get("pamixer"), "")
        self.assertIn("pavucontrol", pl["missing"]["polybar"])
        self.assertFalse(any(line.startswith("#") for line in poly.splitlines()))  # polybar's comments are ';'
        self.fake("xborders")
        pl = self.plan(self.standard_set())
        vp = self.item(pl, ".local/bin/volume-pop").data.decode()
        self.assertIn(f"exec {self.bin}/xborders --x", vp)
        self.assertIn("# [lab-desktop] was (/usr/local/lib/xborder/xborders is not on this host)", vp)

    def test_fixes_off_is_only_the_home_remap(self):
        pl = self.plan(self.standard_set(), fixes=False)
        i3 = self.item(pl, ".config/i3/config").data.decode()
        self.assertIn("exec --no-startup-id blurlock", i3)
        self.assertIn(f"{self.home}/.config/polybar", i3)
        self.assertNotIn("[lab-desktop]", i3)

    def test_idempotent(self):
        """Applying the adapted file and planning again: nothing changes (the timer runs daily)."""
        pl = self.plan(self.standard_set())
        dc.apply(pl, {r["id"] for r in dc.summary(pl, dc.load_spec())}, self.home, self.state)
        pl = self.plan(self.standard_set())
        moving = [i.rel for i in pl["items"] if i.status not in ("same", "skip")]
        self.assertEqual(moving, [])

    def test_shadowing_picom_config_is_moved_aside(self):
        self.write(".config/picom.conf", "old manjaro picom\n")
        pl = self.plan(self.standard_set())
        sh = self.item(pl, ".config/picom.conf")
        self.assertEqual((sh.kind, sh.status, sh.feature), ("shadow", "move", "picom"))
        dc.apply(pl, {"picom"}, self.home, self.state)
        self.assertFalse(os.path.exists(os.path.join(self.home, ".config/picom.conf")))
        self.assertTrue(os.path.isfile(os.path.join(self.home, ".config/picom/picom.conf")))
        res = dc.undo(self.home, self.state)
        self.assertEqual(self.read(".config/picom.conf"), "old manjaro picom\n")
        self.assertGreaterEqual(res["files"], 1)

    def test_links_on_this_host(self):
        # a dotfiles repo link inside $HOME: written through; a broken link: replaced; a link out of $HOME: left alone
        self.write("dotfiles/dunstrc", "mine\n")
        self.write("dotfiles/alacritty.toml", "mine\n")
        os.makedirs(os.path.join(self.home, ".config/dunst"))
        os.makedirs(os.path.join(self.home, ".config/alacritty"))
        os.symlink("../../dotfiles/dunstrc", os.path.join(self.home, ".config/dunst/dunstrc"))
        os.symlink("/nonexistent/x", os.path.join(self.home, ".config/alacritty/alacritty.toml"))
        outside = os.path.join(self.w, "outside.conf")
        with open(outside, "w") as fh:
            fh.write("outside\n")
        os.makedirs(os.path.join(self.home, ".config/kitty"))
        os.symlink(outside, os.path.join(self.home, ".config/kitty/kitty.conf"))
        tar = make_set({".config/dunst/dunstrc": "synced\n", ".config/alacritty/alacritty.toml": "synced\n",
                        ".config/kitty/kitty.conf": "synced\n"})
        pl = self.plan(tar)
        dc.apply(pl, {"dunst", "terminals"}, self.home, self.state)
        self.assertTrue(os.path.islink(os.path.join(self.home, ".config/dunst/dunstrc")))
        self.assertEqual(self.read("dotfiles/dunstrc"), "synced\n")
        self.assertFalse(os.path.islink(os.path.join(self.home, ".config/alacritty/alacritty.toml")))
        self.assertEqual(self.read(".config/alacritty/alacritty.toml"), "synced\n")
        with open(outside) as fh:
            self.assertEqual(fh.read(), "outside\n")
        self.assertEqual(self.item(pl, ".config/kitty/kitty.conf").status, "skip")

    def test_links_from_the_set(self):
        pl = self.plan(self.standard_set())
        rofi = self.item(pl, ".config/rofi/theme.rasi")
        self.assertEqual((rofi.kind, rofi.status), ("link", "new"))
        icon = self.item(pl, ".icons/default/index.theme")
        self.assertEqual(icon.status, "skip")                       # a system file this host lacks: not linked
        dc.apply(pl, {"rofi"}, self.home, self.state)
        self.assertEqual(os.readlink(os.path.join(self.home, ".config/rofi/theme.rasi")), "../polybar/config.ini")
        # a link that would leave $HOME is refused
        pl = self.plan(make_set({".config/x": "x"}, links={".config/rofi/evil.rasi": "../../../../etc/passwd",
                                                            ".config/rofi/abs.rasi": "/etc/passwd"}))
        self.assertEqual({self.item(pl, r).status for r in (".config/rofi/evil.rasi", ".config/rofi/abs.rasi")}, {"skip"})

    def test_unsafe_sets_refused(self):
        for name, kind in (("../escape", "file"), ("/abs", "file"), ("./link", "link")):
            buf = io.BytesIO()
            with tarfile.open(fileobj=buf, mode="w") as t:
                ti = tarfile.TarInfo(name)
                if kind == "link":
                    ti.type, ti.linkname = tarfile.SYMTYPE, "/etc/passwd"
                    t.addfile(ti)
                else:
                    ti.size = 1
                    t.addfile(ti, io.BytesIO(b"x"))
            p = os.path.join(self.w, "evil.tar")
            with open(p, "wb") as fh:
                fh.write(buf.getvalue())
            with self.assertRaises(dc.Unsafe):
                dc.check_tar(p)

    def test_tabby_vault_is_this_hosts(self):
        self.write(".config/tabby/config.yaml", "appearance:\n  theme: light\nvault:\n  contents: MINE\n  version: 1\nhotkeys: {}\n")
        pl = self.plan(make_set({".config/tabby/config.yaml": "appearance:\n  theme: dark\nvault:\n  contents: THEIRS\nterminal:\n  font: Hack\n"}))
        out = self.item(pl, ".config/tabby/config.yaml").data.decode()
        self.assertIn("theme: dark", out)
        self.assertIn("font: Hack", out)
        self.assertIn("contents: MINE", out)
        self.assertNotIn("THEIRS", out)

    def test_summary_and_theme_notes(self):
        rows = {r["id"]: r for r in dc.summary(self.plan(self.standard_set()), dc.load_spec())}
        for fid in ("i3", "polybar", "picom", "xborders", "tabby", "scripts", "shell", "themes", "rofi"):
            self.assertIn(fid, rows)
        self.assertEqual(len(rows["i3"]["fixed"]), len(set(rows["i3"]["fixed"])))     # .i3 and .config/i3: said once
        self.assertEqual(rows["i3"]["missing"].get("polkit-gnome-authentication-agent-1"), "polkit-gnome")
        self.assertIn("xborders", rows["xborders"]["missing"])
        self.assertEqual(rows["xborders"]["missing"]["xborders"], "aur:xborder-git")
        self.assertTrue(any("Not-Installed-Theme" in t for t in rows["themes"]["themes"]))
        self.assertFalse(rows["shell"]["default"])
        self.assertTrue(rows["i3"]["fixed"])


class TestPicksAndTimer(Base):
    def test_timer_waits_then_applies_the_pick(self):
        self.write(".config/i3/config", "manjaro's own\n")
        self.pend(self.standard_set())
        res = dc.auto(self.state, self.home)
        self.assertTrue(res["ok"] and res.get("waiting"))
        self.assertEqual(self.read(".config/i3/config"), "manjaro's own\n")
        # the user picks i3 + polybar, auto mode
        r = self.ld("--apply", "i3,polybar,scripts", "--mode", "auto")
        self.assertIn("applied i3, polybar, scripts", r.stdout)
        self.assertIn("lab-desktop] was", self.read(".config/i3/config"))
        self.assertFalse(os.path.exists(os.path.join(self.home, ".bashrc")))       # not picked
        self.assertTrue(os.access(os.path.join(self.home, ".config/polybar/launch.sh"), os.X_OK))
        prev = os.listdir(os.path.join(self.state, "desktop-previous"))
        self.assertEqual(len(prev), 1)
        # a new set adds a part: the timer applies the pick, not the new part, and says so
        self.pend(make_set({".config/i3/config": I3 + "# v2\n", ".config/cava/config": "bars=10\n"}))
        res = dc.auto(self.state, self.home)
        self.assertTrue(res["ok"])
        self.assertIn("# v2", self.read(".config/i3/config"))
        self.assertFalse(os.path.exists(os.path.join(self.home, ".config/cava/config")))
        self.assertIn("tui-apps", res["note"])
        # ask mode: the timer waits again
        self.ld("--apply", "saved", "--mode", "ask")
        self.pend(make_set({".config/i3/config": I3 + "# v3\n"}))
        res = dc.auto(self.state, self.home)
        self.assertTrue(res.get("waiting"))
        self.assertNotIn("# v3", self.read(".config/i3/config"))

    def test_cli_list_deps_undo(self):
        self.write(".config/i3/config", "manjaro's own\n")
        self.pend(self.standard_set())
        out = self.ld("--list").stdout
        self.assertIn("laptop2 (CachyOS Linux)", out)
        self.assertIn("[x] i3", out)
        self.assertIn("[ ] shell", out)
        deps = self.ld("--deps").stdout
        self.assertIn("xborder-git", deps)
        self.ld("--apply", "default")
        self.assertNotEqual(self.read(".config/i3/config"), "manjaro's own\n")
        self.assertIn("restored", self.ld("--undo").stdout)
        self.assertEqual(self.read(".config/i3/config"), "manjaro's own\n")
        bad = self.ld("--apply", "i3,bogus", check=False)
        self.assertNotEqual(bad.returncode, 0)
        self.assertIn("bogus", bad.stderr)

    def test_no_set_yet(self):
        r = self.ld("--list", check=False)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("lab-backup-desktop-", r.stderr)

    def test_screen_in_a_pty(self):
        """The picker in a real terminal: untick all, tick i3 only, apply, confirm, quit."""
        self.write(".config/i3/config", "manjaro's own\n")
        self.pend(self.standard_set())
        env = dict(self.env, TERM="xterm-256color", LINES="40", COLUMNS="140")
        env.pop("DISPLAY", None)
        pid, fd = pty.fork()
        if pid == 0:
            os.execve(sys.executable, [sys.executable, LD], env)
        buf = b""

        def read_until(token, timeout=20):
            nonlocal buf
            end = time.time() + timeout
            while token not in buf and time.time() < end:
                r, _, _ = select.select([fd], [], [], 0.2)
                if r:
                    try:
                        buf += os.read(fd, 65536)
                    except OSError:
                        break
            return token in buf

        try:
            self.assertTrue(read_until(b"lab desktop"), buf[-2000:])
            for keys in (b"n", b" "):                 # curses redraws only what changed: no text to wait for
                os.write(fd, keys)
                time.sleep(0.4)
            for keys, wait in ((b"\r", b"[y] apply"), (b"y", b"Applied")):
                buf = b""
                os.write(fd, keys)
                self.assertTrue(read_until(wait), (keys, buf[-3000:]))
            os.write(fd, b"\r")
            time.sleep(0.3)
            os.write(fd, b"q")
            _, status = os.waitpid(pid, 0)
            self.assertEqual(os.waitstatus_to_exitcode(status) if hasattr(os, "waitstatus_to_exitcode") else status >> 8, 0)
        finally:
            try:
                os.kill(pid, 9)
            except OSError:
                pass
            os.close(fd)
        self.assertIn("lab-desktop] was", self.read(".config/i3/config"))
        choice = dc.load_choice(self.home)
        self.assertEqual(choice["features"], ["i3"])


class TestPublishLinks(unittest.TestCase):
    def test_convert_links(self):
        w = tempfile.mkdtemp(prefix="ds-links-")
        try:
            home, tree = os.path.join(w, "home"), os.path.join(w, "tree")
            os.makedirs(os.path.join(home, "dotfiles/i3"))
            with open(os.path.join(home, "dotfiles/i3/config"), "w") as fh:
                fh.write("i3 from dotfiles\n")
            os.makedirs(os.path.join(home, ".config/rofi"))
            with open(os.path.join(home, ".config/rofi/main.rasi"), "w") as fh:
                fh.write("rasi\n")
            os.symlink("../dotfiles/i3", os.path.join(home, ".config/i3"))
            os.symlink("main.rasi", os.path.join(home, ".config/rofi/config.rasi"))
            os.symlink("/nonexistent", os.path.join(home, ".config/rofi/broken.rasi"))
            os.symlink("/usr/share", os.path.join(home, ".config/rofi/sys"))
            os.symlink(w, os.path.join(home, ".config/rofi/out"))
            subprocess.run(f"cd '{home}' && tar -cf - .config | (cd '{os.path.dirname(tree)}' && mkdir -p tree && cd tree && tar -xf -)",
                           shell=True, check=True)
            os.makedirs(os.path.join(tree, ".config/tabby"))
            with open(os.path.join(tree, ".config/tabby/config.yaml"), "w") as fh:
                fh.write("appearance:\n  theme: dark\nvault:\n  contents: SECRETBLOB\n  keySalt: x\nhotkeys: {}\n")
            self.assertTrue(ds.drop_tabby_vault(tree))
            with open(os.path.join(tree, ".config/tabby/config.yaml")) as fh:
                tabby = fh.read()
            self.assertNotIn("SECRETBLOB", tabby)
            self.assertIn("hotkeys: {}", tabby)
            notes = ds.convert_links(home, tree)
            links = []
            for d, dirs, files in os.walk(tree):
                links += [n for n in dirs + files if os.path.islink(os.path.join(d, n))]
            self.assertEqual(links, [])
            with open(os.path.join(tree, ".config/i3/config")) as fh:
                self.assertEqual(fh.read(), "i3 from dotfiles\n")              # a link into $HOME: copied in
            with open(os.path.join(tree, ".lab-desktop-links.json")) as fh:
                man = json.load(fh)
            self.assertEqual(man[".config/rofi/config.rasi"], "main.rasi")
            self.assertEqual(man[".config/rofi/sys"], "/usr/share")
            self.assertNotIn(".config/rofi/broken.rasi", man)
            self.assertNotIn(".config/rofi/out", man)
            self.assertTrue(any("broken" in n for n in notes) and any("outside" in n for n in notes))
        finally:
            shutil.rmtree(w, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()

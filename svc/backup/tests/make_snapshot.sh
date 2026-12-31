#!/usr/bin/env bash
# tests/make_snapshot.sh DIR: a copy of the tools in DIR with a small, invented snapshot of a machine beside them
# (user `sam` on `laptop1`), so the restore tests have files to restore. Nothing in it comes from a real machine.
set -euo pipefail
src="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"; d="$1"
mkdir -p "$d"
cp -a "$src"/{capture.sh,capture-system.sh,restore.sh,lib,config,tests,shell-setup} "$d/"
rm -f "$d/config/items.local.conf"
mkdir -p "$d"/home/{shell,claude/skills/demo,claude/commands,codex,gemini,desktop/{i3,config-i3,polybar/hack,dunst,rofi,alacritty,kitty,gtk-3.0,autostart}} "$d"/system "$d"/packages
f() { mkdir -p "$(dirname "$d/$1")"; printf '%b' "$2" > "$d/$1"; }     # f PATH TEXT
sed 's/__USER__/sam/g' > "$d/home/shell/bashrc" <<'X'
# ~/.bashrc
export PATH=/home/__USER__/.local/bin:$PATH
# backup_computer: exports BACKUP_CONFIG_DIR and defines bcd
if [ -f "$HOME/backup_computer/config/backup.conf" ]; then
  . "$HOME/backup_computer/config/backup.conf"; bcd() { cd "$BACKUP_CONFIG_DIR" || return; }
fi
X
f home/shell/bash_profile '[ -f ~/.bashrc ] && . ~/.bashrc\n'
f home/shell/inputrc 'set completion-ignore-case on\n'
f home/shell/gitconfig '[user]\n\tname = sam\n'
f home/claude/settings.json '{"env": {"EXA_API_KEY": "__REDACTED__"}, "statusLine": {"type": "command", "command": "/home/sam/.claude/statusline.sh"}}\n'
f home/claude/claude.json '{"_note": "portable subset", "mcpServers": {"docs": {"command": "docs-mcp"}}}\n'
f home/claude/CLAUDE.md '# Notes\nBe brief.\n'
f home/claude/statusline.sh '#!/bin/sh\necho ok\n'
f home/claude/skills/demo/SKILL.md 'name: demo\n'
f home/claude/commands/hello.md 'Say hello.\n'
f home/codex/config.toml 'model = "x"\n'
f home/gemini/settings.json '{"theme": "dark"}\n'
f home/desktop/i3/config 'exec /home/sam/.config/polybar/launch.sh\nbindsym Mod4+Return exec alacritty\n'
f home/desktop/config-i3/config 'include /home/sam/.i3/config\n'
f home/desktop/polybar/hack/config.ini '[bar/top]\nwidth = 100%\n'
f home/desktop/polybar/launch.sh '#!/bin/sh\npolybar top\n'
f home/desktop/dunst/dunstrc '[global]\nfont = Sans 10\n'
f home/desktop/rofi/config.rasi 'configuration { modi: "drun"; }\n'
f home/desktop/alacritty/alacritty.toml '[font]\nsize = 11\n'
f home/desktop/kitty/kitty.conf 'font_size 11\n'
f home/desktop/gtk-3.0/settings.ini '[Settings]\ngtk-theme-name=Adwaita-dark\n'
f home/desktop/autostart/nm-applet.desktop '[Desktop Entry]\nExec=nm-applet\n'
f home/desktop/picom.conf 'backend = "glx";\nshadow = true;\n'
f home/desktop/xinitrc 'exec i3\n'
head -c 3000 /dev/zero | tr '\0' '#' > "$d/home/desktop/Xresources"      # over 1K: the --threshold test needs one
f home/desktop/mimeapps.list '[Default Applications]\ntext/plain=org.kde.kate.desktop\n'
f system/fstab 'UUID=0000-0000 / ext4 defaults 0 1\n'
f system/default-grub 'GRUB_TIMEOUT=5\n'
f system/mkinitcpio.conf 'HOOKS=(base udev)\n'
f system/hostname 'laptop1\n'
f system/hosts '127.0.0.1 localhost\n'
f system/sshd_config 'PermitRootLogin no\n'
f MANIFEST.txt 'host:      laptop1\n'
chmod 755 "$d/home/claude/statusline.sh" "$d/home/desktop/polybar/launch.sh"

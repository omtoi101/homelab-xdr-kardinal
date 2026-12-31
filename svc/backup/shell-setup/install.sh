#!/usr/bin/env bash
# Install bashrc + claude-endpoints.sh into $HOME (or DIR). Idempotent; backs up what it replaces.
#   install.sh [--dry-run|-n] [DIR]      install (default DIR=$HOME)
#   install.sh --uninstall [-n] [DIR]    restore the latest .bashrc backup, remove the endpoint file
# Never touches ~/.config/secrets/* contents, ~/.bashrc.local or ~/.config/shell/claude-profiles.conf.
set -euo pipefail
src=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
dry=0 mode=install dest=""
for a in "$@"; do
	case $a in
		-n|--dry-run) dry=1 ;;
		--uninstall|--restore) mode=uninstall ;;
		-h|--help) sed -n '2,5p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 0 ;;
		-*) echo "unknown option $a" >&2; exit 2 ;;
		*) [ -z "$dest" ] || { echo "only one DIR allowed" >&2; exit 2; }; dest=$a ;;
	esac
done
dest=${dest:-$HOME}
ts=$(date +%Y%m%d-%H%M%S)
BEGIN_MARK='# >>> MANAGED by bashrc-work/install.sh >>>'
END_MARK='# <<< END MANAGED bashrc <<<'

say() { if [ "$dry" = 1 ]; then echo "[dry-run] would $*"; else echo "$*"; fi; }
do_() { [ "$dry" = 1 ] || "$@"; }

backup() {  # file -> file.bak.<ts>[-N]; prints nothing, sets $bak
	bak="$1.bak.$ts"; local n=1
	while [ -e "$bak" ]; do bak="$1.bak.$ts-$n"; n=$((n + 1)); done
	say "back up $1 -> $bak"
	do_ cp -p "$1" "$bak"
}

latest_backup() { ls -1 "$1".bak.* 2>/dev/null | sort | tail -n 1 || true; }

install_file() {  # src dst mode
	if [ -e "$2" ] && cmp -s "$1" "$2"; then echo "unchanged $2"; do_ chmod "$3" "$2"; return; fi
	if [ -e "$2" ]; then backup "$2"; fi
	do_ mkdir -p "$(dirname "$2")"
	say "install $2"
	do_ install -m "$3" "$1" "$2"
}

# .bashrc: new managed block from $src/bashrc; whatever the existing file has after
# the END marker (the unmanaged tail) is kept.
compose_bashrc() {  # prints the new file
	local cur="$dest/.bashrc"
	if [ -f "$cur" ] && grep -qxF "$END_MARK" "$cur" && grep -qF "$BEGIN_MARK" "$cur"; then
		awk -v m="$END_MARK" '{print} $0==m{exit}' "$src/bashrc"
		awk -v m="$END_MARK" 'f{print} $0==m{f=1}' "$cur"
	else
		cat "$src/bashrc"
	fi
}

do_install() {
	do_ mkdir -p "$dest/.config/shell" "$dest/.config/secrets"
	do_ chmod 700 "$dest/.config/shell" "$dest/.config/secrets"
	tmp=$(mktemp); trap 'rm -f "$tmp"' EXIT
	compose_bashrc >"$tmp"
	install_file "$tmp" "$dest/.bashrc" 644
	install_file "$src/config/claude-endpoints.sh" "$dest/.config/shell/claude-endpoints.sh" 644

	local prof="$dest/.config/shell/claude-profiles.conf"
	if [ ! -e "$prof" ]; then say "create $prof (example profiles, all commented)"; do_ install -m 644 "$src/config/claude-profiles.example.conf" "$prof"; fi
	local loc="$dest/.bashrc.local"
	if [ ! -e "$loc" ]; then
		say "create $loc (empty stub)"
		if [ "$dry" != 1 ]; then printf '%s\n' '# Machine-specific shell settings. Sourced last by ~/.bashrc. No secrets here (git backups capture this file).' >"$loc"; fi
	fi
	local sec="$dest/.config/secrets/anthropic.env"
	if [ ! -e "$sec" ]; then
		say "create template $sec (mode 600)"
		if [ "$dry" != 1 ]; then
			cat >"$sec" <<'T'
# Fill in and keep mode 600. Never commit this file.
# export OMNIROUTE_KEY=
# export OMNIROUTE_ESCALATE_KEY=
# export LOCAL_LLAMA_KEY=
# export ANTHROPIC_API_KEY=
T
		fi
	fi
	[ -e "$sec" ] && do_ chmod 600 "$sec"
	[ "$dry" = 1 ] && echo "dry run finished; nothing was changed." || echo "done. Open a new shell, then run: claude-endpoint status"
}

do_uninstall() {
	local rc="$dest/.bashrc" last
	last=$(latest_backup "$rc")
	if [ -n "$last" ]; then
		[ -e "$rc" ] && ! cmp -s "$rc" "$last" && backup "$rc"
		say "restore $rc from $last"
		do_ cp -p "$last" "$rc"
	elif [ -e "$rc" ] && grep -qF "$BEGIN_MARK" "$rc"; then
		backup "$rc"
		say "remove managed $rc (no earlier backup existed)"
		do_ rm -f "$rc"
	else
		echo "no backup of $rc and it is not ours; left alone"
	fi
	local ep="$dest/.config/shell/claude-endpoints.sh"
	if [ -e "$ep" ]; then
		cmp -s "$ep" "$src/config/claude-endpoints.sh" || backup "$ep"
		say "remove $ep"
		do_ rm -f "$ep"
	fi
	echo "kept: $dest/.config/secrets, $dest/.bashrc.local, $dest/.config/shell/claude-profiles.conf"
}

case $mode in install) do_install ;; uninstall) do_uninstall ;; esac

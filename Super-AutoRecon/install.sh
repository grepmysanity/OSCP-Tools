#!/bin/sh
# install.sh — put Super-AutoRecon on a machine, or take it off again.
#
#   ./install.sh                   install or update for this account, then (via sudo) for root too
#   ./install.sh --no-root         install for this account only; `sudo autorecon` is left alone
#   ./install.sh --dry-run         print every step, change nothing
#   ./install.sh --uninstall       restore config backups and remove what this repo installed
#   sudo ./install.sh --root       only the root part: what makes `sudo autorecon` run this code
#   sudo ./install.sh --root --uninstall   remove the root part and give /usr/bin/autorecon back
#
# The engine, the plugin set, the configuration and the wordlist all live in this repository, so
# there is no upstream download and no patch to apply. This script installs the package, refreshes
# the per-user plugin and config directories (AutoRecon only seeds those when they are absent, so an
# existing install would otherwise keep its old plugins), and puts the launcher, the ident helper and
# the SysReptor commands on PATH. AutoRecon only scans UDP as root, so it then asks sudo once and
# installs a root-owned copy for `sudo autorecon` (see the root section below).
set -eu

REPO=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
SRC="$REPO/autorecon"
CFG="$HOME/.config/AutoRecon"
DATA="$HOME/.local/share/AutoRecon"
BIN="$HOME/.local/bin"
DRY=0
MODE=install
ROOT=0
NOROOT=0
# Set in root mode: copies into root's tree must not keep the invoking user's ownership.
HARDEN=0
# Root's own copy: a virtualenv owned by root, and the command sudo finds. Kali's sudo secure_path
# is /usr/sbin:/usr/bin:/sbin:/bin -- no /usr/local/bin -- so the link has to be /usr/bin/autorecon.
ROOT_HOME=/opt/super-autorecon
ROOT_LINK=/usr/bin/autorecon

for a in "$@"; do
	case "$a" in
		--dry-run) DRY=1 ;;
		--uninstall) MODE=uninstall ;;
		--root) ROOT=1 ;;
		--no-root) NOROOT=1 ;;
		-h|--help) sed -n '2,10p' "$0"; exit 0 ;;
		*) echo "unknown option: $a" >&2; exit 2 ;;
	esac
done
# Run as root with no flags (a container, a root-only box): the root part is the whole install.
[ "$(id -u)" = 0 ] && [ "$ROOT" = 0 ] && [ "$MODE" = install ] && { ROOT=1; ROOTONLY=1; }
ROOTONLY=${ROOTONLY:-0}
[ "$ROOT" = 1 ] && [ "$MODE" = install ] && MODE=root
[ "$ROOT" = 1 ] && [ "$MODE" = uninstall ] && MODE=root-uninstall

VERSION=$(sed -n 's/^VERSION = "\(.*\)"$/\1/p' "$SRC/main.py")
[ -n "$VERSION" ] || { echo "cannot read VERSION from $SRC/main.py" >&2; exit 1; }
STAMP=$(date +%Y-%m-%d-%H%M%S)

say() { printf '  %s\n' "$*"; }
# A backup path that is not already in use. The stamp carries the time, so two installs on the same
# day no longer land on one name; the counter covers two inside the same second. Nothing is deleted
# to make room: --uninstall restores the NEWEST backup, so overwriting the older one threw away the
# only record of the state before the first install of the day.
uniq_path() {
	_p=$1 _i=1
	while [ -e "$_p" ]; do _p="$1-$_i"; _i=$((_i + 1)); done
	printf '%s\n' "$_p"
}
step() { printf '\n[%s] %s\n' "$1" "$2"; }
run() {
	if [ "$DRY" = 1 ]; then printf '  would run: %s\n' "$*"; else "$@"; fi
}

# Refresh a per-user directory from the repository. AutoRecon seeds $DATA/plugins and the two .toml
# files only when they do not exist yet, so an install that already has them would never see this
# repository's versions. Anything replaced is kept beside it as .bak-<date>.
refresh_plugins() {
	d=$1
	step "$2" "Plugins -> $d"
	say "$(ls -1 "$SRC"/default-plugins/*.py | wc -l | tr -d ' ') files"
	if [ -d "$d" ]; then
		b=$(uniq_path "$d.bak-$STAMP")
		say "keeping the current directory as $(basename "$b")"
		run cp -a "$d" "$b"
		run rm -rf "$d"
	fi
	run mkdir -p "$(dirname "$d")"
	# Plain cp, not cp -a/-p: this repo lives in the invoking user's home, and preserving ownership
	# would leave root importing and running files that user owns and can rewrite.
	run cp -R "$SRC/default-plugins" "$d"
	# The stamp goes next to the plugins, in the data directory: main.py warns when
	# <data_dir>/VERSION-<version> is absent, and the config directory is not what it looks at.
	run touch "$(dirname "$d")/VERSION-$VERSION"
	harden_tree "$d"
}

refresh_config() {
	d=$1
	step "$2" "Configuration -> $d"
	run mkdir -p "$d"
	# global.toml ships @WORDLISTS@ rather than an absolute path, because AutoRecon expands neither ~
	# nor $HOME inside a config value. The real directory goes in here. Comparing the substituted
	# text, not the repo file, keeps a re-run a no-op when nothing actually changed.
	TMPC=$(mktemp -d)
	for n in config.toml global.toml; do
		sed "s|@WORDLISTS@|$WORDLISTS|g" "$SRC/$n" > "$TMPC/$n"
		if [ -f "$d/$n" ] && ! cmp -s "$TMPC/$n" "$d/$n"; then
			b=$(uniq_path "$d/$n.bak-$STAMP")
			say "backing up the existing $n as $(basename "$b")"
			run cp -p "$d/$n" "$b"
		fi
		run cp "$TMPC/$n" "$d/$n"
	done
	rm -rf "$TMPC"
	say "wordlist directory written as $WORDLISTS"
	# main.py checks for a stamp in BOTH trees, separately: <config_dir>/VERSION-<version> for the
	# .toml files and <data_dir>/VERSION-<version> for the plugins. Missing either one makes it tell
	# the operator to delete that directory. refresh_plugins writes the other.
	run touch "$d/VERSION-$VERSION"
	harden_tree "$d"
}

refresh_wordlists() {
	d=$1
	step "$2" "Wordlists -> $d"
	run mkdir -p "$d"
	run cp "$SRC"/wordlists/* "$d/"
	harden_tree "$d"
}

# In root mode, make everything just copied into root's tree root-owned and not group-writable.
# cp over a file that already exists keeps the owner it had, so this is also what repairs an
# install made by an earlier version of this script.
harden_tree() {
	[ "$HARDEN" = 1 ] || return 0
	run chown -R root:root "$1"
	run chmod -R go-w "$1"
	say "owned by root, not group-writable"
}

# ---------------------------------------------------------------------------------------------
# Root. AutoRecon only scans UDP as root, so `sudo autorecon` is a second installation: root has its
# own config and plugins directories, and the command sudo finds is not the one in ~/.local/bin (sudo
# replaces PATH with secure_path). Without this, `autorecon` and `sudo autorecon` run different code
# with different plugins and a different output layout.
#
# Root gets its own copy: a virtualenv in $ROOT_HOME, owned by root, with $ROOT_LINK pointing into it.
# Root never runs files the invoking user can rewrite, and no distribution file is edited. If a
# package already owns $ROOT_LINK (Kali's `autorecon`), dpkg-divert moves it to $ROOT_LINK.distrib,
# so an apt upgrade of that package lands there instead of over this one; --root --uninstall undoes
# the diversion. Without dpkg the old file is kept as $ROOT_LINK.bak-<date>.
# ---------------------------------------------------------------------------------------------
ROOT_VENV="$ROOT_HOME/venv"
ROOT_CMD="$ROOT_VENV/bin/autorecon"

need_root() {
	[ "$(id -u)" = 0 ] && return 0
	[ "$DRY" = 1 ] && { say "(dry run, not root: showing what root would do)"; return 0; }
	echo "this part needs root: sudo sh $0 $*" >&2
	exit 2
}

# Root's home, from the account database rather than $HOME: some sudo configurations keep the
# invoking user's HOME, and these files must land in root's tree.
root_home() {
	h=$(getent passwd root 2>/dev/null | cut -d: -f6)
	printf '%s\n' "${h:-/root}"
}

is_diverted() {
	command -v dpkg-divert >/dev/null 2>&1 && dpkg-divert --list "$ROOT_LINK" 2>/dev/null | grep -q .
}

if [ "$MODE" = root ]; then
	need_root --root
	umask 022
	RH=$(root_home)
	RCFG="$RH/.config/AutoRecon"
	RDATA="$RH/.local/share/AutoRecon"
	HARDEN=1
	WORDLISTS="$RDATA/wordlists"

	step 1 "Super-AutoRecon $VERSION for root -> $ROOT_VENV"
	command -v python3 >/dev/null 2>&1 || { echo "  python3 is not on root's PATH" >&2; exit 1; }
	python3 -c 'import venv, ensurepip' 2>/dev/null || {
		echo "  python3 cannot create a virtualenv here; install the venv module first" >&2
		echo "  (Debian, Ubuntu, Kali: apt install python3-venv)" >&2
		exit 1
	}
	if [ -x "$ROOT_VENV/bin/python" ]; then
		say "updating the existing virtualenv"
	else
		run mkdir -p "$ROOT_HOME"
		run python3 -m venv "$ROOT_VENV"
	fi
	# Two passes: the first brings in any missing dependency; the second forces this checkout's code
	# in even though the version string has not changed since the last install.
	run "$ROOT_VENV/bin/python" -m pip install --quiet --disable-pip-version-check "$REPO"
	run "$ROOT_VENV/bin/python" -m pip install --quiet --disable-pip-version-check --no-deps --force-reinstall "$REPO"
	run chown -R root:root "$ROOT_HOME"
	run chmod -R go-w "$ROOT_HOME"
	say "owned by root, not group-writable"

	step 2 "Command sudo runs -> $ROOT_LINK"
	if [ -L "$ROOT_LINK" ] && [ "$(readlink "$ROOT_LINK")" = "$ROOT_CMD" ]; then
		say "already points at $ROOT_CMD"
	else
		if [ -e "$ROOT_LINK" ] || [ -L "$ROOT_LINK" ]; then
			if ! is_diverted && command -v dpkg >/dev/null 2>&1 && dpkg -S "$ROOT_LINK" >/dev/null 2>&1; then
				say "$ROOT_LINK belongs to a distribution package; diverting it to $ROOT_LINK.distrib"
				run dpkg-divert --local --rename --divert "$ROOT_LINK.distrib" --add "$ROOT_LINK"
			else
				b=$(uniq_path "$ROOT_LINK.bak-$STAMP")
				say "keeping the existing $ROOT_LINK as $b"
				run mv "$ROOT_LINK" "$b"
			fi
		fi
		run ln -s "$ROOT_CMD" "$ROOT_LINK"
		say "$ROOT_LINK -> $ROOT_CMD"
	fi

	refresh_plugins "$RDATA/plugins" 3
	refresh_config "$RCFG" 4
	refresh_wordlists "$RDATA/wordlists" 5

	if [ "$ROOTONLY" = 1 ]; then
		# No separate user account to install for: put the launcher and helper where every
		# account's PATH has them.
		step 6 "Launcher and helper -> /usr/local/bin"
		run mkdir -p /usr/local/bin
		run cp "$REPO/launchers/autorecon-exam" "$REPO/helpers/ident-query" /usr/local/bin/
		run chmod 755 /usr/local/bin/autorecon-exam /usr/local/bin/ident-query
	fi

	if [ "$DRY" = 1 ]; then
		printf '\nDry run only; nothing changed.\n'
	else
		got=$(HOME="$RH" "$ROOT_LINK" --version 2>&1 || true)
		say "check: $ROOT_LINK --version -> $got"
		case "$got" in *"$VERSION"*) ;; *) echo "  root's autorecon does not report $VERSION" >&2; exit 1 ;; esac
		printf '\nDone. sudo autorecon now runs this code, with these plugins and this layout.\n'
		printf 'Check it:  sudo autorecon --version\n'
		printf '           diff <(autorecon -l) <(sudo autorecon -l)\n'
	fi
	exit 0
fi

if [ "$MODE" = root-uninstall ]; then
	need_root --root --uninstall
	RH=$(root_home)
	step 1 "Giving $ROOT_LINK back"
	if [ -L "$ROOT_LINK" ] && [ "$(readlink "$ROOT_LINK")" = "$ROOT_CMD" ]; then
		run rm -f "$ROOT_LINK"
	else
		say "$ROOT_LINK is not this repo's link; leaving it"
	fi
	if is_diverted; then
		say "removing the diversion; the package's own $ROOT_LINK comes back"
		run dpkg-divert --local --rename --remove "$ROOT_LINK"
	else
		b=$(ls -1d "$ROOT_LINK".bak-* 2>/dev/null | sort | tail -1 || true)
		if [ -n "${b:-}" ] && [ ! -e "$ROOT_LINK" ]; then say "restoring $(basename "$b")"; run mv "$b" "$ROOT_LINK"; fi
	fi

	step 2 "Removing $ROOT_HOME"
	# The case guard is why this is not a bare rm -rf on a variable.
	case "$ROOT_HOME" in
		/opt/super-autorecon) [ -d "$ROOT_HOME" ] && run rm -rf "$ROOT_HOME" ;;
		*) say "NOT removing unexpected path $ROOT_HOME" ;;
	esac

	step 3 "Root's plugins and config are left in place"
	say "$RH/.config/AutoRecon and $RH/.local/share/AutoRecon (with their .bak-* copies)"
	printf '\nDone.%s\n' "$([ "$DRY" = 1 ] && printf ' (dry run: nothing changed)' || true)"
	exit 0
fi

if [ "$MODE" = uninstall ]; then
	step 1 "Restoring the previous plugins directory, if there is one"
	# Sorted by NAME, not mtime: the directories are copied with cp -a, which preserves the source's
	# timestamp, so a backup's mtime says when its contents last changed and not when it was taken.
	# The names end in the stamp, so a lexical sort is chronological, and a legacy date-only name
	# sorts before the timestamped ones taken the same day, which is the right order for it.
	b=$(ls -1d "$DATA"/plugins.bak-* 2>/dev/null | sort | tail -1 || true)
	if [ -n "${b:-}" ]; then
		say "plugins <- $(basename "$b")"
		run rm -rf "$DATA/plugins"
		run cp -a "$b" "$DATA/plugins"
	else
		say "no backup of the plugins directory; removing the files this repo installed"
		for f in "$SRC"/default-plugins/*.py; do
			t="$DATA/plugins/$(basename "$f")"
			[ -f "$t" ] && run rm -f "$t"
		done
	fi

	step 2 "Restoring the newest config backup, if there is one"
	for n in config.toml global.toml; do
		b=$(ls -1 "$CFG/$n".bak-* 2>/dev/null | sort | tail -1 || true)
		if [ -n "${b:-}" ]; then say "$n <- $(basename "$b")"; run cp -p "$b" "$CFG/$n"
		else say "no backup of $n; leaving it as it is"; fi
	done

	step 3 "Removing the launcher, helper, wordlist and SysReptor commands"
	for t in "$BIN/autorecon-exam" "$BIN/ident-query" "$DATA/wordlists/darkweb2017-top100.txt" \
	         "$BIN/sysreptor-push" "$BIN/sysreptor-start" "$BIN/sysreptor-stop"; do
		[ -f "$t" ] && run rm -f "$t"
	done

	SRD="${SYSREPTOR_DEPLOY:-$HOME/sysreptor/deploy}"
	if [ -d "$SRD/custom_plugins/autoreconimport" ]; then
		step 4 "Removing the SysReptor plugin from $SRD/custom_plugins"
		run rm -rf "$SRD/custom_plugins/autoreconimport"
		say "your docker-compose.override.yml is left as it is; delete it to unset PLUGIN_DIRS"
		say "your stored API token in ~/.config/sysreptor-push is left alone too"
	fi

	step 5 "Super-AutoRecon itself is left alone"
	say "remove it with: pipx uninstall super-autorecon"
	say "remove root's copy too (and give back /usr/bin/autorecon): sudo sh ./install.sh --root --uninstall"
	printf '\nDone.%s\n' "$([ "$DRY" = 1 ] && printf ' (dry run: nothing changed)' || true)"
	exit 0
fi

WORDLISTS="$DATA/wordlists"

step 1 "Super-AutoRecon $VERSION via pipx"
if ! command -v pipx >/dev/null 2>&1; then
	echo "  pipx is not on PATH; install it first (apt install pipx)" >&2
	exit 1
fi
if pipx list --short 2>/dev/null | awk '$1=="autorecon"{found=1} END{exit !found}'; then
	say "pipx has upstream 'autorecon' installed; it provides the same 'autorecon' command"
	say "remove it first so the two do not fight over ~/.local/bin/autorecon:"
	say "  pipx uninstall autorecon"
	exit 1
fi
run pipx install --force "$REPO"
say "command: $BIN/autorecon"

refresh_plugins "$DATA/plugins" 2
refresh_config "$CFG" 3
refresh_wordlists "$DATA/wordlists" 4

step 5 "Launcher and helper -> $BIN"
run mkdir -p "$BIN"
run cp -p "$REPO/launchers/autorecon-exam" "$BIN/autorecon-exam"
run cp -p "$REPO/helpers/ident-query" "$BIN/ident-query"
run chmod +x "$BIN/autorecon-exam" "$BIN/ident-query"
case ":$PATH:" in *":$BIN:"*) ;; *) say "note: $BIN is not on your PATH" ;; esac

step 6 "SysReptor add-on (optional)"
run cp -p "$REPO/sysreptor/bin/sysreptor-push" "$REPO/sysreptor/bin/sysreptor-start" "$REPO/sysreptor/bin/sysreptor-stop" "$BIN/"
run chmod +x "$BIN/sysreptor-push" "$BIN/sysreptor-start" "$BIN/sysreptor-stop"
SRD="${SYSREPTOR_DEPLOY:-$HOME/sysreptor/deploy}"
if [ -d "$SRD" ]; then
	run mkdir -p "$SRD/custom_plugins/autoreconimport"
	run cp -R "$REPO/sysreptor/plugin/autoreconimport/." "$SRD/custom_plugins/autoreconimport/"
	say "plugin -> $SRD/custom_plugins/autoreconimport"
	if [ -f "$SRD/docker-compose.override.yml" ]; then
		say "keeping your own docker-compose.override.yml"
		grep -q custom_plugins "$SRD/docker-compose.override.yml" 2>/dev/null || \
			say "warning: it has no custom_plugins mount; compare it with sysreptor/docker-compose.override.yml"
	else
		run cp -p "$REPO/sysreptor/docker-compose.override.yml" "$SRD/"
	fi
	say "restart SysReptor to load it:  sysreptor-start"
else
	say "no SysReptor deploy folder at $SRD, so only the commands were installed"
	say "install SysReptor first, then re-run this, or see sysreptor/README.md"
fi

step 7 "sudo autorecon (root's own copy, for UDP scans)"
ROOTOK=1
if [ "$NOROOT" = 1 ]; then
	say "skipped (--no-root); do it later with: sudo sh ./install.sh --root"
elif ! command -v sudo >/dev/null 2>&1; then
	say "sudo is not installed; as root, run: sh ./install.sh --root"
	ROOTOK=0
elif [ "$DRY" = 1 ]; then
	say "would run: sudo sh $REPO/install.sh --root"
	say "(see it with: sudo sh ./install.sh --root --dry-run)"
else
	say "asking sudo once: installs a root-owned copy in $ROOT_HOME and links $ROOT_LINK to it"
	if sudo sh "$REPO/install.sh" --root; then
		say "sudo autorecon is ready"
	else
		ROOTOK=0
		say "WARNING: the root part did not finish, so sudo autorecon is not this version"
		say "retry with: sudo sh ./install.sh --root"
	fi
fi

if [ "$DRY" = 1 ]; then
	printf '\nDry run only; nothing changed.\n'
else
	printf '\nDone. Check it with:  autorecon --list | head\n'
	printf 'Then:  mkdir -p ~/lab/TARGET && cd ~/lab/TARGET && autorecon TARGET\n'
	printf 'Results land in ./Scan_Results — read _triage.md first.\n'
	[ "$ROOTOK" = 1 ] || printf '\nNOTE: sudo autorecon was NOT set up (step 7). UDP scans need it: sudo sh ./install.sh --root\n'
fi

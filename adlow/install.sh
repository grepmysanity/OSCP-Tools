#!/bin/sh
# Install adlow/adhigh/hostgen: symlink them into ~/.local/bin and report missing tools.
#   ./install.sh [--dry-run]
set -eu
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
BIN="${HOME}/.local/bin"
DRY=0; [ "${1:-}" = "--dry-run" ] && DRY=1
[ $DRY = 1 ] || mkdir -p "$BIN"
for t in adlow adhigh hostgen; do
	if [ $DRY = 1 ]; then echo "would link $BIN/$t -> $HERE/$t"
	else chmod +x "$HERE/$t"; ln -sf "$HERE/$t" "$BIN/$t"; echo "linked $BIN/$t"; fi
done
echo; echo "Dependency check (missing tools only reduce coverage):"
for c in nxc kerbrute certipy-ad bloodhound-ce-python ldapsearch ntpdate python3 impacket-GetUserSPNs impacket-GetNPUsers impacket-getST; do
	command -v "$c" >/dev/null 2>&1 || echo "  MISSING: $c"
done
case ":$PATH:" in *":$BIN:"*) ;; *) echo; echo "Add to PATH:  export PATH=\"\$HOME/.local/bin:\$PATH\"";; esac
echo "Try:  adlow --dry-run -d corp.local -D 10.0.0.1"

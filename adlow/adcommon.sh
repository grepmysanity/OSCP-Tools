#!/usr/bin/env bash
# adcommon.sh — shared helpers for adlow / adhigh (sourced, not run).
# Every external command goes through run(): printed, logged, timed, and its output file is checked
# afterwards with expect(), so a step that silently produced nothing is reported instead of trusted.

C_RED=$'\033[1;31m'; C_YEL=$'\033[1;33m'; C_GRN=$'\033[1;32m'; C_CYN=$'\033[0;36m'; C_DIM=$'\033[2m'; C_RST=$'\033[0m'
[ -t 1 ] || { C_RED=; C_YEL=; C_GRN=; C_CYN=; C_DIM=; C_RST=; }

DRY=0; LEADS=(); NOTES=(); FAILS=()
hdr()  { printf '\n%s========== %s ==========%s\n' "$C_CYN" "$1" "$C_RST"; }
info() { printf '%s[ i ] %s%s\n' "$C_DIM" "$1" "$C_RST"; }
ok()   { printf '%s[ ok] %s%s\n' "$C_GRN" "$1" "$C_RST"; }
warn() { printf '%s[ ! ] %s%s\n' "$C_YEL" "$1" "$C_RST"; FAILS+=("$1"); }
crit() { printf '%s[!!!] %s%s\n' "$C_RED" "$1" "$C_RST"; [ -n "${2:-}" ] && printf '      %sNEXT:%s %s\n' "$C_GRN" "$C_RST" "$2"; LEADS+=("$1|${2:-}"); }
note() { printf '%s[ + ] %s%s\n' "$C_YEL" "$1" "$C_RST"; [ -n "${2:-}" ] && printf '      %sNEXT:%s %s\n' "$C_GRN" "$C_RST" "$2"; NOTES+=("$1|${2:-}"); }
need() { for t in "$@"; do command -v "$t" >/dev/null 2>&1 || { printf '%smissing tool: %s%s\n' "$C_RED" "$t" "$C_RST"; exit 2; }; done; }
strip() { sed -r 's/\x1b\[[0-9;]*[a-zA-Z]//g'; }

# run OUTFILE CMD ARGS...   -> runs CMD, tees clean output to OUT/OUTFILE, logs the exact line to commands.log
# The command is printed and logged VERBATIM, credentials included: an OSCP report has to show the
# exact command that produced each result, and a masked line cannot be pasted or reproduced. That
# is why OUT is mode 700 and the HTML report 0600 -- the secret is in them on purpose.
run() {
  local rel="$1" out="$OUT/$1" rc n display='' arg q line; shift
  for arg in "$@"; do
    printf -v q '%q' "$arg"; display+="$q "
  done
  printf '%s$ %s%s\n' "$C_DIM" "$display" "$C_RST"
  printf '%s\t%s\n' "$(date -u +%FT%TZ)" "$display" >> "$OUT/commands.log"
  if [ "$DRY" = 1 ]; then printf '# dry-run: not executed\n' > "$out"; return 0; fi
  "$@" 2>&1 | strip > "$out"
  rc=${PIPESTATUS[0]}
  head -n "${SHOW:-40}" "$out" | while IFS= read -r line; do
    printf '    %s\n' "$line"
  done
  n=$(wc -l < "$out")
  [ "$n" -gt "${SHOW:-40}" ] && info "... $((n - ${SHOW:-40})) more lines in $out"
  if [ "$rc" -ne 0 ]; then warn "$rel: command exited $rc — inspect $out before treating it as a negative result"; fi
  return "$rc"
}

# expect OUTFILE REGEX "what it means when missing"   -> warn() when the output does not contain REGEX
expect() {
	[ "$DRY" = 1 ] && return 0
	local f="$OUT/$1"
	if [ ! -s "$f" ]; then warn "$1: EMPTY output — $3"; return 1; fi
	grep -qE "$2" "$f" || { warn "$1: no '$2' in output — $3"; return 1; }
	return 0
}

count() { [ -s "$OUT/$1" ] && grep -cE "$2" "$OUT/$1" || echo 0; }

summary() {
	hdr "TOP LEADS — START HERE"
	if [ ${#LEADS[@]} -gt 0 ]; then
		printf '\n%s>>> CRITICAL / act on these first <<<%s\n' "$C_RED" "$C_RST"
		local i=1; for l in "${LEADS[@]}"; do printf '%s%2d. %s%s\n' "$C_RED" "$i" "${l%%|*}" "$C_RST"; [ -n "${l#*|}" ] && printf '    -> %s\n' "${l#*|}"; i=$((i+1)); done
	fi
	if [ ${#NOTES[@]} -gt 0 ]; then
		printf '\n%s>>> NOTABLE / check next <<<%s\n' "$C_YEL" "$C_RST"
		local i=1; for l in "${NOTES[@]}"; do printf '%s%2d. %s%s\n' "$C_YEL" "$i" "${l%%|*}" "$C_RST"; [ -n "${l#*|}" ] && printf '    -> %s\n' "${l#*|}"; i=$((i+1)); done
	fi
	if [ ${#FAILS[@]} -gt 0 ]; then
		printf '\n%s>>> STEPS THAT PRODUCED NOTHING (not "nothing there" — check them) <<<%s\n' "$C_YEL" "$C_RST"
		for l in "${FAILS[@]}"; do printf '  - %s\n' "$l"; done
	fi
	[ ${#LEADS[@]} -eq 0 ] && [ ${#NOTES[@]} -eq 0 ] && printf '\n%sNo lead flagged. Review incomplete steps, collection scope and known objects before choosing one manual next step.%s\n' "$C_GRN" "$C_RST"
	{
		printf '# %s — TOP LEADS (%s)\n\n' "$TOOL" "$(date -u +%FT%TZ)"
		printf '## Critical\n\n'; for l in "${LEADS[@]}"; do printf -- '- %s\n' "${l%%|*}"; [ -n "${l#*|}" ] && printf '  - next: `%s`\n' "${l#*|}"; done
		printf '\n## Notable\n\n'; for l in "${NOTES[@]}"; do printf -- '- %s\n' "${l%%|*}"; [ -n "${l#*|}" ] && printf '  - next: `%s`\n' "${l#*|}"; done
		printf '\n## Steps with no output\n\n'; for l in "${FAILS[@]}"; do printf -- '- %s\n' "$l"; done
		printf '\n## Files\n\n'; ls -1 "$OUT" | sed 's/^/- /'
	} > "$OUT/TOP-LEADS.md"
	printf '\n%sEverything above is saved in %s (TOP-LEADS.md, commands.log, one file per step).%s\n' "$C_DIM" "$OUT" "$C_RST"
}

# ---- parsing helpers over nxc output (ANSI already stripped) ----
nxc_pwned()   { grep -E '\(Pwn3d!\)' "$1" 2>/dev/null | awk '{print $2}' | sort -u; }
nxc_valid()   { grep -E '^\S+\s+\S+\s+\S+\s+\S+\s+\[\+\]' "$1" 2>/dev/null | awk '{print $2}' | sort -u; }
hosts_from_file() { grep -vE '^\s*(#|$)' "$1" 2>/dev/null | awk '{print $1}' | sort -u; }

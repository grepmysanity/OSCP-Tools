#!/bin/sh
# Run the browser regression suite with the installed Chromium and compare failures with the recorded
# known failures (browser-tests-known-failures.txt: 9 checks that already failed on the 4 November 2026
# pre-audit site, mostly fixed dates and counts). Exit 0 = no NEW failures. Added 2026-11-05.
# Setup once: PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD=1 npm install --ignore-scripts   (Playwright 1.62.1, no browser download)
cd "$(dirname "$0")" || exit 2
out=$(mktemp); CHROME_BIN="${CHROME_BIN:-/usr/bin/chromium}" node browser-tests.mjs >"$out" 2>&1
sed -n '/check(s) FAILED/,$p' "$out" | grep '^  - .* — ' | sed 's/^  - //; s/ — .*//' | sort > "$out.fail"
sort browser-tests-known-failures.txt > "$out.known"
new=$(comm -23 "$out.fail" "$out.known"); fixed=$(comm -13 "$out.fail" "$out.known")
echo "browser checks failing: $(wc -l < "$out.fail") (known: $(wc -l < "$out.known"))"
[ -n "$fixed" ] && printf 'now passing (remove from the known list):\n%s\n' "$fixed"
if [ -n "$new" ]; then printf 'NEW FAILURES:\n%s\nfull log: %s\n' "$new" "$out"; exit 1; fi
echo "no new browser failures"; rm -f "$out" "$out.fail" "$out.known"

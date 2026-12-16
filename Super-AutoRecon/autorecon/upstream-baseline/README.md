# Upstream baseline

The plugin set and configuration this fork diverged from, at commit `bf40763`
(the fork's tip immediately before `da6623c` folded the OSCP enumeration setup in).

It exists only so `reporting-sysreptor.py` can tell a local change from an upstream
file and show the diff, with no network access and no second AutoRecon installed.
Nothing here is loaded or executed: the plugin loader reads the active plugins
directory, and `install.sh` copies only `default-plugins/`.

`wordlists.txt` lists the baseline wordlist filenames rather than vendoring the
files, so an added wordlist can be named without carrying a second copy of
`dirbuster.txt`.

Do not edit these files, and do not lint or tidy them. They are upstream verbatim, which
includes upstream's deprecated regex escapes such as `'^ftp\-data'`. Those exact literals are
what commit 065b779 fixed in the active plugins, so "correcting" them here would delete a real
local change from the report's disclosure. Nothing imports or byte-compiles this directory.

To move the baseline, re-extract from the commit above.

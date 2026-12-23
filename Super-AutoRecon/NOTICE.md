# Attribution and changes

**Super-AutoRecon** is a fork of **AutoRecon**.

- **Upstream:** AutoRecon, copyright © Tib3rius — https://github.com/Tib3rius/AutoRecon
- **Upstream version:** 2.0.36 (from PyPI)
- **Licence:** GNU General Public License v3. `LICENSE` is upstream's text, unmodified.

The plugin set in `autorecon/default-plugins/` began as AutoRecon's own `default-plugins` directory.
28 of those files are byte-identical to upstream, 56 are modified, and 41 are new. The whole
repository is a derivative work of AutoRecon and is distributed under the same licence. Upstream's
README is kept at `docs/upstream-README.md`.

GPLv3 §5(a) asks that modified files carry prominent notice of the change and its date. The list
below is that notice; per-file detail is in the git history and in `docs/autorecon-guide.md`.

## Changes to AutoRecon's core

Made directly in `autorecon/config.py` and `autorecon/main.py` (10 December 2026). The project
version is `2.0.36+super.1`, so that AutoRecon's own staleness check notices a config or plugin
directory left over from a stock install:

1. Added `results-dir-name`, a configurable key and `--results-dir-name` option naming the directory
   that holds scan results. Default `scans`, which is upstream's hardcoded name, so an install that
   does not set it behaves as before.
2. Made `--single-target` and `--only-scans-dir` negatable with `argparse.BooleanOptionalAction`,
   giving `--no-single-target` and `--no-only-scans-dir`, and declared them in a new
   `negatable_boolean_keys` list that the config/argument merge consults. Upstream declares every
   boolean `store_true`, so a `true` set in `config.toml` could not be cleared for a single run.
3. Under `--only-scans-dir`, pointed the target's base directory at the results directory and kept
   the `notes.txt`, `local.txt` and `proof.txt` report files, which upstream skips entirely when that
   flag is set. One directory now holds the scans and the report output together.

## Changes to upstream plugins

56 of upstream's plugins are modified. Broadly: wider or corrected service and port matching, output
written to predictable filenames, run-time bounds on slow web tooling (`nikto -maxtime 20m`,
`feroxbuster --time-limit 45m`, `ffuf -maxtime 900`), wordlist and thread counts moved into
`config.toml`, and extra safe NSE scripts for services upstream leaves unmatched. Four report plugins
(`reporting-triage`, `reporting-names`, `reporting-sysreptor`, `reporting-zz-overview`) also stopped
deriving the per-target directory as the parent of the scans directory, which is wrong under
`--only-scans-dir`, and now use the target's base directory.

`http-auth.py` is modified to refuse to run: the earlier implementation retained session credentials
in its logs and artifacts.

## Third-party data

`wordlists/darkweb2017-top100.txt` is the first 100 lines of the darkweb2017 password list from
**SecLists** (Daniel Miessler and contributors, MIT licence) —
https://github.com/danielmiessler/SecLists. The configuration refers to SecLists and Kali wordlist
paths for everything else.

`wordlists/dirbuster.txt` is AutoRecon's own bundled wordlist, byte-identical to upstream's
`autorecon/wordlists/dirbuster.txt`, and is redistributed as part of the upstream project. No other
wordlist is redistributed here.

`sysreptor/design/OSCP-Exam-Report-Design-v2.2.tar.gz` is a SysReptor report design adapted from
SysReptor's OffSec OSCP design and the report-writing notes the SysReptor Team publishes with it.
Copyright © 2023 SysReptor Developers, MIT licence. The archive keeps that `LICENSE` file unmodified.
The OffSec logo in the archive is a trademark of OffSec and is not covered by either
licence.

The tools the plugins invoke (nmap, feroxbuster, enum4linux-ng, netexec, kerbrute and the rest) are
not included and remain under their own licences.

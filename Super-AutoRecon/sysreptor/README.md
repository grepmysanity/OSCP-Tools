# SysReptor add-on

Gets AutoRecon's results into a local [SysReptor](https://github.com/Syslifters/sysreptor) report
without retyping them. Three pieces, each usable on its own:

| Path | Runs where | What it does |
| ---- | ---------- | ------------ |
| `../plugins/reporting-sysreptor.py` | Kali, inside AutoRecon | Writes `_sysreptor.json`, `_sysreptor_overview.json` and `_sysreptor*.md` next to the scan. Ships with the main setup, not here. |
| `plugin/autoreconimport/` | Inside SysReptor (Docker) | Adds an **AutoRecon / Nmap import** entry to a project's menu: drop the JSON files or raw Nmap XML on it. |
| `bin/sysreptor-push` | Kali | Same import from the command line, plus `template` to pre-cite your custom tools in the design. |
| `bin/sysreptor-start`, `bin/sysreptor-stop` | Kali | `docker compose up -d` / `stop` in your deploy folder, waiting until the web UI answers. |

Either import route is additive by design: **text you wrote is never overwritten.** New material goes
into a fresh notebook page, or into a marked `<!-- autorecon:begin -->…<!-- autorecon:end -->` block
appended after your own text and refreshed in place on re-import.

## What you need first

SysReptor itself is **not** included here — it is separate software under its own licence. Install the
Community edition per [its own instructions](https://docs.sysreptor.com/setup/installation/); this
add-on assumes the result sits in `~/sysreptor/deploy` (override with `SYSREPTOR_DEPLOY`). You need
Docker for SysReptor, and Python 3 for `sysreptor-push`, which uses only the standard library.

## Install

`../install.sh` does it as step 7. By hand:

```sh
cp -r plugin/autoreconimport ~/sysreptor/deploy/custom_plugins/
cp -n docker-compose.override.yml ~/sysreptor/deploy/
cp -p bin/sysreptor-* ~/.local/bin/
sysreptor-start          # compose picks the override up automatically
```

The override file bind-mounts `custom_plugins` read-only and sets `PLUGIN_DIRS`. Delete it to turn the
plugin off; nothing else changes.

## The API token

**No token is in this repository, and none should ever be committed to it.** `sysreptor-push` reads one
from `~/.config/sysreptor-push/config.json` (written `0600`) or `$SYSREPTOR_TOKEN`:

```sh
sysreptor-push login                     # prompts, hidden input, verifies, then saves 0600
sysreptor-push projects                  # list projects and ids
sysreptor-push push --project "NAME|ID" ./Scan_Results --dry-run
```

`--dry-run` prints what it would change and writes nothing. Modes: `notes` (default, always a new
page), `findings`, `methodology`, `appendix`, or `all`. It talks only to `$SYSREPTOR_URL`
(default `http://127.0.0.1:8000`) — a local instance. The browser plugin sends nothing anywhere
either: it parses the dropped files in your browser and writes through SysReptor's own REST API with
your existing session.

`sysreptor-push` also refuses to carry obvious credential material into a report: it scans the text it
is about to send for `Authorization:` headers and `--password` / `--token`-style arguments. Treat that
as a seatbelt, not a guarantee — read a `--dry-run` before a first push.

## One assumption worth knowing

`sysreptor-push template` pre-cites custom tooling in the SysReptor **design**, with source and
SHA-256 hashes: the OSCP-Tools helpers it finds on `PATH` (adlow, adhigh, adreport.py, hostgen,
ident-query) and `~/.local/share/AutoRecon/plugins`. Without them it simply cites nothing extra — the import
routes above do not depend on it.

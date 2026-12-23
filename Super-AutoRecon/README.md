# Super-AutoRecon

**An OSCP enumeration setup** — a fork of
**[AutoRecon](https://github.com/Tib3rius/AutoRecon) 2.0.36 by Tib3rius**, tuned for OSCP-style
enumeration: a larger plugin set, a flat one-folder output layout, report pages written for reading
under time pressure, and defaults chosen so that nothing executes code on the target or guesses
credentials on its own.

This repository **is** the scanner. The engine, the 127 plugins, the configuration, the launcher and
the wordlist all live here, so there is no upstream download and no patch to apply at install time —
the three core changes are in `autorecon/config.py` and `autorecon/main.py` directly.

![licence GPLv3](https://img.shields.io/badge/licence-GPLv3-blue)
![based on AutoRecon 2.0.36](https://img.shields.io/badge/based%20on%20AutoRecon-2.0.36-informational)
![version 2.0.36+super.1](https://img.shields.io/badge/version-2.0.36%2Bsuper.1-brightgreen)
![Kali](https://img.shields.io/badge/tested%20on-Kali-black)

---

## Quick start

```sh
git clone https://github.com/grepmysanity/OSCP-Tools.git
cd OSCP-Tools/Super-AutoRecon
./install.sh --dry-run        # prints every step, changes nothing
./install.sh                  # then do it

mkdir -p ~/lab/10.10.10.5 && cd ~/lab/10.10.10.5
autorecon 10.10.10.5          # -> ./Scan_Results/ ; open _triage.md first
```

Scanning UDP needs root. `./install.sh` asks for sudo once at the end and sets up `sudo autorecon`
with the same code and plugins — see [sudo autorecon](#then-do-the-same-for-root).

The December 2026 maintenance changes keep the sudo output-ownership pass inside the named results
folder, replace the TCP scanners' blocking WinRM probe with a bounded asynchronous one, and keep
lockout notes in the single-target overview. Updating an existing machine is just `./install.sh`
again: it refreshes both your copy and root's.

## Contents

- [Provenance and licence](#provenance-and-licence)
- [Use it only where you are authorised](#use-it-only-where-you-are-authorised)
- [What is different from upstream AutoRecon](#what-is-different-from-upstream-autorecon)
- [Install](#install) · [for root](#then-do-the-same-for-root) · [undo](#undo) · [requirements](#requirements)
- [Using it](#using-it)
- [Configuration](#configuration)
- [Plugin catalogue](#plugin-catalogue) — full table in [docs/PLUGINS.md](docs/PLUGINS.md)
- [SysReptor reporting](#sysreptor-reporting-optional)
- [Known limitations](#known-limitations)
- [Repository layout](#repository-layout)
- [Credits](#credits)

---

## Provenance and licence

AutoRecon is the work of Tib3rius and is licensed under the **GNU GPL v3**. This repository is a fork
of it and therefore a derivative work, distributed under the same licence. `LICENSE` is upstream's
GPLv3 text, unmodified, and upstream's own README is kept at
[`docs/upstream-README.md`](docs/upstream-README.md).

- Upstream project: https://github.com/Tib3rius/AutoRecon
- Upstream version this is based on: **2.0.36**
- Changes made here are listed below and in `NOTICE.md`, as GPLv3 §5(a) requires.

Nothing in this repository is endorsed by or affiliated with Tib3rius or OffSec. "OSCP" is used only
to describe the kind of work the configuration is tuned for.

---

## Use it only where you are authorised

Every plugin here sends traffic to the host you name. Run it against machines you own or have written
permission to test — your own lab, an OffSec exam or practice range, a scoped engagement. The
configuration cannot tell an authorised host from an unauthorised one; that part is yours.

What this setup does and does not do by default:

| | |
|---|---|
| Does | Port scans, service version detection, safe NSE scripts, directory and vhost discovery, anonymous/null-session checks, LDAP and Kerberos user enumeration, SNMP walks with discovered communities, page screenshots, offline searchsploit lookups |
| Does **not** | Guess or spray credentials, mount NFS shares, run NSE scripts marked `unsafe`, run exploit or vulnerability-check scripts, execute commands on the target |

The brute-force plugins (`bruteforce-ftp`, `-http`, `-rdp`, `-smb`, `-ssh`) implement only `manual()`:
they write suggested commands into `_manual_commands.txt` and never run them. The HTTP screenshot
plugin loads each web start page in Chromium, which follows redirects and may fetch third-party
assets — check that this is inside your scope.

`config.toml` also excludes six plugins outright, because they execute commands on the target or run
unsafe probes: `smbmap` (`-x ipconfig`), `nmap-distccd` (CVE-2004-2687, `cmd=id`), `nmap-irc`
(backdoor check), `nmap-vnc` and `smb-vulnerabilities` (`unsafe=1`), and `nmap-rmi` (vuln probe).
**A `--exclude-tags` on the command line replaces that list rather than adding to it**, so repeat
those six if you pass your own.

`http-auth` (an authenticated re-crawl using a browser cookie) is present but refuses to run: the
earlier implementation kept session values in its logs and artifacts. The launcher that drove it is
deliberately not shipped here.

---

## What is different from upstream AutoRecon

### 1. Output: one folder, in the directory you run from

Upstream writes `./results/<target>/{scans,exploit,loot,report}/`. This setup writes a single folder
in the current directory, holding the scans *and* every report file:

```
cd ~/lab/10.10.10.5
autorecon 10.10.10.5
#  ->  ./Scan_Results/
#         _triage.md            read this first
#         _full_tcp_nmap.txt    _patterns.log    _commands.log
#         notes.txt  local.txt  proof.txt
#         tcp80/ tcp445/ ...    xml/
```

Work one box per directory: single-target mode means the run owns the directory it starts in.

Four settings in `autorecon/config.toml` do it — `output = '.'`, `single-target = true`,
`only-scans-dir = true`, `results-dir-name = 'Scan_Results'` — and they rest on three changes to
AutoRecon's core, made directly in `autorecon/config.py` and `autorecon/main.py`:

- **`--results-dir-name` added** as a configurable key. Default `scans`, so nothing changes unless
  you set it; upstream hardcodes the name.
- **`--single-target` and `--only-scans-dir` became negatable**, giving `--no-single-target` and
  `--no-only-scans-dir`. Upstream declares every boolean `store_true`, so a `true` in `config.toml`
  can never be cleared for a single run. Anything that depends on the stock tree needs that.
- **`--only-scans-dir` now collapses `basedir` onto the results folder and keeps the report files.**
  Upstream silently drops `notes.txt`, `local.txt` and `proof.txt` under that flag; here they are
  written into the results folder, so one directory really does hold everything.

To get upstream's layout back for one run, without editing anything:

```
autorecon 10.10.10.5 --no-single-target --no-only-scans-dir --results-dir-name scans -o results
```

### 2. Report plugins no longer assume where they are

Four report plugins derived the per-target directory as `dirname(scandir)`, which only holds while
the results folder is nested inside a target folder. They now use `target.basedir`, which is correct
in either layout, and the paths they print inside the generated pages follow the real folder name
instead of a hardcoded `scans/`.

### 3. A larger plugin set

127 plugin files: **43 that do not exist upstream**, **58 modified upstream plugins**, and 26 shipped
unchanged. The additions are mostly either enumeration upstream leaves out (RID cycling, a full
anonymous FTP tree, a paged anonymous LDAP dump, Kerberos user enumeration, SNMP walks with
non-`public` communities, content-verified sensitive-file checks, ident ownership lookups) or report
pages that turn saved output into something readable. See the catalogue below.

### 4. Reading order instead of a pile of files

Report plugins write, per target: `_triage.md` (open services, pattern hits, Exploit-DB lead count,
anonymous access, SMB facts, Kerberos users, LDAP findings, the UDP reminder), `_coverage.md` (did
every scan actually finish), `_names.md` (hostnames, domains, e-mail addresses, account names, with a
ready `/etc/hosts` line), `_searchsploit_versions.txt`, plus `_overview.md` across all targets and
`_sysreptor*.json`/`.md` for [SysReptor](https://docs.sysreptor.com/) import.

---

## Install

Needs Linux with `python3` (plus its `venv` module — `apt install python3-venv` on Debian/Ubuntu),
`pipx`, `sudo`, and the usual enumeration tools on `PATH` (see [Requirements](#requirements)).
Kali has all of it. The install needs network access once, for the Python dependencies.

```
./install.sh
```

It is a plain shell script and prints every step. In order, it:

1. `pipx install --force .` — installs this repository as `super-autorecon`, providing the
   `autorecon` command. It stops with instructions if pipx already has upstream `autorecon`
   installed, because both claim `~/.local/bin/autorecon`.
2. Copies `autorecon/default-plugins/` into `~/.local/share/AutoRecon/plugins/`, keeping whatever
   was there as `plugins.bak-<date>`.
3. Copies `autorecon/config.toml` and `autorecon/global.toml` into `~/.config/AutoRecon/`, backing up
   anything already there as `<name>.toml.bak-<date>`, and writes the version stamp.
4. Copies `autorecon/wordlists/` into `~/.local/share/AutoRecon/wordlists/`.
5. Installs `launchers/autorecon-exam` and `helpers/ident-query` into `~/.local/bin/`.
6. Installs the SysReptor commands into `~/.local/bin/`, and, if a SysReptor deployment is found at
   `~/sysreptor/deploy`, its import plugin into that deployment. Skipped with a note if there is none.
7. Asks sudo once and runs the root part (`sudo sh ./install.sh --root`, below), so `sudo autorecon`
   works straight away with the same plugins. If sudo is declined or fails, your own install is kept
   and the script ends with a note saying how to retry. `--no-root` skips this step.

Pass `--dry-run` to see what it would do and change nothing. Run as root with no flags (a container, a
root-only box), the script does just the root part and puts `autorecon-exam` and `ident-query` in
`/usr/local/bin`.

**Steps 2 to 4 are the reason this script exists.** AutoRecon seeds `~/.local/share/AutoRecon/plugins`
and the two `.toml` files only when they are *absent*; it never refreshes them. Installing the package
alone would leave an existing machine running its old plugins and old configuration against this
engine, so `install.sh` replaces them itself and keeps the old copies beside them.

### Then do the same for root

`./install.sh` does this for you as step 7. AutoRecon only scans UDP as root, and `sudo autorecon` is
effectively a second installation: sudo replaces `PATH` (so it never sees `~/.local/bin`), and root
has its own config and plugins directories. The root part, on its own:

```
sudo sh ./install.sh --root
```

1. Creates a virtualenv at `/opt/super-autorecon/venv`, installs this repository into it, and makes
   it owned by root and not group- or world-writable. Root never runs a file your account can rewrite.
2. Points `/usr/bin/autorecon` at it. `/usr/bin` is in every distribution's sudo `secure_path`
   (Kali's has no `/usr/local/bin`). If a package already owns that file — Kali's `autorecon` — it
   is moved aside with `dpkg-divert` to `/usr/bin/autorecon.distrib`, so `apt upgrade` updates that
   file and leaves this one alone. No distribution file is edited. On a system without dpkg, an
   existing file is kept as `/usr/bin/autorecon.bak-<date>`.
3. Copies the plugins, config and wordlist into root's own `~/.config/AutoRecon` and
   `~/.local/share/AutoRecon`, root-owned, keeping the old ones as `.bak-<date>`.
4. Checks `autorecon --version` as root reports this version.

Re-running it updates root's copy in place. Check the two agree:

```
sudo autorecon --version                       # AutoRecon v2.0.36+super.1
diff <(autorecon -l) <(sudo autorecon -l)      # no output
```

### Undo

```
./install.sh --uninstall          # restores the plugin and config backups, removes what this repo installed
pipx uninstall super-autorecon    # removes the scanner itself
sudo sh ./install.sh --root --uninstall   # removes root's copy; the package's /usr/bin/autorecon comes back
```

`--uninstall` puts back the newest `plugins.bak-<date>` and `*.toml.bak-<date>` it finds, so a machine
that had stock AutoRecon before returns to its own plugins and configuration.

### Requirements

From Kali's repositories, as the plugins invoke them by name: `nmap`, `curl`, `feroxbuster`,
`gobuster`, `ffuf`, `dirb`, `dirsearch`, `nikto`, `whatweb`, `wpscan`, `droopescan`, `joomscan`,
`cewl`, `katana`, `arjun`, `git-dumper`, `enum4linux-ng`, `netexec`, `impacket-scripts`, `kerbrute`,
`ldap-utils`, `smbclient`, `snmp`, `onesixtyone`, `dnsrecon`, `ike-scan`, `rpcbind`/`nfs-common`,
`chromium` (screenshots), `exploitdb` (offline searchsploit), and `seclists`.

`autorecon/config.toml` and `autorecon/global.toml` reference `/usr/share/seclists/...` and
`/usr/share/wordlists/dirbuster/...`. Edit those paths if your wordlists live elsewhere.

---

## Using it

```
mkdir -p ~/lab/10.10.10.5 && cd ~/lab/10.10.10.5
autorecon 10.10.10.5                      # -> ./Scan_Results/, read _triage.md first
autorecon 10.10.10.5 --global.domain corp.local    # helps the Kerberos, LDAP and vhost plugins
autorecon --list                          # every plugin this install has, with slugs
```

`autorecon-exam [--udp] IP [options]` is the launcher. It keeps upstream's nested tree
(`<out>/<IP>/scans/...`) on purpose, writes under `$OSCP_EVIDENCE_DIR/autorecon` (or
`~/exam/evidence/<profile>/autorecon`), applies the six exclusions above, prints every command as it
runs it, and with `--udp` runs a root `nmap -sU --top-ports 100` in parallel, then feeds SNMP back
into AutoRecon if 161/udp turns out to be open. It ends by printing the path of `_triage.md`.

Only AutoRecon's own UDP scanning needs root; `autorecon-exam --udp` gets it by running `nmap` under
`sudo` rather than AutoRecon itself, so it needs nothing from root's installation. `sudo autorecon`
directly uses root's copy, which `./install.sh` sets up and keeps in step with yours.

---

## Configuration

`autorecon/config.toml`

| Setting | Why |
|---|---|
| `output`, `single-target`, `only-scans-dir`, `results-dir-name` | The one-folder layout described above |
| `exclude-tags` | The six command-executing or unsafe plugins |
| `[dirbuster]`, `[subdomain-enum]`, `[vhost-enum]`, `[kerberos-user-enumeration]` | Bounded first-pass wordlists and thread counts: a smaller list that finishes, rather than a large one that does not. Raise them deliberately, after you have a baseline and have looked at how the target responds |

nmap stays at AutoRecon's stock timing (`-T4`, no `--min-rate`), for accuracy over speed.

`autorecon/global.toml` supplies the shared username and password wordlists and the patterns that
produce `_patterns.log` — one line per interesting observation, whichever plugin saw it: anonymous or
guest access allowed, directory listing, SMBv1, signing not required, `PUT`/`DELETE` allowed, WebDAV,
`no_root_squash`, X11 open, credential-looking strings, private-key material, mentions of default
credentials.

---

## Plugin catalogue

127 plugin files: **43 that do not exist upstream**, **58 modified** upstream plugins, and **26
shipped byte-identical**. The full table — every plugin's name, slug and tags, and what changed in
each modified one — is in **[docs/PLUGINS.md](docs/PLUGINS.md)**.

`autorecon --list` prints the same inventory from your own install.

---

## SysReptor reporting (optional)

`autorecon/default-plugins/reporting-sysreptor.py` writes `_sysreptor.json`, `_sysreptor_overview.json` and matching
Markdown beside every scan, so a scan can be carried into a report without retyping it. Nothing else
is needed to produce those files — they appear in `Scan_Results` on every run.

Part of what it writes is a disclosure appendix: which plugins are this fork's own and which are
upstream files that were changed, with the source and a diff for each. It builds that by comparing
the active plugins against `autorecon/upstream-baseline/`, a copy of the plugin set and
configuration this fork diverged from. The comparison needs no network and no second AutoRecon
install, and the baseline is never loaded or executed.

`sysreptor/` adds the other half, for anyone running a local
[SysReptor](https://github.com/Syslifters/sysreptor) instance: a SysReptor plugin that imports those
files by drag-and-drop, a `sysreptor-push` command that does the same from the shell, start/stop
wrappers, and an OSCP+ exam report design to import into SysReptor. Both import routes are additive —
text you wrote is never overwritten; regenerated material lives in a marked block appended after it.

SysReptor itself is **not** bundled: install it yourself, then see
[`sysreptor/README.md`](sysreptor/README.md). No API token is in this repository, and none belongs in
it — `sysreptor-push login` stores yours locally at mode `0600`.

---

## Known limitations

- **Merging upstream is manual.** The core changes live in `autorecon/config.py` and
  `autorecon/main.py`, so a future AutoRecon release has to be merged rather than patched. The
  version is `2.0.36+super.1`, which is also the config/plugin staleness stamp.
- **Root's copy is separate.** `sudo autorecon` runs `/opt/super-autorecon/venv`, not your pipx
  copy, so after pulling new commits re-run `./install.sh` (it updates both). Kali's own package
  stays installed but diverted to `/usr/bin/autorecon.distrib`. Installs made by older versions of
  this script patched `/usr/lib/python3/dist-packages/autorecon` in place; that copy is no longer
  used, and `sudo apt install --reinstall autorecon` restores it if you want it clean.
- **The bundled password list is a fallback.** `global.toml` points
  `password-wordlist` at `/usr/share/seclists/Passwords/darkweb2017-top100.txt`; `global.toml`
  defaults are literal strings with no path expansion, so the bundled copy in
  `~/.local/share/AutoRecon/wordlists/` has to be pointed at by hand on a machine without SecLists.
- **One box per directory.** Single-target mode is on by default, so a run claims the directory it
  starts in. For several hosts in one go, add `--no-single-target` and `-o <dir>`.
- **`_sysreptor_overview.json` and `_tools_used.md`** are written into the run's own folder in
  single-target mode, rather than one level up as they would be in the nested layout.
- **The report pages are leads, not proof.** They are built only from files already on disk; nothing
  in them has been confirmed against the target.
- **`--exclude-tags` on the command line replaces the configured list.** Repeat the six exclusions if
  you pass your own.
- **`ident-enum`** needs the `ident-query` helper on `PATH` (the installer puts it there), or
  `AUTORECON_IDENT_QUERY` pointing at it.

---

## Repository layout

```
autorecon/                  the scanner itself
  config.py  main.py        the engine, carrying the three core changes described above
  io.py  plugins.py  targets.py
  default-plugins/          the 127 plugin files, seeded into ~/.local/share/AutoRecon/plugins
  config.toml  global.toml  seeded into ~/.config/AutoRecon
  wordlists/                seeded into ~/.local/share/AutoRecon/wordlists
  upstream-baseline/        the plugins and config this fork diverged from, for report diffs only
launchers/ autorecon-exam
helpers/   ident-query, used by the ident-enum plugin
sysreptor/ the optional SysReptor add-on: import plugin, push tool, start/stop scripts, report design
docs/      PLUGINS.md (the full catalogue), the long-form working guide, upstream's README
install.sh
LICENSE    upstream AutoRecon's GPLv3, unmodified
NOTICE.md  attribution and the list of changes
```

`docs/autorecon-guide.md` is the long-form guide: what runs automatically versus what is only
suggested, the per-plugin review, the reasoning behind each addition, and the gaps that are still
open. It was written for one workstation, so it names absolute paths that will not match yours.

---

## Credits

- **[AutoRecon](https://github.com/Tib3rius/AutoRecon)** — Tib3rius. GPLv3. The scanning engine,
  plugin API, and the 26 plugins shipped here unchanged plus the 58 these modify.
- **[SecLists](https://github.com/danielmiessler/SecLists)** — Daniel Miessler and contributors, MIT.
  `autorecon/wordlists/darkweb2017-top100.txt` is the first 100 lines of its darkweb2017 password list; the
  configuration points at SecLists paths for everything else.
- **[SysReptor](https://github.com/Syslifters/sysreptor)** — Syslifters. Not included here; the
  `sysreptor/` folder holds the plugin and scripts that talk to an instance you install yourself, and a
  report design adapted from SysReptor's OffSec OSCP design (MIT; its `LICENSE` is inside the archive).
- Every tool the plugins invoke, each under its own licence.

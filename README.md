# OSCP-Tools

Three tools for OSCP-style study and authorised testing, one folder each.

| Folder | What it is | Install / run | Docs |
|---|---|---|---|
| [`Super-AutoRecon/`](Super-AutoRecon/) | Fork of [AutoRecon](https://github.com/Tib3rius/AutoRecon) 2.0.36 (v`2.0.36+super.1`): larger plugin set, flat `Scan_Results/` layout, triage pages, and `sudo autorecon` set up by the installer | `cd Super-AutoRecon && ./install.sh` | [README](Super-AutoRecon/README.md), [guide](Super-AutoRecon/docs/autorecon-guide.md) |
| [`adlow/`](adlow/) | Active Directory enumeration from Kali: `adlow` (none or one domain user), `adhigh` (suspected admin credential), `adreport.py`, `hostgen` | `cd adlow && ./install.sh` | [README](adlow/README.md), [MANUAL](adlow/MANUAL.md), [WINDOWS](adlow/WINDOWS.md) |
| [`notes-site/`](notes-site/) | Static offensive-security reference site: quick cards, methodology, example reports, study labs | `cd notes-site && ./serve.sh`, then open http://127.0.0.1:8000/ | [README](notes-site/README.md) |

## Quick start

```sh
git clone https://github.com/grepmysanity/OSCP-Tools.git
cd OSCP-Tools

(cd Super-AutoRecon && ./install.sh --dry-run && ./install.sh)   # asks for sudo once, for root's copy
(cd adlow && ./install.sh)                                       # links commands into ~/.local/bin
(cd notes-site && ./serve.sh)                                    # serves on port 8000
```

Each folder's own README lists its prerequisites and options.

## Licence

Super-AutoRecon is GPL-3.0, as the AutoRecon project it is forked from; see
[`Super-AutoRecon/LICENSE`](Super-AutoRecon/LICENSE) and [`NOTICE.md`](Super-AutoRecon/NOTICE.md).

`adlow/` and `notes-site/` are not covered by that licence and carry no licence of their own: all
rights reserved.

For authorised testing and study only.

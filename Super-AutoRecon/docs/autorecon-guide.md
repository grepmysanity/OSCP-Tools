# AutoRecon: installed plugins and optional features

The detailed plugin catalog below is a **November 9 snapshot**, not the current installed inventory. It describes 92 reviewed plugin files. The [current additions and source inventory](field-autorecon-current.html) cover selected later additions and list every installed source file. The companion `autorecon-plugins.json` is also a snapshot and has stale hashes for changed files. Recheck the elevated executable, active configuration and plugin source before relying on a catalog row. This is a source review, not a target test or an OffSec approval list. [Run-health decoder](field-decision-workbook.html#run-health).

## Read this before selecting a profile

**Use `autorecon-exam --udp` for the current first pass.** It runs AutoRecon as `kali` with the reviewed user config/plugins, launches a separate sudo UDP scan, and saves a private run directory. If you invoke `sudo autorecon` directly, root reads separate config/plugins; so both halves have to come from the same install. `./install.sh` installs both halves from the same checkout: your copy, then (via sudo) root's. After any change, re-run `./install.sh` from the repository and compare `autorecon -l` with `sudo autorecon -l`. Review the [pre-import checklist](field-reporting.html#autorecon-coverage-review) and [run-health record](field-decision-workbook.html#run-health).

**Credential handling:** the authenticated launcher and plugin are disabled because an earlier implementation retained session values. Keep live credentials out of command arguments, scan artifacts and report text.

The installed plugin labels `safe` and `default` do not certify exam suitability. In particular:

- **Nmap DistCC** requests command execution using `cmd=id`.
- **Nmap IRC** includes the UnrealIRCd backdoor script.
- **SMBMap** invokes remote `ipconfig /all`, in addition to share listing.
- **SMB Vulnerabilities** and **Nmap VNC** explicitly use `unsafe=1`.
- Every installed **port scan** plugin includes `-sC` or `-A`; those enable default NSE scripts. Filtering service plugins does not remove these port-scan actions.
- Most service NSE plugins use wildcards. Their exclusion expression omits some categories but does not exclude every exploit/intrusive/auth/vulnerability check.

For a conservative workflow, keep automatic exploitation-capable entries above excluded and use manual port discovery without NSE first. Review explicit scripts before each additional test. A generic `--exclude-tags=unsafe` is insufficient. OffSec prohibits automatic exploitation and other specified functions even when wrapped inside a different tool; tools/features remain the candidate's responsibility. [Official exam guide](https://help.offsec.com/hc/en-us/articles/360040165632-OSCP-Exam-Guide)

## What runs automatically versus what is only suggested

`run()` actions are executed when a plugin is selected and its matching service is found. `manual()` calls populate manual-command notes: those command strings are not executed by AutoRecon merely because they appear in the output. The catalog keeps the two separate. The installed main.py calls manual() for matching services even when a runnable plugin fails the tag-selection check, so excluded plugins may still contribute suggestions. Do not turn the manual suggestions file into a shell script. Several suggestions are stale, contain placeholders or have different behavior from their automatic counterpart.

For example, the five `bruteforce-*` files are suggestion-only. This does not make their commands harmless: if copied and run they can attempt many credentials. `oracle-odat` suggests poisoning as well as enumeration. The old CrackMapExec examples should not be blindly renamed to `nxc`; review current flags and behavior. The LDAP suggestion's `tee >` construction needs correction before use.

## Local configuration and plugin selection

The active launcher is `~/.local/bin/autorecon`; it uses a user-local virtual environment. Its active data directory is `~/.local/share/AutoRecon`, not an older documentation path under `~/.config/AutoRecon/plugins`. `~/.config/AutoRecon/config.toml` sets the exam-safety exclusions, the output layout (one `Scan_Results` folder in the directory you run from; see *Output layout*) and bounded first-pass wordlists/thread counts (see *Speed settings*). The global configuration supplies wordlists and output-matching patterns; no domain is configured. Root is a separate installation: `sudo autorecon` runs `/usr/bin/autorecon`, a link to the root-owned virtualenv `/opt/super-autorecon/venv` (any distribution `autorecon` is diverted to `/usr/bin/autorecon.distrib`), with `/root/.config/AutoRecon` and `/root/.local/share/AutoRecon/plugins` of its own. The installation loads 129 plugin entries. `./install.sh` refreshes both; compare `autorecon -l` with `sudo autorecon -l` to confirm. Any change here must be repeated there. An explicitly selected config/plugin directory or other runtime options can override this setup.

The implementation adds each plugin slug as an additional runtime tag; the JSON preserves declared tags and runtime tags separately. Tags select groups. `+` requires all tags in a group; commas separate alternative groups. Exclusions remove tag matches. Explicit `--port-scans`, `--service-scans` and `--reports` slugs override the tag/exclusion decision for those plugins, so combining them can re-enable something you thought excluded. A list of service slugs alone does **not** disable other default-tagged plugins. `--tags` can instead use a deliberately nonmatching value while explicitly selecting reviewed slugs. None of that neutralizes scripts in an unreviewed port plugin. Confirm selection with the local plugin list and source before a run. [AutoRecon usage](https://github.com/AutoRecon/AutoRecon/wiki/Usage)

Read-only inspection commands:

```bash
autorecon --version
autorecon --list
autorecon --help
```

A manual discovery fallback, using documentation-only placeholders, is:

```bash
# Replace the placeholder only with an individually authorized target.
nmap -sT -p- --open -oA tcp-discovery 192.0.2.10
# Replace the example ports with the discovered open ports.
nmap -sT -sV -p 22,80 -oA service-identification 192.0.2.10
```

These examples omit default NSE scripts. They still generate network traffic and do not replace scope checks or targeted UDP enumeration. Do not add aggressive rates automatically after an inconclusive scan; recheck selected ports at ordinary timing.

## Optional features: choose deliberately

| Feature | What changes | Practical guidance |
|---|---|---|
| Directory tool selection | Feroxbuster, Gobuster, dirsearch, ffuf or dirb | Choose the one you know, with one small wordlist first. Their semantics differ. |
| Recursion, extensions, wordlists | Multiplies requests and possible paths | Enable only when useful; compare wildcard/soft-404 behavior. |
| `dirbuster.extras` | Adds arbitrary extra options to the chosen command | Audit the resulting full command, especially redirects and external callbacks. |
| Vhost/subdomain discovery | Introduces guessed hostnames and DNS/HTTP traffic | Verify resolution and scope before contacting discovered destinations. |
| Redirect host updates | Can append to local `/etc/hosts` as root | Leave automatic updates off; review and add only required scoped names. |
| Global username/password lists | Feeds suggestions and certain enumeration checks | Confirm which plugin reads each list; avoid automatic lockout-prone use. |
| WPScan API token | Adds a remote service dependency to a suggestion | Keep absent unless permitted and specifically needed. |
| Concurrency and timeouts | Changes scan pressure and cancellation behavior | Rehearse conservative limits; a timeout means incomplete evidence, not a clean service. |
| ProxyChains mode | Changes transport behavior, disables UDP port scans and some OS probing | Verify exact routing and DNS; a proxy cannot make every tool TCP-compatible. |
| Additional plugin directories | Loads extra Python code | Review and hash it before use; the catalog covers only the named directory. |
| Nmap override/append | Changes commands beyond the catalog templates | Review the final command; options can reintroduce unsafe scripts or scope expansion. |
| Markdown/CherryTree reports | Converts raw output into local notes | Useful as inputs, not a submission-ready report or proof validator. |

## Exam-time gaps

*Found in the review of 4 November 2026.*

These are things the stock setup does not do for you. Each has a fallback that does not depend on AutoRecon.

| Gap | Why it matters | What to do |
|---|---|---|
| **UDP needs root.** `portscan-top-100-udp-ports` logs "UDP scan requires AutoRecon be run with root privileges" and skips when run as `kali`. | SNMP (161/udp), TFTP and IKE are classic missed footholds. | Use `autorecon-exam --udp "$IP"`: it runs the user AutoRecon config/plugins and a parallel sudo top-100 UDP scan, then follows up 161/udp when observed. If using `sudo autorecon` directly, run `./install.sh` first so root's copy matches. |
| **Extended `snmpwalk` is installed (2026-11-04).** The active `~/.local/share/AutoRecon/plugins/snmpwalk.py` is now your extended version (23 walks: full `.1` tree, system, interfaces, IP/route/ARP tables, UDP ports, process parameters, real installed-software OID, LanMgr domain/shares, NET-SNMP-EXTEND objects/output, UCD exec/process tables, plus the 8 stock walks). Verified against a local test agent: the extend walk captured a seeded credential the stock first walk missed. Stock copy kept as `snmpwalk.py.stock-2026-11-04`; source copy unchanged in `$TOOLS/autorecon/…/default-plugins/`. | Process arguments, accounts and extend output often hold credentials. | It runs only on **udp/161** after the **root** UDP scan finds SNMP, with community `public` and SNMP v1; the full `.1` walk can take many minutes over the VPN and runs before the extend walks. Fallback by hand with the community you found: `snmpbulkwalk -v2c -c COMMUNITY "$IP" 1.3.6.1.4.1.8072.1.3.2` and `snmpbulkwalk -v2c -c COMMUNITY "$IP" .1 > snmp-full.txt`. Restore stock: `cp ~/.local/share/AutoRecon/plugins/snmpwalk.py.stock-2026-11-04 ~/.local/share/AutoRecon/plugins/snmpwalk.py`. |
| **No hostname/domain configured.** `global.domain`, `--vhost-enum.hostname` and `--subdomain-enum.domain` are empty. | Name-based web vhosts and AD DNS checks need a name; redirect hostnames are only reported. | After the first pass, add the scoped name to `/etc/hosts` yourself and rerun with `--vhost-enum.hostname NAME` (web) or `--global.domain corp.local` (AD set). Manual fallback: `ffuf -H "Host: FUZZ.NAME"` from the Web card. |
| **No offline exploit lookup of discovered versions.** | Version → public exploit is the most common standalone foothold route. | **Added:** the `searchsploit-versions` Report plugin writes `scans/_searchsploit_versions.txt` per target from AutoRecon's own Nmap XML. Fallback: `searchsploit --disable-colour --nmap results/IP/scans/xml/_full_tcp_nmap.xml`. |
| **Execution-capable plugins are in the default set** (`smbmap` runs `-x "ipconfig /all"`, `nmap-distccd` requests `cmd=id`, `nmap-irc` includes a backdoor check, `nmap-vnc`/`smb-vulnerabilities` use `unsafe=1`, `nmap-rmi` runs a vulnerability probe, and since 2026-12-10 `nmap-oracle`, whose `oracle-sid-brute` nmap itself declares as categories = {"intrusive", "brute"} even though the plugin is tagged `safe`, and `oracle-scanner`, whose `oscanner` loads a SID wordlist and then attempts `GetAccountHashes` / `GetPrivilegesForAccounts` / `GetPasswordPolicyForAccounts` — credential and privilege retrieval rather than enumeration; `oracle-odat` and `oracle-patator` only add manual command suggestions and have no run method, so they are left in). | Remote command execution or vulnerability probing you did not choose. | AutoRecon adds every plugin slug as a tag, so exclude them by name: `--exclude-tags smbmap,nmap-distccd,nmap-irc,nmap-vnc,nmap-rmi,smb-vulnerabilities,nmap-oracle,oracle-scanner`. Port scans still use `-sC`/`-A`; see the narrow profile in Optional features for a script-free run. **Since 2026-11-05 the same list is set as `exclude-tags` in `config.toml` (kali and root), so it applies however AutoRecon starts; a `--exclude-tags` typed on the command line replaces it, so repeat these names if you pass your own.** |
| **Results are spread across many files.** | Easy to miss a lead under time pressure. | Read in this order: `scans/_patterns.log` (matched CVEs/"VULNERABLE"), `scans/_searchsploit_versions.txt`, the service `*_nmap.txt` files, then `scans/_manual_commands.txt` (suggestions only, not run). |

Recommended exam invocation (TCP + targeted UDP; first-pass settings come from the user config and plugins):

```bash
autorecon-exam --udp "$IP"                                  # add --global.domain "$DOMAIN" for the AD set
# Read the printed run path, then $RUN/IP/_triage.md and $RUN/IP/_coverage.md.
```

## Local additions

*Added 4 November 2026; reworked 5 November 2026 to add only what stock AutoRecon lacks.*

Eight plugins and one launcher were added after the gap review. All are tagged `local-addition` (exclude them together with `--exclude-tags local-addition`). Each was run through AutoRecon against local test services.

| Plugin (slug) | What it does automatically | Why |
|---|---|---|
| NetExec SMB (`netexec-smb`) | RID cycling (`--rid-brute 4000`, option `--netexec-smb.rid-max`) with a null session; guest-account `--shares`, and guest RID cycling when guest logs in; writes `smb_rid_users.txt` | Adds only what stock lacks: enum4linux-ng `-A` has no RID cycling (`-R`) and stock tools never try the guest account (smbmap is excluded). Host facts, null shares and password policy come from stock nmap-smb / enum4linux-ng and are no longer repeated. |
| FTP Anonymous Tree (`ftp-anonymous-tree`) | If anonymous/ftp login works, lists the **whole** tree (depth 6, 3000 entries, 120 s; MLSD, Unix or IIS/MS-DOS listings) to `*_ftp_anon_tree.txt`; downloads nothing | Nmap `ftp-anon` lists only the top folder; footholds are often nested (`/pub/backup/…`). |
| LDAP Anonymous (`ldap-anonymous`) | Once per host (a DC's four LDAP ports would repeat the same dump), unwrapped LDIF (`-o ldif-wrap=no`, so long descriptions stay on one line). Reads the naming context, then, if anonymous bind can read the tree, dumps **all** accounts with paging (sAMAccountName/uid, UPN, description, info, comment, userPassword, memberOf, UAC), computers and groups; writes `ldap_anonymous_usernames.txt` | Stock nmap-ldap already saves the RootDSE and only 20 objects (`ldap-search` maxobjects); passwords left in description/info fields are the lead. |
| Kerberos User Enumeration (`kerberos-user-enumeration`) | `kerbrute userenum --safe` against the DC with `Names/names.txt` (10,713 names; `--kerberos-user-enumeration.wordlist` to change; 25 threads from `config.toml`); domain from `--global.domain`, else saved enum4linux-ng / LDAP output, else LDAP RootDSE, else the NetExec SMB banner; writes `kerberos_valid_users.txt` and `kerberos_asrep_candidates.txt` (plus names from RID cycling / anonymous LDAP) and suggests the AS-REP command. **Format expansion and AS-REP hash requests are off by default.** `--kerberos-user-enumeration.formats` adds the large naming-pattern pass only when justified; `--kerberos-user-enumeration.asrep` requests crackable material and needs its own decision. | Stock nmap-kerberos runs `krb5-enum-users` only with `--global.domain` and a 17-name list, and has no AS-REP check. No passwords are tried (no badPwdCount); it does create 4768 events. Skips with a hint when no domain is known. |
| SNMP Discovered Community Walk (`snmp-discovered-community-walk`) | Reuses the stock onesixtyone result (`*_snmp_onesixtyone.txt`; runs its own only if that plugin was excluded); for each community other than `public` it runs full `.1`, NET-SNMP-EXTEND, process parameters, installed software and user-account walks (v2c bulk, v1 fallback) | Non-default communities are common and your extended `snmpwalk` plugin only uses `public`. Read-only. |
| SysReptor Overview (`sysreptor-overview`) | Writes `<IP>/_sysreptor.json/.md` (OSCP+ v2.1 finding fields: Target Name, IP Address, Target Type guess, Service Enumeration with Port Scan Results / Service Details / Enumeration Results) and `<output>/_sysreptor_overview.json/.md` (Methodologies: Information Gathering list, Service Enumeration table), plus an **Enumeration Commands** block per target (Nmap XML command lines and the `_commands.log` lines behind each result; FTP tree as a `wget --spider` reproduction). Local files only | Feeds the SysReptor **AutoRecon / Nmap import** drag-and-drop plugin (drop the output folder); also writes `_tools_used.md` (what the import will cite) and the pre-cited template text (`template_appendix`); see the reporting guide. |
| Searchsploit Versions (`searchsploit-versions`) | Offline `searchsploit --nmap` on the target's Nmap XML (TCP, plus the launcher's `scans/udp-top100.xml`) | Version → public exploit lead list. |
| Triage Summary (`triage-summary`) | Writes `<target>/_triage.md`: open services with versions, `_patterns.log` hits, Exploit-DB lead count, SNMP communities found by onesixtyone with ready `snmpbulkwalk` commands for non-`public` ones, NET-SNMP-EXTEND line count, anonymous FTP, SMB host facts (from enum4linux-ng / Nmap), null/guest share access and RID-cycled accounts, Kerberos users and no-pre-auth accounts, LDAP naming context and anonymous-bind description/info fields, UDP reminder | One page to read first under time pressure. Built only from saved files. |
| HTTP Cookies (`http-cookies`) | Records cookie names and attribute names; cookie values are omitted. | Review the saved header context before inferring behavior from a cookie name. |
| HTTP Authenticated Pass (`http-auth`) | Disabled because the previous implementation retained session values. | Historical catalog entry only; do not use it as an active login workflow. |
**Launcher:** `autorecon-exam [--udp] IP [options]` runs AutoRecon with `--exclude-tags smbmap,nmap-distccd,nmap-irc,nmap-vnc,nmap-rmi,smb-vulnerabilities,nmap-oracle,oracle-scanner`, writes to `$OSCP_EVIDENCE_DIR/autorecon` (or `~/exam/evidence/<profile>/autorecon`), and with `--udp` also runs `sudo nmap -sU -sV --top-ports 100` and, if 161/udp is open, re-runs AutoRecon on that service with the SNMP plugins (your extended snmpwalk, discovered-community walks, onesixtyone) — no root needed for that step. It prints the `_triage.md` path at the end.

**Authenticated launcher:** disabled. Use independently reviewed evidence that omits session values.

### Plugin fixes

Problems found by reading saved scan output, and the change made for each.

| Plugin | Problem | Change |
|---|---|---|
| Subdomain Enumeration | Failed on every run: gobuster 3.8 renamed `-d` and `-r` | Uses `--domain` / `--resolver`; a domain without a dot is refused with a message |
| NetExec SMB | Wrote 1-byte files on Windows hosts: it attached to 139/tcp (or 137/udp) and `run_once` kept it off 445 | Runs on 445 only; warns when NetExec prints nothing |
| Kerberos User Enumeration | A first-name list cannot match accounts named in a `first.last` style | Review observed account naming and then opt in to about 307,500 `first.last`, `f.last`, `flast` candidates with `--kerberos-user-enumeration.formats`. Triage explains a zero result; a large name search is not the default first pass. |
| Web plugins | Directory buster, nikto, whatweb and vhost fuzzing ran on the WinRM listeners (5985, 47001) and found nothing | Ports 5985, 5986 and 47001 are excluded from them |
| Virtual Host Enumeration | Ran with a single-label `--global.domain` (no dot) and wrote empty files | A single-label domain is ignored with a warning |
| SMBClient, LDAP Anonymous | A refused null session was logged as an error on almost every host | Expected refusals no longer reach `_errors.log` |
| Searchsploit Versions | Hundreds of rows per host, mostly generic product-name matches | Looks up only services with a version number, most specific query first, 25 rows per service |
| Coverage Summary | Flagged failures without a next step; a host with no TCP result looked quiet | Adds the rerun command for each failed output, lists outputs of 0-1 bytes and zero-hit directory runs, and marks a host with no open TCP port as a suspect scan |
| Triage Summary | Showed only the server banner for web ports | Adds a Web section (status, title, non-static paths per port), a Web cookies section and an Unrecognised services section |
| Unmatched Service Probe (`unmatched-service`, new) | A custom service was only noted as unmatched | Records the banner and answers to five bounded probes for service names outside its known-name list; other plugins may also have touched the port |

### Additions (first set)

| Plugin (slug) | What it does | Why |
|---|---|---|
| Dynamic RPC collapse (change to `nmap-msrpc`, `rpcclient`, `rpcdump`, `get-arch`, Triage, SysReptor) | Ports 49152 and above are no longer scanned or listed one by one; the triage and SysReptor tables show one row such as "49664–49700/tcp (8 ports) msrpc (dynamic)". The Ports Open list stays complete | Each dynamic port produced its own files, table rows and manual-command entries, all saying "Microsoft Windows RPC"; the endpoint dump on 135/tcp already names every one |
| Names Harvest (`names-harvest`, Report) | Offline. Collects hostnames and domains (certificates, NTLM info, LDAP, redirects), e-mail addresses and account names (RID cycling, LDAP, kerbrute, e-mail local parts) from the saved output into `<target>/_names.md` with a ready `/etc/hosts` line and the `--global.domain` rerun commands; lists in `scans/_harvest_*.txt` | Certificates and pages often leak host names, internal domains and e-mail addresses; nothing collected them |
| HTTP Crawl (`http-crawl`) | katana, depth 3, 5 fetchers, 20 requests/s, 3 minutes, same host, JavaScript endpoints included, duplicate-content filter off so parameterised links are kept; GET only, no forms filled. `*_crawl_summary.txt` lists parameter names and non-static pages | Directory busting guesses names; the crawl finds what pages link to (`?id=`, API calls in scripts, oddly named files) |
| SMB Share Listing (`smb-share-listing`) | For null and guest sessions: share list, then `recurse; ls` of every non-administrative share (180 s and 4,000 lines per share). `*_shares_summary.txt` marks readable shares and the paths whose names suggest configuration, credentials or scripts. Nothing is downloaded | A null-readable share was recorded by name only; smbmap, which would have listed it, is excluded because it can execute commands |
| Mail Enumeration (`mail-enum`) | IMAP and POP3 without credentials: banner, CAPABILITY / CAPA (SASL mechanisms, STARTTLS/STLS, LOGINDISABLED), and the IMAP ID reply (server name and version). No USER, PASS, LOGIN or AUTHENTICATE is sent. Absence of `LOGINDISABLED` does not prove a cleartext login works. `*_imap_enum.txt` / `*_pop3_enum.txt` end in a Findings list that triage copies into a Mail section | POP3 and IMAP got one Nmap file each; the stock plugins have no mail enumeration beyond Nmap scripts |
**SysReptor report plugin:** the Tools and Custom Scripts citation table now lists the seven new plugins; the Enumeration Results of each target gain one line per new result (cookies set and flagged, paths only reachable when logged in, crawl parameters, readable share contents, IMAP/POP3 facts, unrecognised services, harvested names), and the Enumeration Commands block shows the curl, whatweb, feroxbuster, katana, nikto and smbclient lines behind them plus one-line reproductions for the in-process checks. **Citations: pre-cited template + per-scan import.** Each scan's `_sysreptor*.json` cites only the custom and modified plugins that produced output on its targets (detected from their saved files and AutoRecon's per-plugin Markdown report pages) — a plugin that never fired, such as `mail-enum` on a host without mail, is left out. The SysReptor drag-and-drop import adds those rows and source entries to the appendix and keeps the ones from earlier scans. Everything that does not depend on a scan is pre-cited in the SysReptor template instead: adlow, adhigh, adreport.py, hostgen, ident-query, AutoRecon itself and its configuration changes, with full source and hashes (`sysreptor-push template` rebuilds it from the current files). Each output folder gets `_tools_used.md`: how to drop it into SysReptor and what its import will cite. Details: reporting guide, *Custom code citation*.

All five were run against local test services.

### Additions (second set): surfacing saved facts and six more plugins

Triage report, new **Host facts** section built from files already saved: OS from SMB discovery with the Windows build number mapped to its release (from the RDP/SMB NTLM `Product_Version`), Nmap clock skew with the Kerberos warning above five minutes, the RPC interfaces of interest from the port-135 endpoint dump (spooler, EFS, service control, scheduler, SAM, directory replication, Netlogon and the coercion-related ones, each with one line on what it means), and the null-session password policy with the lockout threshold called out. The Web section now starts each port with an **Open these first** line (manager, phpinfo, server-status, .git, .env, backups, configs, logins, uploads, consoles, API docs and similar) and embeds the start-page screenshot.

| Plugin (slug) | What it does | Why |
|---|---|---|
| VNC Info safe (`vnc-info-safe`) | Nmap `vnc-info` only (category safe): protocol version and security types; a pattern flags security type `None` | The stock `nmap-vnc` is excluded because its wildcard runs unsafe scripts; `None` means no password is needed |
| RMI Registry safe (`rmi-registry-safe`) | Nmap `rmi-dumpregistry` only: bound objects and their endpoints; a pattern flags JMX | The stock `nmap-rmi` is excluded because it also runs the class-loader vulnerability probe |
| TFTP File Enumeration (`tftp-enum`) | Pure-Python read requests for about 280 likely names (a short list of exam-relevant configuration files, then Nmap's `tftplist.txt`); keeps only the first data block and cancels the transfer; stops after 25 silent names; writes `tftp_found_files.txt` | Stock records a banner only; Nmap's `tftp-enum` is tagged intrusive and excluded |
| CMS Scan (`cms-scan`) | Detects Drupal, Joomla, SilverStripe and Moodle from a few GETs, then runs `droopescan scan <cms>` (8 threads, GET only) | Only WordPress had a follow-up; droopescan was installed and unused |
| Exposed API Check (`exposed-api`) | A bounded set of GETs per web port recognises Elasticsearch, CouchDB, Docker Engine API, etcd, Consul, Kibana, Jenkins and Spring Boot actuator, then saves responses from selected endpoints (indices, databases, containers, jobs, `/script`, `/actuator/env`). It does not request `/actuator/heapdump` automatically | Responses can contain secrets and a reachable endpoint alone does not prove administrative capability |
| Web Screenshot (`web-screenshot`) | One gowitness screenshot (headless Chromium, `--chrome-path /usr/bin/chromium`, no download) of each web port's start page, saved as `*_screenshot.png` and embedded in `_triage.md` | A picture answers "what is this port" faster than curl output; every web port becomes visible |

The SysReptor report cites the six and adds one Enumeration Results line per result (TFTP files that exist, CMS and possible versions, API products reachable, screenshot count, VNC without authentication). TFTP, CMS, API and screenshot were run against local mock services; VNC and RMI were not tested against a live server (the commands are single Nmap scripts).

### Additions (third set): breadth for any engagement

| Change | What it does | Why |
|---|---|---|
| Nmap Safe Scripts for long-tail services (`nmap-safe-extra`) | One table of about 45 service names (PostgreSQL, X11, MQTT, AMQP, memcached, RTSP, AFP, iSCSI, DB2, Hadoop, HBase, IPMI, JDWP, rusers, TN3270, XMPP, WebLogic T3, Erlang epmd, DICT, Gopher, Flume, Ganglia, rpcap, SSTP, WS-Discovery, Citrix, Docker, CouchDB, TeamSpeak, Ventrilo, Bitcoin, Riak, Voldemort, VMware, IKE, UPnP/SSDP, ZooKeeper, Kafka, NATS, whois, ident, r-services, ActiveMQ, OpenVPN, SOCKS) each with the safe NSE scripts that exist for it, or the banner plus the right manual command. Patterns flag X11 access granted, JDWP answering, Docker answering, "no authentication" | Stock AutoRecon leaves these as "unmatched"; most have a safe script that answers the only question that matters (open? version? what is behind it?) |
| HTTP Sensitive Files (`http-sensitive-files`) | About 80 content-verified GETs: .git/.svn/.hg metadata, .env and config files, backups and SQL dumps, phpinfo and server-status, dependency manifests, Docker and CI files, API descriptions, consoles. Learns the server's "not found" shape from a random path first, so wildcard 200s are ignored; a hit needs the body to match what that file must contain | Directory busting lists names; this proves content, which is what turns a 200 into a lead |
| Engagement Overview (`engagement-overview`, Report) | `<output>/_overview.md` across all targets: matrix (host name, OS/build, role, ports, web ports, coverage flags), cross-target observations (same web application on several hosts, same Windows build, DC plus members, mixed estate, lockout thresholds), merged names (`_all_hostnames.txt`, `_all_users.txt`, `_all_emails.txt`, a hosts-file block) and `_rerun_with_domain.sh` for targets scanned without `--global.domain` | Per-target pages do not show what repeats across hosts, which is where credential reuse and shared footholds come from |
| MSSQL plugin matches the SQL Browser (`ms-sql-m`, 1434/udp) | `ms-sql-info` over the browser lists instances and versions | Was unmatched before |
| Run-time bounds | nikto `-maxtime 20m`, feroxbuster `--time-limit 45m`, ffuf vhost `-maxtime 900` | One slow web port no longer holds the whole run |
| Global patterns (`global.toml`) | Anonymous/guest access allowed, directory listing, SMBv1, SMB signing not required, PUT/DELETE allowed, risky methods, WebDAV, `no_root_squash`, X11 access, credential-looking strings, private-key material, "default credentials" mentions | One `_patterns.log` line whichever plugin saw it |

Tested against local mock services (a site with `.git/HEAD`, `.env` and `web.config`; a catch-all 200 site, which produced no false hits; a closed PostgreSQL port for the command path) and by regenerating the overview over the mock results.

The enabled screenshot plugin loads each web start page in Chromium, which can follow redirects and fetch third-party assets. Verify that behavior remains in scope. Password guessing or spraying and NFS mounting are outside this automatic enumeration set. Your extended `snmpwalk` plugin is unchanged; the community plugin complements it. Both SNMP plugins need udp/161 to be found: run AutoRecon with `sudo` (or `autorecon-exam --udp`).

### Output layout: one folder per box (10 December 2026)

`config.toml` now writes results into the directory you run from, in a single folder:

```
cd ~/exam/boxes/10.10.10.5 && autorecon 10.10.10.5
#  ->  ./Scan_Results/   scans, the port folders, xml/, and every report file
```

Four settings do it: `output = '.'`, `single-target = true`, `only-scans-dir = true` and `results-dir-name = 'Scan_Results'`. The last is a local addition; stock AutoRecon hardcodes `scans`. Work one box per directory, because single-target mode means the run owns the directory it is started in.

Three changes to AutoRecon itself support that layout, and four to the report plugins:

- `--results-dir-name` added as a configurable key, default `scans`, so nothing changes unless it is set.
- `--single-target` and `--only-scans-dir` became negatable (`--no-single-target`, `--no-only-scans-dir`). Stock AutoRecon declares every boolean `store_true`, which means a `true` in `config.toml` can never be cleared for one run; `autorecon-exam` needs exactly that.
- `--only-scans-dir` now also points `basedir` at the results folder, and keeps `notes.txt`, `local.txt` and `proof.txt`, which stock AutoRecon drops entirely under that flag. Report output lands with the scans instead of beside them.
- `reporting-triage`, `reporting-names`, `reporting-sysreptor` and `engagement-overview` took the per-target base from `dirname(scandir)`; they now use `target.basedir`, and the paths they print inside the generated pages follow the real folder name instead of a hardcoded `scans/`.

`autorecon-exam` is unaffected. It passes `--no-single-target --no-only-scans-dir --results-dir-name scans`, so its evidence tree stays `<out>/<IP>/scans/...` with `<out>/<IP>/_triage.md`, which is what this guide and the SysReptor import expect.

Verified on 10 December against localhost: a scan whose run directory held `Scan_Results` and nothing else, and a report-only run in each mode, where the stock tree reproduced exactly.

**`sudo autorecon` needs the same engine, or neither half.** Root has its own config, its own plugins directory and its own copy of the package in `/opt/super-autorecon/venv`. The two settings `only-scans-dir` and `results-dir-name` are the reason the config must never be synced to root on its own: an engine that does not know `results-dir-name` ignores it and leaves `basedir` above the results folder, so the report files land beside it instead of in it. `./install.sh` installs both together; the root part alone is:

```bash
sudo sh ./install.sh --root
```

Since 10 December 2026 this is the Super-AutoRecon fork, which carries the layout changes in its own engine rather than as a patch over upstream 2.0.36. It installs the fork into a root-owned virtualenv, points `/usr/bin/autorecon` at it (diverting a distribution package's file with `dpkg-divert`, so `apt upgrade` does not undo it), then refreshes root's plugins, config and wordlists and makes them root-owned. Re-check with `sudo autorecon --version` or `sudo autorecon --help | grep -c results-dir-name`.

## Per-plugin review

The following entries explain the **92 files in the November 9 snapshot**. The JSON provides source expressions for that snapshot; its hashes and line numbers can be stale after edits. See the [current additions and inventory](field-autorecon-current.html) for all current source files. Computed Python expressions in the JSON are evidence, not copy-paste commands. A fallback should answer the same narrow question.

### Bruteforce FTP (`bruteforce-ftp`)

Writes Hydra/Medusa FTP credential-guessing suggestions; it does not run them.

**Type:** ServiceScan · **Tags:** `default`, `ftp` · **Review:** `manual-suggestions-only`

**Automatic behavior:** No shell/HTTP calls extracted from run(); local report/note writing may still occur.

**Manual suggestions:** Bruteforce logins: These are not automatically run.

**Cautions:** Suggestions can cause lockouts and high traffic. No automatic guessing occurs in this plugin, but generated commands are not permission to run it.

**Fallback:** Validate one known authorized credential manually with the protocol client. Only plan credential guessing after reviewing scope, policy and lockout behavior.

**Source:** `~/.local/share/AutoRecon/plugins/bruteforce-ftp.py` · SHA-256 `bb9b3682d7444db4f800751eb9d7de2704e8ed9879f6efc72599b9ff7dce5e8d`

### Bruteforce HTTP (`bruteforce-http`)

Writes HTTP authentication/form guessing examples requiring manual adaptation; it does not run them.

**Type:** ServiceScan · **Tags:** `default`, `http` · **Review:** `manual-suggestions-only`

**Automatic behavior:** No shell/HTTP calls extracted from run(); local report/note writing may still occur.

**Manual suggestions:** Credential bruteforcing commands (don't run these without modifying them): These are not automatically run.

**Cautions:** Suggestions can cause lockouts and high traffic. No automatic guessing occurs in this plugin, but generated commands are not permission to run it.

**Fallback:** Validate one known authorized credential manually with the protocol client. Only plan credential guessing after reviewing scope, policy and lockout behavior.

**Source:** `~/.local/share/AutoRecon/plugins/bruteforce-http.py` · SHA-256 `50286ba376530a2fa99e4db2fc9c6b5b633a377c18a1ff1fa718d309add48548`

### Bruteforce RDP (`bruteforce-rdp`)

Writes Hydra/Medusa RDP credential-guessing suggestions; it does not run them.

**Type:** ServiceScan · **Tags:** `default`, `rdp` · **Review:** `manual-suggestions-only`

**Automatic behavior:** No shell/HTTP calls extracted from run(); local report/note writing may still occur.

**Manual suggestions:** Bruteforce logins: These are not automatically run.

**Cautions:** Suggestions can cause lockouts and high traffic. No automatic guessing occurs in this plugin, but generated commands are not permission to run it.

**Fallback:** Validate one known authorized credential manually with the protocol client. Only plan credential guessing after reviewing scope, policy and lockout behavior.

**Source:** `~/.local/share/AutoRecon/plugins/bruteforce-rdp.py` · SHA-256 `b86eecebd9ec749d6210c35fe74b6d414aef876175dee50cc5f6e95aef19bf63`

### Bruteforce SMB (`bruteforce-smb`)

Writes a legacy CrackMapExec SMB guessing command; it does not run it.

**Type:** ServiceScan · **Tags:** `default`, `safe`, `active-directory` · **Review:** `manual-suggestions-only`

**Automatic behavior:** No shell/HTTP calls extracted from run(); local report/note writing may still occur.

**Manual suggestions:** Bruteforce SMB These are not automatically run.

**Cautions:** Generated command uses legacy crackmapexec, which is not installed here; nxc options require a separate review. Suggestions can cause lockouts and high traffic. No automatic guessing occurs in this plugin, but generated commands are not permission to run it.

**Fallback:** Validate one known authorized credential manually with the protocol client. Only plan credential guessing after reviewing scope, policy and lockout behavior.

**Source:** `~/.local/share/AutoRecon/plugins/bruteforce-smb.py` · SHA-256 `f080b7efd8fd0cc5b2cd571e11e2e3efb116a7da83f44b49163e02393fd3fe23`

### Bruteforce SSH (`bruteforce-ssh`)

Writes Hydra/Medusa SSH guessing suggestions; it does not run them.

**Type:** ServiceScan · **Tags:** `default`, `ssh` · **Review:** `manual-suggestions-only`

**Automatic behavior:** No shell/HTTP calls extracted from run(); local report/note writing may still occur.

**Manual suggestions:** Bruteforce logins: These are not automatically run.

**Cautions:** Suggestions can cause lockouts and high traffic. No automatic guessing occurs in this plugin, but generated commands are not permission to run it.

**Fallback:** Validate one known authorized credential manually with the protocol client. Only plan credential guessing after reviewing scope, policy and lockout behavior.

**Source:** `~/.local/share/AutoRecon/plugins/bruteforce-ssh.py` · SHA-256 `e2467a3877ad0184727d00e8344b6bc861a43fd0331441bfe5d867bb379367c6`

### Known Security (`known-security`)

Fetches /.well-known/security.txt to identify published security-contact information.

**Type:** ServiceScan · **Tags:** `default`, `safe`, `http` · **Review:** `active-enumeration`

**Automatic behavior (source templates; not copy-paste commands):**

```text
curl -sSikf {http_scheme}://{addressv6}:{port}/.well-known/security.txt
```

**Cautions:** Active queries still contact the target and may expose sensitive data. Confirm scope and request behavior; a source review is not official exam approval.

**Fallback:** Use curl manually on /.well-known/security.txt or inspect it in the browser.

**Source:** `~/.local/share/AutoRecon/plugins/curl-known-security.py` · SHA-256 `e605e63a86c8a4c40b06a602def1ee388a7885a6713e0a790e92ec60b74089cd`

### Curl Robots (`curl-robots`)

Fetches /robots.txt for disclosed paths and crawler directives.

**Type:** ServiceScan · **Tags:** `default`, `safe`, `http` · **Review:** `active-enumeration`

**Automatic behavior (source templates; not copy-paste commands):**

```text
curl -sSikf {http_scheme}://{addressv6}:{port}/robots.txt
```

**Cautions:** Active queries still contact the target and may expose sensitive data. Confirm scope and request behavior; a source review is not official exam approval.

**Fallback:** Use curl manually on /robots.txt; treat entries as clues, not authorization.

**Source:** `~/.local/share/AutoRecon/plugins/curl-robots.py` · SHA-256 `55f943d487b70a5956a469bafd55018d4ac68372a009da7edba9a9ca36954ba1`

### Curl (`curl`)

Fetches response headers and body for the configured HTTP path.

**Type:** ServiceScan · **Tags:** `default`, `safe`, `http` · **Review:** `active-enumeration`

**Automatic behavior (source templates; not copy-paste commands):**

```text
'curl -sSik {http_scheme}://{addressv6}:{port}' + self.get_option('path')
```

**Options:** `--curl.path`. Defaults/details are in the JSON catalog.

**Cautions:** Active queries still contact the target and may expose sensitive data. Confirm scope and request behavior; a source review is not official exam approval.

**Fallback:** Use curl -i or browser developer tools for one scoped URL.

**Source:** `~/.local/share/AutoRecon/plugins/curl.py` · SHA-256 `0b3ffcae27764fb1540547bba4089d5436d53cdd97426c73d5618befffcb48b2`

### Directory Buster (`dirbuster`)

Runs the selected web-content discovery tool against wordlist paths and extensions; may recurse or follow redirects.

**Type:** ServiceScan · **Tags:** `default`, `safe`, `long`, `http` · **Review:** `active-enumeration`

**Automatic behavior (source templates; not copy-paste commands):**

```text
'feroxbuster -u {http_scheme}://{addressv6}:{port}/ -t ' + str(self.get_option('threads')) + ' -w ' + wordlist + ' -x "' + self.get_option('ext') + '" -v -k ' + ('' if self.get_option('recursive') else '-n ') + '-q -e -r -o "{scandir}/{protocol}_{port}_{http_scheme}_feroxbuster_' + name + '.txt"' + (' ' + self.get_option('extras') if self.get_option('extras') else '') / 'gobuster dir -u {http_scheme}://{addressv6}:{port}/ -t ' + str(self.get_option('threads')) + ' -w ' + wordlist + ' -e -k -x "' + self.get_option('ext') + '" -z -r -o "{scandir}/{protocol}_{port}_{http_scheme}_gobuster_' + name + '.txt"' + (' ' + self.get_option('extras') if self.get_option('extras') else '') / 'dirsearch -u {http_scheme}://{address}:{port}/ -t ' + str(self.get_option('threads')) + ' -e "' + self.get_option('ext') + '" -f -q -F ' + ('-r ' if self.get_option('recursive') else '') + '-w ' + wordlist + ' --format=plain -o "{scandir}/{protocol}_{port}_{http_scheme}_dirsearch_' + name + '.txt"' + (' ' + self.get_option('extras') if self.get_option('extras') else '') / 'ffuf -u {http_scheme}://{addressv6}:{port}/FUZZ -t ' + str(self.get_option('threads')) + ' -w ' + wordlist + ' -e "' + dot_extensions + '" -v -r ' + ('-recursion ' if self.get_option('recursive') else '') + '-noninteractive' + (' ' + self.get_option('extras') if self.get_option('extras') else '') + ' | tee {scandir}/{protocol}_{port}_{http_scheme}_ffuf_' + name + '.txt' / 'dirb {http_scheme}://{addressv6}:{port}/ ' + wordlist + ' -l ' + ('' if self.get_option('recursive') else '-r ') + '-S -X ",' + dot_extensions + '" -f -o "{scandir}/{protocol}_{port}_{http_scheme}_dirb_' + name + '.txt"' + (' ' + self.get_option('extras') if self.get_option('extras') else '')
```

**Manual suggestions:** (feroxbuster) Multi-threaded recursive directory/file enumeration for web servers using various wordlists:; (gobuster v3) Multi-threaded directory/file enumeration for web servers using various wordlists:; (dirsearch) Multi-threaded recursive directory/file enumeration for web servers using various wordlists:; (ffuf) Multi-threaded recursive directory/file enumeration for web servers using various wordlists:; (dirb) Recursive directory/file enumeration for web servers using various wordlists: These are not automatically run.

**Options:** `--dirbuster.tool`, `--dirbuster.wordlist`, `--dirbuster.threads`, `--dirbuster.ext`, `--dirbuster.recursive`, `--dirbuster.extras`. Defaults/details are in the JSON catalog.

**Cautions:** Recursion, extensions, multiple wordlists and redirects can expand traffic substantially. --dirbuster.extras injects additional tool options and must be reviewed separately.

**Fallback:** Use a single familiar ffuf, Gobuster or Feroxbuster invocation with a small wordlist, low concurrency and no cross-host redirect following.

**Source:** `~/.local/share/AutoRecon/plugins/dirbuster.py` · SHA-256 `fb6e46939fd7399051deaf91a9bfe734f281e0fc679d8e3a0bdfceb9987a8107`

### DNS Reverse Lookup (`dns-reverse-lookup`)

Asks the target DNS server for the target address PTR record.

**Type:** ServiceScan · **Tags:** `default`, `safe`, `dns` · **Review:** `active-enumeration`

**Automatic behavior (source templates; not copy-paste commands):**

```text
dig -p {port} -x {address} @{address}
```

**Cautions:** Active queries still contact the target and may expose sensitive data. Confirm scope and request behavior; a source review is not official exam approval.

**Fallback:** Use dig -x against the intended scoped resolver.

**Source:** `~/.local/share/AutoRecon/plugins/dns-reverse-lookup.py` · SHA-256 `33a0da64ecbb67c5bf6f9f5f1422f71778606ea53885e798a18c0e360806f760`

### DNS Zone Transfer (`dns-zone-transfer`)

Attempts DNS AXFR; when a domain is configured it also asks for that zone.

**Type:** ServiceScan · **Tags:** `default`, `safe`, `dns` · **Review:** `active-enumeration`

**Automatic behavior (source templates; not copy-paste commands):**

```text
dig AXFR -p {port} @{address} / 'dig AXFR -p {port} @{address} ' + self.get_global('domain') / dig AXFR -p {port} @{address} {address}
```

**Cautions:** Active queries still contact the target and may expose sensitive data. Confirm scope and request behavior; a source review is not official exam approval.

**Fallback:** Use one explicitly named dig AXFR request after confirming that zone is in scope.

**Source:** `~/.local/share/AutoRecon/plugins/dns-zone-transfer.py` · SHA-256 `594f93c0d1a69511b510fc2bfbb97f8b9fc4d21e85972b23d681c2c7c7dcbc10`

### DnsRecon Bruteforce Subdomains (`dnsrecon-brute`)

Writes a dnsrecon subdomain wordlist-enumeration suggestion; it does not run it.

**Type:** ServiceScan · **Tags:** `default`, `safe`, `long`, `dns` · **Review:** `manual-suggestions-only`

**Automatic behavior:** No shell/HTTP calls extracted from run(); local report/note writing may still occur.

**Manual suggestions:** Use dnsrecon to bruteforce subdomains of a DNS domain. These are not automatically run.

**Cautions:** Active queries still contact the target and may expose sensitive data. Confirm scope and request behavior; a source review is not official exam approval.

**Fallback:** Use dig on known scoped names before a small deliberate DNS wordlist test.

**Source:** `~/.local/share/AutoRecon/plugins/dnsrecon-subdomain-bruteforce.py` · SHA-256 `52fd43ef26f11b26759907e7d3736b09d1afd7e6bec967611dbd72e93e5aad25`

### DnsRecon Default Scan (`dnsrecon`)

Runs dnsrecon against the configured domain and target DNS server; otherwise leaves a manual suggestion.

**Type:** ServiceScan · **Tags:** `default`, `safe`, `dns` · **Review:** `active-enumeration`

**Automatic behavior (source templates; not copy-paste commands):**

```text
'dnsrecon -n {address} -d ' + self.get_global('domain') + ' 2>&1'
```

**Manual suggestions:** Use dnsrecon to automatically query data from the DNS server. You must specify the target domain name. These are not automatically run.

**Cautions:** Active queries still contact the target and may expose sensitive data. Confirm scope and request behavior; a source review is not official exam approval.

**Fallback:** Query A/AAAA/MX/NS/SOA records individually with dig against the scoped resolver.

**Source:** `~/.local/share/AutoRecon/plugins/dnsrecon.py` · SHA-256 `8c819c9fe66533d6d5b0e3fd9a2c038e8a5ec78b113b3fbe6c58d69e9c38a7f7`

### Enum4Linux (`enum4linux`)

Runs the selected enum4linux or enum4linux-ng enumeration bundle for SMB/LDAP/NetBIOS information.

**Type:** ServiceScan · **Tags:** `default`, `safe`, `active-directory` · **Review:** `active-enumeration`

**Automatic behavior (source templates; not copy-paste commands):**

```text
enum4linux -a -M -l -d {address} 2>&1 / enum4linux-ng -A -d -v {address} 2>&1
```

**Options:** `--enum4linux.tool`. Defaults/details are in the JSON catalog.

**Cautions:** Active queries still contact the target and may expose sensitive data. Confirm scope and request behavior; a source review is not official exam approval.

**Fallback:** Use smbclient for share listing and individual rpcclient/ldapsearch queries.

**Source:** `~/.local/share/AutoRecon/plugins/enum4linux.py` · SHA-256 `7571d35dfd34b92aea36a3f0f4d5e44f720f6c12b8b5a7167c13d3121d72a5e8`

### get-arch (`get-arch`)

Uses Impacket RPC architecture probing to distinguish endpoint architecture.

**Type:** ServiceScan · **Tags:** `default`, `safe`, `rpc` · **Review:** `active-enumeration`

**Automatic behavior (source templates; not copy-paste commands):**

```text
impacket-getArch -target {address}
```

**Cautions:** Active queries still contact the target and may expose sensitive data. Confirm scope and request behavior; a source review is not official exam approval.

**Fallback:** Check the known target OS/architecture from existing evidence; RPC architecture alone does not establish OS build.

**Source:** `~/.local/share/AutoRecon/plugins/get-arch.py` · SHA-256 `96db6974cebd6a8c457897cc91dc860db983e629bdd7504217c94bd148cc3d46`

### LDAP Search (`ldap-search`)

Writes an authenticated ldapsearch example with placeholder credentials and base DN; no automatic LDAP dump.

**Type:** ServiceScan · **Tags:** `default`, `safe`, `ldap`, `active-directory` · **Review:** `manual-suggestions-only`

**Automatic behavior:** No shell/HTTP calls extracted from run(); local report/note writing may still occur.

**Manual suggestions:** ldapsearch command (modify before running): These are not automatically run.

**Cautions:** Generated suggestion contains | tee > output and placeholders. Treat it as an outdated sketch; use valid tee syntax and a prompted password.

**Fallback:** Use ldapsearch with -W for prompted password and a specific base/filter; fix the generated tee redirection before adapting it.

**Source:** `~/.local/share/AutoRecon/plugins/ldap-search.py` · SHA-256 `4a60721fd146aa7e85173b9bdb8975091185532f5a159f68dcbb0b6b3f64355f`

### lookupsid (`lookupsid`)

Writes an Impacket SID lookup suggestion for a chosen identity; no automatic execution.

**Type:** ServiceScan · **Tags:** `default`, `safe`, `active-directory` · **Review:** `manual-suggestions-only`

**Automatic behavior:** No shell/HTTP calls extracted from run(); local report/note writing may still occur.

**Manual suggestions:** Lookup SIDs These are not automatically run.

**Cautions:** Active queries still contact the target and may expose sensitive data. Confirm scope and request behavior; a source review is not official exam approval.

**Fallback:** Use scoped ldapsearch for known identities or a deliberate Impacket lookupsid query.

**Source:** `~/.local/share/AutoRecon/plugins/lookup-sid.py` · SHA-256 `6991d4ba210fdeadc9deef5a9e98d78e2ec019dfc8970f285cfbcd1412ec8484`

### nbtscan (`nbtscan`)

Queries NetBIOS names and related host information from the target address.

**Type:** ServiceScan · **Tags:** `default`, `safe`, `netbios`, `active-directory` · **Review:** `active-enumeration`

**Automatic behavior (source templates; not copy-paste commands):**

```text
nbtscan -rvh {ipaddress} 2>&1
```

**Cautions:** Active queries still contact the target and may expose sensitive data. Confirm scope and request behavior; a source review is not official exam approval.

**Fallback:** Use a targeted nmblookup query or previously gathered SMB identity evidence.

**Source:** `~/.local/share/AutoRecon/plugins/nbtscan.py` · SHA-256 `b7bc747c3119feb87a11fc7ed639d77338133f9b09293abd30eb535fa9127d95`

### nikto (`nikto`)

Runs a web-server test set with an exclusion-style tuning string; a broader untuned command is also suggested.

**Type:** ServiceScan · **Tags:** `default`, `safe`, `long`, `http` · **Review:** `active-enumeration`

**Automatic behavior (source templates; not copy-paste commands):**

```text
nikto -ask=no -Tuning=x4567890ac -nointeractive -host {http_scheme}://{address}:{port} 2>&1 | tee "{scandir}/{protocol}_{port}_{http_scheme}_nikto.txt"
```

**Manual suggestions:** (nikto) old but generally reliable web server enumeration tool: These are not automatically run.

**Cautions:** Automatic tuning and the suggested untuned command differ. Do not assume that manually copying its suggestion repeats the same checks.

**Fallback:** Inspect a chosen URL in Burp Community Repeater or curl; use individually understood checks.

**Source:** `~/.local/share/AutoRecon/plugins/nikto.py` · SHA-256 `37921762bd6ea52f3e9f9561d058efa3b7607d2a93af29a19f097bd2f44ef014`

### Nmap AJP (`nmap-ajp`)

Runs Nmap NSE checks for AJP service and TLS. The exact automatic command template is included below.

**Type:** ServiceScan · **Tags:** `default`, `safe`, `ajp` · **Review:** `review-script-set`

**Automatic behavior (source templates; not copy-paste commands):**

```text
nmap {nmap_extra} -sV -p {port} --script="banner,(ajp-* or ssl*) and not (exploit or intrusive or brute or broadcast or dos or external or fuzzer)" -oN "{scandir}/{protocol}_{port}_ajp_nmap.txt" -oX "{scandir}/xml/{protocol}_{port}_ajp_nmap.xml" {address}
```

**Cautions:** NSE wildcards expand according to the installed script database. Excluding brute/broadcast/dos/external/fuzzer does not exclude all exploit, intrusive, auth or vuln behavior. Review the expanded script list and source.

**Fallback:** Use manual Nmap -sV on the identified port with no scripts first; add only individually reviewed, explicitly named NSE scripts for AJP service and TLS.

**Source:** `~/.local/share/AutoRecon/plugins/nmap-ajp.py` · SHA-256 `5990a453b425dc7c13feabead27199de5ed66828924603ddfc62bdd8c5865c8a`

### Nmap Cassandra (`nmap-cassandra`)

Runs Nmap NSE checks for Cassandra database and TLS. The exact automatic command template is included below.

**Type:** ServiceScan · **Tags:** `default`, `safe`, `cassandra` · **Review:** `review-script-set`

**Automatic behavior (source templates; not copy-paste commands):**

```text
nmap {nmap_extra} -sV -p {port} --script="banner,(cassandra* or ssl*) and not (exploit or intrusive or brute or broadcast or dos or external or fuzzer)" -oN "{scandir}/{protocol}_{port}_cassandra_nmap.txt" -oX "{scandir}/xml/{protocol}_{port}_cassandra_nmap.xml" {address}
```

**Cautions:** NSE wildcards expand according to the installed script database. Excluding brute/broadcast/dos/external/fuzzer does not exclude all exploit, intrusive, auth or vuln behavior. Review the expanded script list and source.

**Fallback:** Use manual Nmap -sV on the identified port with no scripts first; add only individually reviewed, explicitly named NSE scripts for Cassandra database and TLS.

**Source:** `~/.local/share/AutoRecon/plugins/nmap-cassandra.py` · SHA-256 `91fd89a5d8608d27dc95cb53cc1b243748c9e71128941797b3bed509be20d6ab`

### Nmap CUPS (`nmap-cups`)

Runs Nmap NSE checks for CUPS printing and TLS. The exact automatic command template is included below.

**Type:** ServiceScan · **Tags:** `default`, `safe`, `cups` · **Review:** `review-script-set`

**Automatic behavior (source templates; not copy-paste commands):**

```text
nmap {nmap_extra} -sV -p {port} --script="banner,(cups* or ssl*) and not (exploit or intrusive or brute or broadcast or dos or external or fuzzer)" -oN "{scandir}/{protocol}_{port}_cups_nmap.txt" -oX "{scandir}/xml/{protocol}_{port}_cups_nmap.xml" {address}
```

**Cautions:** NSE wildcards expand according to the installed script database. Excluding brute/broadcast/dos/external/fuzzer does not exclude all exploit, intrusive, auth or vuln behavior. Review the expanded script list and source.

**Fallback:** Use manual Nmap -sV on the identified port with no scripts first; add only individually reviewed, explicitly named NSE scripts for CUPS printing and TLS.

**Source:** `~/.local/share/AutoRecon/plugins/nmap-cups.py` · SHA-256 `ece70e90404162c0394431fcd2c5f738e775e88b4e5e9f97e3855310fa33389f`

### Nmap distccd (`nmap-distccd`)

Runs Nmap NSE checks for DistCC command-execution vulnerability. The exact automatic command template is included below.

**Type:** ServiceScan · **Tags:** `default`, `safe`, `distccd` · **Review:** `avoid-automatic-execution`

**Automatic behavior (source templates; not copy-paste commands):**

```text
nmap {nmap_extra} -sV -p {port} --script="banner,distcc-cve2004-2687" --script-args="distcc-cve2004-2687.cmd=id" -oN "{scandir}/{protocol}_{port}_distcc_nmap.txt" -oX "{scandir}/xml/{protocol}_{port}_distcc_nmap.xml" {address}
```

**Cautions:** Automatically requests remote command execution (cmd=id). Exclude from an exam enumeration profile; this is not a passive version check.

**Fallback:** Use manual Nmap -sV on the identified port with no scripts first; add only individually reviewed, explicitly named NSE scripts for DistCC command-execution vulnerability.

**Source:** `~/.local/share/AutoRecon/plugins/nmap-distccd.py` · SHA-256 `6a72e628e5a6a940be63392529a551c4603c5de613359b07d4f6381716f4bc12`

### Nmap DNS (`nmap-dns`)

Runs Nmap NSE checks for DNS and TLS. The exact automatic command template is included below.

**Type:** ServiceScan · **Tags:** `default`, `safe`, `dns` · **Review:** `review-script-set`

**Automatic behavior (source templates; not copy-paste commands):**

```text
nmap {nmap_extra} -sV -p {port} --script="banner,(dns* or ssl*) and not (exploit or intrusive or brute or broadcast or dos or external or fuzzer)" -oN "{scandir}/{protocol}_{port}_dns_nmap.txt" -oX "{scandir}/xml/{protocol}_{port}_dns_nmap.xml" {address}
```

**Cautions:** NSE wildcards expand according to the installed script database. Excluding brute/broadcast/dos/external/fuzzer does not exclude all exploit, intrusive, auth or vuln behavior. Review the expanded script list and source.

**Fallback:** Use manual Nmap -sV on the identified port with no scripts first; add only individually reviewed, explicitly named NSE scripts for DNS and TLS.

**Source:** `~/.local/share/AutoRecon/plugins/nmap-dns.py` · SHA-256 `507cdc99804193b9e2b1e64c145dba398c84e199c739bee357cfe665c42e5a7b`

### Nmap finger (`nmap-finger`)

Runs Nmap NSE checks for Finger user-information. The exact automatic command template is included below.

**Type:** ServiceScan · **Tags:** `default`, `safe`, `finger` · **Review:** `active-enumeration`

**Automatic behavior (source templates; not copy-paste commands):**

```text
nmap {nmap_extra} -sV -p {port} --script="banner,finger" -oN "{scandir}/{protocol}_{port}_finger_nmap.txt" -oX "{scandir}/xml/{protocol}_{port}_finger_nmap.xml" {address}
```

**Cautions:** Active queries still contact the target and may expose sensitive data. Confirm scope and request behavior; a source review is not official exam approval.

**Fallback:** Use manual Nmap -sV on the identified port with no scripts first; add only individually reviewed, explicitly named NSE scripts for Finger user-information.

**Source:** `~/.local/share/AutoRecon/plugins/nmap-finger.py` · SHA-256 `5c8bb3a866db115472c8645882804985c49702d17695ce7ab2b0d04d94ba17d6`

### Nmap FTP (`nmap-ftp`)

Runs Nmap NSE checks for FTP and TLS. The exact automatic command template is included below.

**Type:** ServiceScan · **Tags:** `default`, `safe`, `ftp` · **Review:** `review-script-set`

**Automatic behavior (source templates; not copy-paste commands):**

```text
nmap {nmap_extra} -sV -p {port} --script="banner,(ftp* or ssl*) and not (exploit or intrusive or brute or broadcast or dos or external or fuzzer)" -oN "{scandir}/{protocol}_{port}_ftp_nmap.txt" -oX "{scandir}/xml/{protocol}_{port}_ftp_nmap.xml" {address}
```

**Cautions:** NSE wildcards expand according to the installed script database. Excluding brute/broadcast/dos/external/fuzzer does not exclude all exploit, intrusive, auth or vuln behavior. Review the expanded script list and source.

**Fallback:** Use manual Nmap -sV on the identified port with no scripts first; add only individually reviewed, explicitly named NSE scripts for FTP and TLS.

**Source:** `~/.local/share/AutoRecon/plugins/nmap-ftp.py` · SHA-256 `3ad0a09fc8639153fbf8fa23a08d79c38e356e10be5044e135c2eddc174e7ab7`

### Nmap HTTP (`nmap-http`)

Runs Nmap NSE checks for HTTP and TLS. The exact automatic command template is included below.

**Type:** ServiceScan · **Tags:** `default`, `safe`, `http` · **Review:** `review-script-set`

**Automatic behavior (source templates; not copy-paste commands):**

```text
nmap {nmap_extra} -sV -p {port} --script="banner,(http* or ssl*) and not (exploit or intrusive or brute or broadcast or dos or external or http-slowloris* or fuzzer)" -oN "{scandir}/{protocol}_{port}_{http_scheme}_nmap.txt" -oX "{scandir}/xml/{protocol}_{port}_{http_scheme}_nmap.xml" {address}
```

**Cautions:** NSE wildcards expand according to the installed script database. Excluding brute/broadcast/dos/external/fuzzer does not exclude all exploit, intrusive, auth or vuln behavior. Review the expanded script list and source.

**Fallback:** Use manual Nmap -sV on the identified port with no scripts first; add only individually reviewed, explicitly named NSE scripts for HTTP and TLS.

**Source:** `~/.local/share/AutoRecon/plugins/nmap-http.py` · SHA-256 `4a93026e3950b5f4a20298fa7a67543e7aa6b5b2a55428632ed8553d3be60849`

### Nmap IMAP (`nmap-imap`)

Runs Nmap NSE checks for IMAP and TLS. The exact automatic command template is included below.

**Type:** ServiceScan · **Tags:** `default`, `safe`, `imap`, `email` · **Review:** `review-script-set`

**Automatic behavior (source templates; not copy-paste commands):**

```text
nmap {nmap_extra} -sV -p {port} --script="banner,(imap* or ssl*) and not (exploit or intrusive or brute or broadcast or dos or external or fuzzer)" -oN "{scandir}/{protocol}_{port}_imap_nmap.txt" -oX "{scandir}/xml/{protocol}_{port}_imap_nmap.xml" {address}
```

**Cautions:** NSE wildcards expand according to the installed script database. Excluding brute/broadcast/dos/external/fuzzer does not exclude all exploit, intrusive, auth or vuln behavior. Review the expanded script list and source.

**Fallback:** Use manual Nmap -sV on the identified port with no scripts first; add only individually reviewed, explicitly named NSE scripts for IMAP and TLS.

**Source:** `~/.local/share/AutoRecon/plugins/nmap-imap.py` · SHA-256 `136519793275f4a8b338c7c254da3070770e963e716ec1a2517bca668124a8fb`

### Nmap IRC (`nmap-irc`)

Runs Nmap NSE checks for IRC information plus UnrealIRCd backdoor. The exact automatic command template is included below.

**Type:** ServiceScan · **Tags:** `default`, `safe`, `irc` · **Review:** `avoid-automatic-execution`

**Automatic behavior (source templates; not copy-paste commands):**

```text
nmap {nmap_extra} -sV --script irc-botnet-channels,irc-info,irc-unrealircd-backdoor -oN "{scandir}/{protocol}_{port}_irc_nmap.txt" -oX "{scandir}/xml/{protocol}_{port}_irc_nmap.xml" -p {port} {address}
```

**Cautions:** Automatically includes irc-unrealircd-backdoor. Exclude this automatic exploitation-capable check.

**Fallback:** Use manual Nmap -sV on the identified port with no scripts first; add only individually reviewed, explicitly named NSE scripts for IRC information plus UnrealIRCd backdoor.

**Source:** `~/.local/share/AutoRecon/plugins/nmap-irc.py` · SHA-256 `6a8cb244e0fde7c046eed12865fdde4aba9a772782d7cadfaa7f97516f1e30c9`

### Nmap Kerberos (`nmap-kerberos`)

Runs Nmap NSE checks for Kerberos username existence. The exact automatic command template is included below.

**Type:** ServiceScan · **Tags:** `default`, `safe`, `kerberos`, `active-directory` · **Review:** `active-enumeration`

**Automatic behavior (source templates; not copy-paste commands):**

```text
'nmap {nmap_extra} -sV -p {port} --script="banner,krb5-enum-users" --script-args krb5-enum-users.realm="' + self.get_global('domain') + '",userdb="' + self.get_global('username-wordlist') + '" -oN "{scandir}/{protocol}_{port}_kerberos_nmap.txt" -oX "{scandir}/xml/{protocol}_{port}_kerberos_nmap.xml" {address}' / nmap {nmap_extra} -sV -p {port} --script="banner,krb5-enum-users" -oN "{scandir}/{protocol}_{port}_kerberos_nmap.txt" -oX "{scandir}/xml/{protocol}_{port}_kerberos_nmap.xml" {address}
```

**Cautions:** Automatically enumerates candidate usernames. Review wordlist, request volume and environment-specific lockout behavior before use.

**Fallback:** Use manual Nmap -sV on the identified port with no scripts first; add only individually reviewed, explicitly named NSE scripts for Kerberos username existence.

**Source:** `~/.local/share/AutoRecon/plugins/nmap-kerberos.py` · SHA-256 `fa5d8dd47a7ba2ed3509191f71aba22e5aa5186700a2db92e06ddb798a152c47`

### Nmap LDAP (`nmap-ldap`)

Runs Nmap NSE checks for LDAP and TLS. The exact automatic command template is included below.

**Type:** ServiceScan · **Tags:** `default`, `safe`, `ldap`, `active-directory` · **Review:** `review-script-set`

**Automatic behavior (source templates; not copy-paste commands):**

```text
nmap {nmap_extra} -sV -p {port} --script="banner,(ldap* or ssl*) and not (exploit or intrusive or brute or broadcast or dos or external or fuzzer)" -oN "{scandir}/{protocol}_{port}_ldap_nmap.txt" -oX "{scandir}/xml/{protocol}_{port}_ldap_nmap.xml" {address}
```

**Cautions:** NSE wildcards expand according to the installed script database. Excluding brute/broadcast/dos/external/fuzzer does not exclude all exploit, intrusive, auth or vuln behavior. Review the expanded script list and source.

**Fallback:** Use manual Nmap -sV on the identified port with no scripts first; add only individually reviewed, explicitly named NSE scripts for LDAP and TLS.

**Source:** `~/.local/share/AutoRecon/plugins/nmap-ldap.py` · SHA-256 `3af6b988beb6b6fde6b0553aae9a117642c65037b652b2d6ffade7da854f412d`

### Nmap MongoDB (`nmap-mongodb`)

Runs Nmap NSE checks for MongoDB and TLS. The exact automatic command template is included below.

**Type:** ServiceScan · **Tags:** `default`, `safe`, `databases` · **Review:** `review-script-set`

**Automatic behavior (source templates; not copy-paste commands):**

```text
nmap {nmap_extra} -sV -p {port} --script="banner,(mongodb* or ssl*) and not (exploit or intrusive or brute or broadcast or dos or external or fuzzer)" -oN "{scandir}/{protocol}_{port}_mongodb_nmap.txt" -oX "{scandir}/xml/{protocol}_{port}_mongodb_nmap.xml" {address}
```

**Cautions:** NSE wildcards expand according to the installed script database. Excluding brute/broadcast/dos/external/fuzzer does not exclude all exploit, intrusive, auth or vuln behavior. Review the expanded script list and source.

**Fallback:** Use manual Nmap -sV on the identified port with no scripts first; add only individually reviewed, explicitly named NSE scripts for MongoDB and TLS.

**Source:** `~/.local/share/AutoRecon/plugins/nmap-mongodb.py` · SHA-256 `4988eabf8e064fd3c2cc4ccb3b8b7d68cd69eaacf8ef3fb825ff044f097bd61e`

### Nmap Mountd (`nmap-mountd`)

Runs Nmap NSE checks for NFS mount/export. The exact automatic command template is included below.

**Type:** ServiceScan · **Tags:** `default`, `safe`, `nfs` · **Review:** `review-script-set`

**Automatic behavior (source templates; not copy-paste commands):**

```text
nmap {nmap_extra} -sV -p {port} --script="banner,nfs* and not (exploit or intrusive or brute or broadcast or dos or external or fuzzer)" -oN "{scandir}/{protocol}_{port}_mountd_nmap.txt" -oX "{scandir}/xml/{protocol}_{port}_mountd_nmap.xml" {address}
```

**Cautions:** NSE wildcards expand according to the installed script database. Excluding brute/broadcast/dos/external/fuzzer does not exclude all exploit, intrusive, auth or vuln behavior. Review the expanded script list and source.

**Fallback:** Use manual Nmap -sV on the identified port with no scripts first; add only individually reviewed, explicitly named NSE scripts for NFS mount/export.

**Source:** `~/.local/share/AutoRecon/plugins/nmap-mountd.py` · SHA-256 `2aec12bac187c141d128db35462e1d0f272f4fe10e96106d4b8151c74437b7e3`

### Nmap MSRPC (`nmap-msrpc`)

Runs Nmap NSE checks for MSRPC and RPC endpoint. The exact automatic command template is included below.

**Type:** ServiceScan · **Tags:** `default`, `rpc` · **Review:** `active-enumeration`

**Automatic behavior (source templates; not copy-paste commands):**

```text
nmap {nmap_extra} -sV -p {port} --script="banner,msrpc-enum,rpc-grind,rpcinfo" -oN "{scandir}/{protocol}_{port}_rpc_nmap.txt" -oX "{scandir}/xml/{protocol}_{port}_rpc_nmap.xml" {address}
```

**Cautions:** Active queries still contact the target and may expose sensitive data. Confirm scope and request behavior; a source review is not official exam approval.

**Fallback:** Use manual Nmap -sV on the identified port with no scripts first; add only individually reviewed, explicitly named NSE scripts for MSRPC and RPC endpoint.

**Source:** `~/.local/share/AutoRecon/plugins/nmap-msrpc.py` · SHA-256 `4c5888ba57e6e6c43927cbb07dc8510e0740853d6f0767102b5f3a288ac0d25a`

### Nmap MSSQL (`nmap-mssql`)

Runs Nmap NSE checks for Microsoft SQL Server and TLS with sa/sa credentials. The exact automatic command template is included below.

**Type:** ServiceScan · **Tags:** `default`, `safe`, `databases` · **Review:** `review-intrusive-feature`

**Automatic behavior (source templates; not copy-paste commands):**

```text
nmap {nmap_extra} -sV -p {port} --script="banner,(ms-sql* or ssl*) and not (exploit or intrusive or brute or broadcast or dos or external or fuzzer)" --script-args="mssql.instance-port={port},mssql.username=sa,mssql.password=sa" -oN "{scandir}/{protocol}_{port}_mssql_nmap.txt" -oX "{scandir}/xml/{protocol}_{port}_mssql_nmap.xml" {address}
```

**Manual suggestions:** (sqsh) interactive database shell: These are not automatically run.

**Cautions:** The plugin supplies sa/sa credentials to an entire script set, producing unrequested authentication attempts. Review each script and credential use. NSE wildcards expand according to the installed script database. Excluding brute/broadcast/dos/external/fuzzer does not exclude all exploit, intrusive, auth or vuln behavior. Review the expanded script list and source.

**Fallback:** Use manual Nmap -sV on the identified port with no scripts first; add only individually reviewed, explicitly named NSE scripts for Microsoft SQL Server and TLS with sa/sa credentials.

**Source:** `~/.local/share/AutoRecon/plugins/nmap-mssql.py` · SHA-256 `b466e527a0b6d5aa95d15cbd722a5d3085fa3aa7d5d61de521010e2345fd7d32`

### Nmap Multicast DNS (`nmap-multicast-dns`)

Runs Nmap NSE checks for DNS and TLS for a service identified as multicast DNS. The exact automatic command template is included below.

**Type:** ServiceScan · **Tags:** `default`, `safe`, `dns` · **Review:** `review-script-set`

**Automatic behavior (source templates; not copy-paste commands):**

```text
nmap {nmap_extra} -sV -p {port} --script="banner,(dns* or ssl*) and not (exploit or intrusive or brute or broadcast or dos or external or fuzzer)" -oN "{scandir}/{protocol}_{port}_multicastdns_nmap.txt" -oX "{scandir}/xml/{protocol}_{port}_multicastdns_nmap.xml" {address}
```

**Cautions:** NSE wildcards expand according to the installed script database. Excluding brute/broadcast/dos/external/fuzzer does not exclude all exploit, intrusive, auth or vuln behavior. Review the expanded script list and source.

**Fallback:** Use manual Nmap -sV on the identified port with no scripts first; add only individually reviewed, explicitly named NSE scripts for DNS and TLS for a service identified as multicast DNS.

**Source:** `~/.local/share/AutoRecon/plugins/nmap-multicast-dns.py` · SHA-256 `ad123a550c7c61861f62d80e05ad383f291102cd77eff1d47503e498d76f23fb`

### Nmap MYSQL (`nmap-mysql`)

Runs Nmap NSE checks for MySQL and TLS. The exact automatic command template is included below.

**Type:** ServiceScan · **Tags:** `default`, `safe`, `databases` · **Review:** `review-script-set`

**Automatic behavior (source templates; not copy-paste commands):**

```text
nmap {nmap_extra} -sV -p {port} --script="banner,(mysql* or ssl*) and not (exploit or intrusive or brute or broadcast or dos or external or fuzzer)" -oN "{scandir}/{protocol}_{port}_mysql_nmap.txt" -oX "{scandir}/xml/{protocol}_{port}_mysql_nmap.xml" {address}
```

**Manual suggestions:** (sqsh) interactive database shell: These are not automatically run.

**Cautions:** NSE wildcards expand according to the installed script database. Excluding brute/broadcast/dos/external/fuzzer does not exclude all exploit, intrusive, auth or vuln behavior. Review the expanded script list and source.

**Fallback:** Use manual Nmap -sV on the identified port with no scripts first; add only individually reviewed, explicitly named NSE scripts for MySQL and TLS.

**Source:** `~/.local/share/AutoRecon/plugins/nmap-mysql.py` · SHA-256 `f32a9310dbd49ea547d0102cebe0f8e9381b87fc6fb6ebe906fd7807d7f2a354`

### Nmap NFS (`nmap-nfs`)

Runs Nmap NSE checks for NFS and RPC. The exact automatic command template is included below.

**Type:** ServiceScan · **Tags:** `default`, `safe`, `nfs` · **Review:** `review-script-set`

**Automatic behavior (source templates; not copy-paste commands):**

```text
nmap {nmap_extra} -sV -p {port} --script="banner,(rpcinfo or nfs*) and not (exploit or intrusive or brute or broadcast or dos or external or fuzzer)" -oN "{scandir}/{protocol}_{port}_nfs_nmap.txt" -oX "{scandir}/xml/{protocol}_{port}_nfs_nmap.xml" {address}
```

**Cautions:** NSE wildcards expand according to the installed script database. Excluding brute/broadcast/dos/external/fuzzer does not exclude all exploit, intrusive, auth or vuln behavior. Review the expanded script list and source.

**Fallback:** Use manual Nmap -sV on the identified port with no scripts first; add only individually reviewed, explicitly named NSE scripts for NFS and RPC.

**Source:** `~/.local/share/AutoRecon/plugins/nmap-nfs.py` · SHA-256 `f7995ad69a22b26846dc6f211281a97c0e9b6c2a09afd368f39b297405ee2d52`

### Nmap NNTP (`nmap-nntp`)

Runs Nmap NSE checks for NNTP NTLM information. The exact automatic command template is included below.

**Type:** ServiceScan · **Tags:** `default`, `safe`, `nntp` · **Review:** `active-enumeration`

**Automatic behavior (source templates; not copy-paste commands):**

```text
nmap {nmap_extra} -sV -p {port} --script="banner,nntp-ntlm-info" -oN "{scandir}/{protocol}_{port}_nntp_nmap.txt" -oX "{scandir}/xml/{protocol}_{port}_nntp_nmap.xml" {address}
```

**Cautions:** Active queries still contact the target and may expose sensitive data. Confirm scope and request behavior; a source review is not official exam approval.

**Fallback:** Use manual Nmap -sV on the identified port with no scripts first; add only individually reviewed, explicitly named NSE scripts for NNTP NTLM information.

**Source:** `~/.local/share/AutoRecon/plugins/nmap-nntp.py` · SHA-256 `6d7edefaec60b43467458c71c9794b73b3658c64d79b695a5f36546d7b6913ae`

### Nmap NTP (`nmap-ntp`)

Runs Nmap NSE checks for NTP and TLS. The exact automatic command template is included below.

**Type:** ServiceScan · **Tags:** `default`, `safe`, `ntp` · **Review:** `review-script-set`

**Automatic behavior (source templates; not copy-paste commands):**

```text
nmap {nmap_extra} -sV -p {port} --script="banner,(ntp* or ssl*) and not (exploit or intrusive or brute or broadcast or dos or external or fuzzer)" -oN "{scandir}/{protocol}_{port}_ntp_nmap.txt" -oX "{scandir}/xml/{protocol}_{port}_ntp_nmap.xml" {address}
```

**Cautions:** NSE wildcards expand according to the installed script database. Excluding brute/broadcast/dos/external/fuzzer does not exclude all exploit, intrusive, auth or vuln behavior. Review the expanded script list and source.

**Fallback:** Use manual Nmap -sV on the identified port with no scripts first; add only individually reviewed, explicitly named NSE scripts for NTP and TLS.

**Source:** `~/.local/share/AutoRecon/plugins/nmap-ntp.py` · SHA-256 `458c210aad1e98e53bcc31bfbf7e3599c0e7212a5b2327158e4f6d9724a72022`

### Nmap Oracle (`nmap-oracle`)

Runs Nmap NSE checks for Oracle listener and TLS. The exact automatic command template is included below.

**Type:** ServiceScan · **Tags:** `default`, `safe`, `databases` · **Review:** `review-script-set`

**Automatic behavior (source templates; not copy-paste commands):**

```text
nmap {nmap_extra} -sV -p {port} --script="banner,(oracle* or ssl*) and not (exploit or intrusive or brute or broadcast or dos or external or fuzzer)" -oN "{scandir}/{protocol}_{port}_oracle_nmap.txt" -oX "{scandir}/xml/{protocol}_{port}_oracle_nmap.xml" {address}
```

**Manual suggestions:** Brute-force SIDs using Nmap: These are not automatically run.

**Cautions:** NSE wildcards expand according to the installed script database. Excluding brute/broadcast/dos/external/fuzzer does not exclude all exploit, intrusive, auth or vuln behavior. Review the expanded script list and source.

**Fallback:** Use manual Nmap -sV on the identified port with no scripts first; add only individually reviewed, explicitly named NSE scripts for Oracle listener and TLS.

**Source:** `~/.local/share/AutoRecon/plugins/nmap-oracle.py` · SHA-256 `d6adfe735cadd5c70dbf429d3b219c2ba96acb87e439b42124bccdb9f2408df4`

### Nmap POP3 (`nmap-pop3`)

Runs Nmap NSE checks for POP3 and TLS. The exact automatic command template is included below.

**Type:** ServiceScan · **Tags:** `default`, `safe`, `pop3`, `email` · **Review:** `review-script-set`

**Automatic behavior (source templates; not copy-paste commands):**

```text
nmap {nmap_extra} -sV -p {port} --script="banner,(pop3* or ssl*) and not (exploit or intrusive or brute or broadcast or dos or external or fuzzer)" -oN "{scandir}/{protocol}_{port}_pop3_nmap.txt" -oX "{scandir}/xml/{protocol}_{port}_pop3_nmap.xml" {address}
```

**Cautions:** NSE wildcards expand according to the installed script database. Excluding brute/broadcast/dos/external/fuzzer does not exclude all exploit, intrusive, auth or vuln behavior. Review the expanded script list and source.

**Fallback:** Use manual Nmap -sV on the identified port with no scripts first; add only individually reviewed, explicitly named NSE scripts for POP3 and TLS.

**Source:** `~/.local/share/AutoRecon/plugins/nmap-pop3.py` · SHA-256 `1fb181e9139ec0e4a6b7bae8556e44bee35db5fd8b38a3a1177a303172ed2373`

### Nmap RDP (`nmap-rdp`)

Runs Nmap NSE checks for RDP and TLS. The exact automatic command template is included below.

**Type:** ServiceScan · **Tags:** `default`, `safe`, `rdp` · **Review:** `review-script-set`

**Automatic behavior (source templates; not copy-paste commands):**

```text
nmap {nmap_extra} -sV -p {port} --script="banner,(rdp* or ssl*) and not (exploit or intrusive or brute or broadcast or dos or external or fuzzer)" -oN "{scandir}/{protocol}_{port}_rdp_nmap.txt" -oX "{scandir}/xml/{protocol}_{port}_rdp_nmap.xml" {address}
```

**Cautions:** NSE wildcards expand according to the installed script database. Excluding brute/broadcast/dos/external/fuzzer does not exclude all exploit, intrusive, auth or vuln behavior. Review the expanded script list and source.

**Fallback:** Use manual Nmap -sV on the identified port with no scripts first; add only individually reviewed, explicitly named NSE scripts for RDP and TLS.

**Source:** `~/.local/share/AutoRecon/plugins/nmap-rdp.py` · SHA-256 `4e4e0582f4c513d9fd6588a05860a943813b6dee487971a3aeea091b74e6ebb4`

### Nmap Redis (`nmap-redis`)

Runs Nmap NSE checks for Redis INFO. The exact automatic command template is included below.

**Type:** ServiceScan · **Tags:** `default`, `safe`, `redis` · **Review:** `active-enumeration`

**Automatic behavior (source templates; not copy-paste commands):**

```text
nmap {nmap_extra} -sV -p {port} --script="banner,redis-info" -oN "{scandir}/{protocol}_{port}_redis_nmap.txt" -oX "{scandir}/xml/{protocol}_{port}_redis_nmap.xml" {address}
```

**Cautions:** Active queries still contact the target and may expose sensitive data. Confirm scope and request behavior; a source review is not official exam approval.

**Fallback:** Use manual Nmap -sV on the identified port with no scripts first; add only individually reviewed, explicitly named NSE scripts for Redis INFO.

**Source:** `~/.local/share/AutoRecon/plugins/nmap-redis.py` · SHA-256 `7d9e83544fa63486ef65d1cc3bb6269eef7cefa201a5f59c99a4bec5295f1866`

### Nmap RMI (`nmap-rmi`)

Runs Nmap NSE checks for RMI registry and class-loader vulnerability. The exact automatic command template is included below.

**Type:** ServiceScan · **Tags:** `default`, `safe`, `rmi` · **Review:** `review-intrusive-feature`

**Automatic behavior (source templates; not copy-paste commands):**

```text
nmap {nmap_extra} -sV -p {port} --script="banner,rmi-vuln-classloader,rmi-dumpregistry" -oN "{scandir}/{protocol}_{port}_rmi_nmap.txt" -oX "{scandir}/xml/{protocol}_{port}_rmi_nmap.xml" {address}
```

**Cautions:** rmi-vuln-classloader is an active vulnerability probe. Review exact NSE source and behavior before use; omit from conservative automatic enumeration.

**Fallback:** Use manual Nmap -sV on the identified port with no scripts first; add only individually reviewed, explicitly named NSE scripts for RMI registry and class-loader vulnerability.

**Source:** `~/.local/share/AutoRecon/plugins/nmap-rmi.py` · SHA-256 `6708265f3e45c70046f22722777e2a3e78d312018db1caa9beb3148cbdeca07f`

### Nmap Rsync (`nmap-rsync`)

Runs Nmap NSE checks for rsync and TLS. The exact automatic command template is included below.

**Type:** ServiceScan · **Tags:** `default`, `safe`, `rsync` · **Review:** `review-script-set`

**Automatic behavior (source templates; not copy-paste commands):**

```text
nmap {nmap_extra} -sV -p {port} --script="banner,(rsync* or ssl*) and not (exploit or intrusive or brute or broadcast or dos or external or fuzzer)" -oN "{scandir}/{protocol}_{port}_rsync_nmap.txt" -oX "{scandir}/xml/{protocol}_{port}_rsync_nmap.xml" {address}
```

**Cautions:** NSE wildcards expand according to the installed script database. Excluding brute/broadcast/dos/external/fuzzer does not exclude all exploit, intrusive, auth or vuln behavior. Review the expanded script list and source.

**Fallback:** Use manual Nmap -sV on the identified port with no scripts first; add only individually reviewed, explicitly named NSE scripts for rsync and TLS.

**Source:** `~/.local/share/AutoRecon/plugins/nmap-rsync.py` · SHA-256 `7b2f6ab45a78d2867612a7748ddcdb25cd605187e8ec3dd5d7acb277dd948d79`

### Nmap SIP (`nmap-sip`)

Runs Nmap NSE checks for SIP methods and user enumeration. The exact automatic command template is included below.

**Type:** ServiceScan · **Tags:** `default`, `safe`, `sip` · **Review:** `active-enumeration`

**Automatic behavior (source templates; not copy-paste commands):**

```text
nmap {nmap_extra} -sV -p {port} --script="banner,sip-enum-users,sip-methods" -oN "{scandir}/{protocol}_{port}_sip_nmap.txt" -oX "{scandir}/xml/{protocol}_{port}_sip_nmap.xml" {address}
```

**Cautions:** Active queries still contact the target and may expose sensitive data. Confirm scope and request behavior; a source review is not official exam approval.

**Fallback:** Use manual Nmap -sV on the identified port with no scripts first; add only individually reviewed, explicitly named NSE scripts for SIP methods and user enumeration.

**Source:** `~/.local/share/AutoRecon/plugins/nmap-sip.py` · SHA-256 `fcd71388f5c3369f78c598dde98e7bf6e81d17b4cbc196bc055e17156e82c15c`

### Nmap SMB (`nmap-smb`)

Runs Nmap NSE checks for SMB/NetBIOS and TLS. The exact automatic command template is included below.

**Type:** ServiceScan · **Tags:** `default`, `safe`, `smb`, `active-directory` · **Review:** `review-script-set`

**Automatic behavior (source templates; not copy-paste commands):**

```text
nmap {nmap_extra} -sV -p {port} --script="banner,(nbstat or smb* or ssl*) and not (exploit or intrusive or brute or broadcast or dos or external or fuzzer)" -oN "{scandir}/{protocol}_{port}_smb_nmap.txt" -oX "{scandir}/xml/{protocol}_{port}_smb_nmap.xml" {address}
```

**Cautions:** NSE wildcards expand according to the installed script database. Excluding brute/broadcast/dos/external/fuzzer does not exclude all exploit, intrusive, auth or vuln behavior. Review the expanded script list and source.

**Fallback:** Use manual Nmap -sV on the identified port with no scripts first; add only individually reviewed, explicitly named NSE scripts for SMB/NetBIOS and TLS.

**Source:** `~/.local/share/AutoRecon/plugins/nmap-smb.py` · SHA-256 `dd33e29f5d31c0207dc89bdd5ffed8631b02621c541e1a6a6071b0ec2b74f6a3`

### Nmap SMTP (`nmap-smtp`)

Runs Nmap NSE checks for SMTP and TLS. The exact automatic command template is included below.

**Type:** ServiceScan · **Tags:** `default`, `safe`, `smtp`, `email` · **Review:** `review-script-set`

**Automatic behavior (source templates; not copy-paste commands):**

```text
nmap {nmap_extra} -sV -p {port} --script="banner,(smtp* or ssl*) and not (exploit or intrusive or brute or broadcast or dos or external or fuzzer)" -oN "{scandir}/{protocol}_{port}_smtp_nmap.txt" -oX "{scandir}/xml/{protocol}_{port}_smtp_nmap.xml" {address}
```

**Cautions:** NSE wildcards expand according to the installed script database. Excluding brute/broadcast/dos/external/fuzzer does not exclude all exploit, intrusive, auth or vuln behavior. Review the expanded script list and source.

**Fallback:** Use manual Nmap -sV on the identified port with no scripts first; add only individually reviewed, explicitly named NSE scripts for SMTP and TLS.

**Source:** `~/.local/share/AutoRecon/plugins/nmap-smtp.py` · SHA-256 `ef7f7d6c4208dce88ba51350c4d7607164047067ad548c1b8249a04fc6f5f0b3`

### Nmap SNMP (`nmap-snmp`)

Runs Nmap NSE checks for SNMP and TLS. The exact automatic command template is included below.

**Type:** ServiceScan · **Tags:** `default`, `safe`, `snmp` · **Review:** `review-script-set`

**Automatic behavior (source templates; not copy-paste commands):**

```text
nmap {nmap_extra} -sV -p {port} --script="banner,(snmp* or ssl*) and not (exploit or intrusive or brute or broadcast or dos or external or fuzzer)" -oN "{scandir}/{protocol}_{port}_snmp-nmap.txt" -oX "{scandir}/xml/{protocol}_{port}_snmp_nmap.xml" {address}
```

**Cautions:** NSE wildcards expand according to the installed script database. Excluding brute/broadcast/dos/external/fuzzer does not exclude all exploit, intrusive, auth or vuln behavior. Review the expanded script list and source.

**Fallback:** Use manual Nmap -sV on the identified port with no scripts first; add only individually reviewed, explicitly named NSE scripts for SNMP and TLS.

**Source:** `~/.local/share/AutoRecon/plugins/nmap-snmp.py` · SHA-256 `e71f175e3394f9c8731a1924feaa061dd15773e3df4e90873cbcd5d706d06c8a`

### Nmap SSH (`nmap-ssh`)

Runs Nmap NSE checks for SSH algorithms, host keys and authentication methods. The exact automatic command template is included below.

**Type:** ServiceScan · **Tags:** `default`, `safe`, `ssh` · **Review:** `active-enumeration`

**Automatic behavior (source templates; not copy-paste commands):**

```text
nmap {nmap_extra} -sV -p {port} --script="banner,ssh2-enum-algos,ssh-hostkey,ssh-auth-methods" -oN "{scandir}/{protocol}_{port}_ssh_nmap.txt" -oX "{scandir}/xml/{protocol}_{port}_ssh_nmap.xml" {address}
```

**Cautions:** Active queries still contact the target and may expose sensitive data. Confirm scope and request behavior; a source review is not official exam approval.

**Fallback:** Use manual Nmap -sV on the identified port with no scripts first; add only individually reviewed, explicitly named NSE scripts for SSH algorithms, host keys and authentication methods.

**Source:** `~/.local/share/AutoRecon/plugins/nmap-ssh.py` · SHA-256 `7a43dcbe111a6b623ffb195fc17b82afda945125027b2074fecaf68609600d1d`

### Nmap Telnet (`nmap-telnet`)

Runs Nmap NSE checks for Telnet encryption and NTLM information. The exact automatic command template is included below.

**Type:** ServiceScan · **Tags:** `default`, `safe`, `telnet` · **Review:** `active-enumeration`

**Automatic behavior (source templates; not copy-paste commands):**

```text
nmap {nmap_extra} -sV -p {port} --script="banner,telnet-encryption,telnet-ntlm-info" -oN "{scandir}/{protocol}_{port}_telnet-nmap.txt" -oX "{scandir}/xml/{protocol}_{port}_telnet_nmap.xml" {address}
```

**Cautions:** Active queries still contact the target and may expose sensitive data. Confirm scope and request behavior; a source review is not official exam approval.

**Fallback:** Use manual Nmap -sV on the identified port with no scripts first; add only individually reviewed, explicitly named NSE scripts for Telnet encryption and NTLM information.

**Source:** `~/.local/share/AutoRecon/plugins/nmap-telnet.py` · SHA-256 `03b9c84e21d5ca52d0c9789b8f68c36c4deccd30fbc070c0ea427a3a44bae59f`

### Nmap TFTP (`nmap-tftp`)

Runs Nmap NSE checks for TFTP filename enumeration. The exact automatic command template is included below.

**Type:** ServiceScan · **Tags:** `default`, `safe`, `tftp` · **Review:** `active-enumeration`

**Automatic behavior (source templates; not copy-paste commands):**

```text
nmap {nmap_extra} -sV -p {port} --script="banner,tftp-enum" -oN "{scandir}/{protocol}_{port}_tftp-nmap.txt" -oX "{scandir}/xml/{protocol}_{port}_tftp_nmap.xml" {address}
```

**Cautions:** Active queries still contact the target and may expose sensitive data. Confirm scope and request behavior; a source review is not official exam approval.

**Fallback:** Use manual Nmap -sV on the identified port with no scripts first; add only individually reviewed, explicitly named NSE scripts for TFTP filename enumeration.

**Source:** `~/.local/share/AutoRecon/plugins/nmap-tftp.py` · SHA-256 `1311193cf8bdb9ea867b4e962882460beaaca347bdec9c7db39af9427c27b296`

### Nmap VNC (`nmap-vnc`)

Runs Nmap NSE checks for VNC/RealVNC and TLS with unsafe=1. The exact automatic command template is included below.

**Type:** ServiceScan · **Tags:** `default`, `safe`, `vnc` · **Review:** `avoid-automatic-execution`

**Automatic behavior (source templates; not copy-paste commands):**

```text
nmap {nmap_extra} -sV -p {port} --script="banner,(vnc* or realvnc* or ssl*) and not (exploit or intrusive or brute or broadcast or dos or external or fuzzer)" --script-args="unsafe=1" -oN "{scandir}/{protocol}_{port}_vnc_nmap.txt" -oX "{scandir}/xml/{protocol}_{port}_vnc_nmap.xml" {address}
```

**Cautions:** unsafe=1 explicitly enables unsafe script behavior; the selected wildcard expands with the installed NSE database. Exclude automatic use. NSE wildcards expand according to the installed script database. Excluding brute/broadcast/dos/external/fuzzer does not exclude all exploit, intrusive, auth or vuln behavior. Review the expanded script list and source.

**Fallback:** Use manual Nmap -sV on the identified port with no scripts first; add only individually reviewed, explicitly named NSE scripts for VNC/RealVNC and TLS with unsafe=1.

**Source:** `~/.local/share/AutoRecon/plugins/nmap-vnc.py` · SHA-256 `606ef688c230af71622ed48189ab55ee9e3eb8b4ca1bb4587e59f5349e7147b2`

### OneSixtyOne (`onesixtyone`)

Tests a list of SNMP community strings against the target.

**Type:** ServiceScan · **Tags:** `default`, `safe`, `snmp` · **Review:** `active-enumeration`

**Automatic behavior (source templates; not copy-paste commands):**

```text
'onesixtyone -c ' + self.get_option('community-strings') + ' -dd {address} 2>&1'
```

**Options:** `--onesixtyone.community-strings`. Defaults/details are in the JSON catalog.

**Cautions:** This automatically guesses community strings; scope and request volume must be deliberate.

**Fallback:** Use snmpget/snmpwalk with one known authorized community and a specific OID.

**Source:** `~/.local/share/AutoRecon/plugins/onesixtyone.py` · SHA-256 `cd8a41a7aa174718590fff12c37a24315d30884346436e231890a153d6d62b13`

### Oracle ODAT (`oracle-odat`)

Writes Oracle listener, SID/password guessing and TNS-poisoning suggestions; none are automatically run.

**Type:** ServiceScan · **Tags:** `default`, `safe`, `databases` · **Review:** `manual-suggestions-only`

**Automatic behavior:** No shell/HTTP calls extracted from run(); local report/note writing may still occur.

**Manual suggestions:** Install ODAT (https://github.com/quentinhardy/odat) and run the following commands: These are not automatically run.

**Cautions:** Manual suggestions include password guessing and tnspoison. TNS poisoning/spoofing is not suitable for an exam workflow; do not copy the bundle wholesale.

**Fallback:** Validate one known authorized credential manually with the protocol client. Only plan credential guessing after reviewing scope, policy and lockout behavior.

**Source:** `~/.local/share/AutoRecon/plugins/oracle-odat.py` · SHA-256 `662ef3cb41e8182e4d2c6814576ea04c51ba87af65bc865dfd393bbd7c2ad830`

### Oracle Patator (`oracle-patator`)

Writes an Oracle default-credential guessing suggestion; it does not run it.

**Type:** ServiceScan · **Tags:** `default`, `databases` · **Review:** `manual-suggestions-only`

**Automatic behavior:** No shell/HTTP calls extracted from run(); local report/note writing may still occur.

**Manual suggestions:** Install Oracle Instant Client (https://github.com/rapid7/metasploit-framework/wiki/How-to-get-Oracle-Support-working-with-Kali-Linux) and then bruteforce with patator: These are not automatically run.

**Cautions:** Suggestions can cause lockouts and high traffic. No automatic guessing occurs in this plugin, but generated commands are not permission to run it.

**Fallback:** Validate one known authorized credential manually with the protocol client. Only plan credential guessing after reviewing scope, policy and lockout behavior.

**Source:** `~/.local/share/AutoRecon/plugins/oracle-patator.py` · SHA-256 `3802a2fa16fee105dde3c80acdde8930c2b1885fdd8068083f0a1677433ae9d9`

### Oracle Scanner (`oracle-scanner`)

Runs oscanner, which is a bundled Oracle enumeration/default-credential-oriented scanner; review its internals before use.

**Type:** ServiceScan · **Tags:** `default`, `safe`, `databases` · **Review:** `review-intrusive-feature`

**Automatic behavior (source templates; not copy-paste commands):**

```text
oscanner -v -s {address} -P {port} 2>&1
```

**Cautions:** A scanner bundle can attempt defaults or additional queries beyond listener identification. Not audited here at dependency-source level.

**Fallback:** Use a single listener-version query and deliberate authenticated SQL-client queries.

**Source:** `~/.local/share/AutoRecon/plugins/oracle-scanner.py` · SHA-256 `d8197e073af2ef90aa5eb64465e21e6aaf4f2462161ece46c0ed40f6d4dc0d2b`

### Oracle TNScmd (`oracle-tnscmd`)

Queries Oracle listener ping and version responses.

**Type:** ServiceScan · **Tags:** `default`, `safe`, `databases` · **Review:** `active-enumeration`

**Automatic behavior (source templates; not copy-paste commands):**

```text
tnscmd10g ping -h {address} -p {port} 2>&1 / tnscmd10g version -h {address} -p {port} 2>&1
```

**Cautions:** Active queries still contact the target and may expose sensitive data. Confirm scope and request behavior; a source review is not official exam approval.

**Fallback:** Use a specific reviewed Oracle listener-version check.

**Source:** `~/.local/share/AutoRecon/plugins/oracle-tnscmd.py` · SHA-256 `34a8b53477c0e34bd97a1ac2a59dada6e3585395a27a2da5e6b2b73bcfce6b6d`

### All TCP Ports (`all-tcp-ports`)

Scans all TCP ports (or the explicitly supplied TCP list) with service detection and default NSE scripts; can add OS/traceroute probing.

**Type:** PortScan · **Tags:** `default`, `default-port-scan`, `long` · **Review:** `review-script-set`

**Automatic behavior (source templates; not copy-paste commands):**

The Nmap TCP scan runs as shown in the plugin source. For HTTP on 5985/5986, an asynchronous curl GET to `/wsman` uses a 3-second connection limit and 10-second total limit; HTTP 401 or 405 identifies a possible WinRM listener. No POST is sent.

**Cautions:** Includes -sC or -A, which enables default NSE scripts. All installed port plugins do this; choosing safer service plugins alone does not remove this execution path. Use manual discovery without NSE as fallback.

**Fallback:** Use manual Nmap TCP connect discovery (-sT -p-) and separate -sV on confirmed ports, without -sC or -A; test selected UDP ports separately when authorized.

**Source:** `~/.local/share/AutoRecon/plugins/portscan-all-tcp-ports.py` · SHA-256 `81aefdc176aabf25cbf7ece8e635b0d519bdaf5e8a0629af6aefb07586f7a283`

### Guess TCP Ports (`guess-tcp-ports`)

Scans TCP ports with aggressive Nmap detection and OS guessing; uses the supplied TCP port list when present.

**Type:** PortScan · **Tags:** `guess-port-scan`, `long` · **Review:** `review-script-set`

**Automatic behavior (source templates; not copy-paste commands):**

```text
nmap {nmap_extra} -A --osscan-guess --version-all -p- -oN "{scandir}/_quick_tcp_nmap.txt" -oX "{scandir}/xml/_quick_tcp_nmap.xml" {address} / 'nmap {nmap_extra} -A --osscan-guess --version-all -p ' + target.ports['tcp'] + ' -oN "{scandir}/_custom_ports_tcp_nmap.txt" -oX "{scandir}/xml/_custom_ports_tcp_nmap.xml" {address}'
```

**Cautions:** Includes -sC or -A, which enables default NSE scripts. All installed port plugins do this; choosing safer service plugins alone does not remove this execution path. Use manual discovery without NSE as fallback.

**Fallback:** Use manual Nmap TCP connect discovery (-sT -p-) and separate -sV on confirmed ports, without -sC or -A; test selected UDP ports separately when authorized.

**Source:** `~/.local/share/AutoRecon/plugins/portscan-guess-tcp-ports.py` · SHA-256 `58d0071b4aff8e2a1e4b4c2265e11992502c6267f8e8916528a6f6ad059466ad`

### Top 100 UDP Ports (`top-100-udp-ports`)

Scans the top 100 UDP ports (or explicit UDP ports) with aggressive Nmap detection.

**Type:** PortScan · **Tags:** `default`, `default-port-scan`, `long` · **Review:** `review-script-set`

**Automatic behavior (source templates; not copy-paste commands):**

```text
nmap {nmap_extra} -sU -A --top-ports 100 -oN "{scandir}/_top_100_udp_nmap.txt" -oX "{scandir}/xml/_top_100_udp_nmap.xml" {address} / 'nmap {nmap_extra} -sU -A --osscan-guess -p ' + target.ports['udp'] + ' -oN "{scandir}/_custom_ports_udp_nmap.txt" -oX "{scandir}/xml/_custom_ports_udp_nmap.xml" {address}'
```

**Cautions:** Includes -sC or -A, which enables default NSE scripts. All installed port plugins do this; choosing safer service plugins alone does not remove this execution path. Use manual discovery without NSE as fallback.

**Fallback:** Use manual Nmap TCP connect discovery (-sT -p-) and separate -sV on confirmed ports, without -sC or -A; test selected UDP ports separately when authorized.

**Source:** `~/.local/share/AutoRecon/plugins/portscan-top-100-udp-ports.py` · SHA-256 `565157c7d4e9c087a31f6df3e45285935fe6f1e37b320194d9bea2f045e6be5c`

### Top TCP Ports (`top-tcp-ports`)

Scans the common 1000 TCP ports with service detection and default scripts; skips when custom ports are supplied.

**Type:** PortScan · **Tags:** `default`, `default-port-scan` · **Review:** `review-script-set`

**Automatic behavior (source templates; not copy-paste commands):**

The Nmap top-ports scan runs as shown in the plugin source. For HTTP on 5985/5986, an asynchronous curl GET to `/wsman` uses a 3-second connection limit and 10-second total limit; HTTP 401 or 405 identifies a possible WinRM listener. No POST is sent.

**Cautions:** Includes -sC or -A, which enables default NSE scripts. All installed port plugins do this; choosing safer service plugins alone does not remove this execution path. Use manual discovery without NSE as fallback.

**Fallback:** Use manual Nmap TCP connect discovery (-sT -p-) and separate -sV on confirmed ports, without -sC or -A; test selected UDP ports separately when authorized.

**Source:** `~/.local/share/AutoRecon/plugins/portscan-top-tcp-ports.py` · SHA-256 `7176b2ad3b722b5878ec1976fbbb7b9f5c09fb90db57571e8a97ed80d61d9681`

### Redirect Hostname Discovery (`redirect-host-discovery`)

Requests the HTTP root without following redirects and reports the Location hostname; optionally edits local /etc/hosts.

**Type:** ServiceScan · **Tags:** `default`, `http`, `quick` · **Review:** `active-enumeration`

**Automatic behavior (source templates; not copy-paste commands):**

```text
url
```

**Options:** `--redirect-host-discovery.update-hosts`. Defaults/details are in the JSON catalog.

**Cautions:** Optional --redirect-host-discovery.update-hosts changes local /etc/hosts and requires root. Leave it off; manually review names before adding.

**Fallback:** Inspect the Location header manually; add a verified scoped hostname to /etc/hosts only when needed.

**Source:** `~/.local/share/AutoRecon/plugins/redirect-host-discovery.py` · SHA-256 `0248cee9fe0effab6e60365cb324a8d3958ee2fd9262d9368d82291366031726`

### Redis Cli (`redis-cli`)

Reads Redis INFO, CONFIG GET and CLIENT LIST data; no configuration write is present in the plugin.

**Type:** ServiceScan · **Tags:** `default`, `safe`, `redis` · **Review:** `active-enumeration`

**Automatic behavior (source templates; not copy-paste commands):**

```text
redis-cli -p {port} -h {address} INFO / redis-cli -p {port} -h {address} CONFIG GET '*' / redis-cli -p {port} -h {address} CLIENT LIST
```

**Cautions:** Active queries still contact the target and may expose sensitive data. Confirm scope and request behavior; a source review is not official exam approval.

**Fallback:** Use redis-cli INFO or a single selected read-only command after reviewing what data is needed.

**Source:** `~/.local/share/AutoRecon/plugins/redis-cli.py` · SHA-256 `a675f0665c6c7191ac5cc52b171ebdd751470ae8a99dda122c4188b238d1e5a9`

### CherryTree (`cherrytree`)

Builds a local CherryTree report from collected output and manual suggestions.

**Type:** Report · **Tags:**  · **Review:** `local-report`

**Automatic behavior:** No shell/HTTP calls extracted from run(); local report/note writing may still occur.

**Cautions:** Contains raw output and suggestions, not verified exploit narrative or proof. Keep final reporting separate.

**Fallback:** Use Markdown and the local PDF exporter; raw scan output is not a complete exam report.

**Source:** `~/.local/share/AutoRecon/plugins/reporting-cherrytree.py` · SHA-256 `9251338ff159bbbaa98ad200dcddf68a1b4775439fcb6365fd054d3ad8a37200`

### Markdown (`markdown`)

Builds a local directory of Markdown notes from collected output, including command logs and manual suggestions.

**Type:** Report · **Tags:** `default` · **Review:** `local-report`

**Automatic behavior:** No shell/HTTP calls extracted from run(); local report/note writing may still occur.

**Cautions:** Contains raw output and suggestions, not verified exploit narrative or proof. Keep final reporting separate.

**Fallback:** Use your target worksheet and the report checklist.

**Source:** `~/.local/share/AutoRecon/plugins/reporting-markdown.py` · SHA-256 `df9eb5ba985d4dbb0190ad9bf5cf313fda22ba90da596255f42015bd6432c50c`

### Searchsploit Versions (`searchsploit-versions`) — local addition

Runs the local `searchsploit --nmap` against each Nmap XML file AutoRecon wrote for the target and saves the matches as leads.

**Type:** Report · **Tags:** `default`, `safe`, `report` · **Review:** `local-report`

**Automatic behavior:** Local only — reads `scans/xml/*.xml` and queries the offline Exploit-DB copy; nothing is sent to the target and nothing is executed against it. Writes `scans/_searchsploit_versions.txt`.

**Cautions:** Matches are by product/version text, so expect false positives and misses. Confirm the exact version, prerequisites and target OS, and read the exploit before using it. Metasploit-module hits are still subject to the one-target rule.

**Fallback:** `searchsploit --disable-colour --nmap results/IP/scans/xml/_full_tcp_nmap.xml`, or `searchsploit PRODUCT VERSION` by hand.

**Source:** `~/.local/share/AutoRecon/plugins/reporting-searchsploit.py` · SHA-256 `aa28cfd8e13e26533a904d2caae104e852f7d220720b99c6a612f3ab3cd10279`

### rpcclient (`rpcclient`)

Writes a null-user RPC client connection suggestion; does not run it.

**Type:** ServiceScan · **Tags:** `default`, `safe`, `rpc` · **Review:** `manual-suggestions-only`

**Automatic behavior:** No shell/HTTP calls extracted from run(); local report/note writing may still occur.

**Manual suggestions:** RPC Client: These are not automatically run.

**Cautions:** Active queries still contact the target and may expose sensitive data. Confirm scope and request behavior; a source review is not official exam approval.

**Fallback:** Use explicit rpcclient queries or a corresponding LDAP query after confirming access.

**Source:** `~/.local/share/AutoRecon/plugins/rpcclient.py` · SHA-256 `161181c9450f3d2192eaa5c070c5ead779ed67e46cd4ddd1131e3e3eded4d098`

### rpcdump (`rpcdump`)

Queries RPC endpoint information using Impacket rpcdump.

**Type:** ServiceScan · **Tags:** `default`, `safe`, `rpc` · **Review:** `active-enumeration`

**Automatic behavior (source templates; not copy-paste commands):**

```text
impacket-rpcdump -port {port} {address}
```

**Cautions:** Active queries still contact the target and may expose sensitive data. Confirm scope and request behavior; a source review is not official exam approval.

**Fallback:** Use a single reviewed RPC endpoint query or existing service-detection results.

**Source:** `~/.local/share/AutoRecon/plugins/rpcdump.py` · SHA-256 `3c3111cabe05dd7f31bb0f95f745935cd53f32ea3cb2b6fddf81537ad45955e7`

### Rsync List Files (`rsync-list-files`)

Lists rsync modules/files using --list-only; it does not request file copying.

**Type:** ServiceScan · **Tags:** `default`, `safe`, `rsync` · **Review:** `active-enumeration`

**Automatic behavior (source templates; not copy-paste commands):**

```text
rsync -av --list-only rsync://{addressv6}:{port}
```

**Cautions:** Active queries still contact the target and may expose sensitive data. Confirm scope and request behavior; a source review is not official exam approval.

**Fallback:** Use rsync --list-only against one known scoped module.

**Source:** `~/.local/share/AutoRecon/plugins/rsync-list-files.py` · SHA-256 `836f069abd8a180f1a33fed37b646725da73703ebf65ca306d0ed61ac56fe03f`

### showmount (`showmount`)

Lists NFS exports using showmount -e.

**Type:** ServiceScan · **Tags:** `default`, `safe`, `nfs` · **Review:** `active-enumeration`

**Automatic behavior (source templates; not copy-paste commands):**

```text
showmount -e {address} 2>&1
```

**Cautions:** Active queries still contact the target and may expose sensitive data. Confirm scope and request behavior; a source review is not official exam approval.

**Fallback:** Use showmount -e for the one scoped host; do not automatically mount every export.

**Source:** `~/.local/share/AutoRecon/plugins/showmount.py` · SHA-256 `15c7b1a1abb9b5847f9e79cb4aa50b98f6dd69b0b48834f2d096bd93e536d124`

### SIPVicious (`sipvicious`)

Writes a SIP extension enumeration suggestion using INVITE messages; does not run it.

**Type:** ServiceScan · **Tags:** `default`, `safe`, `sip` · **Review:** `manual-suggestions-only`

**Automatic behavior:** No shell/HTTP calls extracted from run(); local report/note writing may still occur.

**Manual suggestions:** svwar: These are not automatically run.

**Cautions:** The suggested INVITE method can trigger endpoint behavior/calls; prefer a smaller explicitly reviewed protocol check.

**Fallback:** Use a reviewed SIP OPTIONS query rather than immediately generating INVITE traffic.

**Source:** `~/.local/share/AutoRecon/plugins/sipvicious.py` · SHA-256 `c482a1f099646cf34498536c40b642b029f98975db7a3c1583507893c303b744`

### SMB Vulnerabilities (`smb-vulnerabilities`)

Runs a wildcard SMB vulnerability NSE set with unsafe=1, and suggests a separate DoS-inclusive variant.

**Type:** ServiceScan · **Tags:** `unsafe`, `smb`, `active-directory` · **Review:** `avoid-automatic-execution`

**Automatic behavior (source templates; not copy-paste commands):**

```text
nmap {nmap_extra} -sV -p {port} --script="smb-vuln-*" --script-args="unsafe=1" -oN "{scandir}/{protocol}_{port}_smb_vulnerabilities.txt" -oX "{scandir}/xml/{protocol}_{port}_smb_vulnerabilities.xml" {address}
```

**Manual suggestions:** Nmap scans for SMB vulnerabilities that could potentially cause a DoS if scanned (according to Nmap). Be careful: These are not automatically run.

**Cautions:** Wildcard vulnerability scripts plus unsafe=1 can be intrusive or disruptive; manual suggestions explicitly include dos. Exclude automatic use.

**Fallback:** Inspect the specific issue manually and choose an individually reviewed check; do not substitute another broad vulnerability bundle.

**Source:** `~/.local/share/AutoRecon/plugins/smb-vuln.py` · SHA-256 `a03c7c0cfb20c214f6f91a77106cbe6772cf613fb52c7b6fb7a7b661f420f320`

### SMBClient (`smbclient`)

Attempts an anonymous SMB share listing with smbclient -L -N.

**Type:** ServiceScan · **Tags:** `default`, `safe`, `smb`, `active-directory` · **Review:** `active-enumeration`

**Automatic behavior (source templates; not copy-paste commands):**

```text
smbclient -L //{address} -N -I {address} 2>&1
```

**Cautions:** Active queries still contact the target and may expose sensitive data. Confirm scope and request behavior; a source review is not official exam approval.

**Fallback:** Use an explicit smbclient share listing, with one known identity if anonymous access fails.

**Source:** `~/.local/share/AutoRecon/plugins/smbclient.py` · SHA-256 `ef638c5b734c5a6aa098c8c0ddc137a570f8b087970a645b3121d6c35ca6ac7d`

### SMBMap (`smbmap`)

Attempts anonymous/null-user share listing, recursive listing, and remote execution of ipconfig /all.

**Type:** ServiceScan · **Tags:** `default`, `safe`, `smb`, `active-directory` · **Review:** `avoid-automatic-execution`

**Automatic behavior (source templates; not copy-paste commands):**

```text
smbmap -H {address} -P {port} 2>&1 / smbmap -u null -p "" -H {address} -P {port} 2>&1 / smbmap -H {address} -P {port} -r 2>&1 / smbmap -u null -p "" -H {address} -P {port} -r 2>&1 / smbmap -H {address} -P {port} -x "ipconfig /all" 2>&1 / smbmap -u null -p "" -H {address} -P {port} -x "ipconfig /all" 2>&1
```

**Cautions:** Automatic -x ipconfig /all is remote execution, not merely share enumeration. Exclude this plugin from conservative automatic enumeration.

**Fallback:** Use smbclient -L for listing or nxc smb --shares without write-check/remote-execution options.

**Source:** `~/.local/share/AutoRecon/plugins/smbmap.py` · SHA-256 `2b59733fc0a7809e9f4ebd3750bd83a3d09012ac264ebe26ac21042e133982ab`

### SMTP-User-Enum (`smtp-user-enum`)

Runs SMTP VRFY and EXPN username enumeration with Hydra; suggests RCPT enumeration separately.

**Type:** ServiceScan · **Tags:** `default`, `safe`, `smtp`, `email` · **Review:** `active-enumeration`

**Automatic behavior (source templates; not copy-paste commands):**

```text
'hydra smtp-enum://{addressv6}:{port}/vrfy -L "' + self.get_global('username_wordlist', default='/usr/share/seclists/Usernames/top-usernames-shortlist.txt') + '" 2>&1' / 'hydra smtp-enum://{addressv6}:{port}/expn -L "' + self.get_global('username_wordlist', default='/usr/share/seclists/Usernames/top-usernames-shortlist.txt') + '" 2>&1'
```

**Manual suggestions:** Try User Enumeration using "RCPT TO". Replace <TARGET-DOMAIN> with the target's domain name: These are not automatically run.

**Cautions:** Measured on the wire 2026-12-10 against a logging SMTP listener: each of the two calls sends 17 `HELO` and 17 `VRFY` (or `EXPN`) commands, one per name in the 17-entry shortlist -- 34 commands over 34 short connections in all. No `AUTH`, `USER` or `PASS` is ever sent, so it cannot lock an account, and no `MAIL FROM`, `RCPT TO` or `DATA`, so it cannot send or relay mail. Hydra is only driving VRFY/EXPN here; the traffic is what `nmap --script smtp-enum-users` sends.

**Do not read the output as findings.** A server that answers `252 cannot verify` to every VRFY -- a common default -- makes Hydra treat every name as a hit, and it prints the total as "valid passwords found" although no password was tried. On such a server `*_smtp_user-enum_hydra_vrfy.txt` holds 17 invented usernames. Confirm a name against a second source (RCPT TO, Kerberos, LDAP, SMB) before spraying it.

**Fallback:** Use a few deliberate protocol queries after understanding server behavior and target scope.

**Source:** `~/.local/share/AutoRecon/plugins/smtp-user-enum.py` · SHA-256 `4bcd910658c71c0321f8e66e5762dcdc0d6c2817b308ec14cd0effc6be612deb`

### SNMPWalk (`snmpwalk`)

Queries public-community SNMPv1 system, process, account, storage and TCP-port OIDs.

**Type:** ServiceScan · **Tags:** `default`, `safe`, `snmp` · **Review:** `active-enumeration`

**Automatic behavior (source templates; not copy-paste commands):**

```text
snmpwalk -c public -v 1 {address} 2>&1 / snmpwalk -c public -v 1 {address} 1.3.6.1.2.1.25.1.6.0 2>&1 / snmpwalk -c public -v 1 {address} 1.3.6.1.2.1.25.4.2.1.2 2>&1 / snmpwalk -c public -v 1 {address} 1.3.6.1.2.1.25.4.2.1.4 2>&1 / snmpwalk -c public -v 1 {address} 1.3.6.1.2.1.25.2.3.1.4 2>&1 / snmpwalk -c public -v 1 {address} 1.3.6.1.2.1.25.2.3.1.4 2>&1 / snmpwalk -c public -v 1 {address} 1.3.6.1.4.1.77.1.2.25 2>&1 / snmpwalk -c public -v 1 {address} 1.3.6.1.2.1.6.13.1.3 2>&1
```

**Cautions:** Reads potentially sensitive process/account data using the hardcoded public community. Two differently named output files use the same storage OID; do not trust output filenames as semantics.

**Fallback:** Use snmpget or a narrow snmpwalk OID with a known authorized community.

**Source:** `~/.local/share/AutoRecon/plugins/snmpwalk.py` · SHA-256 `c364eaf2ba24f82daf6f9cbeaa16fd16d94554c4cb2cc0bce4f202dd9123e077` (extended version installed 2026-11-04; 23 automatic walks)

### SSL Scan (`ssl-scan`)

Enumerates TLS protocol/cipher/certificate behavior on the target port.

**Type:** ServiceScan · **Tags:** `default`, `safe`, `ssl`, `tls` · **Review:** `active-enumeration`

**Automatic behavior (source templates; not copy-paste commands):**

```text
sslscan --show-certificate --no-colour {addressv6}:{port} 2>&1
```

**Cautions:** Active queries still contact the target and may expose sensitive data. Confirm scope and request behavior; a source review is not official exam approval.

**Fallback:** Use openssl s_client for a selected TLS service/certificate check.

**Source:** `~/.local/share/AutoRecon/plugins/sslscan.py` · SHA-256 `77f8f34a398d16d5f20a3c1411dab3f7e0834c6a9b09833a6f198dfad052a987`

### Subdomain Enumeration (`subdomain-enum`)

Uses Gobuster DNS with a configured domain and wordlists to discover subdomains.

**Type:** ServiceScan · **Tags:** `default`, `safe`, `long`, `dns` · **Review:** `active-enumeration`

**Automatic behavior (source templates; not copy-paste commands):**

```text
'gobuster dns -d ' + domain + ' -r {addressv6} -w ' + wordlist + ' -o "{scandir}/{protocol}_{port}_' + domain + '_subdomains_' + name + '.txt"'
```

**Options:** `--subdomain-enum.domain`, `--subdomain-enum.wordlist`, `--subdomain-enum.threads`. Defaults/details are in the JSON catalog.

**Cautions:** Names discovered in DNS do not extend authorized target scope. This is DNS wordlist guessing, not password guessing.

**Fallback:** Use dig for known names and a short scoped wordlist; discovered names are not automatically in scope.

**Source:** `~/.local/share/AutoRecon/plugins/subdomain-enumeration.py` · SHA-256 `637743d00d6db18d84a51cf09ab3a74b15d6645f5d328ce773d7ff7bb4c64776`

### Virtual Host Enumeration (`vhost-enum`)

Measures a random Host-header baseline then fuzzes HTTP Host values with ffuf. Single-label machine names are skipped unless a DNS base is supplied with `--vhost-enum.hostname` or `--global.domain`. Single-label machine names are skipped unless a DNS base is supplied with `--vhost-enum.hostname` or `--global.domain`. Single-label machine names are skipped unless a DNS base is supplied with `--vhost-enum.hostname` or `--global.domain`.

**Type:** ServiceScan · **Tags:** `default`, `safe`, `http`, `long` · **Review:** `active-enumeration`

**Automatic behavior (source templates; not copy-paste commands):**

```text
('https' if service.secure else 'http') + '://' + service.target.address + ':' + str(service.port) + '/' / 'ffuf -u {http_scheme}://' + hostname + ':{port}/ -t ' + str(self.get_option('threads')) + ' -w ' + wordlist + ' -H "Host: FUZZ.' + hostname + '" -mc all -fs ' + size + ' -r -noninteractive -s | tee "{scandir}/{protocol}_{port}_{http_scheme}_' + hostname + '_vhosts_' + name + '.txt"'
```

**Options:** `--vhost-enum.hostname`, `--vhost-enum.wordlist`, `--vhost-enum.threads`. Defaults/details are in the JSON catalog.

**Cautions:** The ffuf invocation uses -r and a hostname URL. Confirm DNS destination and redirect scope; discovered names may belong elsewhere.

**Fallback:** Use curl with one Host header or a narrowly scoped ffuf request; compare status, length and body.

**Source:** `~/.local/share/AutoRecon/plugins/virtual-host-enumeration.py` · SHA-256 `282ef42dee2662414e9fc6cea447ac65c876bae1f094ebd30a7ab4e6dbaf2e59`

### whatweb (`whatweb`)

Fingerprints web technologies using WhatWeb aggression level 3.

**Type:** ServiceScan · **Tags:** `default`, `safe`, `http` · **Review:** `active-enumeration`

**Automatic behavior (source templates; not copy-paste commands):**

```text
whatweb --color=never --no-errors -a 3 -v {http_scheme}://{address}:{port} 2>&1
```

**Cautions:** Active queries still contact the target and may expose sensitive data. Confirm scope and request behavior; a source review is not official exam approval.

**Fallback:** Inspect headers, HTML and browser developer tools manually.

**Source:** `~/.local/share/AutoRecon/plugins/whatweb.py` · SHA-256 `e383b4a34aedaad56ee7e633b6c1ed17a727fa9887a96571f1203aa9e7832b28`

### WinRM Detection (`winrm-detection`)

Writes a local WinRM-detection note and manual login/guessing suggestions; the plugin itself does not attempt authentication.

**Type:** ServiceScan · **Tags:** `default`, `safe`, `winrm` · **Review:** `manual-suggestions-only`

**Automatic behavior:** No shell/HTTP calls extracted from run(); local report/note writing may still occur.

**Manual suggestions:** Bruteforce logins:; Check login (requires credentials):; Evil WinRM (gem install evil-winrm): These are not automatically run.

**Cautions:** Generated commands still name crackmapexec; this workstation uses nxc. Do not copy guessing examples as a routine login test.

**Fallback:** Use a single scoped HTTP /wsman inspection, then one known-account nxc winrm or Evil-WinRM login if authorized.

**Source:** `~/.local/share/AutoRecon/plugins/winrm-detection.py` · SHA-256 `0382ff3c3974c7a9b1d6402368916296dafbe451f9c7a717d93b918320e6a572`

### WPScan (`wpscan`)

Writes an aggressive WordPress enumeration command, optionally using an API token; it does not run it.

**Type:** ServiceScan · **Tags:** `default`, `safe`, `http` · **Review:** `manual-suggestions-only`

**Automatic behavior:** No shell/HTTP calls extracted from run(); local report/note writing may still occur.

**Manual suggestions:** (wpscan) WordPress Security Scanner (useful if WordPress is found): These are not automatically run.

**Options:** `--wpscan.api-token`. Defaults/details are in the JSON catalog.

**Cautions:** Suggestion uses aggressive enumeration. An API token introduces an external service dependency and possible data disclosure; omit it unless the service use is permitted and appropriate.

**Fallback:** Inspect WordPress paths and version evidence manually in the browser or curl; do not call external APIs automatically.

**Source:** `~/.local/share/AutoRecon/plugins/wpscan.py` · SHA-256 `c7ea1a7f2d7a68d8061788e5e1917cd12b3353f30e0ec2582bbe0ebaee3661e2`

## Verification boundaries

No target was contacted for this catalog. Static extraction records code present, not proof that every branch runs or all dependencies are compatible. NSE script contents and plugin source can change after upgrades. Rebuild/review this catalog after drift; retain the version receipt. Feature reviews here should not be relabeled as official exam approval.

## Speed settings

*First-pass defaults reviewed 1 December 2026.*

Nmap stays at AutoRecon's stock timing (`-T4`, no `--min-rate`) for accuracy. The default web and DNS lists finish sooner and leave the larger searches as deliberate follow-ups:

| What | Stock | Now | Where |
|---|---|---|---|
| Directory busting threads | 10 | 40 | `[dirbuster] threads` in `~/.config/AutoRecon/config.toml` |
| Directory wordlists | `dirbuster.txt` (119k) × 6 extensions ≈ 833k requests/port | seclists `common.txt` × 6 extensions, then 30k `raft-medium-directories.txt` plain ≈ 63k requests/port | `[dirbuster] wordlist`; local `dirbuster.py` extension limit; larger list is a later manual pass |
| Virtual-host fuzzing | 10 threads, 114k names | 30 threads, 5k names | `[vhost-enum]`; check wildcard response before expanding |
| Subdomain search | 10 threads, 114k names (thread setting not passed to gobuster) | 25 threads, 5k names | `[subdomain-enum]`; local gobuster flag fix |
| kerbrute | 10 threads and optional plugin's prior 316k format expansion | 25 threads, 10,713 first names; format expansion off | `[kerberos-user-enumeration]`; enable `--kerberos-user-enumeration.formats` only when justified |
| `autorecon-exam --udp` | UDP scan after AutoRecon | UDP scan in parallel (sudo asked first), reports rebuilt afterwards | launcher |

Lower one per run if a target struggles: `--dirbuster.threads 20`. The user launcher uses the reviewed files. Root (`sudo autorecon`) uses separate config/plugins; run the current fork installer for root and verify plugin hashes before using it after these changes.

### Coverage Summary (`coverage-summary`)

Default report plugin: writes `_coverage.md` and `_coverage.json` per completed target, recording TCP/UDP Nmap commands, XML completion, errors, exclusions, unmatched services, and root ownership. If a run is canceled before report plugins, the missing coverage file itself is a gap.


## Additions 2026-12-09 (exam-safe enumeration)

All are enumeration only: no exploitation, no password attacks, no third-party lookups. Each one is cited automatically in the SysReptor import when it produces output (curated row in "Tools and Custom Scripts", source in "Custom Tool Source Code").

| Plugin | Runs on | What it does | Output |
|---|---|---|---|
| `ident-enum` | tcp/113 | For every open TCP port, asks ident which local account owns it (helper `ident-query`, pre-cited in the template). Re-run by hand after the full TCP scan. | `*_ident_owners.txt`, `ident_users.txt` |
| `finger-user-enum` | finger | Tests `--global.username-wordlist` names against finger; confirmed accounts saved. | `*_finger_user_enum.txt`, `finger_users.txt` |
| `ssh-auth-methods` | ssh | nmap `ssh-auth-methods` (one unauthenticated "none" request): is password auth even offered? | `*_ssh_auth_methods.txt` |
| `wordpress-enum` | http (WordPress only) | Two GETs detect WordPress, then wpscan `-e ap,at,u,cb,dbe --plugins-detection mixed`. No `-P`, no API token, `--no-update`. | `*_wpscan_enum.txt`, `wordpress_users.txt` |
| `joomla-enum` | http (Joomla only) | Joomla markers, then `joomscan -ec`. | `*_joomscan.txt` |
| `ike-scan` | udp/500 | Main-mode fingerprint and backoff. Aggressive mode (PSK hash) stays manual. Skipped under `--proxychains` (UDP). | `*_ike_scan_main.txt` |
| `cewl-wordlist` | http | Same-site CeWL wordlist (depth 2, 5 min) for `john --wordlist=`. | `*_cewl.txt` |
| `arjun-params` | http, **opt-in** | Hidden GET parameters on `/`. Enable with `--tags default,param-discovery`. Never `--passive` (third-party archives). | `*_arjun.txt` |

New usernames (ident, finger, WordPress) flow into `_harvest_usernames.txt` / `_all_users.txt`. WordPress, Joomla and CeWL show up on the per-port web summary in `_triage.md`.

**Proxychains:** `kerberos-user-enumeration` (kerbrute) and `http-crawl` (katana) are Go programs that ignore proxychains, so under `--proxychains` they now skip with a warning instead of failing silently. With ligolo-ng you don't need proxychains at all: add the route and run AutoRecon normally.

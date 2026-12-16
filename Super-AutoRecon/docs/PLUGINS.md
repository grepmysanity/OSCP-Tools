# Plugin catalogue

Every plugin file this setup installs into `~/.local/share/AutoRecon/plugins`, grouped by how it
relates to upstream **AutoRecon 2.0.36**. `autorecon --list` prints the same inventory from your own
install, with the slugs you pass to `--tags` and `--exclude-tags`.

Back to the [README](../README.md).

---

Counts: 127 files total — 43 new, 58 modified from upstream, 26 byte-identical to upstream.

### Plugins that do not exist upstream (43)

| File | Kind | Plugin name | Slug | Tags |
|---|---|---|---|---|
| `_oscp_report_support.py` | - | — | — | — |
| `arjun-params.py` | ServiceScan | Arjun Parameter Discovery | `arjun-params` | `http`, `local-addition`, `long`, `param-discovery`, `safe` |
| `assumed-breach.py` | ServiceScan | Assumed breach: SMB; Assumed breach: LDAP; Assumed breach: WinRM; Assumed breach: MSSQL; Assumed breach: RDP | `assumed-breach-smb`; `assumed-breach-ldap`; `assumed-breach-winrm`; `assumed-breach-mssql`; `assumed-breach-rdp` | `active-directory`, `assumed-breach`, `default`, `ldap`, `local-addition`, `mssql`, `rdp`, `safe`, `smb`, `winrm` |
| `cewl-wordlist.py` | ServiceScan | CeWL Site Wordlist | `cewl-wordlist` | `default`, `http`, `local-addition`, `long`, `safe` |
| `cms-scan.py` | ServiceScan | CMS Scan (droopescan) | `cms-scan` | `default`, `http`, `local-addition`, `long`, `safe` |
| `exposed-api.py` | ServiceScan | Exposed API Check | `exposed-api` | `api`, `default`, `http`, `local-addition`, `safe` |
| `finger-user-enum.py` | ServiceScan | Finger User Enumeration | `finger-user-enum` | `default`, `finger`, `local-addition`, `safe` |
| `ftp-anon-tree.py` | ServiceScan | FTP Anonymous Tree | — | `default`, `ftp`, `local-addition`, `safe` |
| `http-auth.py` | ServiceScan | HTTP Authenticated Pass | `http-auth` | `auth-pass`, `local-addition` |
| `http-cookies.py` | ServiceScan | HTTP Cookies | `http-cookies` | `cookies`, `default`, `http`, `local-addition`, `safe` |
| `http-crawl.py` | ServiceScan | HTTP Crawl | `http-crawl` | `crawl`, `default`, `http`, `local-addition`, `safe` |
| `http-git-recon.py` | ServiceScan | HTTP Exposed .git Recon | `http-git-recon` | `default`, `http`, `local-addition`, `safe` |
| `http-sensitive-files.py` | ServiceScan | HTTP Sensitive Files | `http-sensitive-files` | `default`, `http`, `local-addition`, `safe` |
| `ident-enum.py` | ServiceScan | Ident User Enumeration | `ident-enum` | `default`, `ident`, `local-addition`, `safe` |
| `ike-scan.py` | ServiceScan | IKE Scan | `ike-scan` | `default`, `ike`, `local-addition`, `safe`, `vpn` |
| `joomla-enum.py` | ServiceScan | Joomla Enumeration (joomscan) | `joomla-enum` | `default`, `http`, `local-addition`, `long`, `safe` |
| `kerberos-userenum.py` | ServiceScan | Kerberos User Enumeration | — | `active-directory`, `default`, `kerberos`, `local-addition`, `safe` |
| `ldap-anon.py` | ServiceScan | LDAP Anonymous | — | `default`, `ldap`, `local-addition`, `safe` |
| `mail-enum.py` | ServiceScan | Mail Enumeration (IMAP/POP3) | `mail-enum` | `default`, `email`, `imap`, `local-addition`, `pop3`, `safe` |
| `nmap-safe-extra.py` | ServiceScan | Nmap Safe Scripts (long-tail services) | `nmap-safe-extra` | `default`, `local-addition`, `long-tail`, `safe` |
| `nxc-smb.py` | ServiceScan | NetExec SMB | — | `default`, `local-addition`, `safe`, `smb` |
| `reporting-coverage.py` | Report | Coverage Summary | — | `default`, `local-addition`, `report`, `safe` |
| `reporting-evidence-consistency.py` | Report | Evidence Consistency | `evidence-consistency` | `default`, `local-addition`, `report`, `safe` |
| `reporting-host-identity-evidence.py` | Report | Host Identity Evidence | `host-identity-evidence` | `default`, `local-addition`, `report`, `safe` |
| `reporting-import-preflight.py` | Report | Import Preflight | `import-preflight` | `default`, `local-addition`, `report`, `safe` |
| `reporting-names.py` | Report | Names Harvest | `names-harvest` | `default`, `local-addition`, `report`, `safe` |
| `reporting-run-comparison.py` | Report | Run Comparison | `run-comparison` | `default`, `local-addition`, `report`, `safe` |
| `reporting-searchsploit.py` | Report | Searchsploit Versions | — | `default`, `local-addition`, `report`, `safe` |
| `reporting-service-check-ledger.py` | Report | Service Check Ledger | `service-check-ledger` | `default`, `local-addition`, `report`, `safe` |
| `reporting-sysreptor.py` | Report | SysReptor Overview | — | `default`, `local-addition`, `report`, `safe` |
| `reporting-triage.py` | Report | Triage Summary | — | `default`, `local-addition`, `report`, `safe` |
| `reporting-zz-overview.py` | Report | Engagement Overview | `engagement-overview` | `default`, `local-addition`, `report`, `safe` |
| `reporting-zzz-start-here.py` | Report | Start Here Index | `start-here` | `default`, `local-addition`, `report`, `safe` |
| `rmi-registry.py` | ServiceScan | RMI Registry (safe) | `rmi-registry-safe` | `default`, `local-addition`, `rmi`, `safe` |
| `smb-share-listing.py` | ServiceScan | SMB Share Listing | `smb-share-listing` | `active-directory`, `default`, `local-addition`, `safe`, `smb` |
| `snmp-community-walk.py` | ServiceScan | SNMP Discovered Community Walk | — | `default`, `local-addition`, `safe`, `snmp` |
| `ssh-auth-methods.py` | ServiceScan | SSH Auth Methods | `ssh-auth-methods` | `default`, `local-addition`, `safe`, `ssh` |
| `sudo-owner.py` | Report | Output owner (sudo) | `sudo-owner` | `default`, `local-addition`, `report` |
| `tftp-enum.py` | ServiceScan | TFTP File Enumeration | `tftp-enum` | `default`, `local-addition`, `safe`, `tftp` |
| `unmatched-service.py` | ServiceScan | Unmatched Service Probe | `unmatched-service` | `default`, `local-addition`, `safe`, `unmatched` |
| `vnc-info.py` | ServiceScan | VNC Info (safe) | `vnc-info-safe` | `default`, `local-addition`, `safe`, `vnc` |
| `web-screenshot.py` | ServiceScan | Web Screenshot | `web-screenshot` | `default`, `http`, `local-addition`, `safe`, `screenshot` |
| `wordpress-enum.py` | ServiceScan | WordPress Enumeration (wpscan, no brute force) | `wordpress-enum` | `default`, `http`, `local-addition`, `long`, `safe` |

### Upstream plugins changed here (58)

| File | Kind | Plugin name | Slug | Tags |
|---|---|---|---|---|
| `bruteforce-ftp.py` | ServiceScan | Bruteforce FTP | — | `default`, `ftp` |
| `bruteforce-http.py` | ServiceScan | Bruteforce HTTP | — | `default`, `http` |
| `bruteforce-rdp.py` | ServiceScan | Bruteforce RDP | — | `default`, `rdp` |
| `bruteforce-smb.py` | ServiceScan | Bruteforce SMB | — | `active-directory`, `default`, `safe` |
| `bruteforce-ssh.py` | ServiceScan | Bruteforce SSH | — | `default`, `ssh` |
| `curl-known-security.py` | ServiceScan | Known Security | — | `default`, `http`, `safe` |
| `curl-robots.py` | ServiceScan | Curl Robots | — | `default`, `http`, `safe` |
| `dirbuster.py` | ServiceScan | Directory Buster | `dirbuster` | `default`, `http`, `long`, `safe` |
| `enum4linux.py` | ServiceScan | Enum4Linux | — | `active-directory`, `default`, `safe` |
| `get-arch.py` | ServiceScan | get-arch | — | `default`, `rpc`, `safe` |
| `lookup-sid.py` | ServiceScan | lookupsid | — | `active-directory`, `default`, `safe` |
| `nbtscan.py` | ServiceScan | nbtscan | — | `active-directory`, `default`, `netbios`, `safe` |
| `nikto.py` | ServiceScan | nikto | — | `default`, `http`, `long`, `safe` |
| `portscan-all-tcp-ports.py` | PortScan | All TCP Ports | `all-tcp-ports` | `default`, `default-port-scan`, `long` |
| `portscan-top-tcp-ports.py` | PortScan | Top TCP Ports | `top-tcp-ports` | `default`, `default-port-scan` |
| `nmap-ajp.py` | ServiceScan | Nmap AJP | — | `ajp`, `default`, `safe` |
| `nmap-cassandra.py` | ServiceScan | Nmap Cassandra | — | `cassandra`, `default`, `safe` |
| `nmap-cups.py` | ServiceScan | Nmap CUPS | — | `cups`, `default`, `safe` |
| `nmap-dns.py` | ServiceScan | Nmap DNS | — | `default`, `dns`, `safe` |
| `nmap-ftp.py` | ServiceScan | Nmap FTP | — | `default`, `ftp`, `safe` |
| `nmap-http.py` | ServiceScan | Nmap HTTP | — | `default`, `http`, `safe` |
| `nmap-imap.py` | ServiceScan | Nmap IMAP | — | `default`, `email`, `imap`, `safe` |
| `nmap-kerberos.py` | ServiceScan | Nmap Kerberos | — | `active-directory`, `default`, `kerberos`, `safe` |
| `nmap-ldap.py` | ServiceScan | Nmap LDAP | — | `active-directory`, `default`, `ldap`, `safe` |
| `nmap-mongodb.py` | ServiceScan | Nmap MongoDB | — | `databases`, `default`, `safe` |
| `nmap-mountd.py` | ServiceScan | Nmap Mountd | — | `default`, `nfs`, `safe` |
| `nmap-msrpc.py` | ServiceScan | Nmap MSRPC | — | `default`, `rpc` |
| `nmap-mssql.py` | ServiceScan | Nmap MSSQL | — | `databases`, `default`, `safe` |
| `nmap-multicast-dns.py` | ServiceScan | Nmap Multicast DNS | — | `default`, `dns`, `safe` |
| `nmap-mysql.py` | ServiceScan | Nmap MYSQL | — | `databases`, `default`, `safe` |
| `nmap-nfs.py` | ServiceScan | Nmap NFS | — | `default`, `nfs`, `safe` |
| `nmap-ntp.py` | ServiceScan | Nmap NTP | — | `default`, `ntp`, `safe` |
| `nmap-oracle.py` | ServiceScan | Nmap Oracle | — | `databases`, `default`, `safe` |
| `nmap-pop3.py` | ServiceScan | Nmap POP3 | — | `default`, `email`, `pop3`, `safe` |
| `nmap-rdp.py` | ServiceScan | Nmap RDP | — | `default`, `rdp`, `safe` |
| `nmap-rmi.py` | ServiceScan | Nmap RMI | — | `default`, `rmi`, `safe` |
| `nmap-rsync.py` | ServiceScan | Nmap Rsync | — | `default`, `rsync`, `safe` |
| `nmap-sip.py` | ServiceScan | Nmap SIP | — | `default`, `safe`, `sip` |
| `nmap-smb.py` | ServiceScan | Nmap SMB | — | `active-directory`, `default`, `safe`, `smb` |
| `nmap-smtp.py` | ServiceScan | Nmap SMTP | — | `default`, `email`, `safe`, `smtp` |
| `nmap-snmp.py` | ServiceScan | Nmap SNMP | — | `default`, `safe`, `snmp` |
| `nmap-ssh.py` | ServiceScan | Nmap SSH | — | `default`, `safe`, `ssh` |
| `nmap-tftp.py` | ServiceScan | Nmap TFTP | — | `default`, `safe`, `tftp` |
| `nmap-vnc.py` | ServiceScan | Nmap VNC | — | `default`, `safe`, `vnc` |
| `redirect-host-discovery.py` | ServiceScan | Redirect Hostname Discovery | `redirect-host-discovery` | `default`, `http`, `quick` |
| `reporting-cherrytree.py` | Report | CherryTree | — | — |
| `reporting-markdown.py` | Report | Markdown | — | — |
| `rpcclient.py` | ServiceScan | rpcclient | — | `default`, `rpc`, `safe` |
| `rpcdump.py` | ServiceScan | rpcdump | — | `default`, `rpc`, `safe` |
| `smb-vuln.py` | ServiceScan | SMB Vulnerabilities | — | `active-directory`, `smb`, `unsafe` |
| `smbclient.py` | ServiceScan | SMBClient | — | `active-directory`, `default`, `safe`, `smb` |
| `smbmap.py` | ServiceScan | SMBMap | — | `active-directory`, `default`, `safe`, `smb` |
| `snmpwalk.py` | ServiceScan | SNMPWalk | — | `default`, `safe`, `snmp` |
| `subdomain-enumeration.py` | ServiceScan | Subdomain Enumeration | `subdomain-enum` | `default`, `dns`, `long`, `safe` |
| `virtual-host-enumeration.py` | ServiceScan | Virtual Host Enumeration | `vhost-enum` | `default`, `http`, `long`, `safe` |
| `whatweb.py` | ServiceScan | whatweb | — | `default`, `http`, `safe` |
| `winrm-detection.py` | ServiceScan | WinRM Detection | — | `default`, `safe`, `winrm` |
| `wpscan.py` | ServiceScan | WPScan | — | `default`, `http`, `safe` |

### Upstream plugins shipped unchanged (26)

`__init__.py`, `curl.py`, `dns-reverse-lookup.py`, `dns-zone-transfer.py`, `dnsrecon-subdomain-bruteforce.py`, `dnsrecon.py`, `ldap-search.py`, `nmap-distccd.py`, `nmap-finger.py`, `nmap-irc.py`, `nmap-nntp.py`, `nmap-redis.py`, `nmap-telnet.py`, `onesixtyone.py`, `oracle-odat.py`, `oracle-patator.py`, `oracle-scanner.py`, `oracle-tnscmd.py`, `portscan-guess-tcp-ports.py`, `portscan-top-100-udp-ports.py`, `redis-cli.py`, `rsync-list-files.py`, `showmount.py`, `sipvicious.py`, `smtp-user-enum.py`, `sslscan.py`

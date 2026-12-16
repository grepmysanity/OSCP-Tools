from autorecon.plugins import Report
import glob, os, re
import xml.etree.ElementTree as ET

# Local addition 2026-11-04. Writes <target>/_triage.md: a one-page summary of what the scan
# found, built ONLY from files AutoRecon already saved (no network traffic). Read this first,
# then the files it points to. Findings are leads, not proof.

def _services(scandir):
	rows = {}
	for x in sorted(glob.glob(os.path.join(scandir, '**', 'xml', '*.xml'), recursive=True)):
		try:
			root = ET.parse(x).getroot()
		except Exception:
			continue
		for port in root.iter('port'):
			st = port.find('state')
			if st is None or st.get('state') != 'open':   # open|filtered (no reply) is not an open service
				continue
			svc = port.find('service')
			key = (port.get('protocol'), int(port.get('portid')))
			info = {k: (svc.get(k, '') if svc is not None else '') for k in ('name', 'product', 'version', 'extrainfo', 'tunnel')}
			old = rows.get(key)
			if not old or len(' '.join(info.values())) > len(' '.join(old.values())):
				rows[key] = info
	return rows

def _read(path, limit=200000):
	try:
		with open(path, errors='replace') as fh:
			return fh.read(limit)
	except OSError:
		return ''

def _find(scandir, pattern):
	return sorted(glob.glob(os.path.join(scandir, '**', pattern), recursive=True))

def udp_scanned(sd):
	"""True when any UDP scan ran: AutoRecon's own (as root: xml/_top_100_udp_nmap.xml or _custom_ports_udp_nmap.xml)
	or a separate scan saved as udp-top100.xml."""
	return bool(_find(sd, 'udp-top100.xml') or _find(sd, os.path.join('xml', '_top_100_udp_nmap.xml')) or _find(sd, os.path.join('xml', '_custom_ports_udp_nmap.xml')))

def ftp_files(text, limit=8):
	"""File names from an ftp_anon_tree listing (directories skipped)."""
	names = []
	for l in text.splitlines():
		s = l.strip()
		if not s or s.startswith('#') or s.startswith('[D]') or s.startswith('[!]'):
			continue
		names.append(s.split('  ')[0])
	return names[:limit], len(names)

# --- facts shared by the triage and SysReptor reports (same code in both plugins) ---
def smb_facts(sd):
	"""Host facts from stock outputs: enum4linux-ng (YAML-style lines) first, Nmap smb NSE second."""
	e4 = re.sub(r'\x1b\[[0-9;]*m', '', ''.join(_read(f) for f in _find(sd, 'enum4linux-ng.txt')))
	nm = ''.join(_read(f) for f in _find(sd, '*smb_nmap.txt'))
	def g(pat, txt):
		m = re.search(pat, txt, re.M | re.I)
		v = m.group(1).strip().strip("'\"") if m else ''
		return '' if v.lower() in ('', 'null', 'none') else v
	f = {
		'host': g(r'^\s*NetBIOS computer name:\s*(.+)$', e4) or g(r'^\|\s+NetBIOS computer name:\s*([^\\\s]+)', nm) or g(r'^\|\s+Computer name:\s*(\S+)', nm),
		'domain': g(r'^\s*DNS domain:\s*(.+)$', e4) or g(r'^\|\s+Domain name:\s*(\S+)', nm) or g(r'^\s*NetBIOS domain name:\s*(.+)$', e4),
		'fqdn': g(r'^\s*FQDN:\s*(.+)$', e4) or g(r'^\|\s+FQDN:\s*(\S+)', nm),
		'signing': '', 'smb1': '',
	}
	s = g(r'^\s*SMB signing required:\s*(\S+)', e4)
	if s:
		f['signing'] = 'required' if s.lower() == 'true' else 'not required'
	elif re.search(r'signing enabled and required', nm, re.I):
		f['signing'] = 'required'
	elif re.search(r'signing enabled but not required|message_signing: disabled', nm, re.I):
		f['signing'] = 'not required'
	v1 = g(r'^\s*SMB 1\.0:\s*(\S+)', e4)
	if v1:
		f['smb1'] = 'enabled' if v1.lower() == 'true' else 'disabled'
	elif re.search(r'^\|\s+NT LM 0\.12|smb-security-mode:', nm, re.M):
		f['smb1'] = 'enabled'
	return f

def null_shares(sd):
	"""Shares enum4linux-ng could map with a null session."""
	t = re.sub(r'\x1b\[[0-9;]*m', '', ''.join(_read(f) for f in _find(sd, 'enum4linux-ng.txt')))
	return [(s, 'READ' if l == 'OK' else 'map only') for s, l in re.findall(r'Testing share (\S+)\s*\n(?:(?!.*Testing share).*\n){0,4}?\s*\[\+\]\s*Mapping: OK, Listing: (\S+)', t) if s.upper() not in ('IPC$', 'PRINT$')]

def guest_shares(sd):
	out = []
	for f in _find(sd, '*nxc_smb_guest_shares.txt'):
		out += [(s, a.split()[0]) for s, a in re.findall(r'^\S+\s+\S+\s+\d+\s+\S+\s+(\S+)\s+((?:READ|WRITE)[^\n]*)$', _read(f), re.M) if s.upper() not in ('IPC$', 'PRINT$')]
	return out

def lines_of(sd, name):
	return [l.strip() for f in _find(sd, name) for l in _read(f).splitlines() if l.strip()]

def ldap_facts(sd):
	t = ''.join(_read(f) for f in _find(sd, '*ldap_naming_context.txt'))
	d = re.search(r'^defaultNamingContext:\s*(\S+)', t, re.M | re.I) or re.search(r'^namingContexts:\s*(\S+)', t, re.M | re.I)
	h = re.search(r'^dnsHostName:\s*(\S+)', t, re.M | re.I)
	def ldif(name):
		# Join LDIF continuation lines (older runs wrapped at 76 chars) and decode base64 (attr::) values.
		import base64
		text = re.sub(r'\n (?=\S)', '', ''.join(_read(f) + '\n' for f in _find(sd, name)))
		out = []
		for a, b64, v in re.findall(r'^([A-Za-z][\w-]*):(:?)\s*(.*)$', text, re.M):
			if b64:
				try:
					v = base64.b64decode(v).decode('utf-8', 'replace')
				except Exception:
					pass
			out.append((a, v.strip()))
		return out
	users = ldif('*ldap_anonymous_users.txt')
	keep = ('description', 'info', 'comment', 'userpassword', 'unixuserpassword')
	return {
		'dn': d.group(1) if d else '', 'dc': h.group(1) if h else '',
		'objects': len({v for a, v in users if a.lower() == 'dn'}),
		'accounts': list(dict.fromkeys(lines_of(sd, 'ldap_anonymous_usernames.txt'))),
		'fields': list(dict.fromkeys((a, v) for a, v in users if a.lower() in keep and v)),
		'computers': list(dict.fromkeys(v for a, v in ldif('*ldap_anonymous_computers.txt') if a.lower() == 'dnshostname')),
	}

def asrep_users(sd):
	return [re.sub(r'^\$krb5asrep\$\d+\$', '', h).split('@')[0].split(':')[0] for h in lines_of(sd, 'kerberos_asrep_hashes.txt')]
# --- end shared facts ---


# ---- local additions: facts that were already on disk but never surfaced ----
RPC_IFACES = {
	'MS-RPRN': 'Print Spooler (spoolss) — spooler is running: PrintSpoofer-style impersonation needs it; print-related local escalation applies',
	'MS-PAR': 'Print Spooler (async printing) — same meaning as MS-RPRN',
	'MS-EFSR': 'Encrypting File System RPC — authentication-coercion surface (PetitPotam-type)',
	'MS-SCMR': 'Service Control Manager — remote service creation with admin credentials (psexec / smbexec style)',
	'MS-TSCH': 'Task Scheduler — remote task execution with admin credentials (atexec style)',
	'MS-SAMR': 'SAM remote — account and group enumeration (RID cycling uses LSARPC/SAMR)',
	'MS-DRSR': 'Directory Replication — this is a domain controller; DCSync target with replication rights',
	'MS-NRPC': 'Netlogon — domain controller or member; relevant for Netlogon-based attacks',
	'MS-FSRVP': 'File Server VSS agent — authentication-coercion surface (ShadowCoerce-type)',
	'MS-DFSNM': 'DFS namespace management — authentication-coercion surface (DFSCoerce-type)',
	'MS-SRVS': 'Server service — share and session enumeration',
	'MS-WKST': 'Workstation service — logged-on user enumeration',
	'MS-RRP': 'Remote Registry — registry reads with credentials (reg.py)',
	'MS-EVEN': 'Event Log — remote log access with credentials',
}
BUILDS = {'26100': 'Windows 11 24H2 / Server 2025', '22631': 'Windows 11 23H2', '22621': 'Windows 11 22H2', '22000': 'Windows 11 21H2', '20348': 'Windows Server 2022',
	'19045': 'Windows 10 22H2', '19044': 'Windows 10 21H2', '19043': 'Windows 10 21H1', '19042': 'Windows 10 20H2', '19041': 'Windows 10 2004',
	'18363': 'Windows 10 1909', '18362': 'Windows 10 1903', '17763': 'Windows 10 1809 / Server 2019', '17134': 'Windows 10 1803', '16299': 'Windows 10 1709',
	'15063': 'Windows 10 1703', '14393': 'Windows 10 1607 / Server 2016', '10586': 'Windows 10 1511', '10240': 'Windows 10 1507',
	'9600': 'Windows 8.1 / Server 2012 R2', '9200': 'Windows 8 / Server 2012', '7601': 'Windows 7 SP1 / Server 2008 R2 SP1', '7600': 'Windows 7 / Server 2008 R2', '6002': 'Windows Vista SP2 / Server 2008 SP2', '3790': 'Windows Server 2003', '2600': 'Windows XP'}

def rpc_interfaces(sd):
	seen = {}
	for f in _find(sd, '*rpcdump*.txt'):
		for m in re.finditer(r'Protocol: \[(MS-[A-Z0-9]+)\]', _read(f, 400000)):
			if m.group(1) in RPC_IFACES:
				seen.setdefault(m.group(1), RPC_IFACES[m.group(1)])
	return seen

def lockout_policy(sd):
	out = {}
	for f in _find(sd, 'enum4linux-ng.txt') + _find(sd, 'enum4linux.txt'):
		t = _read(f)
		for key, rx in (('threshold', r'(?i)(?:Account|Domain)? ?lockout threshold:\s*([^\n]+)'), ('window', r'(?i)Lockout observation window:\s*([^\n]+)'),
		                ('duration', r'(?i)Lockout duration:\s*([^\n]+)'), ('minlen', r'(?i)Minimum password length:\s*(\d+)'), ('history', r'(?i)Password history length:\s*(\d+)'),
		                ('complexity', r'(?i)DOMAIN_PASSWORD_COMPLEX:\s*(\w+)')):
			m = re.search(rx, t)
			if m and key not in out:
				out[key] = m.group(1).strip()
	return out

def os_facts(sd):
	facts = {}
	txt = '\n'.join(_read(f, 300000) for f in _find(sd, '*_nmap.txt') + _find(sd, 'enum4linux-ng.txt'))
	m = re.search(r'(?m)^\|[ _]+OS:\s*((?:Windows|Linux|Unix|Mac|FreeBSD|OpenBSD|Solaris|Cisco|VMware)[^\n]*)', txt)   # smb-os-discovery / banner lines only, never the OS:SCAN fingerprint
	if m:
		facts['os'] = m.group(1).strip()
	m = re.search(r'Product_Version:\s*(\d+)\.(\d+)\.(\d+)', txt) or re.search(r'OS build:\s*(\d+)\.(\d+)\.(\d+)', txt)
	if m:
		facts['build'] = m.group(3)
		facts['release'] = BUILDS.get(m.group(3))
	m = re.search(r'(?:Computer name|NetBIOS computer name|DNS_Computer_Name):\s*([^\n]+)', txt)
	if m:
		facts['name'] = m.group(1).strip()
	m = re.search(r'(?m)^\s*OS version:\s*\'?([^\'\n]+)', txt)
	if m and 'os' not in facts:
		facts['os'] = 'Windows ' + m.group(1).strip()
	return facts

def clock_skew(sd):
	vals = []
	for f in _find(sd, '_*_nmap.txt'):
		vals += re.findall(r'clock-skew:\s*(?:mean:\s*)?(-?\d+[hms]\d*[ms]?\d*s?|-?\d+s)', _read(f, 300000))
	return sorted(set(vals))

def skew_seconds(v):
	m = re.match(r'(-?)(?:(\d+)h)?(?:(\d+)m)?(?:(\d+)s)?$', v)
	if not m:
		return 0
	sec = int(m.group(2) or 0) * 3600 + int(m.group(3) or 0) * 60 + int(m.group(4) or 0)
	return -sec if m.group(1) else sec

HOT_PATHS = re.compile(r'(?i)(manager/html|host-manager|phpinfo|server-status|server-info|/\.git|/\.svn|/\.env|/\.htpasswd|backup|\.bak$|\.old$|\.zip$|\.tar|\.7z$|\.sql$|dump|config|web\.config|admin|login|signin|upload|console|actuator|swagger|api-docs|graphql|phpmyadmin|adminer|cgi-bin|robots\.txt|sitemap|debug|trace|shell|cmd|\.ps1$|\.bat$|\.sh$|id_rsa|passw|secret|/api/|install|setup|register|reset|forgot|\.log$|logs?/|database|db\.|readme|changelog|license\.txt|version|wp-admin|wp-login|xmlrpc)')

class TriageReport(Report):

	def __init__(self):
		super().__init__()
		self.name = 'Triage Summary'
		self.tags = ['default', 'safe', 'report', 'local-addition']

	async def run(self, targets):
		for target in targets:
			sd = target.scandir
			# How to refer to a file in the results directory from a report written in basedir:
			# 'scans/' in the stock layout, nothing at all when the two are the same directory.
			_rel = os.path.relpath(sd, target.basedir)
			sdp = '' if _rel == '.' else _rel.rstrip('/') + '/'
			out = os.path.join(target.basedir, '_triage.md')
			L = [f'# Triage — {target.address}', '', 'Generated from saved AutoRecon output only. Leads, not proof.', '']

			svc = _services(sd)
			L += ['## Open services', '', '| Port | Service | Product / version |', '|---|---|---|']
			dyn = sorted(port for (proto, port), s in svc.items() if proto == 'tcp' and port >= 49152 and s['name'] in ('msrpc', 'ncacn_http'))
			for (proto, port), s in sorted(svc.items(), key=lambda k: (k[0][0], k[0][1])):
				if proto == 'tcp' and port in dyn:
					continue
				name = (s['tunnel'] + '/' if s['tunnel'] else '') + s['name']
				L.append(f"| {port}/{proto} | {name} | {' '.join(v for v in (s['product'], s['version'], s['extrainfo']) if v)} |")
			if dyn:
				L.append(f"| {dyn[0]}–{dyn[-1]}/tcp ({len(dyn)} ports) | msrpc (dynamic) | Windows RPC endpoints; what each one serves is in `tcp135/*_rpcdump.txt`. Not enumerated separately. |")
			if not svc:
				L.append(f'| — | no open ports parsed | check {sdp}_full_tcp_nmap.txt |')
			if not udp_scanned(sd):
				L += ['', '> **UDP not covered.** AutoRecon scans UDP only as root. Run: `sudo nmap -sU -sV --top-ports 100 -oA ' + sdp + 'udp-top100 ' + target.address + '`']
			elif not any(p == 'udp' for p, _ in svc):
				L += ['', '> UDP top 100 was scanned: no port answered (any `open|filtered` entries in the Nmap file had no response and are not listed).']

			# Host facts: OS build, clock skew, RPC interfaces, lockout policy — all from files already saved
			HF = []
			osf = os_facts(sd)
			if osf:
				HF.append('- **OS**: ' + (osf.get('os') or '?') + (f' — build {osf["build"]}' + (f' = {osf["release"]}' if osf.get('release') else '') if osf.get('build') else '') + (f' — host name `{osf["name"]}`' if osf.get('name') else ''))
			sk = clock_skew(sd)
			if sk:
				worst = max((skew_seconds(v) for v in sk), key=abs)
				HF.append(f'- **Clock skew**: {", ".join(sk)}' + (' — **more than 5 minutes: Kerberos tools will fail (KRB_AP_ERR_SKEW).** Fix: `sudo ntpdate ' + target.address + '` or run the tool under `faketime` with the measured offset' if abs(worst) > 300 else ' (fine for Kerberos)'))
			rif = rpc_interfaces(sd)
			if rif:
				HF.append('- **RPC interfaces of interest** (from the port-135 endpoint dump):')
				HF += [f'  - `{k}` — {v}' for k, v in sorted(rif.items())]
			lp = lockout_policy(sd)
			if lp:
				th = lp.get('threshold', '?')
				none = bool(re.match(r'(?i)^(none|0|not set)', th))
				HF.append('- **Password policy** (null session): lockout threshold **' + th + '**' + (' — no lockout: guessing is safe' if none else f'; window {lp.get("window", "?")}, duration {lp.get("duration", "?")} — stay below the threshold per account per window') + (f'; min length {lp["minlen"]}' if lp.get('minlen') else '') + (f'; history {lp["history"]}' if lp.get('history') else '') + (f'; complexity {lp["complexity"]}' if lp.get('complexity') else ''))
			if HF:
				L += ['', '## Host facts', ''] + HF

			hits = []
			pat = _read(os.path.join(sd, '_patterns.log'))
			hits += [l.strip() for l in pat.splitlines() if l.strip()][:25]
			L += ['', f'## Pattern matches (`{sdp}_patterns.log`)', ''] + ([f'- {h}' for h in hits] or ['- none'])

			ss = _read(os.path.join(sd, '_searchsploit_versions.txt'))
			n_ss = len([l for l in ss.splitlines() if re.search(r'\|\s*\S+\.(?:py|rb|c|txt|sh|pl|php|md|html|go|java|cpp|js)\b', l)])
			L += ['', '## Exploit-DB leads', '', f'- {n_ss} candidate entries in `{sdp}_searchsploit_versions.txt`' if ss else f'- searchsploit report not present yet (see `{sdp}_searchsploit_versions.txt` after the run)']

			# SNMP: communities found by onesixtyone -> ready commands (the extended snmpwalk plugin uses "public" only).
			comms = set()
			for f in _find(sd, '*onesixtyone*.txt') + _find(sd, '*snmp_community_discovery.txt'):
				for l in _read(f).splitlines():
					m = re.match(r'^\S+\s+\[([^\]]+)\]', l)
					if m:
						comms.add(m.group(1))
			snmp_files = _find(sd, '*snmp_snmpwalk_extend_output.txt')
			if comms or snmp_files or any(p == 161 for _, p in svc):
				L += ['', '## SNMP', '']
				L.append('- Communities found by onesixtyone: ' + (', '.join(f'`{c}`' for c in sorted(comms)) or 'none recorded'))
				for c in sorted(comms - {'public'}):
					tag = re.sub(r'[^A-Za-z0-9._-]', '_', c)
					walked = _find(sd, f'*snmp_comm-{tag}_*.txt')
					if walked:
						ext = [l for f2 in walked if f2.endswith('_extend.txt') for l in _read(f2).splitlines() if 'STRING' in l]
						L.append(f'  - `{c}` walked automatically ({len(walked)} files, `*snmp_comm-{tag}_*.txt`)' + (f'; extend STRING lines: {len(ext)} **← read these**' if ext else ''))
					else:
						L.append(f'  - `{c}` not walked yet: `snmpbulkwalk -v2c -c {c} {target.address} .1 > snmp-full-{c}.txt`')
				for f in snmp_files:
					body = [l for l in _read(f).splitlines() if 'STRING' in l]
					L.append(f'- NET-SNMP-EXTEND output lines: {len(body)} (`{os.path.relpath(f, sd)}`)' + (' **← read these: often credentials**' if body else ''))

			for f in _find(sd, '*ftp_anon_tree.txt'):
				t = _read(f)
				if 'ACCEPTED' in t:
					n = len([l for l in t.splitlines() if l.strip() and not l.lstrip().startswith('#')])
					names, nfiles = ftp_files(t, 15)
					L += ['', '## FTP', '', f'- **Anonymous login accepted** — {n} entries listed in `{os.path.relpath(f, sd)}`']
					if names:
						L.append(f'- Files ({nfiles}): ' + ', '.join(f'`{x}`' for x in names) + (' …' if nfiles > len(names) else '') + ' — fetch with `wget -m ftp://anonymous:anonymous@' + target.address + '/` and read them')

			f = smb_facts(sd)
			smb = []
			for kind, sh in (('null', null_shares(sd)), ('guest', guest_shares(sd))):
				if sh:
					smb.append(f'- {kind} session share access: ' + ', '.join(f'`{n}` ({x})' for n, x in sh))
			rid = lines_of(sd, 'smb_rid_users.txt')
			if rid:
				smb.append(f'- **RID cycling listed {len(rid)} accounts** without credentials (`smb_rid_users.txt`): ' + ', '.join(f'`{u}`' for u in rid[:12]) + (' …' if len(rid) > 12 else ''))
			if smb or any(f.values()):
				L += ['', '## SMB', '']
				if any(f.values()):
					L.append('- ' + ', '.join(x for x in (f'host `{f["host"]}`' if f['host'] else '', f'domain `{f["domain"]}`' if f['domain'] else '', f'FQDN `{f["fqdn"]}`' if f['fqdn'] else '', f'signing {f["signing"]}' if f['signing'] else '', f'SMBv1 {f["smb1"]}' if f['smb1'] else '') if x) + ' (from enum4linux-ng / Nmap)')
					if f['signing'] == 'not required':
						L.append('- SMB signing not required: relay target if you capture a hash elsewhere')
				L += smb
				L.append('- Full null-session detail (users, groups, policy): `enum4linux-ng.txt`')

			for f in _find(sd, 'kerberos_valid_users.txt'):
				users = [u for u in _read(f).splitlines() if u.strip()]
				L += ['', '## Kerberos', '', f'- kerbrute confirmed {len(users)} usernames (`{os.path.relpath(f, sd)}`)' + (': ' + ', '.join(f'`{u}`' for u in users[:12]) + (' …' if len(users) > 12 else '') if users else '')]
				if not users:
					L.append('- Zero confirmed does not mean "no users": the name lists may not fit this domain. Add names seen anywhere (web pages, mail, shares, RID cycling) to a file and rerun kerbrute with it.')
				nopre = asrep_users(sd)
				if nopre:
					L.append('- **No pre-authentication: ' + ', '.join(f'`{u}`' for u in nopre) + '** — hashes in `kerberos_asrep_hashes.txt` (hashcat -m 18200)')
				elif users and _find(sd, '*_kerberos_asrep_check.txt'):
					L.append('- AS-REP check found no account without pre-authentication. Recheck with names from LDAP/RID cycling if those found more.')
				elif users:
					L.append('- AS-REP roasting not run automatically (attack step): run it by hand from `_manual_commands.txt` with `kerberos_asrep_candidates.txt`, and document it.')
			ld = ldap_facts(sd)
			if ld['dn'] or ld['dc'] or ld['objects']:
				L += ['', '## LDAP / AD', '', f'- Naming context `{ld["dn"] or "?"}`, DC `{ld["dc"] or "?"}` — add the DC FQDN to /etc/hosts; pass `--global.domain` on reruns']
				if ld['objects']:
					L.append(f'- **Anonymous bind reads the directory**: {ld["objects"]} account objects, {len(ld["accounts"])} usernames in `ldap_anonymous_usernames.txt`' + (f', {len(ld["computers"])} computer' + ('s' if len(ld['computers']) != 1 else '') if ld['computers'] else ''))
					for a, v in ld['fields'][:15]:
						L.append(f'  - {a}: `{v[:120]}`')
					if len(ld['fields']) > 15:
						L.append(f'  - … {len(ld["fields"]) - 15} more in `*_ldap_anonymous_users.txt`')

			# Web summary per HTTP port — local addition (previously the triage showed only the server banner)
			WB = []
			# one entry per web port: any port folder holding curl, screenshot, crawl, CMS or API output
			webdirs = sorted({os.path.dirname(f) for pat in ('*_curl.html', '*_screenshot.png', '*_crawl_summary.txt', '*_cms_detect.txt', '*_exposed_api.txt', '*_sensitive_files.txt', '*_wpscan_enum.txt', '*_joomscan.txt', '*_cewl.txt') for f in _find(sd, pat) if '_auth_' not in os.path.basename(f)})
			for wd in webdirs:
				curls = [c for c in glob.glob(os.path.join(wd, '*_curl.html')) if '_auth_' not in os.path.basename(c)]
				f = curls[0] if curls else os.path.join(wd, 'no_curl.html')
				txt = _read(f, 60000) if curls else ''
				status = (txt.splitlines() or [''])[0].strip()[:40]
				m = re.search(r'(?is)<title[^>]*>(.*?)</title>', txt)
				title = re.sub(r'\s+', ' ', m.group(1)).strip()[:80] if m else ''
				loc = re.search(r'(?im)^location:\s*(\S+)', txt)
				paths = {}
				for ff in sorted(glob.glob(os.path.join(os.path.dirname(f), '*feroxbuster*.txt'))):
					if '_auth_' in os.path.basename(ff):
						continue
					for l in _read(ff, 2000000).splitlines():
						mm = re.match(r'^(\d{3})\s+GET\s+\S+\s+\S+\s+(\d+)c\s+https?://[^/]+(/\S*)', l)
						if mm and not re.search(r'(?i)\.(css|js|png|jpe?g|gif|svg|ico|woff2?|ttf|eot|map)$|^/(css|js|images?|img|fonts?|static|assets)(/|$)', mm.group(3)):
							paths.setdefault(mm.group(3).lower().rstrip('/'), (mm.group(1), mm.group(3)))
				extras = []
				for cf in glob.glob(os.path.join(wd, '*_cms_detect.txt')):
					cm = re.search(r'(?m)^Detected: (.+)$', _read(cf))
					if cm:
						extras.append('**CMS: ' + cm.group(1) + '** (droopescan output in this folder)')
				for wf in glob.glob(os.path.join(wd, '*_wpscan_enum.txt')):   # 2026-12-09
					wv = re.search(r'WordPress version (\S+) identified', _read(wf, 2000000))
					wu = [l.strip() for l in _read(os.path.join(wd, 'wordpress_users.txt')).splitlines() if l.strip()]
					extras.append('**WordPress' + (' ' + wv.group(1) if wv else '') + '**' + (' users: ' + ', '.join(f'`{u}`' for u in wu[:8]) if wu else '') + f' (`{os.path.basename(wf)}`)')
				for jf in glob.glob(os.path.join(wd, '*_joomscan.txt')):
					jv = re.search(r'(?m)^\[\+\+\] Joomla ([0-9][\w.]*)', _read(jf))
					extras.append('**Joomla' + (' ' + jv.group(1) if jv else '') + f'** (`{os.path.basename(jf)}`)')
				for cw in [c for c in glob.glob(os.path.join(wd, '*_cewl.txt')) if _read(c, 100).strip()]:
					extras.append(f'CeWL wordlist: `{os.path.basename(cw)}` — try it first: `john --wordlist={cw} HASHFILE`')
				for sf in glob.glob(os.path.join(wd, '*_sensitive_files.txt')):
					hits = re.findall(r'(?m)^- FOUND `([^`]+)` \((\d+)\) — ([^\n]+)', _read(sf))
					hits = [h for h in hits if not h[0].startswith(('/robots', '/sitemap', '/license', '/README', '/crossdomain', '/cgi-bin', '/.well-known'))]
					if hits:
						extras.append('**Sensitive files verified**: ' + ', '.join(f'`{pth}`' for pth, _, _ in hits[:10]) + (' …' if len(hits) > 10 else '') + f' (`{os.path.basename(sf)}`)')
				for af in glob.glob(os.path.join(wd, '*_exposed_api.txt')):
					for name, finding in re.findall(r'(?m)^## ([^\n]+?)\s+\(recognised from GET [^)]*\)\n\n\*\*Finding\*\*: ([^\n]+)', _read(af)):
						extras.append(f'**{name} API without credentials** — {finding}')
				if status.endswith(('404', '404 Not Found')) and not paths and not extras:
					continue        # bare listener (e.g. HTTPAPI): nothing to show
				WB.append(f'- **{os.path.basename(wd)}** `{status or "(no curl output)"}`' + (f' → `{loc.group(1)}`' if loc else '') + (f' — title "{title}"' if title else '') + f' — {len(paths)} non-static path(s)')
				hot = [paths[k][1] for k in sorted(paths) if HOT_PATHS.search(paths[k][1]) and not str(paths[k][0]).startswith('404')]
				if hot:
					WB.append('  - **Open these first**: ' + ', '.join(f'`{h}`' for h in hot[:20]) + (' …' if len(hot) > 20 else ''))
				WB += [f'  - {e}' for e in extras]
				shots = sorted(glob.glob(os.path.join(wd, '*_screenshot.png')))
				for sh in shots:
					WB.append(f'  - screenshot: ![{os.path.basename(sh)}]({os.path.relpath(sh, target.basedir)})')
				WB += [f'  - {paths[k][0]} `{paths[k][1]}`' for k in sorted(paths)[:25]]
				if len(paths) > 25:
					WB.append(f'  - … {len(paths) - 25} more in the feroxbuster files')
			if WB:
				L += ['', '## Web', ''] + WB + ['- Browse every port by hand and view source: automation does not log in or submit forms.']
			um = _find(sd, '*_unmatched_probe.txt')
			if um:
				L += ['', '## Unrecognised services', ''] + [f'- `{os.path.relpath(f, sd)}` — no other plugin enumerated this port; talk to it by hand' for f in um]
			# Mail (mail-enum: IMAP / POP3) — local addition
			mails = _find(sd, '*_imap_enum.txt') + _find(sd, '*_pop3_enum.txt')
			if mails:
				M = []
				for f in sorted(mails):
					txt = _read(f, 100000)
					finds = [l[2:] for l in txt.split('## Findings')[-1].splitlines() if l.startswith('- ') and not l.startswith('- users:')]
					M.append(f'- **{os.path.basename(os.path.dirname(f))}** (`{os.path.relpath(f, sd)}`)')
					M += [f'  - {x[:220]}' for x in finds[:6]]
				M.append('- No credential was tried. Test one found elsewhere with the curl line in `_manual_commands.txt`; usernames come from `_names.md`.')
				L += ['', '## Mail (IMAP / POP3)', ''] + M
			for f in _find(sd, 'tftp_found_files.txt'):
				names = [l for l in _read(f).splitlines() if l.strip()]
				if names:
					L += ['', '## TFTP', '', f'- **{len(names)} file(s) exist** on the TFTP server (read request answered): ' + ', '.join(f'`{n}`' for n in names[:12]) + (' …' if len(names) > 12 else ''),
					      f'- Fetch one when needed: `tftp {target.address} -c get NAME` — configuration files often hold credentials']
			# Web cookies (http-cookies) and the authenticated pass (http-auth) — local addition
			ck = _find(sd, '*_cookies.txt'); au = _find(sd, '*_auth_only_paths.txt')
			if ck or au:
				W = []
				for f in ck:
					txt = _read(f, 200000)
					n = len(re.findall(r'(?m)^### ', txt))
					leads = [l[2:] for l in txt.split('## Leads (check by hand)')[-1].split('## Report findings')[0].splitlines() if l.startswith('- ') and l != '- none beyond the stack hints']
					if n:
						W.append(f'- {n} cookie(s) set without login — `{os.path.relpath(f, sd)}`')
						W += [f'  - {l[:200]}' for l in leads[:8]]
				for f in au:
					txt = _read(f, 200000)
					only = [l for l in txt.split('## Only reachable when logged in')[-1].split('## Same path')[0].splitlines() if l.startswith('/')]
					W.append(f'- **Authenticated pass: {len(only)} path(s) only reachable when logged in** — `{os.path.relpath(f, sd)}`')
					W += [f'  - `{l.split()[0]}`' for l in only[:10]]
				if W:
					L += ['', '## Web cookies', ''] + W
					if ck and not au:
						L.append("- After a manual login, repeat web enumeration as that user, sending the session cookie (e.g. `feroxbuster -u URL -H 'Cookie: NAME=VALUE'`)")
			mc = os.path.join(sd, '_manual_commands.txt')
			L += ['', '## Next', '', f'- Manual suggestions (not run): `{os.path.relpath(mc, target.basedir)}`' if os.path.exists(mc) else '- No manual suggestions file.']
			with open(out, 'w') as fh:
				fh.write('\n'.join(L) + '\n')

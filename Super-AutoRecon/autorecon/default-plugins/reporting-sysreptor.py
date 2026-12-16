from autorecon.plugins import Report
from autorecon.config import config
import datetime, difflib, glob, hashlib, json, os, re, shlex, shutil, sys
import xml.etree.ElementTree as ET
import importlib.metadata
import pathlib, tomllib, uuid
import importlib.util


def evidence_support():
	name = '_oscp_report_support'
	if name not in sys.modules:
		path = pathlib.Path(__file__).with_name(name + '.py')
		if not path.is_file():
			return None
		spec = importlib.util.spec_from_file_location(name, path)
		module = importlib.util.module_from_spec(spec)
		spec.loader.exec_module(module)
		sys.modules[name] = module
	return sys.modules[name]


# Local addition 2026-11-05. Report-ready enumeration text for the SysReptor
# "OffSec OSCP+ Exam Report v2.1" design, built only from files AutoRecon already saved:
#   <target>/_sysreptor.md / .json      -> finding fields: Target Name, IP Address, Service Enumeration
#   <output>/_sysreptor_overview.md / .json -> Methodologies: Information Gathering, Service Enumeration
# Paste the .md, or send the .json with:  sysreptor-push push --project "NAME" <output dir>
# Contains only what the scans observed; the access/escalation narrative stays yours.

REPO = 'https://github.com/grepmysanity/OSCP-Tools/tree/main/Super-AutoRecon'
PLUGINS = [
	('netexec-smb', 'NetExec null-session and guest RID cycling, guest share access'),
	('ftp-anonymous-tree', 'recursive anonymous FTP listing (Python ftplib, read-only)'),
	('ldap-anonymous', 'paged anonymous LDAP dump of accounts, computers and groups (ldapsearch)'),
	('kerberos-user-enumeration', 'kerbrute user enumeration (AS-REP request with Impacket GetNPUsers only when explicitly enabled)'),
	('snmp-discovered-community-walk', 'Net-SNMP walks with non-default communities found by onesixtyone'),
	('searchsploit-versions', 'offline searchsploit lookup of detected versions'),
	('coverage-summary', 'TCP/UDP completion, errors, skipped services and root-owned output from saved scan artifacts'),
	('http-cookies', 'unauthenticated GETs of common pages; cookie names and attributes decoded and flagged without saving values'),
	('http-auth', 'disabled because the previous workflow could persist session credentials'),
	('http-crawl', 'katana crawl, depth 3, same host, GET only, no forms submitted; parameter names and non-static pages'),
	('smb-share-listing', 'recursive listing (smbclient recurse; ls) of shares a null or guest session can read; nothing downloaded'),
	('mail-enum', 'IMAP/POP3 banner, CAPABILITY/CAPA, SASL mechanisms, STARTTLS, IMAP ID; no login command of any kind'),
	('unmatched-service', 'banner and five bounded probes for a TCP service name outside its known-name list; other plugins may also check the port'),
	('names-harvest', 'offline collection of hostnames, e-mail addresses and account names from saved output'),
	('vnc-info-safe / rmi-registry-safe', 'the safe Nmap scripts vnc-info and rmi-dumpregistry only (the stock plugins are excluded because they also run unsafe probes)'),
	('tftp-enum', 'TFTP read requests for likely configuration file names; only the first data block is received and the transfer is cancelled'),
	('cms-scan', 'Drupal / Joomla / SilverStripe / Moodle detection by GET, then droopescan enumeration (GET only)'),
	('exposed-api', 'read-only GETs that recognise Elasticsearch, CouchDB, Docker, etcd, Consul, Kibana, Jenkins and Spring actuator endpoints reachable without credentials'),
	('web-screenshot', 'one gowitness screenshot of each web port start page (headless Chromium; page assets and redirects may load)'),
	('http-sensitive-files', 'content-verified GETs for version-control metadata, environment/config files, backups, debug pages and API descriptions'),
	('ident-enum', 'RFC 1413 ident owner lookup for each open TCP port (one plain connection per port, then one ident query; helper ident-query)'),
	('finger-user-enum', 'finger queries for a short username list; existing accounts recorded (no login)'),
	('ssh-auth-methods', 'nmap ssh-auth-methods only: one unauthenticated "none" request listing the offered SSH authentication methods; no password tried'),
	('wordpress-enum', 'WordPress detection by two GETs, then wpscan enumeration of plugins, themes, users, config backups and DB exports; no password attack, no API token, no update download'),
	('joomla-enum', 'Joomla detection by GET, then OWASP joomscan version/component/config-file enumeration (GET only, no login attempts)'),
	('ike-scan', 'ike-scan main-mode fingerprint of an IKE/IPsec VPN (transforms, vendor IDs, backoff); no aggressive mode, no identity or key material exchanged'),
	('cewl-wordlist', 'CeWL same-site spider (depth 2, 5-minute cap) building a site-specific wordlist for offline cracking; GET only'),
	('arjun-params', 'opt-in Arjun hidden-parameter discovery on the web root (GET, chunked parameter names); --passive third-party sources never used'),
	('nmap-safe-extra', 'the safe Nmap scripts for long-tail services (PostgreSQL, X11, MQTT, AMQP, memcached, RTSP, AFP, iSCSI, DB2, Hadoop, IPMI, JDWP, XMPP, WebLogic T3, IKE, UPnP and others)'),
	('engagement-overview', 'cross-target page: target matrix, merged names, cross-host observations, re-run script; saved output only'),
	('service-check-ledger', 'offline per-service ledger linking saved checks to their artifacts and status'),
	('evidence-consistency', 'offline checks of saved scan identity and contradictory or stale evidence'),
	('run-comparison', 'offline comparison with an explicitly selected prior evidence baseline'),
	('host-identity-evidence', 'offline mapping of host labels to saved protocol evidence'),
	('import-preflight', 'offline scan of selected saved text artifacts for unreadable files and possible credential values'),
	('triage-summary', 'offline triage of saved target output; no network traffic'),
	('sysreptor-overview', 'offline SysReptor import and per-run source citations; no network traffic'),
]

# --- which custom plugins actually ran this engagement (saved-output signatures) ---
# A plugin is "used" when a file it writes exists under the run output. Only used plugins are cited,
# so the report is not padded with tools that never ran. Keyed by plugin source file.
LABEL_PY = {
	'netexec-smb': ['nxc-smb.py'], 'ftp-anonymous-tree': ['ftp-anon-tree.py'], 'ldap-anonymous': ['ldap-anon.py'],
	'kerberos-user-enumeration': ['kerberos-userenum.py'], 'snmp-discovered-community-walk': ['snmp-community-walk.py'],
	'searchsploit-versions': ['reporting-searchsploit.py'], 'coverage-summary': ['reporting-coverage.py'],
	'http-cookies': ['http-cookies.py'], 'http-auth': ['http-auth.py'], 'http-crawl': ['http-crawl.py'],
	'smb-share-listing': ['smb-share-listing.py'], 'mail-enum': ['mail-enum.py'], 'unmatched-service': ['unmatched-service.py'],
	'names-harvest': ['reporting-names.py'], 'vnc-info-safe / rmi-registry-safe': ['vnc-info.py', 'rmi-registry.py'],
	'tftp-enum': ['tftp-enum.py'], 'cms-scan': ['cms-scan.py'], 'exposed-api': ['exposed-api.py'],
	'web-screenshot': ['web-screenshot.py'], 'http-sensitive-files': ['http-sensitive-files.py'],
	'ident-enum': ['ident-enum.py'], 'finger-user-enum': ['finger-user-enum.py'], 'ssh-auth-methods': ['ssh-auth-methods.py'],
	'wordpress-enum': ['wordpress-enum.py'], 'joomla-enum': ['joomla-enum.py'], 'ike-scan': ['ike-scan.py'],
	'cewl-wordlist': ['cewl-wordlist.py'], 'arjun-params': ['arjun-params.py'],
	'nmap-safe-extra': ['nmap-safe-extra.py'], 'engagement-overview': ['reporting-zz-overview.py'],
	'service-check-ledger': ['reporting-service-check-ledger.py'],
	'evidence-consistency': ['reporting-evidence-consistency.py'],
	'run-comparison': ['reporting-run-comparison.py'],
	'host-identity-evidence': ['reporting-host-identity-evidence.py'],
	'import-preflight': ['reporting-import-preflight.py'],
	'triage-summary': ['reporting-triage.py'], 'sysreptor-overview': ['reporting-sysreptor.py'],
}
_RECORDED_PLUGINS = {}
_PROCESS_RUN_ID = "run-" + uuid.uuid4().hex


def used_py_files(outdir=None):
	return _RECORDED_PLUGINS.get(outdir or config.get('output') or '', set())


def label_used(label, outdir=None):
	return any(py in used_py_files(outdir) for py in LABEL_PY.get(label, []))

def py_used(name, outdir=None):
	return name in used_py_files(outdir)


TOOLS_HEAD = ('<!-- ar:v2 -->\n**AutoRecon plugins with recorded use for the imported targets** (added by the AutoRecon import: one row per plugin, '
	'kept when further scans are imported). AutoRecon itself, its engine / configuration changes and the other custom tools are cited above.')

def _plugin_rows(outdir=None):
	"""(key, table row) for every plugin that ran: curated custom plugins, other custom plugins, modified stock plugins."""
	rows = [(s, f'| `{s}` | {d} |') for s, d in PLUGINS if label_used(s, outdir)]
	covered = {py for pys in LABEL_PY.values() for py in pys}
	try:
		us = used_py_files(outdir)
		for n, _, st, _ in custom_files():
			if n not in us or st == 'custom launcher script':
				continue
			if st.startswith('modified'):
				rows.append((n, f'| `{n}` | modified stock AutoRecon plugin (exam-safety changes); its diff and source are in **Custom Tool Source Code** |'))
			elif n not in covered:
				rows.append((n, f'| `{n}` | custom AutoRecon plugin; source in **Custom Tool Source Code** |'))
	except Exception:
		pass
	return rows

def citation(outdir=None):
	"""Per-scan part of "Tools and Custom Scripts": only the AutoRecon plugins that produced output. AutoRecon itself,
	its configuration and the other custom tools are pre-cited in the SysReptor template (template_appendix)."""
	rows = _plugin_rows(outdir)
	body = TOOLS_HEAD + '\n\n' + (('| Plugin | Purpose |\n| ------- | ------- |\n' + '\n'.join(r for _, r in rows)) if rows
		else 'No custom or modified AutoRecon plugin has recorded execution in this export.')
	return {'title': 'Tools and Custom Scripts', 'content': body + '\n'}

def _baseline_dir():
	# The upstream plugins and configuration this fork diverged from, vendored in the package.
	import autorecon
	return pathlib.Path(autorecon.__file__).parent / 'upstream-baseline'

def _stock_dirs():
	# Upstream plugins, the vendored baseline first. The running package is NOT a stock reference:
	# after the fold its default-plugins ARE the custom set, so comparing against it made every
	# plugin look identical to stock and the disclosure came out empty. An upstream AutoRecon that
	# happens to be installed alongside (pipx for the user, Kali's apt package under sudo) is still
	# consulted. A plugin identical to any of them counts as stock.
	homes = [os.path.expanduser('~')] + ([os.path.expanduser('~' + os.environ['SUDO_USER'])] if os.environ.get('SUDO_USER') else [])
	cands = [str(_baseline_dir() / 'default-plugins')]
	for h in homes:
		cands += sorted(glob.glob(os.path.join(h, '.local/share/pipx/venvs/autorecon/lib/python3*/site-packages/autorecon/default-plugins')))
	cands += sorted(glob.glob('/usr/lib/python3*/dist-packages/autorecon/default-plugins'))
	return [d for d in dict.fromkeys(cands) if os.path.isdir(d)]

def custom_files():
	"""(name, path, status, diff) for every plugin that is not byte-identical to stock AutoRecon, plus the launcher."""
	out, stocks = [], _stock_dirs()
	for f in sorted(glob.glob(os.path.join(config.get('plugins_dir') or '', '*.py'))):
		b = os.path.basename(f)
		mine = open(f, 'rb').read()
		refs = [os.path.join(d, b) for d in stocks if os.path.exists(os.path.join(d, b))]
		if not refs:
			out.append((b, f, 'custom plugin', ''))
		elif not any(open(r, 'rb').read() == mine for r in refs):
			ref = min(refs, key=lambda r: sum(1 for l in difflib.unified_diff(open(r, errors='replace').readlines(), mine.decode('utf-8', 'replace').splitlines(True)) if l[:1] in '+-'))
			d = ''.join(difflib.unified_diff(open(ref, errors='replace').readlines(), mine.decode('utf-8', 'replace').splitlines(True), 'stock/' + b, 'used/' + b))
			out.append((b, f, 'modified stock AutoRecon plugin', d))
	lp = os.environ.get('AUTORECON_EXAM_PATH')
	if lp and os.path.isfile(lp):
		out.append((os.path.basename(lp), lp, 'custom launcher script', ''))
	return out

def _config_keys(node, prefix=()):
	for key, value in node.items():
		path = prefix + (key,)
		if isinstance(value, dict):
			yield from _config_keys(value, path)
		else:
			yield ".".join(path), value


def config_changes():
	"""Compare effective config keys without disclosing their values."""
	base = _baseline_dir()
	out = []
	for name, field in (('config.toml', 'config_file'), ('global.toml', 'global_file')):
		cdir = config.get('config_dir') or ''
		active = config.get(field) or (str(pathlib.Path(cdir) / name) if cdir else '')
		if not active:
			continue
		mine, stock = pathlib.Path(active), base / name
		if not mine.is_file() or not stock.is_file() or mine.read_bytes() == stock.read_bytes():
			continue
		try:
			old = dict(_config_keys(tomllib.loads(stock.read_text())))
			new = dict(_config_keys(tomllib.loads(mine.read_text())))
			lines = [f'{key}: value omitted' for key in sorted(old.keys() | new.keys())
			         if old.get(key) != new.get(key)]
		except (OSError, ValueError):
			lines = ['Configuration differs. Contents omitted.']
		out.append((name, str(mine), '\n'.join(lines) or 'Formatting or comments changed.'))
	stock_wordlists = base / 'wordlists.txt'
	wl_dir = config.get('data_dir')
	if not wl_dir:
		return out, []
	wl_dir = pathlib.Path(wl_dir) / 'wordlists'
	stock_names = set(stock_wordlists.read_text().split()) if stock_wordlists.is_file() else set()
	added = [(p.name, str(p)) for p in sorted(wl_dir.glob('*'))
	         if p.is_file() and p.name not in stock_names]
	return out, added


def _fence(text):
	runs = [len(m) for m in re.findall(r'`+', text)]
	return '`' * max(3, (max(runs) + 1) if runs else 3)

_HOME = os.path.expanduser('~' + os.environ.get('SUDO_USER', ''))
EXTRA_CODE_DEFAULT = []   # adlow/adhigh are pre-cited in the SysReptor template (template_appendix)
EXTRA_CODE = list(EXTRA_CODE_DEFAULT)      # replaced from --sysreptor-overview.extra-code

_AD_TOOLS = {'adlow': 'adlow', 'adhigh': 'adhigh'}

def _real_run(d):
	"""True when an adlow/adhigh output folder holds at least one step that really executed (not --dry-run)."""
	for f in glob.glob(os.path.join(d, '*')):
		if os.path.basename(f) in ('commands.log', 'TOP-LEADS.md') or not os.path.isfile(f):
			continue
		try:
			head = open(f, errors='replace').readline()
		except OSError:
			continue
		if head.strip() and not head.startswith('# dry-run'):
			return True
	return False

def ad_runs():
	"""{'adlow': folder, 'adhigh': folder} for runs found next to this AutoRecon output or under ~/exam/evidence/*."""
	roots = set(glob.glob(os.path.join(_HOME, 'exam', 'evidence', '*')))
	out = config.get('output') or ''
	if out:
		roots.add(os.path.dirname(os.path.abspath(out).rstrip('/')))
	if os.environ.get('OSCP_EVIDENCE_DIR'):
		roots.add(os.environ['OSCP_EVIDENCE_DIR'])
	found = {}
	for r in sorted(roots):
		for kind in _AD_TOOLS:
			for d in sorted(glob.glob(os.path.join(r, kind + '-*'))):
				if kind not in found and os.path.isdir(d) and _real_run(d):
					found[kind] = d
	return found

def extra_code_plan():
	"""(included, omitted) host tools. With the default list, adlow/adhigh (and their shared adcommon.sh) are cited only
	when a real run is found on disk; any other listed tool is cited with a "delete if unused" marker. A list given with --sysreptor-overview.extra-code is cited as given."""
	inc, omit = [], []
	auto = [os.path.expanduser(p) for p in EXTRA_CODE] == [os.path.expanduser(p) for p in EXTRA_CODE_DEFAULT]
	runs = ad_runs() if auto else {}
	for pth in EXTRA_CODE:
		pth = os.path.expanduser(pth)
		if not os.path.isfile(pth):
			continue
		b = os.path.basename(pth)
		if auto and b in _AD_TOOLS:
			if b in runs:
				inc.append((b, pth, f'custom tool used on targets (run found: {os.path.basename(runs[b])})', ''))
			else:
				omit.append(b)
		elif auto and b == 'adcommon.sh':
			if runs:
				inc.append((b, pth, 'shared library sourced by adlow / adhigh (used by the run above)', ''))
			else:
				omit.append(b)
		else:
			inc.append((b, pth, 'custom tool used on targets (delete this entry if the tool was not used in this engagement)', ''))
	return inc, omit

def extra_code():
	"""Other custom tools used on targets (not AutoRecon plugins), included so the appendix holds every custom script."""
	return extra_code_plan()[0]

SRC_HEAD = ('<!-- ar:v2 -->\n**Source code of the AutoRecon plugins that produced output** (added by the AutoRecon import: one entry per plugin, kept when '
	'further scans are imported; a modified stock plugin shows its changes against stock AutoRecon first). The AutoRecon configuration '
	'changes and the other custom tools are reproduced above.')

def _src_entry(name, path, status, diff, expected_sha256=None):
	"""One plugin's source, wrapped in markers named after the file so imports of several scans can be merged by name."""
	data = pathlib.Path(path).read_bytes()
	hash = hashlib.sha256(data).hexdigest()
	if expected_sha256 and hash != expected_sha256:
		return []
	marker = f'{name}@{hash}' if expected_sha256 else name
	P = [f'<!-- ar:src {marker} -->', f'**{name}** — {status}, SHA-256 `{hash}`', '']
	if diff:
		fd = _fence(diff)
		P += ['Changes against stock AutoRecon:', '', fd + 'diff', diff.rstrip(), fd, '']
	text = data.decode('utf-8', 'replace').rstrip()
	fc = _fence(text)
	lang = {'.py': 'python', '.ps1': 'powershell', '.cs': 'csharp', '.sh': 'bash'}.get(os.path.splitext(name)[1], 'bash')
	P += [fc + lang, text, fc, f'<!-- ar:/src {marker} -->']
	return P

def source_appendix(outdir=None, recorded=None):
	P = [SRC_HEAD, '']
	entries = [e for e in custom_files() if py_used(e[0], outdir) and e[2] != 'custom launcher script']
	expected = {r['file']: r['sha256'] for r in recorded or []}
	included = []
	for e in entries:
		snippet = _src_entry(*e, expected_sha256=expected.get(e[0]))
		if snippet:
			P += snippet + ['']
			included.append(e[0])
	support = evidence_support()
	if support and any(r.get('executed') for r in recorded or []):
		path = pathlib.Path(support.__file__)
		P += _src_entry(path.name, path, 'shared dependency of recorded evidence report plugins', '',
		                expected_sha256=support.digest(path)) + ['']
	if not included:
		P += ['No matching custom or modified plugin source was available for recorded use in this export.']
	return {'title': 'Custom Tool Source Code', 'content': '\n'.join(P).rstrip() + '\n'}

# --- pre-cited SysReptor template: every custom tool in this repository, with purpose, full source and hashes ---
HOST_TOOLS = [   # (files whose source is reproduced, Tool column, Where it runs, Purpose)
	(['adlow', 'adlow/adcommon.sh'], '`adlow` (with `adcommon.sh`)', 'Kali, against the domain',
	 'Active Directory enumeration with no credential or one domain user: realm and clock checks, users, groups and password policy, '
	 'AS-REP and Kerberoast requests, delegation and AD CS leads, BloodHound collection, and scoped SMB/LDAP validation. '
	 'It does not automatically read LAPS, gMSA or GPP secrets, spray passwords, or reuse recovered credentials.'),
	(['adhigh'], '`adhigh` (with `adcommon.sh`)', 'Kali, against hosts already administered',
	 'SMB authentication and administrative access map on assigned hosts. Reports high value leads and next steps; '
	 'no credential-store collection, recovered-secret reuse or exploitation is performed.'),
	(['ident-query'], '`ident-query`', 'Kali, against the target (ident tcp/113)',
	 'Helper for the ident-enum AutoRecon plugin: opens one plain TCP connection to each open port (nothing sent) and asks the '
	 'target\'s ident service (RFC 1413) which local account owns it. Read-only enumeration; no credentials or payloads.'),
	(['hostgen'], '`hostgen`', 'Kali, against the targets',
	 'Learns each Windows/AD host\'s computer and domain name from an unauthenticated SMB banner, LDAP RootDSE or '
	 'forward-verified DNS PTR, then adds the FQDN and IP to /etc/hosts so Kerberos and certificate-based tooling resolve '
	 'the name. Enumeration only: no login, no exploitation; only the /etc/hosts write is escalated, and clearing keeps a backup.'),
	(['adlow/adreport.py'], '`adreport.py`', 'Kali, offline',
	 'Builds a readable local HTML report from an adlow/adhigh evidence directory. It reads saved output only and '
	 'contacts nothing.'),
]
def _tool_path(p):
	"""Absolute path of a tool installed from this repository: 'adlow' is found on PATH, 'adlow/adcommon.sh' next to
	the real adlow file (the installers link these commands into PATH). '' when the tool is not installed."""
	if p.startswith('/'):
		return p
	cmd, _, rest = p.partition('/')
	exe = shutil.which(cmd)
	if not exe:
		return ''
	return os.path.join(os.path.dirname(os.path.realpath(exe)), rest) if rest else os.path.realpath(exe)

def _sha(p):
	return hashlib.sha256(open(p, 'rb').read()).hexdigest()

def _config_lines(cfg, added):
	P = ['**AutoRecon configuration changes** (settings, not code; changed keys compared with stock; setting values omitted):', '']
	for name, path, d in cfg:
		fd = _fence(d)
		P += [f'`{name}`, SHA-256 `{_sha(path)}`', '', fd, d.rstrip(), fd, '']
	for w, path in added:
		n = sum(1 for _ in open(path, 'rb'))
		P += [f'Added wordlist `{w}` ({n} lines, SHA-256 `{_sha(path)}`): data only, used by suggested manual commands.', '']
	return P

def template_appendix():
	"""Static, pre-cited appendix for the SysReptor design (the template every new project starts from): every custom
	tool with its purpose, full source, SHA-256 hashes and build commands, AutoRecon itself and its configuration changes.
	The AutoRecon import adds a marked block below it with only the plugins that produced output; this text is never touched."""
	# The distribution metadata still carries upstream's 2.0.36, so citing it would
	# claim stock AutoRecon. main.VERSION is what `autorecon --version` prints and what
	# this fork actually is; fall back to the metadata only if the import fails.
	try:
		from autorecon.main import VERSION as _v
		ver = ' ' + _v
	except Exception:
		try:
			import importlib.metadata as md
			ver = ' ' + md.version('autorecon')
		except Exception:
			ver = ''
	try:
		cfg, added = config_changes()
	except Exception:
		cfg, added = [], []
	rows, present = [], []
	for files, label, where, purpose in HOST_TOOLS:
		paths = [_tool_path(f) for f in files if os.path.isfile(_tool_path(f))]
		if paths:
			rows.append(f'| {label} | {where} | {purpose} |')
			present += [p for p in paths if p not in present]
	eng = ', '.join(f'`{n}`' for n, _, _ in cfg) + (f'{"; " if cfg else ""}{len(added)} added wordlist(s)' if added else '')
	rows.append(f'| **AutoRecon{ver}** — the Super-AutoRecon fork published at <{REPO}>, forked from AutoRecon by Tib3rius (GPL-3.0, <https://github.com/Tib3rius/AutoRecon>) | '
				'Kali, every target | Automated service enumeration. Its engine / configuration changes (exam-safety plugin exclusions, thread '
				'counts, Nmap options' + (f': {eng}' if eng else '') + ') apply to every scan; the diffs are in **Custom Tool Source Code**. '
				'The AutoRecon plugins that produced output are listed below by the AutoRecon import. |')
	tools = ('<span id="tools-and-custom-scripts"></span>\n\n'
		'The custom tools below were written for this exam. Each one enumerates and reports; none exploits a vulnerability or changes a '
		"target's configuration. Their full source code, SHA-256 hashes and build commands are in **Custom Tool Source Code**. "
		'**Delete the row and the source entry of any tool you did not use.** Every command behind a reported result is listed under '
		'**Enumeration Commands** in the Service Enumeration section of each target.\n\n'
		'| Tool | Where it runs | Purpose |\n| ------- | ------- | ------- |\n' + '\n'.join(rows) + '\n\n'
		'Exploits and scripts used for initial access or privilege escalation are cited in the step where they were used '
		'(URL for unmodified public code; full modified code, the original URL and the changes for modified code).\n')
	P = ['<span id="custom-tool-source-code"></span>', '', 'Full source code of every custom tool and configuration change, reproduced exactly as '
		 'used (OffSec requires the full code of custom scripts and tools). Delete the entry of any tool you did not use.', '']
	if cfg or added:
		P += _config_lines(cfg, added)
	for p in present:
		name, data = os.path.basename(p), open(p, 'rb').read()
		head = f'**{name}** — SHA-256 `{hashlib.sha256(data).hexdigest()}`'
		text = data.decode('utf-8', 'replace').rstrip()
		fc = _fence(text)
		lang = {'.py': 'python', '.ps1': 'powershell', '.cs': 'csharp', '.sh': 'bash'}.get(os.path.splitext(name)[1], 'bash')
		P += [head, '', fc + lang, text, fc, '']
	P += ['The source code of the AutoRecon plugins that produced output is added below by the AutoRecon import.']
	return [{'title': 'Tools and Custom Scripts', 'content': tools}, {'title': 'Custom Tool Source Code', 'content': '\n'.join(P) + '\n'}]

def _template_blocks():
	"""template_appendix(), but never fatal: a report must still be written if a cited tool has gone missing."""
	try:
		return template_appendix()
	except Exception as e:
		return [{'title': 'Tools and Custom Scripts',
		         'content': f'The pre-cited template could not be generated ({e.__class__.__name__}: {e}). '
		                    'Cite the host tools by hand, or re-run this report once the cause is fixed.\n'}]


def _safe_command(text):
	if re.search(r'(?i)autorecon-cookie|--(?:global\.)?(?:cookie|password|token)\b|'
	             r'\b(?:set-cookie|cookie|authorization)\s*:|(?:https?|ftp)://[^/\s]+@|'
	             r'\b(?:password|token|secret|api[_-]?key)\s*=|'
	             r'(?:^|\s)(?:nxc|netexec|evil-winrm|smbclient)(?:\s|$)', text):
		return '[command omitted because it may contain credentials]'
	return _home_short(text)


def invocation():
	cmd = os.environ.get('AUTORECON_EXAM_CMD')
	if cmd:
		return _safe_command(cmd)
	argv = [os.path.basename(sys.argv[0])] + sys.argv[1:]
	return _safe_command(('sudo ' if os.geteuid() == 0 else '') + ' '.join(shlex.quote(a) for a in argv))


def _home_short(text):
	# Show the operator's home as ~ (keeps the local account layout out of the report; also under sudo).
	homes = {os.path.expanduser('~')}
	if os.environ.get('SUDO_USER'):
		homes.add(os.path.expanduser('~' + os.environ['SUDO_USER']))
	for h in sorted(homes, key=len, reverse=True):
		if h and h != '/':
			text = text.replace(h.rstrip('/') + '/', '~/')
	return text

def basedir_of(sd):
	# Under --only-scans-dir the results directory IS the target's base directory, so the usual
	# "parent of the scans directory" would point above it and miss the per-target report files.
	return sd.rstrip('/') if config['only_scans_dir'] else os.path.dirname(sd.rstrip('/'))

def invocations(sd):
	# Every AutoRecon start for this target, oldest first (reruns append; duplicates kept once).
	f = os.path.join(basedir_of(sd), '_autorecon_invocations.txt')
	seen = list(dict.fromkeys(_safe_command(l.strip()) for l in _read(f).splitlines() if l.strip()))
	cur = invocation()
	if cur not in seen:
		seen.append(cur)
		with open(f, 'a') as fh:
			fh.write(cur + '\n')
	return seen

# scheme://account:secret@host in saved output -- nmap's NSE quotes .git/config verbatim, so a
# credential reaches this payload without anything here asking for it. sysreptor-push matches
# exactly this shape and die()s on the whole push, which would strand a report mid-exam over a
# finding the operator already has. Keep the account and the host, both findings, and replace the
# secret with "redacted" -- which is also a BENIGN_EXAMPLE term in that screen, so the push runs.
# The value itself stays in the evidence: the nmap .txt, git-raw/config and {port}_git_credentials.txt.
URL_USERINFO = re.compile(r'(?P<scheme>(?:https?|ftp|ssh|git)://)(?P<user>[^/@\s]{1,200})@')

def _strip_userinfo(text):
	def sub(m):
		account, sep, _secret = m.group('user').partition(':')
		# No colon: a lone userinfo component is as often a token as a name, so do not print it.
		return m.group('scheme') + (f'{account}:redacted@' if sep else 'redacted@')
	return URL_USERINFO.sub(sub, text)

def _read(p, cap=300000):
	# Only feeds the import payload; hashes and embedded source use read_bytes(), so scrubbing
	# here cannot change a cited SHA-256.
	try:
		with open(p, errors='replace') as fh:
			return _strip_userinfo(fh.read(cap))
	except OSError:
		return ''

def _find(sd, pattern):
	return sorted(glob.glob(os.path.join(sd, '**', pattern), recursive=True))

def udp_scanned(sd):
	"""True when any UDP scan ran: AutoRecon's own (as root: xml/_top_100_udp_nmap.xml or _custom_ports_udp_nmap.xml)
	or a separate scan saved as udp-top100.xml."""
	return bool(_find(sd, 'udp-top100.xml') or _find(sd, os.path.join('xml', '_top_100_udp_nmap.xml')) or _find(sd, os.path.join('xml', '_custom_ports_udp_nmap.xml')))

def udp_open_filtered(sd):
	"""Count UDP ports with no response; they are not confirmed open."""
	count = 0
	paths = _find(sd, 'udp-top100.xml') + _find(sd, os.path.join('xml', '_top_100_udp_nmap.xml')) + _find(sd, os.path.join('xml', '_custom_ports_udp_nmap.xml'))
	for path in dict.fromkeys(paths):
		try:
			root = ET.parse(path).getroot()
		except (ET.ParseError, OSError):
			continue
		for port in root.iter('port'):
			state = port.find('state')
			if port.get('protocol') == 'udp' and state is not None and state.get('state') == 'open|filtered':
				count += 1
		for extra in root.iter('extraports'):
			if extra.get('state') == 'open|filtered':
				count += int(extra.get('count', '0'))
	return count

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

def services(sd):
	rows = {}
	xmls = _find(sd, os.path.join('xml', '*.xml')) + _find(sd, 'udp-top100.xml')
	for x in xmls:
		try:
			root = ET.parse(x).getroot()
		except Exception:
			continue
		for port in root.iter('port'):
			st = port.find('state')
			if st is None or st.get('state') != 'open':
				continue
			svc = port.find('service')
			key = (port.get('protocol'), int(port.get('portid')))
			info = {k: (svc.get(k, '') if svc is not None else '') for k in ('name', 'product', 'version', 'extrainfo', 'tunnel', 'hostname')}
			old = rows.get(key)
			if not old or len(''.join(info.values())) > len(''.join(old.values())):
				rows[key] = info
	return rows

def notes(sd):
	out = []
	cats = {}                       # which result categories appear -> used to pick the commands to show
	f = smb_facts(sd)
	host = f['host'] or None
	if any(f.values()):
		cats['smb'] = True
		bits = [f'host `{f["host"]}`' if f['host'] else '', f'domain `{f["domain"]}`' if f['domain'] else '',
			f'signing {f["signing"]}' if f['signing'] else '', f'SMBv1 {f["smb1"]}' if f['smb1'] else '']
		out.append('SMB: ' + ', '.join(b for b in bits if b) + '.')
	for kind, sh in (('null', null_shares(sd)), ('guest', guest_shares(sd))):
		if sh:
			cats['smb'] = True
			out.append(f'SMB {kind} session: ' + ', '.join(f'`{n}` ({a})' for n, a in sh) + '.')
	rid = lines_of(sd, 'smb_rid_users.txt')
	if rid:
		cats['smb'] = True
		out.append(f'SMB: RID cycling without credentials listed {len(rid)} accounts (' + ', '.join(f'`{u}`' for u in rid[:10]) + (' …' if len(rid) > 10 else '') + ').')
	for f in _find(sd, '*ftp_anon_tree.txt'):
		t = _read(f)
		if 'ACCEPTED' in t:
			n = len([l for l in t.splitlines() if l.strip() and not l.lstrip().startswith('#')])
			port = re.search(r'_(\d+)_ftp_anon_tree', f)
			cats.setdefault('ftp', []).append(port.group(1) if port else '21')
			names, nfiles = ftp_files(t)
			out.append(f'FTP{" (" + port.group(1) + ")" if port else ""}: anonymous login accepted; {n} entries listed' + (': ' + ', '.join(f'`{x}`' for x in names) + (' …' if nfiles > len(names) else '') if names else '') + '.')
	ld = ldap_facts(sd)
	if ld['dn'] or ld['dc']:
		cats['ldap'] = True
		out.append(f'LDAP: naming context `{ld["dn"] or "?"}`' + (f', DC `{ld["dc"]}`' if ld['dc'] else '') + '.')
		host = host or ld['dc'] or None
	if ld['objects']:
		cats['ldap'] = True
		out.append(f'LDAP: anonymous bind can read the directory ({ld["objects"]} account objects' + (f', {len(ld["computers"])} computer' + ('s' if len(ld['computers']) != 1 else '') if ld['computers'] else '') + (f'; {len(ld["fields"])} description/info/password attributes' if ld['fields'] else '') + ').')
	for f in _find(sd, 'kerberos_valid_users.txt'):
		users = [u for u in _read(f).splitlines() if u.strip()]
		if users:
			cats['kerberos'] = True
			out.append(f'Kerberos: {len(users)} valid usernames confirmed with kerbrute (' + ', '.join(f'`{u}`' for u in users[:10]) + (' …' if len(users) > 10 else '') + ').')
	nopre = asrep_users(sd)
	if nopre:
		cats['kerberos'] = True
		out.append('Kerberos: pre-authentication not required for ' + ', '.join(f'`{u}`' for u in nopre) + ' (AS-REP hash obtained without a password).')
	comms = set()
	for f in _find(sd, '*onesixtyone*.txt') + _find(sd, '*snmp_community_discovery.txt'):
		comms |= set(re.findall(r'^\s*\S+\s+\[([^\]]+)\]', _read(f), re.M))
	if comms:
		cats['snmp'] = True
		ext = sum(1 for f in _find(sd, '*extend*.txt') for l in _read(f).splitlines() if 'STRING' in l)
		out.append('SNMP: communities ' + ', '.join(f'`{c}`' for c in sorted(comms)) + (f'; NET-SNMP-EXTEND output readable ({ext} values).' if ext else '.'))
	# --- local additions ---
	for f in _find(sd, '*_cookies.txt'):
		t = _read(f)
		n = len(re.findall(r'(?m)^### ', t))
		if n:
			cats['http'] = True
			port = re.search(r'_(\d+)_https?_cookies', f)
			leads = [l[2:] for l in t.split('## Leads (check by hand)')[-1].split('## Report findings')[0].splitlines() if l.startswith('- ') and not l.startswith('- stack hint') and l != '- none beyond the stack hints']
			flags = [l[2:] for l in t.split('## Report findings (cookie flags)')[-1].split('## Next step')[0].splitlines() if l.startswith('- ') and 'all cookies carry' not in l]
			out.append(f'HTTP{" (" + port.group(1) + ")" if port else ""}: {n} cookie(s) set without authentication' + (f'; flags missing on {len(flags)}' if flags else '') + (': ' + '; '.join(leads[:3]) if leads else '') + '.')
	for f in _find(sd, '*_auth_only_paths.txt'):
		t = _read(f)
		only = [l.split()[0] for l in t.split('## Only reachable when logged in')[-1].split('## Same path')[0].splitlines() if l.startswith('/')]
		port = re.search(r'_(\d+)_https?_auth', f)
		cats['http'] = True
		out.append(f'HTTP{" (" + port.group(1) + ")" if port else ""}: authenticated pass with a manually obtained session cookie found {len(only)} path(s) reachable only when logged in' + (' (' + ', '.join(f'`{x}`' for x in only[:8]) + (' …' if len(only) > 8 else '') + ')' if only else '') + '.')
	for f in _find(sd, '*_crawl_summary.txt'):
		t = _read(f)
		m = re.search(r'\((\d+) URLs', t); pm = re.search(r'## Parameters seen in links \((\d+)\)', t); gm = re.search(r'## Pages and endpoints \((\d+)\)', t)
		if m and int(m.group(1)) > 0:
			cats['http'] = True
			port = re.search(r'_(\d+)_https?_crawl', f)
			params = re.findall(r'(?m)^- `([^`]+)` — e\.g\.', t)
			out.append(f'HTTP{" (" + port.group(1) + ")" if port else ""}: crawl of published links: {m.group(1)} URLs, {gm.group(1) if gm else "?"} pages/endpoints, {pm.group(1) if pm else "0"} parameter name(s)' + (' (' + ', '.join(f'`{x}`' for x in params[:8]) + ')' if params else '') + '.')
	for f in _find(sd, '*_shares_summary.txt'):
		t = _read(f)
		readable = re.findall(r'(?m)^- \*\*`([^`]+)` \((null|guest)\): readable\*\* — (\d+) file\(s\) in (\d+) folder', t)
		if readable:
			cats['smb'] = True; cats['shares'] = True
			out.append('SMB: share contents listed without credentials: ' + ', '.join(f'`{n}` ({who}: {nf} files, {nd} folders)' for n, who, nf, nd in readable) + '.')
	for f in _find(sd, '*_imap_enum.txt') + _find(sd, '*_pop3_enum.txt'):
		t = _read(f)
		finds = [l[2:] for l in t.split('## Findings')[-1].splitlines() if l.startswith('- ') and not l.startswith('- users:')]
		if finds:
			cats['mail'] = True
			port = re.search(r'_(\d+)_(imap|pop3)_enum', f)
			out.append(f'{port.group(2).upper() if port else "Mail"}{" (" + port.group(1) + ")" if port else ""}: ' + '; '.join(x.split(' (')[0] for x in finds[:4]) + '.')
	for f in _find(sd, '*_unmatched_probe.txt'):
		t = _read(f)
		m = re.search(r'# Unmatched service "([^"]+)" on tcp/(\d+)', t); a = re.search(r'Probes answered: (\d+) of (\d+)', t)
		if m:
			cats['unmatched'] = True
			ban = next((l for l in t.split('### banner (nothing sent)')[-1].splitlines()[1:4] if l.strip() and not l.startswith('(')), '')
			out.append(f'Port {m.group(2)}: unrecognised service `{m.group(1)}`' + (f', {a.group(1)}/{a.group(2)} probes answered' if a else '') + (f', banner `{ban.strip()[:80]}`' if ban else '') + '; not covered by any other plugin.')
	for f in _find(sd, 'tftp_found_files.txt'):
		names = [l for l in _read(f).splitlines() if l.strip()]
		if names:
			cats['tftp'] = True
			port = re.search(r'/udp(\d+)/', f)
			out.append(f'TFTP{" (" + port.group(1) + "/udp)" if port else ""}: {len(names)} file(s) exist on the server (' + ', '.join(f'`{n}`' for n in names[:8]) + (' …' if len(names) > 8 else '') + '); existence checked by read request, first block only.')
	for f in _find(sd, '*_cms_detect.txt'):
		m = re.search(r'(?m)^Detected: (.+)$', _read(f))
		if m:
			cats['http'] = True; cats['cms'] = True
			port = re.search(r'_(\d+)_https?_cms_detect', f)
			ver = ''
			for d in glob.glob(os.path.join(os.path.dirname(f), '*_droopescan_*.txt')):
				vm = re.search(r'(?im)^\[\+\] Possible version\(s\):\s*\n((?:\s+\S+\n?)+)', _read(d))
				if vm:
					ver = ' possible version(s) ' + ', '.join(x.strip() for x in vm.group(1).split()[:4]) + ';'
			out.append(f'HTTP{" (" + port.group(1) + ")" if port else ""}: CMS {m.group(1)};{ver} droopescan output saved.')
	for f in _find(sd, '*_exposed_api.txt'):
		t = _read(f)
		for name, finding in re.findall(r'(?m)^## ([^\n]+?)\s+\(recognised from GET [^)]*\)\n\n\*\*Finding\*\*: ([^\n]+)', t):
			cats['http'] = True; cats['api'] = True
			port = re.search(r'_(\d+)_https?_exposed_api', f)
			out.append(f'HTTP{" (" + port.group(1) + ")" if port else ""}: {name} API reachable without credentials — {finding.split(" — ")[0].rstrip(".")}.')
	for f in _find(sd, '*_sensitive_files.txt'):
		hits = re.findall(r'(?m)^- FOUND `([^`]+)` \((\d+)\) — ([^\n]+)', _read(f))
		hits = [h for h in hits if not h[0].startswith(('/robots', '/sitemap', '/license', '/README', '/crossdomain', '/cgi-bin', '/.well-known'))]
		if hits:
			cats['http'] = True
			port = re.search(r'_(\d+)_https?_sensitive', f)
			out.append(f'HTTP{" (" + port.group(1) + ")" if port else ""}: {len(hits)} sensitive file(s) verified by content: ' + '; '.join(f'`{pth}` ({meaning.split(":")[0]})' for pth, _, meaning in hits[:6]) + ('; …' if len(hits) > 6 else '') + '.')
	for f in _find(sd, '*_nmap.txt'):
		t = _read(f, 200000)
		if re.search(r'X server access is granted', t):
			out.append('X11: display access granted without authentication (nmap x11-access).')
		if re.search(r'(?i)^\|[ _]*jdwp-info:', t, re.M):
			out.append('JDWP: Java debug port answers without authentication (nmap jdwp-info).')
		if re.search(r'(?i)^\|[ _]*ike-version:', t, re.M):
			v = re.search(r'(?i)vendor_id:\s*([^\n]+)', t)
			out.append('IKE/IPsec VPN endpoint' + (f' ({v.group(1).strip()[:60]})' if v else '') + ' (nmap ike-version).')
	# --- 2026-12-09 additions: ident / finger / SSH auth / WordPress / Joomla / IKE / CeWL / Arjun ---
	for f in _find(sd, '*_ident_owners.txt'):
		own = re.findall(r'(?m)^(\d+)\s+USERID\s+\S+\s+(\S+)', _read(f))
		if own:
			cats['ident'] = True
			out.append('ident (113): service owners reported — ' + ', '.join(f'{p}/tcp `{u}`' for p, u in own[:10]) + ('; …' if len(own) > 10 else '') + '.')
	fu = lines_of(sd, 'finger_users.txt')
	if fu:
		cats['finger'] = True
		out.append(f'Finger (79): {len(fu)} existing account(s) confirmed by finger-user-enum (' + ', '.join(f'`{u}`' for u in fu[:8]) + (' …' if len(fu) > 8 else '') + ').')
	for f in _find(sd, '*_ssh_auth_methods.txt'):
		m = re.search(r'(?s)Supported authentication methods:\s*\n((?:\|[ _]+\S+[^\n]*\n?)+)', _read(f))
		if m:
			cats['ssh'] = True
			meth = [x.strip(' |_') for x in m.group(1).splitlines() if x.strip(' |_')]
			port = re.search(r'_(\d+)_ssh_auth', f)
			out.append(f'SSH{" (" + port.group(1) + ")" if port else ""}: authentication methods offered — ' + ', '.join(f'`{x}`' for x in meth) + ('' if 'password' in meth else ' (no password authentication)') + '.')
	for f in _find(sd, '*_wpscan_enum.txt'):
		t = _read(f, 2000000)
		ver = re.search(r'WordPress version (\S+) identified', t)
		plg = sorted(set(re.findall(r'(?m)^\[\+\] ([a-z0-9_-]+)\n \| Location: \S+/wp-content/plugins/', t)))
		wu = lines_of(os.path.dirname(f), 'wordpress_users.txt')
		cats['http'] = True; cats['wordpress'] = True
		port = re.search(r'_(\d+)_https?_wpscan', f)
		out.append(f'HTTP{" (" + port.group(1) + ")" if port else ""}: WordPress' + (f' {ver.group(1)}' if ver else '') + (f'; plugins ' + ', '.join(f'`{x}`' for x in plg[:8]) if plg else '') + (f'; users ' + ', '.join(f'`{u}`' for u in wu[:8]) if wu else '') + ' (wpscan enumeration, no password attack).')
	for f in _find(sd, '*_joomscan.txt'):
		t = _read(f)
		ver = re.search(r'(?m)^\[\+\+\] Joomla ([0-9][\w.]*)', t)
		cats['http'] = True; cats['joomla'] = True
		port = re.search(r'_(\d+)_https?_joomscan', f)
		out.append(f'HTTP{" (" + port.group(1) + ")" if port else ""}: Joomla' + (f' {ver.group(1)}' if ver else '') + ' — joomscan enumeration saved.')
	for f in _find(sd, '*_ike_scan_main.txt'):
		t = _read(f)
		if re.search(r'Main Mode Handshake returned', t):
			cats['ike'] = True
			sa = re.search(r'SA=\(([^)]*)\)', t); vid = re.findall(r'VID=\S+ \(([^)]+)\)', t)
			out.append('IKE (500/udp): main mode handshake returned' + (f' — `{sa.group(1)[:90]}`' if sa else '') + (('; vendor ' + ', '.join(vid[:3])) if vid else '') + '.')
	for f in _find(sd, '*_cewl.txt'):
		n = len([l for l in _read(f, 5000000).splitlines() if l.strip()])
		if n:
			cats['cewl'] = True
			port = re.search(r'_(\d+)_https?_cewl', f)
			out.append(f'HTTP{" (" + port.group(1) + ")" if port else ""}: CeWL site wordlist of {n} words saved (`{os.path.relpath(f, sd)}`) for offline cracking.')
	for f in _find(sd, '*_arjun.txt'):
		t = _read(f).strip()
		if t:
			cats['arjun'] = True
			port = re.search(r'_(\d+)_https?_arjun', f)
			out.append(f'HTTP{" (" + port.group(1) + ")" if port else ""}: hidden parameter(s) found by Arjun — `{t.splitlines()[0][:120]}`.')
	shots = _find(sd, '*_screenshot.png')
	if shots:
		out.append(f'Web: {len(shots)} start-page screenshot(s) saved (' + ', '.join(os.path.relpath(x, sd) for x in shots[:6]) + ').')
	for f in _find(sd, '*_vnc_info_nmap.txt'):
		t = _read(f)
		if re.search(r'(?is)Security types:\s*\n?\s*\|?_?\s*None', t):
			cats['vnc'] = True
			port = re.search(r'_(\d+)_vnc_info', f)
			out.append(f'VNC{" (" + port.group(1) + ")" if port else ""}: security type None offered — the server accepts connections without authentication.')
	hn = lines_of(sd, '_harvest_hostnames.txt'); em = lines_of(sd, '_harvest_emails.txt'); un = lines_of(sd, '_harvest_usernames.txt')
	if hn or em or un:
		out.append('Names found in the saved output (offline): ' + ', '.join(x for x in (f'{len(hn)} hostname(s)/domain(s) (' + ', '.join(f'`{h}`' for h in hn[:6]) + ')' if hn else '', f'{len(em)} e-mail address(es)' if em else '', f'{len(un)} account name(s)' if un else '') if x) + '.')
	return out, host, cats

# Commands shown in the report: only those that produced what the report states.
# Port scans come from the Nmap XML "args" (exact command line); enumeration commands come
# from AutoRecon's scans/_commands.log, filtered to the categories that appear in the results.
CMD_FILTERS = {
	'smb': [r'^enum4linux-ng\b', r'(^|/)nmap\b.*smb\*', r'^nxc smb\b.*(--rid-brute|--shares)'],
	'ldap': [r'(^|\s)ldapsearch\b'],
	'kerberos': [r'^kerbrute userenum\b', r'GetNPUsers'],
	'snmp': [r'^onesixtyone\b', r'^snmp(bulk)?walk\b.*\s(\.1|1\.3\.6\.1\.4\.1\.8072\.1\.3\.2)(\s|$)'],
	'http': [r'^curl -sSik? ', r'^whatweb\b', r'^feroxbuster\b', r'^nikto\b', r'^katana\b', r'^ffuf\b'],
	'shares': [r'^smbclient -L\b', r'^(timeout \d+ )?smbclient //'],
	'cms': [r'^droopescan\b'],
	'vnc': [r'(^|/)nmap\b.*vnc-info'],
	'ident': [r'(^|/)ident-query\b'],
	'finger': [r'(^|/)finger-user-enum(\.pl)?\b'],
	'ssh': [r'(^|/)nmap\b.*ssh-auth-methods'],
	'wordpress': [r'^wpscan\b'],
	'joomla': [r'(^|\s)joomscan\b'],
	'ike': [r'^ike-scan\b'],
	'cewl': [r'(^|\s)cewl\b'],
	'arjun': [r'(^|\s)arjun\b'],
}

def _tidy(cmd, sd):
	base = basedir_of(sd)
	# The results directory is not always called 'scans' (--results-dir-name), and printed commands
	# have to match the paths the reader actually has on disk.
	cmd = cmd.replace(sd.rstrip('/') + '/', os.path.basename(sd.rstrip('/')) + '/').replace(base.rstrip('/') + '/', '')
	cmd = re.sub(r'^\S*/nmap(\s)', r'nmap\1', cmd).replace(' --privileged', '')
	return re.sub(r'\s+2>&1\s*$', '', cmd).strip()

def commands(address, sd, cats):
	out, seen = [], set()
	def add(c):
		c = _safe_command(c) if c else c
		if c and c not in seen:
			seen.add(c); out.append(c)
	add('# enumeration started with (custom launcher / AutoRecon; source code in the appendix):')
	for c in invocations(sd):
		add(c)
	add('# commands run by AutoRecon behind the results above:')
	scans = [x for x in _find(sd, os.path.join('xml', '_*.xml'))] + _find(sd, 'udp-top100.xml')
	for x in scans:
		try:
			args = ET.parse(x).getroot().get('args', '')
		except Exception:
			continue
		c = _tidy(args, sd)
		if c and re.search(r'(^|\s)-sU(\s|$)', c) and not c.startswith('sudo '):
			c = 'sudo ' + c                      # UDP scans need root
		add(c)
	logged = [c.strip() for c in _read(os.path.join(sd, '_commands.log')).split('\n\n') if c.strip()]
	for cat, pats in CMD_FILTERS.items():
		if cat in cats:
			for c in logged:
				if any(re.search(p, c) for p in pats):
					add(_tidy(c, sd))
	if cats.get('mail'):
		add('# IMAP/POP3 enumeration: in-process by the mail-enum plugin (CAPABILITY / CAPA / ID only); reproduce with:')
		add(f'printf "A1 CAPABILITY\\r\\nA2 ID NIL\\r\\nA3 LOGOUT\\r\\n" | nc -w 5 {address} 143    # or: printf "CAPA\\r\\nQUIT\\r\\n" | nc -w 5 {address} 110')
	if cats.get('tftp'):
		add('# TFTP file enumeration: in-process read requests by the tftp-enum plugin (first block only); reproduce one with:')
		add(f'tftp {address} -c get FILENAME')
	if cats.get('api'):
		add('# exposed-API check: in-process GETs by the exposed-api plugin; reproduce with curl, e.g.:')
		add(f'curl -sk http://{address}:PORT/   # then the product endpoints listed in *_exposed_api.txt')
	if cats.get('wordpress'):
		add('# WordPress detection: in-process GETs of / and /wp-login.php by the wordpress-enum plugin; reproduce with:')
		add(f'curl -sk http://{address}:PORT/ | grep -Eo "wp-(content|includes)" | sort -u')
	if cats.get('joomla'):
		add('# Joomla detection: in-process GETs of /, /administrator/ and /README.txt by the joomla-enum plugin; reproduce with:')
		add(f'curl -sk http://{address}:PORT/administrator/ | grep -i joomla')
	if cats.get('unmatched'):
		add('# unrecognised service: banner and probes recorded in-process by the unmatched-service plugin; reproduce with: nc -nv ' + address + ' PORT')
	for port in cats.get('ftp', []):
		add('# anonymous FTP tree: listed in-process by the ftp-anonymous-tree plugin (Python ftplib); reproduce with standard tools:')
		add(f'wget -r -l 6 --spider -nd --no-verbose ftp://anonymous:anonymous@{address}:{port}/')
	return out

def target_block(address, sd, coverage=None):
	svc = services(sd)
	tcp = ', '.join(str(p) for (pr, p) in sorted(svc) if pr == 'tcp') or '—'
	udp = ', '.join(str(p) for (pr, p) in sorted(svc) if pr == 'udp') or ('none confirmed open' if (coverage or {}).get('udp_scanned') is True else 'status unknown')
	ambiguous = udp_open_filtered(sd)
	if ambiguous:
		udp += f' ({ambiguous} open|filtered; no response)'
	L = ['**Port Scan Results**', '', '| IP Address | Ports Open |', '| ------- | ------- |', f'| {address} | **TCP:** {tcp} **UDP:** {udp} |', '']
	if svc:
		L += ['**Service Details**', '', '| Port | Service | Product / Version |', '| ------- | ------- | ------- |']
		dyn = sorted(p for (pr, p), s in svc.items() if pr == 'tcp' and p >= 49152 and s['name'] in ('msrpc', 'ncacn_http'))
		for (pr, p), s in sorted(svc.items()):
			if pr == 'tcp' and p in dyn:
				continue
			name = (s['tunnel'] + '/' if s['tunnel'] else '') + s['name']
			L.append(f"| {p}/{pr} | {name or '—'} | {' '.join(v for v in (s['product'], s['version'], s['extrainfo']) if v) or '—'} |")
		if dyn:
			L.append(f"| {dyn[0]}–{dyn[-1]}/tcp ({len(dyn)} ports) | msrpc (dynamic) | Microsoft Windows RPC endpoints (listed by the endpoint mapper on 135/tcp) |")
		L.append('')
	obs, host, cats = notes(sd)
	if obs:
		L += ['**Enumeration Results**', ''] + [f'* {o}' for o in obs] + ['']
	cmds = commands(address, sd, cats)
	if cmds:
		L += ['**Enumeration Commands**', '', '```bash'] + cmds + ['```', '',
			'Custom scripts used here are cited in [Tools and Custom Scripts](#tools-and-custom-scripts); their full source code is in '
			'the appendix [Custom Tool Source Code](#custom-tool-source-code) (once per report).', '']
	return '\n'.join(L).rstrip() + '\n', svc, host

def tools_used_md(outdir):
	"""Operator page: how to drag and drop this scan into SysReptor, and what its import will cite."""
	rows = _plugin_rows(outdir)
	cited = {k for k, _ in rows}
	unused = [s for s, _ in PLUGINS if s not in cited]
	# One level down in the usual layout, two when the results directory sits inside a per-target
	# folder. The target name comes from the file itself: the folder may be named Scan_Results.
	found = sorted(set(glob.glob(os.path.join(outdir, '*', '_sysreptor.json'))
		+ glob.glob(os.path.join(outdir, '*', '*', '_sysreptor.json'))
		+ glob.glob(os.path.join(outdir, '_sysreptor.json'))))
	names = []
	for f in found:
		try:
			d = json.loads(_read(f) or '{}')
			names.append(d.get('ip') or d.get('target') or os.path.basename(os.path.dirname(f)))
		except Exception:
			names.append(os.path.basename(os.path.dirname(f)))
	targets = sorted(set(n for n in names if n))
	L = ['# Report import — drag and drop', '',
		'1. In SysReptor open the exam project, then **AutoRecon / Nmap import** in the project menu.',
		'2. Drop this scan\'s whole AutoRecon folder (`' + outdir + '`); folders are searched for `_sysreptor_overview.json` and each '
		'target\'s `_sysreptor.json`' + (f' ({", ".join(targets)})' if targets else '') + '.',
		'3. Leave **Tools citation + source code** ticked (the default), check the preview, then **Import**.', '',
		'Repeat for each scan folder. Each import adds the AutoRecon plugins that produced output in that scan to the two appendix '
		'items; rows and source entries from earlier imports are kept. Your own text is never replaced: only the marked AutoRecon block is.', '',
		'**Already pre-cited in the template** (the text above the AutoRecon block): adlow, adhigh, adreport.py, hostgen and ident-query from OSCP-Tools, '
		'AutoRecon itself and its engine / configuration changes, with full source, SHA-256 hashes and build commands. '
		'Delete the row and source entry of any tool you did not use. A project created before the template was updated does not have this text: '
		'paste it from `_sysreptor_overview.md` (the "Template" blocks at the end).', '',
		'## This scan\'s import cites', '']
	L += [f'- {r.split("|")[1].strip()} — {r.split("|")[2].strip()}' for _, r in rows] or ['- no custom or modified AutoRecon plugin produced output']
	L += ['', '## Available but not triggered in this scan (not cited)', '', ', '.join(f'`{s}`' for s in unused) or '(none)']
	with open(os.path.join(outdir, '_tools_used.md'), 'w') as fh:
		fh.write('\n'.join(L) + '\n')


def evidence_run_id():
	support = evidence_support()
	if support:
		return support.run_id()
	directory = pathlib.Path(config.get('output') or '').name
	return (os.environ.get('OSCP_RUN_ID')
	        or (directory if re.fullmatch(r'run-[A-Za-z0-9_-]{8,80}', directory) else _PROCESS_RUN_ID))


def run_manifest(target, stamp):
	run_id = evidence_run_id()
	version_label = 'unknown'
	try:
		version_label = importlib.metadata.version('autorecon')
	except importlib.metadata.PackageNotFoundError:
		pass
	settings = {}
	for key in ('config_file', 'global_file', 'plugins_dir', 'add_plugins_dir'):
		if config.get(key):
			path = pathlib.Path(config[key]).resolve()
			settings[key] = {'path': str(path), 'sha256': _sha(path) if path.is_file() else None}
	ledger = list(target.scans['ports'].values())
	for group in target.scans['services'].values():
		ledger.extend(group.values())
	records = {}
	for entry in ledger:
		plugin = entry.get('plugin')
		if plugin is None:
			continue
		method = getattr(plugin, 'run', None) or getattr(plugin, 'manual', None)
		code = getattr(method, '__code__', None)
		file = code.co_filename if code else None
		if not file or not pathlib.Path(file).is_file():
			continue
		row = records.setdefault(plugin.slug, {'slug': plugin.slug, 'file': pathlib.Path(file).name,
		                         'sha256': _sha(file), 'recorded_commands': 0})
		row['recorded_commands'] += len(entry.get('commands', []))
		if entry.get('executed'):
			row['executed'] = True
			row['status'] = 'completed'
			row['artifacts'] = entry.get('artifacts', [])
	return {'run_id': run_id, 'recorded_utc': stamp, 'profile': os.environ.get('OSCP_PROFILE') or None,
	        'launcher': str(pathlib.Path(sys.argv[0]).resolve()), 'runtime': sys.executable,
	        'autorecon_version': version_label, 'effective_files': settings,
	        'plugins': sorted([*records.values(), *getattr(target, '_oscp_evidence_reports', {}).values()],
	                           key=lambda r: r['slug'])}


def coverage_for(target):
	# Run against current target state, even if the standalone report has not executed yet.
	plugin = target.autorecon.plugins.get('coverage-summary')
	parser = getattr(plugin, 'collect', None)
	if not parser:
		return {}
	return parser(target)


class SysreptorReport(Report):

	def __init__(self):
		super().__init__()
		self.name = 'SysReptor Overview'
		self.tags = ['default', 'safe', 'report', 'local-addition']

	def configure(self):
		self.add_list_option('extra-code', default=EXTRA_CODE_DEFAULT, help='Extra custom tool sources to add to this scan\'s Custom Tool Source Code import (space separated paths). The LPE and AD scripts are pre-cited in the SysReptor template, so the default is none')

	async def run(self, targets):
		global EXTRA_CODE
		try:
			EXTRA_CODE = list(self.get_option('extra-code') or [])
		except Exception:
			pass
		stamp = datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
		support = evidence_support()
		# AutoRecon schedules Report plugins concurrently. These three only read saved
		# artifacts; complete them here so the per-run import can cite their actual output.
		if support:
			for slug in ('triage-summary', 'names-harvest', 'engagement-overview'):
				plugin = targets[0].autorecon.plugins.get(slug) if targets else None
				selected_targets = [t for t in targets if plugin and not plugin.disabled and support.selected(plugin, t)]
				if selected_targets:
					await plugin.run(selected_targets)
		for target in targets:
			sd = target.scandir
			base = target.basedir
			if support:
				# AutoRecon schedules reports concurrently. Finalize selected evidence reports exactly
				# once before serializing their citation data, regardless of task order.
				for slug in support.REPORTS:
					plugin = target.autorecon.plugins.get(slug)
					if plugin and not plugin.disabled and support.selected(plugin, target):
						plugin.run_for(target)
				records = vars(target).setdefault('_oscp_evidence_reports', {})
				for slug, artifact in (
					('triage-summary', os.path.join(base, '_triage.md')),
					('names-harvest', os.path.join(base, '_names.md')),
					('engagement-overview', os.path.join(base if config['single_target'] else config['output'], '_overview.md')),
					('sysreptor-overview', os.path.join(base, '_sysreptor.json')),
				):
					plugin = target.autorecon.plugins.get(slug)
					if not plugin or plugin.disabled or not support.selected(plugin, target) or (slug != 'sysreptor-overview' and not os.path.isfile(artifact)):
						continue
					code = pathlib.Path(plugin.run.__code__.co_filename)
					records[slug] = {'slug': slug, 'file': code.name, 'sha256': _sha(code),
					                 'artifacts': [os.path.relpath(artifact, base)], 'status': 'completed',
					                 'executed': True, 'recorded_commands': 0}
			manifest = run_manifest(target, stamp)
			outdir = config['output']
			used = [r for r in manifest['plugins'] if r['recorded_commands'] or r.get('executed')]
			current = {row['file'] for row in used}
			_RECORDED_PLUGINS[base] = current
			_RECORDED_PLUGINS.setdefault(outdir, set()).update(current)
			self.write_artifact(target, os.path.join(base, '_run_manifest.json'), json.dumps(manifest, indent=2) + '\n')
			cov = coverage_for(target)
			md, svc, host = target_block(target.address, sd, cov)
			md = (f"Evidence run: {manifest['run_id']} • {stamp}\n\n" + md)
			reports = [r for r in used if r.get('executed')]
			if reports:
				md += '\n\n### Saved evidence reports\n\n' + '\n'.join(
					f"- {r['slug']} — {r['status']} — `{r['artifacts'][0]}`" for r in reports)
			ports = {p for (_, p) in svc}
			data = {
				'schema': 1, 'generated_utc': stamp, 'ip': target.address,
				'run_id': manifest['run_id'], 'profile': manifest['profile'],
				'coverage': {k: cov[k] for k in ('complete', 'tcp_full_confirmed', 'port_scan_status') if k in cov},
				'title': host or target.address,
				'target_type_guess': 'activedirectoryset' if ({88, 389} <= ports or 3268 in ports) else 'independent',
				'tcp': sorted(p for (pr, p) in svc if pr == 'tcp'), 'udp': sorted(p for (pr, p) in svc if pr == 'udp'),
				'udp_scanned': cov.get('udp_scanned'),
				'udp_open_filtered': udp_open_filtered(sd),
				'serviceenum': md,
				'plugin_citations': used,
				'evidence_reports': reports,
				'citation': citation(base),
				'appendix': [citation(base), source_appendix(base, used)],
			}
			self.write_artifact(target, os.path.join(base, '_sysreptor.json'), json.dumps(data, indent=1) + '\n')
			self.write_artifact(target, os.path.join(base, '_sysreptor.md'),
			                   f'<!-- SysReptor evidence for {target.address}; generated {stamp}. -->\n\n'
			                   f'Target Name: {data["title"]}\nIP Address: {target.address}\n'
			                   f'Target Type (guess): {data["target_type_guess"]}\n\n'
			                   f'--- Service Enumeration ---\n\n{md}')
		# In single-target mode the run owns one directory, and target.basedir is it (the results
		# folder itself under --only-scans-dir). config['output'] would leave the cross-target
		# overview, and the import page beside it, outside that directory.
		# _RECORDED_PLUGINS is keyed by both base and output above, so citations still resolve.
		self.overview(targets[0].basedir if (config['single_target'] and targets) else config['output'], stamp)

	@staticmethod
	def write_artifact(target, path, text):
		plugin = target.autorecon.plugins.get('coverage-summary')
		writer = getattr(plugin, 'write_artifact', None)
		if writer:
			writer(path, text)
		else:
			pathlib.Path(path).write_text(text)

	@staticmethod
	def overview(outdir, stamp):
		items = []
		# One level down in the usual layout, two when the results directory sits inside a per-target
		# folder, or outdir itself when outdir is the results directory. Same depths as tools_used_md.
		for f in sorted(set(glob.glob(os.path.join(outdir, '*', '_sysreptor.json'))
				+ glob.glob(os.path.join(outdir, '*', '*', '_sysreptor.json'))
				+ glob.glob(os.path.join(outdir, '_sysreptor.json')))):
			try:
				data = json.load(open(f))
				if data.get('run_id') == evidence_run_id():
					items.append(data)
			except Exception:
				continue
		if not items:
			return
		ips = [i['ip'] for i in items]
		info = '**Exam Network:**\n' + '\n'.join(f'* {ip}' for ip in ips) + '\n'
		enum = ('Imported AutoRecon observations. Review the coverage record for each host before reporting completeness.\n\n'
		        '| IP Address | Observed open ports |\n| ------- | ------- |\n'
		        + '\n'.join(f"| {i['ip']} | **TCP:** {', '.join(map(str, i['tcp'])) or '—'} "
		                     f"**UDP:** {', '.join(map(str, i['udp'])) or ('none confirmed open' if i.get('udp_scanned') is True else 'status unknown')} |"
		                     for i in items) + '\n')
		plugin_citations = {(r['slug'], r['sha256']): r for item in items for r in item.get('plugin_citations', [])}
		data = {'schema': 1, 'generated_utc': stamp, 'run_id': evidence_run_id(),
		        'targets': ips, 'infogathering': info, 'serviceenum': enum, 'citation': citation(),
		        'plugin_citations': list(plugin_citations.values()),
		        'appendix': [citation(), source_appendix(outdir, list(plugin_citations.values()))]}
		with open(os.path.join(outdir, '_sysreptor_overview.json'), 'w') as fh:
			json.dump(data, fh, indent=1)
		with open(os.path.join(outdir, '_sysreptor_overview.md'), 'w') as fh:
			fh.write(f'<!-- SysReptor Methodologies fields, generated {stamp}. Custom plugins actually used this run are listed in _tools_used.md. -->\n\n--- Information Gathering (target list) ---\n\n{info}\n--- Service Enumeration (overview) ---\n\n{enum}' + ''.join(f'\n--- Appendix (this scan; the AutoRecon import adds it): {e["title"]} ---\n\n{e["content"]}\n' for e in data['appendix'])
				+ ''.join(f'\n--- Template (paste once into the SysReptor project design, above the AutoRecon block): {e["title"]} ---\n\n{e["content"]}\n' for e in _template_blocks())
				)
		tools_used_md(outdir)

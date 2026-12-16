from autorecon.plugins import ServiceScan
from shutil import which
import asyncio, contextlib, os, re, stat

# Local addition 2026-12-05. Assumed-breach pass: re-runs the authenticated checks of each Windows
# service (SMB, LDAP, WinRM, MSSQL, RDP) with ONE supplied credential, e.g. the account OffSec
# gives for the AD set. Enabled only when --global.ab-creds FILE is given; otherwise every class
# below returns without running anything (and is then not cited in the report).
#
# Credentials never appear in a command line that AutoRecon records:
#  - AutoRecon formats each command and writes it verbatim to _commands.log, the per-target
#    command list (report/SysReptor input) and the verbose console. The commands below only
#    reference shell variables ($AB_USER, $AB_PASS, $AB_HASH, $AB_NT, $AB_DOMAIN); /bin/sh expands
#    them when the command runs, so the logs show variable names, never values.
#  - The values are read from the 0600 creds file into THIS process's environment, which every
#    command AutoRecon starts inherits. That also works under sudo, which resets the caller's
#    environment: the root process reads the file itself.
#  - Every command's stdout+stderr passes through a Perl filter that replaces the password / hash
#    with ******** before AutoRecon saves or prints it (NetExec prints user:password on success).
#    Perl reads the secrets from %ENV, so the filter text holds no secret.
#  - Not covered: the Kali process list while a command runs (argv holds the expanded value) and
#    NetExec's own workspace database (~/.nxc of the user running it), which is not evidence.
#
# Scope (OSCP-safe, same rules as adlow): enumeration and credential VALIDATION only. One
# authentication per service, nothing is exploited, no spraying, no coercion/relay, and secrets
# such as LAPS / gMSA / GPP passwords are NOT read automatically (printed as manual commands).
# Domain-wide Kerberoast / AS-REP / BloodHound stay with adlow, which already runs them.
#
# Lockout guard: until one service proves the credential valid, every first authentication on
# every host runs one at a time, so the count is exact although AutoRecon scans hosts in parallel.
# A definite logon failure (STATUS_LOGON_FAILURE, LDAP 52e / invalid credentials, MSSQL login
# failed) marks that host bad (its other services are skipped) and counts; after
# --global.ab-max-failed-hosts such hosts (default 2) the pass stops everywhere, so a wrong
# password causes at most that many bad attempts. A locked-out account stops it at once. WinRM /
# RDP also reject valid users without remote rights, so they wait for SMB / LDAP / MSSQL to prove
# the credential first (up to WAIT_FOR_PROOF seconds; after that they try once and a rejection
# counts). Once proven, a rejection on another host only skips that host. A logon NetExec reports
# as "(Guest)" did NOT validate the credential: that service's follow-up checks are skipped.
#
# Output (per port dir): *_ab_<service>_auth.txt (authentication result; NetExec marks local
# admin with "(Pwn3d!)"), *_ab_smb_enum.txt, ab_spider_plus/ (share file metadata; nothing is
# downloaded), *_ab_ldap_*.txt, *_ab_mssql_*.txt.

# Under sudo, PATH is sudo's secure_path (no ~/.local/bin, where pipx installs NetExec). Same fix
# as nxc-smb: append the invoking user's bin directories; the existing order is kept.
_extra = ['/usr/local/bin'] + ([os.path.expanduser('~' + os.environ['SUDO_USER']) + '/.local/bin'] if os.environ.get('SUDO_USER') else [])
os.environ['PATH'] = os.pathsep.join(dict.fromkeys(os.environ.get('PATH', '').split(os.pathsep) + [d for d in _extra if os.path.isdir(d)]))

# Shared state of the five classes. Plain dict and functions on purpose: AutoRecon registers every
# class defined in a plugin file, so helpers must not be classes.
_S = {'loaded': False, 'error': None, 'creds': None, 'path': None, 'max_failed': 2,
      'hosts': {}, 'failed': 0, 'stop': False, 'proven': False, 'evt': None, 'glock': None}

# Replace the secrets in a command's output. Braces are doubled for AutoRecon's formatter. A
# secret shorter than 3 characters is only masked where it follows the user name (user:secret),
# so a one-letter password does not blank every matching letter of the output.
MASK = (" 2>&1 | perl -pe 'BEGIN {{ $u = $ENV{{AB_USER}} // q(); @s = grep {{ defined && length }} @ENV{{qw(AB_PASS AB_HASH AB_NT)}} }}"
        " for my $x (@s) {{ if (length($x) >= 3) {{ s/\\Q$x\\E/********/g }} else {{ s/\\Q${{u}}:$x\\E/${{u}}:********/g }} }}'")

KEYS = {'user': 'user', 'username': 'user', 'pass': 'pass', 'password': 'pass',
        'hash': 'hash', 'nthash': 'hash', 'nt': 'hash', 'domain': 'domain'}

def _b(s):
	"""Escape braces of dynamic text passed to AutoRecon's message formatter."""
	return str(s).replace('{', '{{').replace('}', '}}')

def _path(p):
	# "~" under sudo would mean /root: resolve it against the invoking user instead.
	if os.environ.get('SUDO_USER') and (p == '~' or p.startswith('~/')):
		p = '~' + os.environ['SUDO_USER'] + p[1:]
	return os.path.abspath(os.path.expanduser(p))

def parse_creds(text):
	"""user=, pass= or hash=, optional domain=; '#' comments. The password is kept byte for byte
	(only the line ending is removed), so leading/trailing spaces and '=' inside it survive."""
	c = {}
	for n, raw in enumerate(text.splitlines(), 1):
		if not raw.strip() or raw.lstrip().startswith('#'):
			continue
		if '=' not in raw:
			raise ValueError(f'line {n}: expected key=value')
		k, v = raw.split('=', 1)
		k = KEYS.get(k.strip().lower())
		if not k:
			raise ValueError(f'line {n}: unknown key (use user, pass, hash, domain)')
		c[k] = v if k == 'pass' else v.strip()
	if not c.get('user'):
		raise ValueError('no user= line')
	if ('pass' in c) == bool(c.get('hash')):
		raise ValueError('give exactly one of pass= or hash=')
	if c.get('hash') and not re.fullmatch(r'([0-9a-fA-F]{32}:)?[0-9a-fA-F]{32}', c['hash']):
		raise ValueError('hash= must be an NT hash (32 hex) or LM:NT')
	if c.get('pass', '').startswith('-'):
		raise ValueError('a password starting with "-" is read as an option by NetExec; run these checks by hand')
	return c

def load(plugin):
	"""Read the creds file once (from the first class's check()). Returns False on a bad file."""
	if _S['loaded']:
		return _S['error'] is None
	_S['loaded'] = True
	given = plugin.get_global('ab-creds')
	if not given:
		return True
	path = _path(given)
	try:
		st = os.stat(path)
		creds = parse_creds(open(path, encoding='utf-8', errors='strict').read())
	except (OSError, UnicodeDecodeError, ValueError) as ex:
		_S['error'] = f'cannot use creds file {path}: {ex}'
		plugin.error(_b(_S['error']))
		return False
	if st.st_mode & (stat.S_IRWXG | stat.S_IRWXO):
		plugin.warn(_b(f'{path} is readable by other users; chmod 600 it.'))
	for tool in ('nxc', 'perl'):
		if which(tool) is None:
			_S['error'] = f'{tool} not found'
			plugin.error(_S['error'])
			return False
	creds['domain'] = creds.get('domain') or (plugin.get_global('domain') or '')
	try:
		_S['max_failed'] = max(1, int(plugin.get_global('ab-max-failed-hosts') or 2))
	except ValueError:
		_S['max_failed'] = 2
	env = {'AB_USER': creds['user'], 'AB_DOMAIN': creds['domain']}
	if creds.get('hash'):
		nt = creds['hash'].split(':')[-1]
		env.update(AB_HASH=creds['hash'], AB_NT=nt, AB_HASHES=(creds['hash'] if ':' in creds['hash'] else ':' + nt))
	else:
		env['AB_PASS'] = creds['pass']
	for var in ('AB_USER', 'AB_DOMAIN', 'AB_PASS', 'AB_HASH', 'AB_NT', 'AB_HASHES'):
		if var in env:
			os.environ[var] = env[var]
		else:
			os.environ.pop(var, None)
	_S['creds'], _S['path'] = creds, path
	plugin.info(_b(f'assumed-breach pass ON for user {creds["user"]}' + (f'@{creds["domain"]}' if creds['domain'] else '')
	            + (' (NT hash)' if creds.get('hash') else '') + f'; stops after {_S["max_failed"]} host(s) reject it.'))
	return True

def auth():
	"""NetExec authentication arguments: variable names only, chosen by which values exist."""
	c = _S['creds']
	a = '-u "$AB_USER" ' + ('-H "$AB_HASH"' if c.get('hash') else '-p "$AB_PASS"')
	return a + (' -d "$AB_DOMAIN"' if c.get('domain') else '')

def verdict(text):
	if re.search(r'STATUS_ACCOUNT_LOCKED_OUT|account (is )?locked|data 775', text, re.I):
		return 'locked'
	if re.search(r'\[\+\][^\n]*\(Guest\)', text):
		return 'guest'
	if re.search(r'\[\+\]', text):
		return 'ok'
	if re.search(r'STATUS_LOGON_FAILURE|invalid ?credentials|data 52e|Login failed for user', text, re.I):
		return 'bad'
	return 'unknown'

# The plugin parameter MUST be named "self": service.execute / info / warn / error find the calling
# plugin by reading the local variable "self" of the caller's frame.
async def run_cmd(self, service, cmd, outfile):
	_, out, _ = await service.execute(cmd + MASK, outfile=outfile)
	return ''.join(await out.readlines())

WAIT_FOR_PROOF = 300   # seconds WinRM / RDP wait for SMB, LDAP or MSSQL to prove the credential valid

def _sync():
	# Created lazily so they belong to AutoRecon's running event loop.
	if _S['evt'] is None:
		_S['evt'], _S['glock'] = asyncio.Event(), asyncio.Lock()
	return _S['evt']

async def gated(self, service, proto, gate_args, judge_bad, rest):
	"""Authenticate once (the gate), then run the follow-up checks if the credential was accepted.

	Until some service has PROVEN the credential valid, every gate on every host runs one at a time
	(global lock), so the lockout count is exact even though AutoRecon scans hosts in parallel.
	WinRM / RDP reject valid users who lack remote rights, so they first wait for that proof; if
	none arrives they try once and a rejection counts. After the proof, gates only take the
	per-host lock and a rejection means "this host does not accept it" (local accounts, not
	joined), which skips that host's other services but no longer stops the pass."""
	if not _S['creds'] or service.protocol != 'tcp':
		return
	evt = _sync()
	host = _S['hosts'].setdefault(service.target.address, {'lock': asyncio.Lock(), 'bad': False})
	counts = judge_bad
	if not judge_bad and not _S['proven'] and not _S['stop']:
		try:
			await asyncio.wait_for(evt.wait(), WAIT_FOR_PROOF)
		except asyncio.TimeoutError:
			counts = True   # nothing proved it: one attempt here, and a rejection counts
	serial = None if _S['proven'] else _S['glock']
	async with (serial or contextlib.nullcontext()):
		async with host['lock']:
			if _S['stop']:
				service.warn(f'assumed-breach {proto}: pass stopped earlier (rejected or locked credential); not authenticating on port {service.port}.')
				return
			if host['bad']:
				service.warn(f'assumed-breach {proto}: credential already rejected on this host; skipping port {service.port}.')
				return
			text = await run_cmd(self, service, f'nxc {proto} {{address}} --port {{port}} {auth()}{gate_args}', '{protocol}_{port}_ab_' + proto + '_auth.txt')
			v = verdict(text)
			if v == 'locked':
				_S['stop'] = True
				evt.set()
				service.error(f'assumed-breach: the account looks LOCKED OUT ({proto} on port {service.port}); stopping the pass on every host.')
				return
			if v == 'ok' and not _S['proven']:
				_S['proven'] = True
				evt.set()
			if v == 'bad' and counts and not _S['proven']:
				host['bad'] = True
				_S['failed'] += 1
				service.warn(f'{{byellow}}assumed-breach {proto}: credential rejected{{rst}} (host {_S["failed"]} of {_S["max_failed"]} allowed before stopping); other services on this host are skipped.')
				if _S['failed'] >= _S['max_failed']:
					_S['stop'] = True
					evt.set()
					service.error(f'assumed-breach: credential rejected on {_S["failed"]} hosts and never accepted; stopping the pass to protect the account (check the creds file).')
				return
			if v == 'bad' and judge_bad:
				host['bad'] = True   # valid elsewhere, refused here: skip this host's other services
	if v == 'ok':
		pwn = ''
		if 'Pwn3d!' in text:
			pwn = ' {bred}(Pwn3d! on ' + proto + (': local admin here, run adhigh' if proto == 'smb' else '') + '){rst}'
		service.info(f'{{bgreen}}assumed-breach {proto}: authenticated on port {service.port}{{rst}}' + pwn)
		for args, outfile in rest:
			await run_cmd(self, service, f'nxc {proto} {{address}} --port {{port}} {auth()} {args}', outfile)
	elif v == 'guest':
		service.warn(f'assumed-breach {proto}: logged on as GUEST on port {service.port}: the credential was NOT validated; follow-up checks skipped.')
	elif v == 'bad':
		service.info(f'assumed-breach {proto}: not accepted on port {service.port} (valid elsewhere: local accounts only, not domain-joined, or no {proto} access).')
	else:
		service.warn(f'assumed-breach {proto}: no clear result on port {service.port}; read *_ab_{proto}_auth.txt.')

def header():
	return f'Assumed-breach follow-ups (first set AB_USER, AB_DOMAIN and AB_PASS, or AB_HASHES, in your shell from {_S["path"]}):'

def check_all(plugin):
	return False if load(plugin) is False else None

def _hash():
	return bool(_S['creds'].get('hash'))


class AssumedBreachSMB(ServiceScan):

	def __init__(self):
		super().__init__()
		self.name = 'Assumed breach: SMB'
		self.slug = 'assumed-breach-smb'
		self.tags = ['default', 'safe', 'smb', 'assumed-breach', 'local-addition']

	def configure(self):
		self.match_service_name(['^smb', '^microsoft\\-ds', '^netbios'])
		self.match_port('tcp', 139, negative_match=True)   # same reason as nxc-smb: 445 answers, 139 often prints nothing
		self.match_port('udp', [137, 138], negative_match=True)
		self.run_once(True)

	def check(self):
		return check_all(self)

	def manual(self, service, plugin_was_run):
		if not _S['creds']:
			return
		service.add_manual_commands(header(), [
			'smbclient //{address}/SHARE -p {port} -U "$AB_USER" -W "$AB_DOMAIN" ' + ('--pw-nt-hash --password "$AB_NT"' if _hash() else '--password "$AB_PASS"'),
			'nxc smb {address} --port {port} ' + auth() + ' -M spider_plus -o DOWNLOAD_FLAG=True OUTPUT_FOLDER=ab_loot   # downloads readable files',
			'# "(Pwn3d!)" in *_ab_smb_auth.txt = local admin on this host: run adhigh against it',
		])

	async def run(self, service):
		await gated(self, service, 'smb', ' --shares', True, [
			('--pass-pol --users --local-groups', '{protocol}_{port}_ab_smb_enum.txt'),
			('-M spider_plus -o OUTPUT_FOLDER="{scandir}/ab_spider_plus"', '{protocol}_{port}_ab_smb_spider.txt'),
		])


class AssumedBreachLDAP(ServiceScan):

	def __init__(self):
		super().__init__()
		self.name = 'Assumed breach: LDAP'
		self.slug = 'assumed-breach-ldap'
		self.tags = ['default', 'safe', 'ldap', 'active-directory', 'assumed-breach', 'local-addition']

	def configure(self):
		self.match_service_name('^ldap')
		self.match_port('tcp', [636, 3268, 3269], negative_match=True)   # LDAPS / global catalog: same directory; 389 is enough
		self.match_port('udp', 389, negative_match=True)
		self.run_once(True)

	def check(self):
		return check_all(self)

	def manual(self, service, plugin_was_run):
		if not _S['creds']:
			return
		secret = '-H "$AB_HASH"' if _hash() else '-p "$AB_PASS"'
		service.add_manual_commands(header(), [
			'adlow -d "$AB_DOMAIN" -D {address} -u "$AB_USER" ' + secret + ' -t hosts.txt   # roasting, BloodHound, AD CS, TOP LEADS',
			'nxc ldap {address} --port {port} ' + auth() + ' -M laps    # reads LAPS passwords this account may see (a secret: run deliberately)',
			'nxc ldap {address} --port {port} ' + auth() + ' --gmsa     # reads gMSA passwords this account may see (a secret: run deliberately)',
		])

	async def run(self, service):
		await gated(self, service, 'ldap', ' --users', True, [
			('--groups', '{protocol}_{port}_ab_ldap_groups.txt'),
			('--pass-pol --admin-count --password-not-required --trusted-for-delegation --find-delegation', '{protocol}_{port}_ab_ldap_flags.txt'),
			('-M get-desc-users', '{protocol}_{port}_ab_ldap_descriptions.txt'),
			('-M maq', '{protocol}_{port}_ab_ldap_maq.txt'),
			('-M adcs', '{protocol}_{port}_ab_ldap_adcs.txt'),
		])


class AssumedBreachWinRM(ServiceScan):

	def __init__(self):
		super().__init__()
		self.name = 'Assumed breach: WinRM'
		self.slug = 'assumed-breach-winrm'
		self.tags = ['default', 'safe', 'winrm', 'assumed-breach', 'local-addition']

	def configure(self):
		self.match_service_name(['^http', '^wsman'])
		self.match_port('tcp', [5985, 5986])   # WinRM shows as http; run only on its ports
		self.run_once(True)

	def check(self):
		return check_all(self)

	def manual(self, service, plugin_was_run):
		if not _S['creds']:
			return
		service.add_manual_commands(header(), [
			'evil-winrm -i {address} -P {port} -u "$AB_USER" ' + ('-H "$AB_NT"' if _hash() else '-p "$AB_PASS"') + (' -S' if service.port == 5986 else ''),
		])

	async def run(self, service):
		await gated(self, service, 'winrm', '', False, [])


class AssumedBreachMSSQL(ServiceScan):

	def __init__(self):
		super().__init__()
		self.name = 'Assumed breach: MSSQL'
		self.slug = 'assumed-breach-mssql'
		self.tags = ['default', 'safe', 'mssql', 'assumed-breach', 'local-addition']

	def configure(self):
		self.match_service_name(['^ms\\-sql', '^mssql'])
		self.match_port('udp', 1434, negative_match=True)

	def check(self):
		return check_all(self)

	def manual(self, service, plugin_was_run):
		if not _S['creds']:
			return
		service.add_manual_commands(header(), [
			'impacket-mssqlclient "$AB_DOMAIN/$AB_USER' + ('@{address}" -hashes "$AB_HASHES"' if _hash() else ':$AB_PASS@{address}"') + ' -port {port} -windows-auth',
		])

	async def run(self, service):
		await gated(self, service, 'mssql', '', True, [
			('-q "SELECT name FROM master.sys.databases"', '{protocol}_{port}_ab_mssql_databases.txt'),
			('-M mssql_priv', '{protocol}_{port}_ab_mssql_priv.txt'),   # default action enum_priv: lists impersonation rights only
		])


class AssumedBreachRDP(ServiceScan):

	def __init__(self):
		super().__init__()
		self.name = 'Assumed breach: RDP'
		self.slug = 'assumed-breach-rdp'
		self.tags = ['default', 'safe', 'rdp', 'assumed-breach', 'local-addition']

	def configure(self):
		self.match_service_name(['^ms\\-wbt\\-server', '^rdp'])
		self.match_port('udp', 3389, negative_match=True)
		self.run_once(True)

	def check(self):
		return check_all(self)

	def manual(self, service, plugin_was_run):
		if not _S['creds']:
			return
		service.add_manual_commands(header(), [
			'xfreerdp3 /v:{address}:{port} /u:"$AB_USER" /d:"$AB_DOMAIN" ' + ('/pth:"$AB_NT"' if _hash() else '/p:"$AB_PASS"') + ' /cert:ignore /dynamic-resolution',
		])

	async def run(self, service):
		await gated(self, service, 'rdp', '', False, [])

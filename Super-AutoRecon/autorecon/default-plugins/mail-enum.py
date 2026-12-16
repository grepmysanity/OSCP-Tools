from autorecon.plugins import ServiceScan
from autorecon.config import config
import asyncio, os, re, socket, ssl

# Local addition. IMAP and POP3 enumeration WITHOUT credentials.
# Stock AutoRecon gives POP3 and IMAP one Nmap file each. This records, read-only:
#   * banner (software and version where the server states it)
#   * CAPABILITY / CAPA: authentication mechanisms, STARTTLS, LOGINDISABLED, server extensions
#   * IMAP ID (server name/version, when the ID extension is offered) — a pre-login command
#   * advertised login restrictions; capability output alone cannot prove a cleartext login works
# Nothing is sent that could count as a login attempt: no USER, no PASS, no LOGIN, no AUTHENTICATE.
# Output: *_imap_enum.txt / *_pop3_enum.txt (facts, then "## Findings" lines picked up by the triage report).

TIMEOUT = 8
SOFTWARE = [
	(r'(?i)dovecot', 'Dovecot'), (r'(?i)courier', 'Courier'), (r'(?i)cyrus', 'Cyrus'), (r'(?i)microsoft exchange|exchange server', 'Microsoft Exchange'),
	(r'(?i)hmailserver', 'hMailServer'), (r'(?i)mercury', 'Mercury/32'), (r'(?i)zimbra', 'Zimbra'), (r'(?i)kerio', 'Kerio Connect'),
	(r'(?i)mailenable', 'MailEnable'), (r'(?i)uw-imap|uw imap|university of washington', 'UW IMAP'), (r'(?i)qpopper', 'Qpopper'),
	(r'(?i)popa3d', 'popa3d'), (r'(?i)zarafa|kopano', 'Kopano/Zarafa'), (r'(?i)icewarp', 'IceWarp'), (r'(?i)smartermail', 'SmarterMail'),
]


def talk(host, port, secure, commands, tls_wrap_after=None):
	"""Connect, read the banner, send each command and collect replies. Returns (banner, {cmd: reply}, error)."""
	replies, banner = {}, ''
	try:
		s = socket.create_connection((host, port), timeout=TIMEOUT)
		if secure:
			s = ssl._create_unverified_context().wrap_socket(s, server_hostname=host)
		s.settimeout(TIMEOUT)
		f = s.makefile('rb')
		banner = f.readline().decode(errors='replace').rstrip()
		for tag, cmd, done in commands:
			s.sendall((cmd + '\r\n').encode())
			lines = []
			while True:
				l = f.readline()
				if not l:
					break
				t = l.decode(errors='replace').rstrip()
				lines.append(t)
				if done(t, tag):
					break
			replies[cmd] = lines
		try:
			s.close()
		except Exception:
			pass
		return banner, replies, None
	except Exception as e:
		return banner, replies, f'{type(e).__name__}: {e}'


def imap_done(line, tag):
	return line.startswith(tag + ' ')


def pop3_done_single(line, tag):
	return line.startswith(('+OK', '-ERR'))


def pop3_done_multi(line, tag):
	return line == '.' or line.startswith('-ERR')


def software(text):
	for rx, name in SOFTWARE:
		if re.search(rx, text):
			ver = re.search(r'(?i)' + name.split('/')[0].split(' ')[0] + r'[^0-9\n]{0,20}?(\d+(?:\.\d+)+)', text)
			return name + (f' {ver.group(1)}' if ver else '')
	return None


class MailEnum(ServiceScan):

	def __init__(self):
		super().__init__()
		self.name = 'Mail Enumeration (IMAP/POP3)'
		self.slug = 'mail-enum'
		self.tags = ['default', 'safe', 'imap', 'pop3', 'email', 'local-addition']

	def configure(self):
		self.match_service_name(['^imap', '^pop3'])

	def manual(self, service, plugin_was_run):
		proto = 'imap' if 'imap' in service.name else 'pop3'
		s = 's' if (service.secure or service.port in (993, 995)) else ''
		service.add_manual_commands('Mail: test ONE credential found elsewhere after confirming transport and lockout policy; curl prompts for the password:', [
			f"curl -sk --url '{proto}{s}://{{address}}:{{port}}/' -u 'USER' " + ("-X 'LIST \"\" \"*\"'" if proto == 'imap' else "-X 'LIST'") + "   # mailbox list",
			f"curl -sk --url '{proto}{s}://{{address}}:{{port}}/INBOX;MAILINDEX=1' -u 'USER'" if proto == 'imap' else f"curl -sk --url '{proto}{s}://{{address}}:{{port}}/1' -u 'USER'",
		])

	async def run(self, service):
		if service.protocol != 'tcp':
			return
		target = service.target
		is_imap = 'imap' in service.name
		secure = bool(service.secure) or service.port in (993, 995)
		scandir = target.scandir if config['no_port_dirs'] else os.path.join(target.scandir, service.protocol + str(service.port))
		os.makedirs(scandir, exist_ok=True)
		kind = 'imap' if is_imap else 'pop3'
		out = os.path.join(scandir, f'{service.protocol}_{service.port}_{kind}_enum.txt')
		if is_imap:
			cmds = [('A1', 'A1 CAPABILITY', imap_done), ('A2', 'A2 ID ("name" "autorecon")', imap_done), ('A3', 'A3 NOOP', imap_done), ('A4', 'A4 LOGOUT', imap_done)]
		else:
			cmds = [('', 'CAPA', pop3_done_multi), ('', 'NOOP', pop3_done_single), ('', 'QUIT', pop3_done_single)]
		banner, replies, err = await asyncio.to_thread(talk, target.address, service.port, secure, cmds)
		alltext = banner + '\n' + '\n'.join('\n'.join(v) for v in replies.values())
		L = [f'# {kind.upper()} enumeration of {target.address}:{service.port} ({"TLS" if secure else "plain"}) — no credentials used', '',
		     '## Banner', '', banner or '(none)', '']
		for cmd, lines in replies.items():
			L += [f'## {cmd}', ''] + (lines or ['(no reply)']) + ['']
		if err:
			L += ['## Error', '', err, '']
		F = []
		sw = software(alltext)
		if sw:
			F.append(f'server software: {sw} (search for public issues of this exact version; check the exploit-lookup report)')
		caps = ' '.join(replies.get('A1 CAPABILITY', []) + replies.get('CAPA', [])).upper()
		auths = sorted(set(re.findall(r'AUTH=([A-Z0-9-]+)', caps)))
		if is_imap:
			if 'LOGINDISABLED' in caps and not secure:
				F.append('LOGINDISABLED: cleartext LOGIN is refused on this port; use the TLS port (993) or STARTTLS for any credential test')
			elif not secure:
				F.append('LOGINDISABLED was not advertised on this plain IMAP port; CAPABILITY alone does not prove LOGIN will be accepted. Verify the server policy before sending any credential (plain transport exposes it on the wire).')
			if 'STARTTLS' in caps:
				F.append('STARTTLS offered')
			if 'ID' in caps.split() and replies.get('A2 ID ("name" "autorecon")'):
				idl = [l for l in replies['A2 ID ("name" "autorecon")'] if l.startswith('* ID')]
				if idl:
					F.append('IMAP ID reply (server self-description): ' + idl[0][5:].strip()[:160])
			if 'AUTH=ANONYMOUS' in caps:
				F.append('AUTH=ANONYMOUS offered: the server may allow a login without a real account; test by hand')
		else:
			if 'STLS' in caps:
				F.append('STLS offered')
			elif not secure:
				F.append('no STLS advertised: any plaintext authentication accepted here would expose credentials on the wire; verify policy and TLS alternatives before a credential test')
			impl = re.search(r'(?i)^IMPLEMENTATION\s+(.+)$', '\n'.join(replies.get('CAPA', [])), re.M)
			if impl:
				F.append('IMPLEMENTATION: ' + impl.group(1).strip())
			if re.search(r'(?m)^USER$', '\n'.join(replies.get('CAPA', []))):
				F.append('USER/PASS login supported')
		if auths:
			F.append('SASL mechanisms: ' + ', '.join(auths) + (' — PLAIN/LOGIN on a plain port = cleartext credentials' if (('PLAIN' in auths or 'LOGIN' in auths) and not secure) else ''))
		elif not re.search(r'CAPABILITY|CAPA', caps) and not err:
			F.append('server answered but announced no capabilities; probe by hand: nc ' + target.address + ' ' + str(service.port))
		if err and not banner:
			F.append('no banner within 8 s (TLS-only port probed in plain text, or wrapper): try openssl s_client -connect ' + target.address + ':' + str(service.port))
		F.append('users: take names from _names.md / _harvest_usernames.txt; mail logins usually match the account name or the e-mail local part')
		L += ['## Findings', ''] + [f'- {x}' for x in F]
		with open(out, 'w') as fh:
			fh.write('\n'.join(L) + '\n')
		if sw or auths:
			service.info('{byellow}' + kind.upper() + '{rst}: ' + (sw or 'software not stated') + (', auth ' + '/'.join(auths) if auths else '') + (' (cleartext port)' if not secure else ''))

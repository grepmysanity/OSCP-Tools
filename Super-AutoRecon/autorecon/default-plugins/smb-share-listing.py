from autorecon.plugins import ServiceScan
from autorecon.config import config
from shutil import which
import asyncio, os, re

# Local addition. Lists the CONTENTS of SMB shares a null or guest session can read.
# Otherwise a null-readable share is recorded by name only; smbmap,
# which would list it, is excluded for exam safety (it can execute commands). This plugin
# only lists: smbclient 'recurse; ls' with a time and line cap; nothing is downloaded or written.
# Output: *_share_<name>_<identity>.txt per readable share, *_shares_summary.txt (read this first):
#         file counts per share and the paths whose names suggest configuration, credentials or scripts.

SKIP = {'IPC$', 'PRINT$', 'ADMIN$', 'C$', 'D$', 'E$'}
INTERESTING = re.compile(r'(?i)(pass|pwd|cred|secret|token|key|\.kdbx|\.config$|\.conf$|\.ini$|\.xml$|\.ps1$|\.bat$|\.vbs$|\.cmd$|\.sql$|\.bak$|\.old$|backup|unattend|sysprep|groups\.xml|web\.config|\.env$|id_rsa|\.pem$|\.ppk$|\.txt$|\.docx?$|\.xlsx?$|\.pdf$|\.zip$|\.7z$|\.rar$|\.log$)')
MAX_LINES, TIMEOUT = 4000, 180


def shares_from_listing(text):
	"""Share names from 'smbclient -L' output (Sharename  Type  Comment table)."""
	out = []
	for l in text.splitlines():
		m = re.match(r'^\s+(\S[^\t]*?)\s{2,}(Disk|IPC|Printer)(\s|$)', l.rstrip())
		if m:
			name = m.group(1).strip()
			if name.upper() not in SKIP and name not in out:
				out.append(name)
	return out


def parse_recursive_ls(text):
	"""Return (files, dirs) as full paths from 'recurse; ls' output."""
	files, dirs, cur = [], [], ''
	for l in text.splitlines():
		if l.startswith('\\') or l == '\\':
			cur = l.rstrip('\\')
			dirs.append(cur or '\\')
			continue
		m = re.match(r'^\s{2}(.+?)\s{2,}([ADHSRN]{0,6})\s+(\d+)\s+\w{3} \w{3} ', l)
		if not m:
			continue
		name, attrs, size = m.group(1).strip(), m.group(2), int(m.group(3))
		if name in ('.', '..'):
			continue
		path = (cur + '\\' + name) if cur else '\\' + name
		if 'D' in attrs:
			continue
		files.append((path, size))
	return files, dirs


class SMBShareListing(ServiceScan):

	def __init__(self):
		super().__init__()
		self.name = 'SMB Share Listing'
		self.slug = 'smb-share-listing'
		self.tags = ['default', 'safe', 'smb', 'active-directory', 'local-addition']

	def configure(self):
		self.add_option('max-lines', default=str(MAX_LINES), help='Stop listing a share after this many lines. Default: %(default)s')
		self.match_service_name(['^smb', '^microsoft\\-ds', '^netbios'])
		self.match_port('tcp', 139, negative_match=True)
		self.match_port('udp', [137, 138], negative_match=True)
		self.run_once(True)

	def check(self):
		if which('smbclient') is None:
			self.error('smbclient not found.')
			return False

	def manual(self, service, plugin_was_run):
		service.add_manual_commands('Read one file from a share that listed (download only what the next step needs):', [
			"smbclient -N //{address}/SHARE -c 'get \"path\\file.ext\" /tmp/file.ext'",
			"smbclient -U 'guest%' //{address}/SHARE -c 'recurse; ls'",
		])

	async def run(self, service):
		target = service.target
		scandir = target.scandir if config['no_port_dirs'] else os.path.join(target.scandir, service.protocol + str(service.port))
		os.makedirs(scandir, exist_ok=True)
		cap = int(self.get_option('max-lines'))
		summary, readable = [], 0
		for ident, auth in (('null', '-N'), ('guest', "-U 'guest%'")):
			_, out, _ = await service.execute('smbclient -L //{address} -p {port} ' + auth + ' 2>&1 || true', outfile='{protocol}_{port}_smbclient_shares_' + ident + '.txt')
			listing = '\n'.join(await out.readlines())
			names = shares_from_listing(listing)
			if not names:
				summary.append(f'## {ident} session: no share list (' + ('access denied or anonymous listing disabled' if re.search(r'(?i)NT_STATUS_ACCESS_DENIED|LOGON_FAILURE', listing) else 'nothing returned') + ')')
				continue
			summary.append(f'## {ident} session sees {len(names)} share(s): ' + ', '.join(names))
			for share in names:
				safe = re.sub(r'[^A-Za-z0-9_.-]', '_', share)
				outfile = f'{service.protocol}_{service.port}_share_{safe}_{ident}.txt'
				cmd = ('timeout ' + str(TIMEOUT) + ' smbclient //{address}/"' + share.replace('"', '') + '" -p {port} ' + auth
				       + " -c 'recurse; ls' 2>&1 | head -n " + str(cap) + ' || true')
				_, out, _ = await service.execute(cmd, outfile=outfile)
				text = '\n'.join(await out.readlines())
				if re.search(r'(?i)NT_STATUS_ACCESS_DENIED|NT_STATUS_BAD_NETWORK_NAME|LOGON_FAILURE|tree connect failed', text) and not re.search(r'blocks of size', text):
					summary.append(f'- `{share}` ({ident}): not readable')
					try:
						os.remove(os.path.join(scandir, outfile))
					except OSError:
						pass
					continue
				files, dirs = parse_recursive_ls(text)
				readable += 1
				hot = [p for p, _ in files if INTERESTING.search(p)]
				summary.append(f'- **`{share}` ({ident}): readable** — {len(files)} file(s) in {len(dirs)} folder(s) → `{outfile}`' + (' (listing capped)' if text.count('\n') >= cap - 1 else ''))
				summary += [f'  - `{p}` ({s} b)' for p, s in files if INTERESTING.search(p)][:40]
				if len(hot) > 40:
					summary.append(f'  - … {len(hot) - 40} more names worth a look in the listing file')
				if not files and dirs:
					summary.append('  - folders only at this depth / time cap; open the listing file')
		head = [f'# SMB shares readable without credentials on {target.address}:{service.port}', '',
		        'Listing only: nothing was downloaded. Fetch a single file when the next step needs it (see _manual_commands.txt).', '']
		with open(os.path.join(scandir, f'{service.protocol}_{service.port}_shares_summary.txt'), 'w') as fh:
			fh.write('\n'.join(head + summary) + '\n')
		if readable:
			service.info('{byellow}SMB: ' + str(readable) + ' share(s) readable without credentials{rst} — see ' + f'{service.protocol}_{service.port}_shares_summary.txt')

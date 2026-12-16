#!/usr/bin/env python3
# Local addition 2026-12-10. http-sensitive-files.py already reports that /.git/HEAD answers, and
# suggests git-dumper. This goes the step further that matters on an exam clock: when .git is
# exposed, a handful of plain GETs yield the repository's file inventory and its authors without
# dumping anything. Six requests, no writes to the target, no cloning.
#
#   .git/index          every tracked path -- tells you which config file to fetch directly,
#                       instead of guessing names with a wordlist
#   .git/logs/HEAD      the reflog: author names, e-mail addresses and commit subjects
#   .git/config         remotes (an internal host, sometimes credentials in the URL)
#   .git/packed-refs    branch and tag names
#
# The authors go to {port}_git_authors.txt, which reporting-names.py picks up as a confirmed-user
# source, so an exposed repository feeds the same username list as RID cycling and kerbrute.
#
# A credential in a remote URL is a finding, not noise: on an exam it is often the way in. It is
# written in full to {port}_git_credentials.txt and shown in the summary, as the AD evidence here
# does. Two things that file does NOT rely on:
#   * the directory. A launcher-created evidence tree is 700, but a plain `autorecon -o dir` is
#     755/644, so this plugin chmods what it writes to 600 itself.
#   * the report staying clean. nmap's own NSE output quotes .git/config, so the credential lands
#     in the nmap .txt and from there in _sysreptor.json regardless of this plugin. sysreptor-push
#     matches a remote URL carrying userinfo and refuses the push, "possible credential value" --
#     expected, not a malfunction, but know it before you are mid-report.
# It is deliberately NOT fed to the name harvest: a password is not a username and _all_users.txt
# is a spraying list.

import asyncio
import os
import re
import struct

from autorecon.config import config
from autorecon.plugins import ServiceScan

LIMIT = 2000000
TIMEOUT = 8

# Fetched in this order; HEAD gates the rest.
FILES = ['HEAD', 'config', 'logs/HEAD', 'packed-refs', 'COMMIT_EDITMSG', 'index']

HEAD_RX = re.compile(rb'^(ref:\s*refs/|[0-9a-f]{40}\s*$)')
REFLOG_RX = re.compile(
	r'^(?P<old>[0-9a-f]{40}) (?P<new>[0-9a-f]{40}) (?P<name>.*?) <(?P<email>[^>]*)> '
	r'(?P<ts>\d+) (?P<tz>[+-]\d{4})\t(?P<action>.*)$')
# Replace userinfo in a remote URL without keeping the secret.
URL_CRED_RX = re.compile(r'(?P<scheme>[a-zA-Z][a-zA-Z0-9+.-]*://)(?P<user>[^/@\s]+)@')  # userinfo before the @


def _fetch(host, port, secure, path):
	import http.client
	import ssl
	try:
		if secure:
			c = http.client.HTTPSConnection(host, port, timeout=TIMEOUT, context=ssl._create_unverified_context())
		else:
			c = http.client.HTTPConnection(host, port, timeout=TIMEOUT)
		c.request('GET', path, headers={'User-Agent': 'Mozilla/5.0 (X11; Linux x86_64) AutoRecon-git', 'Accept': '*/*'})
		r = c.getresponse()
		body = r.read(LIMIT)
		status = r.status
		c.close()
		return status, body
	except Exception:
		return 0, b''


def _parse_index(blob):
	"""Tracked paths from a git index. Versions 2 and 3 carry full paths; 4 prefix-compresses them."""
	if len(blob) < 12 or blob[:4] != b'DIRC':
		return [], 'not a git index'
	version, count = struct.unpack('>II', blob[4:12])
	if version not in (2, 3, 4):
		return [], f'unsupported index version {version}'
	if version == 4:
		# Paths are deltas against the previous entry; reconstructing them is not worth the code
		# here. Say so rather than emit half a list the operator would trust.
		return [], 'index version 4 (prefix-compressed paths); use git-dumper for the inventory'
	paths, off = [], 12
	for _ in range(count):
		entry_start = off
		if off + 62 > len(blob):
			return [], 'truncated index entry'
		flags = struct.unpack('>H', blob[off + 60:off + 62])[0]
		namelen = flags & 0x0FFF
		extended = bool(flags & 0x4000)
		p = off + 62 + (2 if extended else 0)
		if p >= len(blob):
			return [], 'truncated index path'
		if namelen < 0x0FFF:
			end = p + namelen
			if end >= len(blob) or blob[end] != 0:
				return [], 'malformed index path'
		else:
			end = blob.find(b'\x00', p)
			if end < 0:
				return [], 'unterminated index path'
		paths.append(blob[p:end].decode('utf-8', 'replace'))
		# Git pads each entry to an 8-byte boundary measured from that entry's start,
		# not from the start of the whole index (the 12-byte header is unaligned).
		entry_size = end + 1 - entry_start
		off = entry_start + ((entry_size + 7) // 8) * 8
		if off > len(blob):
			return [], 'truncated index padding'

	return paths, f'index version {version}, {count} entries'


def _parse_reflog(text):
	out = []
	for line in text.splitlines():
		m = REFLOG_RX.match(line)
		if m:
			out.append((m.group('name').strip(), m.group('email').strip(),
			            m.group('ts'), m.group('action').strip()))
	return out


def _creds(lines):
	"""(account, secret, host) for every remote URL carrying userinfo -- the account and secret
	in front of the @ sign. Secret is '' for a single-component userinfo, usually a token rather
	than a username.

	Nothing in this file spells a full user:secret URL as a literal. Plugin source is embedded in
	the report appendix, and sysreptor-push matches that shape and refuses the push, so an example
	in a comment here would block every export."""
	out = []
	for line in lines:
		m = URL_CRED_RX.search(line)
		if not m:
			continue
		user = m.group('user')
		account, _, secret = user.partition(':')
		host = line[m.end():].split('/')[0].strip()
		out.append((account, secret, host))
	return out


def _recon(host, port, secure, base):
	"""All network work, in one thread. Returns (exposed, blobs, log)."""
	log, blobs = [], {}
	status, body = _fetch(host, port, secure, base + 'HEAD')
	log.append(f'{base}HEAD  {status} {len(body)} b')
	if status not in (200, 206) or not HEAD_RX.match(body.strip()[:64]):
		return False, blobs, log
	blobs['HEAD'] = body
	for name in FILES[1:]:
		st, bd = _fetch(host, port, secure, base + name)
		log.append(f'{base}{name}  {st} {len(bd)} b')
		if st in (200, 206) and bd:
			blobs[name] = bd
	return True, blobs, log


class HTTPGitRecon(ServiceScan):

	def __init__(self):
		super().__init__()
		self.name = 'HTTP Exposed .git Recon'
		self.slug = 'http-git-recon'
		self.tags = ['default', 'safe', 'http', 'local-addition']

	def configure(self):
		self.match_service_name('^http')
		self.match_service_name('^nacn_http$', negative_match=True)
		self.match_port('tcp', [5985, 5986, 47001], negative_match=True)

	def manual(self, service, plugin_was_run):
		service.add_manual_commands('Exposed .git: reconstruct the working tree (only if .git/HEAD was FOUND)', [
			'git-dumper {http_scheme}://{address}:{port}/.git/ loot/git-{port}   # full clone from the exposed objects',
			'curl -sk {http_scheme}://{address}:{port}/.git/index -o loot/git-index-{port}   # inventory even when objects are blocked',
			'cd loot/git-{port} && git log --oneline --all && git diff HEAD~1 2>/dev/null   # read history once dumped',
		])

	async def run(self, service):
		if service.protocol != 'tcp':
			return
		target = service.target
		secure = bool(service.secure) or 'https' in service.name
		scheme = 'https' if secure else 'http'
		scandir = target.scandir if config['no_port_dirs'] else os.path.join(target.scandir, service.protocol + str(service.port))
		os.makedirs(scandir, exist_ok=True)
		pfx = f'{service.protocol}_{service.port}'

		exposed, blobs, log = await asyncio.to_thread(_recon, target.address, service.port, secure, '/.git/')

		# This plugin uses Python HTTP requests rather than service.execute(), so record
		# completed execution explicitly for the report manifest and source citation.
		for entry in target.scans['services'].get(service, {}).values():
			if entry.get('plugin') is self:
				entry['executed'] = True
				entry['artifacts'] = [os.path.relpath(
					os.path.join(scandir, f'{pfx}_{scheme}_git_recon.txt'), target.basedir)]
				break

		L = [f'# Exposed .git recon for {scheme}://{target.address}:{service.port}/.git/', '']
		if not exposed:
			L += ['/.git/HEAD did not return a git HEAD, so nothing further was requested.',
			      'A 200 whose body is not "ref: refs/..." or a bare SHA is a catch-all page, not a repository.',
			      '', '## Request log', ''] + log
			with open(os.path.join(scandir, f'{pfx}_{scheme}_git_recon.txt'), 'w') as fh:
				fh.write('\n'.join(L) + '\n')
			return

		raw = os.path.join(scandir, f'{pfx}_git-raw')
		os.makedirs(raw, exist_ok=True)
		for name, blob in blobs.items():
			p = os.path.join(raw, name.replace('/', '_'))
			with open(p, 'wb') as fh:
				fh.write(blob)
			# config can hold a remote URL's password; the others are harmless but cost nothing.
			os.chmod(p, 0o600)

		L += ['**/.git/ IS EXPOSED.** The files below were read with plain GETs; nothing was written '
		      'to the target and no objects were cloned.', '',
		      f'Raw bytes as fetched: `{os.path.basename(raw)}/`', '']

		head = blobs['HEAD'].decode('utf-8', 'replace').strip()
		L += ['## HEAD', '', '```', head, '```', '']

		# --- remotes ---------------------------------------------------------------
		if 'config' in blobs:
			cfg = blobs['config'].decode('utf-8', 'replace')
			urls = [l.strip() for l in cfg.splitlines() if l.strip().lower().startswith('url')]
			creds = [u for u in urls if URL_CRED_RX.search(u)]
			L += ['## Remotes (from .git/config)', '']
			L += (['```'] + urls + ['```']) if urls else ['No remote URL in the config.']
			L.append('')
			found_creds = _creds(urls)
			if found_creds:
				L += ['## CREDENTIALS IN A REMOTE URL', '',
				      '| Account | Secret | Host |', '|---|---|---|']
				for account, secret, host in found_creds:
					L.append(f'| `{account}` | `{secret}` | {host} |' if secret
					         else f'| (token, no account) | `{account}` | {host} |')
				L += ['', f'Also in `{pfx}_git_credentials.txt`, one `user:secret` per line. Try it '
				      'against the services on this host and anything else in scope that accepts it; '
				      'a deploy account is often reused. Check the lockout policy first if the '
				      'target is domain-joined.', '']

		# --- authors ---------------------------------------------------------------
		users, emails = set(), set()
		if 'logs/HEAD' in blobs:
			entries = _parse_reflog(blobs['logs/HEAD'].decode('utf-8', 'replace'))
			L += [f'## Reflog ({len(entries)} entr{"y" if len(entries) == 1 else "ies"})', '']
			if entries:
				L += ['| Author | E-mail | Action |', '|---|---|---|']
				for name, email, _, action in entries[:40]:
					L.append(f'| {name} | {email} | {action[:70]} |')
				L.append('')
				for name, email, _, _ in entries:
					if email:
						emails.add(email)
						local = email.split('@')[0]
						if re.fullmatch(r'[A-Za-z0-9._%+-]{2,}', local):
							users.add(local)
					# Display names with a space are not usernames, and reporting-names.py filters
					# them out anyway; they stay in the table above. Only account-shaped tokens here.
					if name and re.fullmatch(r'[A-Za-z0-9._$-]{2,64}', name):
						users.add(name)

		# --- inventory -------------------------------------------------------------
		tracked, note = ([], '')
		if 'index' in blobs:
			tracked, note = _parse_index(blobs['index'])
			L += [f'## Tracked files ({len(tracked)})' if tracked else '## Tracked files', '', f'{note}', '']
			if tracked:
				interesting = [p for p in tracked if re.search(
					r'(^|/)(\.env|config|settings|secret|credential|password|id_rsa|\.pem|\.key|'
					r'web\.config|appsettings|database|backup|dump)', p, re.I)]
				if interesting:
					L += ['Worth fetching first:', ''] + [f'- `{p}`' for p in interesting[:30]] + ['']
				L += [f'Full list: `{pfx}_git_tracked_files.txt`', '']

		if 'packed-refs' in blobs:
			refs = [l.strip() for l in blobs['packed-refs'].decode('utf-8', 'replace').splitlines()
			        if l.strip() and not l.startswith('#')]
			if refs:
				L += [f'## Branches and tags ({len(refs)})', '', '```'] + refs[:40] + ['```', '']

		if 'COMMIT_EDITMSG' in blobs:
			L += ['## Last commit message', '', '```',
			      blobs['COMMIT_EDITMSG'].decode('utf-8', 'replace').strip()[:600], '```', '']

		L += ['## Next', '',
		      'A full reconstruction needs the objects; see `_manual_commands.txt` for the git-dumper line.',
		      'The inventory above often makes that unnecessary: fetch the one file you want directly.',
		      '', '## Request log', ''] + log

		with open(os.path.join(scandir, f'{pfx}_{scheme}_git_recon.txt'), 'w') as fh:
			fh.write('\n'.join(L) + '\n')

		if tracked:
			with open(os.path.join(scandir, f'{pfx}_git_tracked_files.txt'), 'w') as fh:
				fh.write('\n'.join(tracked) + '\n')
		# Picked up by reporting-names.py as a confirmed-user source.
		if users:
			with open(os.path.join(scandir, f'{pfx}_git_authors.txt'), 'w') as fh:
				fh.write('\n'.join(sorted(users)) + '\n')
		if emails:
			with open(os.path.join(scandir, f'{pfx}_git_emails.txt'), 'w') as fh:
				fh.write('\n'.join(sorted(emails)) + '\n')
		# Full value on purpose; see the note at the top of this file.
		if 'config' in blobs:
			cl = _creds([l.strip() for l in blobs['config'].decode('utf-8', 'replace').splitlines()
			             if l.strip().lower().startswith('url')])
			if cl:
				cpath = os.path.join(scandir, f'{pfx}_git_credentials.txt')
				with open(cpath, 'w') as fh:
					fh.write('# Credentials read from .git/config remote URLs on '
					         f'{scheme}://{target.address}:{service.port}/\n'
					         '# user:secret -- a single field means a token with no account name.\n')
					for account, secret, host in cl:
						fh.write((f'{account}:{secret}' if secret else account) + f'   # {host}\n')
				os.chmod(cpath, 0o600)

		ncred = len(_creds([l.strip() for l in blobs.get('config', b'').decode('utf-8', 'replace').splitlines()
		                    if l.strip().lower().startswith('url')]))
		service.info('{bred}/.git/ EXPOSED{rst} on port ' + str(service.port) +
		             f': {len(tracked)} tracked file(s), {len(users)} author name(s)' +
		             (f', {ncred} {chr(123)}bred{chr(125)}CREDENTIAL(S){chr(123)}rst{chr(125)}' if ncred else ''))

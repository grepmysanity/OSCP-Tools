from autorecon.plugins import ServiceScan
from autorecon.config import config
from shutil import which
import asyncio, http.client, os, re, ssl

# Local addition 2026-12-09. Stock wpscan.py only PRINTS a wpscan command. This plugin first checks with
# two GETs whether the site is WordPress (/ and /wp-login.php) and, only then, runs wpscan ENUMERATION:
# plugins/themes (mixed detection), users (author archives / REST API), config backups and DB exports.
# No password attack (-P/-U are never passed), no API token (nothing is sent to wpscan.com), --no-update.
# Brute force and the vulnerability-database lookup stay manual. Ports 5985/5986/47001 are skipped.

def fetch(host, port, secure, path):
	try:
		c = http.client.HTTPSConnection(host, port, timeout=8, context=ssl._create_unverified_context()) if secure else http.client.HTTPConnection(host, port, timeout=8)
		c.request('GET', path, headers={'User-Agent': 'Mozilla/5.0 (X11; Linux x86_64) AutoRecon-wp'})
		r = c.getresponse(); body = r.read(300000).decode('utf-8', 'replace')
		heads = '\n'.join(f'{k}: {v}' for k, v in r.getheaders()); c.close()
		return r.status, heads + '\n' + body
	except Exception:
		return 0, ''


def is_wordpress(host, port, secure):
	s1, t1 = fetch(host, port, secure, '/')
	if re.search(r'(?i)/wp-content/|/wp-includes/|<meta name="generator" content="WordPress|wp-json', t1):
		return True, f'/ -> {s1} (WordPress markers)'
	s2, t2 = fetch(host, port, secure, '/wp-login.php')
	if s2 == 200 and re.search(r'(?i)user_login|wp-submit|wordpress', t2):
		return True, f'/wp-login.php -> {s2} (login form)'
	return False, f'/ -> {s1}, /wp-login.php -> {s2}: no WordPress markers'


class WordPressEnum(ServiceScan):

	def __init__(self):
		super().__init__()
		self.name = 'WordPress Enumeration (wpscan, no brute force)'
		self.slug = 'wordpress-enum'
		self.tags = ['default', 'safe', 'long', 'http', 'local-addition']

	def configure(self):
		self.match_service_name('^http')
		self.match_service_name('^nacn_http$', negative_match=True)
		self.match_port('tcp', [5985, 5986, 47001], negative_match=True)

	def check(self):
		if which('wpscan') is None:
			self.error('wpscan not found (apt install wpscan)')
			return False

	async def run(self, service):
		if service.protocol != 'tcp':
			return
		secure = bool(service.secure) or 'https' in service.name
		wp, why = await asyncio.to_thread(is_wordpress, service.target.address, service.port, secure)
		if not wp:
			return
		service.info('{byellow}WordPress detected{rst} on port ' + str(service.port) + ' (' + why + ') — running wpscan enumeration')
		_, out, _ = await service.execute('wpscan --url {http_scheme}://{addressv6}:{port}/ --no-update --no-banner --disable-tls-checks --format cli-no-colour '
			'-e ap,at,u,cb,dbe --plugins-detection mixed 2>&1', outfile='{protocol}_{port}_{http_scheme}_wpscan_enum.txt')
		lines, users, in_users = await out.readlines(), [], False
		for l in lines:
			if re.match(r'^\[i\] User\(s\) Identified', l):
				in_users = True
			elif re.match(r'^\[[i!]\] ', l):
				in_users = False
			elif in_users:
				m = re.match(r'^\[\+\] ([A-Za-z0-9._@-]{1,64})\s*$', l.strip())
				if m:
					users.append(m.group(1))
		if users:
			scandir = service.target.scandir if config['no_port_dirs'] else os.path.join(service.target.scandir, service.protocol + str(service.port))
			os.makedirs(scandir, exist_ok=True)
			with open(os.path.join(scandir, 'wordpress_users.txt'), 'w') as fh:
				fh.write('\n'.join(dict.fromkeys(users)) + '\n')
			service.info('{byellow}WordPress users: ' + ', '.join(users[:8]) + '{rst} -> wordpress_users.txt')
		service.add_manual_command('WordPress: deeper plugin detection (slow) once the quick pass is read:',
			'wpscan --url {http_scheme}://{addressv6}:{port}/ --no-update --disable-tls-checks -e ap --plugins-detection aggressive')

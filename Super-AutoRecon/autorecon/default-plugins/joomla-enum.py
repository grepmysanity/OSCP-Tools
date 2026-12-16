from autorecon.plugins import ServiceScan
from shutil import which
import asyncio, http.client, re, ssl

# Local addition 2026-12-09. cms-scan runs droopescan for Joomla; OWASP joomscan adds Joomla-specific
# checks droopescan lacks: exact version, admin page, config/backup files, directory listing, debug mode,
# and component enumeration (-ec). GET requests only, no login attempts. Runs only when Joomla markers
# are found (/, /administrator/, /README.txt).

def fetch(host, port, secure, path):
	try:
		c = http.client.HTTPSConnection(host, port, timeout=8, context=ssl._create_unverified_context()) if secure else http.client.HTTPConnection(host, port, timeout=8)
		c.request('GET', path, headers={'User-Agent': 'Mozilla/5.0 (X11; Linux x86_64) AutoRecon-joomla'})
		r = c.getresponse(); body = r.read(300000).decode('utf-8', 'replace'); c.close()
		return r.status, body
	except Exception:
		return 0, ''


def is_joomla(host, port, secure):
	for path, rx in (('/', r'(?i)content="Joomla!|/media/system/js/|/media/jui/|com_content'),
	                 ('/administrator/', r'(?i)joomla|com_login|mod-login'), ('/README.txt', r'(?i)Joomla!')):
		s, t = fetch(host, port, secure, path)
		if s in (200, 301, 302, 403) and re.search(rx, t):
			return True
	return False


class JoomlaEnum(ServiceScan):

	def __init__(self):
		super().__init__()
		self.name = 'Joomla Enumeration (joomscan)'
		self.slug = 'joomla-enum'
		self.tags = ['default', 'safe', 'long', 'http', 'local-addition']

	def configure(self):
		self.match_service_name('^http')
		self.match_service_name('^nacn_http$', negative_match=True)
		self.match_port('tcp', [5985, 5986, 47001], negative_match=True)

	def check(self):
		if which('joomscan') is None:
			self.error('joomscan not found (apt install joomscan)')
			return False

	async def run(self, service):
		if service.protocol != 'tcp':
			return
		secure = bool(service.secure) or 'https' in service.name
		if not await asyncio.to_thread(is_joomla, service.target.address, service.port, secure):
			return
		service.info('{byellow}Joomla detected{rst} on port ' + str(service.port) + ' — running joomscan')
		await service.execute('TERM=dumb joomscan -u {http_scheme}://{addressv6}:{port}/ -ec 2>&1 | sed "s/\\x1b\\[[0-9;]*m//g"',
			outfile='{protocol}_{port}_{http_scheme}_joomscan.txt')

from autorecon.plugins import ServiceScan
from autorecon.config import config
from shutil import which
import asyncio, http.client, os, re, ssl

# Local addition. Stock AutoRecon follows up only WordPress (wpscan). droopescan is installed
# and covers Drupal, Joomla, SilverStripe and Moodle, so this plugin detects those four with a few GETs
# (markers in /, /administrator/, /user/login, /CHANGELOG.txt, /README.txt, /lib/upgrade.txt) and then runs
# droopescan's enumeration (version, plugins/modules, themes, interesting URLs). GET requests only.
# Output: *_cms_detect.txt (what matched) and *_droopescan_<cms>.txt. Ports 5985/47001 are skipped.

MARKERS = {
	'drupal': [('/', r'(?i)X-Generator:\s*Drupal|/sites/default/files|misc/drupal\.js|core/misc/drupal\.js|"drupal-settings-json"|Drupal\.settings'), ('/CHANGELOG.txt', r'(?i)^Drupal \d'), ('/user/login', r'(?i)drupal|user-login-form')],
	'joomla': [('/', r'(?i)content="Joomla!|/media/system/js/|/media/jui/|com_content|joomla'), ('/administrator/', r'(?i)joomla|com_login|mod-login'), ('/README.txt', r'(?i)Joomla!')],
	'silverstripe': [('/', r'(?i)silverstripe|/_resources/|framework/client/dist'), ('/Security/login', r'(?i)silverstripe|MemberLoginForm')],
	'moodle': [('/', r'(?i)moodle|M\.cfg|/theme/yui_combo'), ('/login/index.php', r'(?i)moodle'), ('/lib/upgrade.txt', r'(?i)^=== \d|moodle')],
}


def fetch(host, port, secure, path):
	try:
		c = http.client.HTTPSConnection(host, port, timeout=8, context=ssl._create_unverified_context()) if secure else http.client.HTTPConnection(host, port, timeout=8)
		c.request('GET', path, headers={'User-Agent': 'Mozilla/5.0 (X11; Linux x86_64) AutoRecon-cms', 'Accept': '*/*'})
		r = c.getresponse()
		body = r.read(400000).decode('utf-8', 'replace')
		heads = '\n'.join(f'{k}: {v}' for k, v in r.getheaders())
		c.close()
		return r.status, heads + '\n' + body
	except Exception:
		return 0, ''


def detect(host, port, secure):
	hits, log = {}, []
	for cms, checks in MARKERS.items():
		for path, rx in checks:
			status, text = fetch(host, port, secure, path)
			log.append(f'{cms:<12} {path:<22} {status}')
			if status in (200, 301, 302, 403) and re.search(rx, text, re.M):
				hits.setdefault(cms, []).append(path)
	return hits, log


class CMSScan(ServiceScan):

	def __init__(self):
		super().__init__()
		self.name = 'CMS Scan (droopescan)'
		self.slug = 'cms-scan'
		self.tags = ['default', 'safe', 'long', 'http', 'local-addition']

	def configure(self):
		self.add_option('threads', default='8', help='droopescan threads. Default: %(default)s')
		self.match_service_name('^http')
		self.match_service_name('^nacn_http$', negative_match=True)
		self.match_port('tcp', [5985, 5986, 47001], negative_match=True)

	def check(self):
		if which('droopescan') is None:
			self.error('droopescan not found (pipx install droopescan).')
			return False

	def manual(self, service, plugin_was_run):
		service.add_manual_commands('CMS: run droopescan by hand when a CMS is known but was not detected:', [
			'droopescan scan drupal -u {http_scheme}://{address}:{port}/ -t 8',
			'droopescan scan joomla -u {http_scheme}://{address}:{port}/ -t 8',
		])

	async def run(self, service):
		if service.protocol != 'tcp':
			return
		target = service.target
		secure = bool(service.secure) or 'https' in service.name
		scandir = target.scandir if config['no_port_dirs'] else os.path.join(target.scandir, service.protocol + str(service.port))
		os.makedirs(scandir, exist_ok=True)
		hits, log = await asyncio.to_thread(detect, target.address, service.port, secure)
		scheme = 'https' if secure else 'http'
		with open(os.path.join(scandir, f'{service.protocol}_{service.port}_{scheme}_cms_detect.txt'), 'w') as fh:
			fh.write(f'# CMS detection for {scheme}://{target.address}:{service.port}/ (GET requests to a few known paths)\n\n' + '\n'.join(log) + '\n\n'
			         + ('Detected: ' + ', '.join(f'{c} (via {", ".join(p)})' for c, p in hits.items()) if hits else 'No Drupal / Joomla / SilverStripe / Moodle markers found (WordPress is handled by the wpscan plugin).') + '\n')
		for cms in hits:
			service.info('{byellow}CMS detected: ' + cms + '{rst} on port ' + str(service.port) + ' — running droopescan')
			await service.execute('droopescan scan ' + cms + ' -u {http_scheme}://{address}:{port}/ -t ' + str(int(self.get_option('threads'))) + ' --hide-progressbar 2>&1',
				outfile='{protocol}_{port}_{http_scheme}_droopescan_' + cms + '.txt')

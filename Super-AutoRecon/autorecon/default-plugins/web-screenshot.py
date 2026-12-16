from autorecon.plugins import ServiceScan
from autorecon.config import config
from shutil import which
import glob, os

# Local addition. One screenshot per web port with gowitness (headless Chromium), so "what is on
# this port" is answered by looking at the triage page instead of reading curl output.
# A picture makes every web port visible at a glance.
# GET of the start page only. Output: *_screenshot.png next to the port's other files; the triage report
# embeds it. Ports 5985/5986/47001 are skipped. Needs chromium or google-chrome on the attacker machine.

CHROME = next((p for p in ('/usr/bin/chromium', '/usr/bin/chromium-browser', '/usr/bin/google-chrome', '/usr/bin/google-chrome-stable') if os.path.exists(p)), None)


class WebScreenshot(ServiceScan):

	def __init__(self):
		super().__init__()
		self.name = 'Web Screenshot'
		self.slug = 'web-screenshot'
		self.tags = ['default', 'safe', 'http', 'screenshot', 'local-addition']

	def configure(self):
		self.add_option('delay', default='3', help='Seconds to wait after page load before the screenshot. Default: %(default)s')
		self.match_service_name('^http')
		self.match_service_name('^nacn_http$', negative_match=True)
		self.match_port('tcp', [5985, 5986, 47001], negative_match=True)

	def check(self):
		if which('gowitness') is None:
			self.error('gowitness not found (go install github.com/sensepost/gowitness/v3@latest, or ~/go/bin).')
			return False
		if CHROME is None:
			self.error('no chromium / google-chrome binary found; gowitness would try to download one (no Internet on the exam VPN).')
			return False

	async def run(self, service):
		if service.protocol != 'tcp':
			return
		target = service.target
		secure = bool(service.secure) or 'https' in service.name
		scheme = 'https' if secure else 'http'
		scandir = target.scandir if config['no_port_dirs'] else os.path.join(target.scandir, service.protocol + str(service.port))
		shotdir = os.path.join(scandir, 'screenshot-tmp')
		os.makedirs(shotdir, exist_ok=True)
		final = os.path.join(scandir, f'{service.protocol}_{service.port}_{scheme}_screenshot.png')
		esc = lambda s: s.replace('{', '{{').replace('}', '}}')
		await service.execute('cd "' + esc(shotdir) + '" && timeout 120 gowitness scan single -u {http_scheme}://{addressv6}:{port}/ -s "' + esc(shotdir) + '" --screenshot-format png --chrome-path ' + CHROME
			+ ' --delay ' + str(int(self.get_option('delay'))) + ' --write-none -q 2>&1', outfile='{protocol}_{port}_{http_scheme}_screenshot.log')
		shots = sorted(glob.glob(os.path.join(shotdir, '*.png')), key=os.path.getmtime)
		if shots:
			os.replace(shots[-1], final)
			for extra in shots[:-1]:
				try:
					os.remove(extra)
				except OSError:
					pass
			service.info('Screenshot saved: ' + esc(os.path.basename(final)))
		else:
			service.warn('No screenshot produced for port ' + str(service.port) + ' (see the .log; the page may need a hostname or the browser timed out).')
		for leftover in glob.glob(os.path.join(shotdir, '*')):
			try:
				os.remove(leftover)
			except OSError:
				pass
		try:
			os.rmdir(shotdir)
		except OSError:
			pass

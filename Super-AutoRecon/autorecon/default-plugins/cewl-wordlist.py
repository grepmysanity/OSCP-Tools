from autorecon.plugins import ServiceScan
from shutil import which

# Local addition 2026-12-09. Builds a site-specific wordlist (company/product/staff words) from the web
# application's own pages with CeWL, for offline cracking (john --wordlist=FILE HASHFILE) and as usernames/
# passwords candidates to test BY HAND. Same-site only (no --offsite), depth 2, words of 5+ characters,
# 5-minute cap per port. GET requests only. It does not use the list against anything.

class CewlWordlist(ServiceScan):

	def __init__(self):
		super().__init__()
		self.name = 'CeWL Site Wordlist'
		self.slug = 'cewl-wordlist'
		self.tags = ['default', 'safe', 'long', 'http', 'local-addition']

	def configure(self):
		self.add_option('depth', default='2', help='CeWL spider depth. Default: %(default)s')
		self.add_option('min-length', default='5', help='Minimum word length. Default: %(default)s')
		self.match_service_name('^http')
		self.match_service_name('^nacn_http$', negative_match=True)
		self.match_port('tcp', [5985, 5986, 47001], negative_match=True)

	def check(self):
		if which('cewl') is None:
			self.error('cewl not found (apt install cewl)')
			return False

	async def run(self, service):
		if service.protocol != 'tcp':
			return
		d, m = str(int(self.get_option('depth'))), str(int(self.get_option('min-length')))
		await service.execute('timeout 300 cewl -d ' + d + ' -m ' + m + ' --with-numbers -w "{scandir}/{protocol}_{port}_{http_scheme}_cewl.txt" {http_scheme}://{addressv6}:{port}/ 2>&1',
			outfile='{protocol}_{port}_{http_scheme}_cewl.log')
		service.add_manual_command('CeWL: lowercase + emails variant, then crack with it first:', [
			'cewl -d 2 -m 5 --lowercase -e --email_file cewl_emails.txt -w cewl_lower.txt {http_scheme}://{addressv6}:{port}/',
			'john --wordlist="{scandir}/{protocol}_{port}_{http_scheme}_cewl.txt" HASHFILE',
		])

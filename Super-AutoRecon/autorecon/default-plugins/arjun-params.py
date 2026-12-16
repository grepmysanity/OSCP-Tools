from autorecon.plugins import ServiceScan
from shutil import which

# Local addition 2026-12-09. OPT-IN (not in 'default'): enable with  --tags default,param-discovery
# Arjun guesses hidden GET parameter names on the web root (~25k names sent in chunks, like directory
# busting for parameters). Enumeration only. --passive is NEVER used: it would query third-party archives
# (Wayback, CommonCrawl, OTX) with the target name, which is outside the exam's no-third-party rule.

class ArjunParams(ServiceScan):

	def __init__(self):
		super().__init__()
		self.name = 'Arjun Parameter Discovery'
		self.slug = 'arjun-params'
		self.tags = ['safe', 'http', 'param-discovery', 'long', 'local-addition']

	def configure(self):
		self.match_service_name('^http')
		self.match_service_name('^nacn_http$', negative_match=True)
		self.match_port('tcp', [5985, 5986, 47001], negative_match=True)

	def check(self):
		if which('arjun') is None:
			self.error('arjun not found')
			return False

	async def run(self, service):
		if service.protocol != 'tcp':
			return
		# --stable re-probes the target for stability on every chunk and does not finish: against one
		# trivial endpoint it ran past 600s and produced nothing, at 5 and at 25 threads alike. Without
		# it the same scan completes in well under a minute. -t 15 keeps the request rate moderate.
		await service.execute('timeout 600 arjun -u {http_scheme}://{addressv6}:{port}/ -t 15 -oT "{scandir}/{protocol}_{port}_{http_scheme}_arjun.txt" 2>&1',
			outfile='{protocol}_{port}_{http_scheme}_arjun.log')
		service.add_manual_command('Arjun on an interesting page (from the crawl summary); never add --passive on the exam:',
			['arjun -u {http_scheme}://{addressv6}:{port}/PATH -t 15',
			 '# to confirm a hit on a flaky target add --stable, but expect it to take far longer:',
			 'arjun -u {http_scheme}://{addressv6}:{port}/PATH -t 15 --stable'])

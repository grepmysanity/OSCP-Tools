from autorecon.plugins import ServiceScan
from autorecon.config import config
from shutil import which
import os, re, urllib.parse

# Local addition. Follows the links a web application itself publishes (katana).
# Directory busting guesses names; a crawl finds what the pages link to: forms, parameters,
# script endpoints and files with unusual names. GET only: no form is filled or submitted.
# Limits: depth 3, 5 fetchers, 20 requests/s, 3 minutes, same host only.
# Output: *_crawl.txt (every URL) and *_crawl_summary.txt (parameters, non-static pages) - read the summary.

STATIC = 'css,png,jpg,jpeg,gif,svg,ico,woff,woff2,ttf,eot,map,mp4,webp'

class HTTPCrawl(ServiceScan):

	def __init__(self):
		super().__init__()
		self.name = 'HTTP Crawl'
		self.slug = 'http-crawl'
		self.tags = ['default', 'safe', 'http', 'crawl', 'local-addition']

	def configure(self):
		self.add_option('depth', default='3', help='Crawl depth. Default: %(default)s')
		self.add_option('minutes', default='3', help='Maximum crawl time per web port in minutes. Default: %(default)s')
		self.match_service_name('^http')
		self.match_service_name('^nacn_http$', negative_match=True)
		self.match_port('tcp', [5985, 5986, 47001], negative_match=True)   # WinRM / HTTPAPI: not a web application

	def check(self):
		if which('katana') is None:
			self.error('katana not found in PATH.')
			return False

	async def run(self, service):
		if service.protocol != 'tcp':
			return
		if config['proxychains']:   # 2026-12-09: katana is a Go program and ignores proxychains' LD_PRELOAD
			service.warn('http-crawl (katana) skipped under --proxychains: Go ignores proxychains. Use ligolo-ng for a real route.')
			service.add_manual_command('Crawl through the SOCKS proxy explicitly (katana supports a proxy flag):',
				'katana -u {http_scheme}://{addressv6}:{port}/ -d 3 -jc -proxy socks5://127.0.0.1:1080')
			return
		target = service.target
		scheme = 'https' if (service.secure or 'https' in service.name) else 'http'
		scandir = target.scandir if config['no_port_dirs'] else os.path.join(target.scandir, service.protocol + str(service.port))
		os.makedirs(scandir, exist_ok=True)
		base = f'{service.protocol}_{service.port}_{scheme}_crawl'
		out = os.path.join(scandir, base + '.txt')
		depth, minutes = str(int(self.get_option('depth'))), str(int(self.get_option('minutes')))
		await service.execute('katana -u {http_scheme}://{addressv6}:{port}/ -d ' + depth + ' -jc -kf all -duf -fs fqdn -c 5 -rl 20 -ct ' + minutes + 'm -ef ' + STATIC
			+ ' -silent -nc -o "' + out.replace('{', '{{').replace('}', '}}') + '" 2>&1', outfile=base + '.log')
		try:
			urls = sorted({l.strip() for l in open(out, errors='replace') if l.strip().startswith('http')})
		except OSError:
			urls = []
		params, pages = {}, set()
		for u in urls:
			p = urllib.parse.urlsplit(u)
			if not re.search(r'(?i)\.(js|json)$', p.path):
				pages.add(p.path or '/')
			for k, v in urllib.parse.parse_qsl(p.query, keep_blank_values=True):
				params.setdefault(k, []).append(p.path or '/')
		L = [f'# Crawl summary for {scheme}://{target.address}:{service.port}/  ({len(urls)} URLs, GET only, no forms submitted)', '',
		     f'## Parameters seen in links ({len(params)})', '']
		L += [f'- `{k}` — seen on `{sorted(set(v))[0]}` ({len(set(v))} distinct path(s)); query values omitted' for k, v in sorted(params.items())] or ['- none']
		L += ['', f'## Pages and endpoints ({len(pages)})', ''] + [f'- `{p}`' for p in sorted(pages)[:150]]
		if len(pages) > 150:
			L.append(f'- … {len(pages) - 150} more in {base}.txt')
		with open(os.path.join(scandir, base + '_summary.txt'), 'w') as fh:
			fh.write('\n'.join(L) + '\n')
		if params:
			service.info('{byellow}Crawl{rst}: ' + str(len(urls)) + ' URLs, ' + str(len(params)) + ' parameter name(s) on port ' + str(service.port) + ' — see ' + base + '_summary.txt')

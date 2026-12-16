from autorecon.plugins import ServiceScan
from autorecon.config import config
import asyncio, http.client, os, re, ssl, urllib.parse

# Local addition. Passive cookie analysis for every HTTP(S) port.
# Requests a short list of pages WITHOUT credentials, records cookie names and security flags:
#   * which framework the cookie name points to
#   * missing HttpOnly / Secure / SameSite (report finding)
#   * omit cookie values from retained evidence

PATHS = ['/', '/login', '/login.php', '/admin', '/admin/', '/user/login', '/account/login', '/signin',
         '/auth/login', '/wp-login.php', '/index.php', '/dashboard']
TIMEOUT, MAX_REDIRECTS = 8, 3

FRAMEWORKS = [
	(r'^PHPSESSID$', 'PHP session'),
	(r'^JSESSIONID$', 'Java servlet container (Tomcat / Jetty / JBoss)'),
	(r'^ASP\.NET_SessionId$|^\.ASPXAUTH$|^\.AspNetCore\.', 'ASP.NET'),
	(r'^ASPSESSIONID', 'Classic ASP (IIS)'),
	(r'^laravel_session$|^XSRF-TOKEN$', 'Laravel (PHP)'),
	(r'^ci_session$', 'CodeIgniter (PHP)'),
	(r'^CAKEPHP$', 'CakePHP'),
	(r'^symfony$|^sf_', 'Symfony (PHP)'),
	(r'^connect\.sid$', 'Express / Node.js (connect session)'),
	(r'^sessionid$|^csrftoken$', 'Django (Python)'),
	(r'^session$', 'Generic session cookie'),
	(r'^_[a-z0-9_]+_session$|^_session_id$', 'Ruby on Rails'),
	(r'^rack\.session$', 'Rack (Ruby)'),
	(r'^wordpress_|^wp-settings', 'WordPress'),
	(r'^(SESS|SSESS)[a-f0-9]{32}$', 'Drupal'),
	(r'^[a-f0-9]{32}$', 'Joomla (md5-named session cookie)'),
	(r'^CFID$|^CFTOKEN$', 'ColdFusion'),
	(r'^grafana_session', 'Grafana'),
	(r'^JSESSIONID\.[a-f0-9]+$', 'Jenkins'),
	(r'^gitea|^i_like_gitea$', 'Gitea'),
	(r'^_gitlab_session$', 'GitLab'),
	(r'^MoodleSession', 'Moodle'),
	(r'^roundcube_sess', 'Roundcube webmail'),
	(r'^phpMyAdmin$|^pma', 'phpMyAdmin'),
	(r'^BIGipServer', 'F5 BIG-IP load balancer (value may encode an internal IP:port)'),
	(r'^AWSALB|^AWSELB', 'AWS load balancer'),
]
STATE_NAMES = re.compile(r'(?i)^(role|roles|admin|is_?admin|user|username|uid|user_?id|id|account|level|priv|privilege|group|auth|authenticated|logged_?in|login|access|type|email|debug|lang|template|theme|file|page|path)$')
STATE_VALUES = re.compile(r'(?i)^(true|false|0|1|yes|no|guest|user|admin|administrator|anonymous|none|null)$')


def parse_set_cookie(header):
	parts = [p.strip() for p in header.split(';')]
	name, _, value = parts[0].partition('=')
	attrs = {}
	for p in parts[1:]:
		k, _, v = p.partition('=')
		attrs[k.strip().lower()] = v.strip()
	return name.strip(), value.strip(), attrs


def fetch(host, port, secure, path):
	"""One GET, no redirect following. Returns (status, headers list, body length, location)."""
	if secure:
		conn = http.client.HTTPSConnection(host, port, timeout=TIMEOUT, context=ssl._create_unverified_context())
	else:
		conn = http.client.HTTPConnection(host, port, timeout=TIMEOUT)
	headers = {'User-Agent': 'Mozilla/5.0 (X11; Linux x86_64) AutoRecon-cookies', 'Accept': '*/*'}
	try:
		conn.request('GET', path, headers=headers)
		r = conn.getresponse()
		body = r.read(2_000_000)
		return r.status, r.getheaders(), len(body), r.getheader('Location')
	finally:
		conn.close()


def collect(host, port, secure, paths):
	"""Visit each path (following up to MAX_REDIRECTS same-host redirects). Returns (cookies, log lines)."""
	seen, log = {}, []
	visited = set()
	for start in paths:
		path, hops = start, 0
		while path and hops <= MAX_REDIRECTS and path not in visited:
			visited.add(path)
			try:
				status, headers, length, location = fetch(host, port, secure, path)
			except Exception as e:
				log.append(f'{path.split("?", 1)[0]:<22} error: {type(e).__name__}')
				break
			set_cookies = [v for k, v in headers if k.lower() == 'set-cookie']
			log.append(f'{path.split("?", 1)[0]:<22} {status}  {length:>7} bytes  cookies set: {len(set_cookies)}' + (f'  -> {urllib.parse.urlsplit(location).path}' if location else ''))
			for h in set_cookies:
				name, _, attrs = parse_set_cookie(h)
				if name and name not in seen:
					seen[name] = {'attrs': attrs, 'path': path.split('?', 1)[0]}
			nxt = None
			if status in (301, 302, 303, 307, 308) and location:
				u = urllib.parse.urlsplit(location)
				if not u.netloc or u.hostname == host:
					nxt = (u.path or '/') + (('?' + u.query) if u.query else '')
			path, hops = nxt, hops + 1
	return seen, log


def report(host, port, secure, extra_paths):
	scheme = 'https' if secure else 'http'
	paths = list(dict.fromkeys(PATHS + extra_paths))[:12 + len(extra_paths)]
	cookies, log = collect(host, port, secure, paths)
	out = [f'# Cookie analysis for {scheme}://{host}:{port}/  (unauthenticated GET requests only)',
	       f'# Reproduce one request:  curl -sSik -o /dev/null -D - {scheme}://{host}:{port}/', '',
	       '## Requests', ''] + log + ['']
	leads, findings = [], []
	if not cookies:
		out += ['## Result', '', 'No cookies were set on the requested pages.', '']
		return out, leads, findings
	out += [f'## Cookies ({len(cookies)})', '']
	for name, c in cookies.items():
		attrs = c['attrs']
		fw = next((label for rx, label in FRAMEWORKS if re.search(rx, name)), None)
		missing = [f for f, k in (('HttpOnly', 'httponly'), ('Secure', 'secure'), ('SameSite', 'samesite')) if k not in attrs]
		if not secure and 'Secure' in missing:
			missing.remove('Secure')      # plain-HTTP service: Secure cannot apply
		out.append(f'### {name}')
		out.append(f'first set by : {c["path"]}')
		out.append(f'points to    : {fw or "no known framework name"}')
		out.append('value        : [omitted]')
		out.append('attributes   : ' + (', '.join(k for k in attrs) or '(none)'))
		if missing:
			out.append('missing flags: ' + ', '.join(missing))
			findings.append(f'{name}: missing {", ".join(missing)}')
		out.append('')
		if fw and 'load balancer' not in fw:
			leads.append(f'stack hint from cookie "{name}": {fw}')
	out += ['## Leads (check by hand)', ''] + ([f'- {l}' for l in leads] or ['- none beyond the stack hints']) + ['']
	out += ['## Report findings (cookie flags)', ''] + ([f'- {f}' for f in findings] or ['- all cookies carry HttpOnly, Secure (where applicable) and SameSite']) + ['']

	return out, leads, findings


class HTTPCookies(ServiceScan):

	def __init__(self):
		super().__init__()
		self.name = 'HTTP Cookies'
		self.slug = 'http-cookies'
		self.tags = ['default', 'safe', 'http', 'cookies', 'local-addition']

	def configure(self):
		self.add_list_option('paths', default=[], help='Extra paths to request when looking for Set-Cookie (space separated, e.g. /app/login /portal). Default: none')
		self.match_service_name('^http')
		self.match_service_name('^nacn_http$', negative_match=True)
		self.match_port('tcp', [5985, 5986, 47001], negative_match=True)   # WinRM / HTTPAPI: not a web application

	def manual(self, service, plugin_was_run):
		service.add_manual_commands('Show the cookies one page sets (headers only):', [
			'curl -sSik -o /dev/null -D - {http_scheme}://{addressv6}:{port}/login',
		])

	async def run(self, service):
		if service.protocol != 'tcp':
			return
		target = service.target
		secure = bool(service.secure) or 'https' in service.name
		scandir = target.scandir if config['no_port_dirs'] else os.path.join(target.scandir, service.protocol + str(service.port))
		os.makedirs(scandir, exist_ok=True)
		out = os.path.join(scandir, f'{service.protocol}_{service.port}_{"https" if secure else "http"}_cookies.txt')
		extra = [p if p.startswith('/') else '/' + p for p in (self.get_option('paths') or [])]
		try:
			lines, leads, findings = await asyncio.wait_for(asyncio.to_thread(report, target.address, service.port, secure, extra), 150)
		except Exception as e:
			lines, leads, findings = [f'# Error: {type(e).__name__}: {e}'], [], []
		with open(out, 'w') as fh:
			fh.write('\n'.join(lines) + '\n')
		for lead in leads:
			if not lead.startswith('stack hint'):
				service.info('{byellow}Cookie lead{rst}: ' + lead.replace('{', '{{').replace('}', '}}'))

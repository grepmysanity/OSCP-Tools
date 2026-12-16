from autorecon.plugins import ServiceScan
from autorecon.config import config
import asyncio, http.client, os, random, re, ssl, string

# Local addition. Content-VERIFIED checks for the files that decide a web box: version-control
# metadata, environment and configuration files, backups, debug pages, dependency manifests, API
# descriptions. Directory busting lists names that returned 200; a wildcard server returns 200 for
# everything. This plugin requests about 60 paths and reports a file only when the body matches what
# that file must contain, after learning the server's "not found" shape from a random path. GET only.
# Output: *_sensitive_files.txt with a FOUND line and a short content proof per hit.

CHECKS = [
	# path, must-match regex on headers+body, what it means
	('/.git/HEAD', r'^ref: refs/|^[0-9a-f]{40}', 'Git repository exposed: dump it (git-dumper) for source and history, including removed secrets'),
	('/.git/config', r'\[core\]', 'Git config exposed (remote URLs, sometimes credentials)'),
	('/.svn/entries', r'^\d+\s*$|^dir\s*$', 'Subversion metadata exposed: source retrieval possible'),
	('/.svn/wc.db', r'^SQLite format 3', 'Subversion 1.7+ database exposed'),
	('/.hg/requires', r'revlog|store', 'Mercurial repository exposed'),
	('/.env', r'(?m)^[A-Z_]{3,}=\S', 'Environment file exposed: application secrets, database credentials'),
	('/.env.bak', r'(?m)^[A-Z_]{3,}=\S', 'Environment backup exposed'),
	('/.env.example', r'(?m)^[A-Z_]{3,}=', 'Environment template: variable names reveal what to look for'),
	('/.DS_Store', r'^\x00\x00\x00\x01Bud1', 'macOS folder index: lists file names in this directory'),
	('/.htaccess', r'(?i)RewriteRule|AuthType|Require|Deny from|Options', 'Apache .htaccess readable'),
	('/.htpasswd', r'^[^:\s]+:\$|^[^:\s]+:\{SHA\}|^[^:\s]+:[A-Za-z0-9./]{13}$', 'htpasswd hashes exposed: crack offline'),
	('/web.config', r'(?i)<configuration|<connectionStrings|<appSettings', 'IIS web.config readable: connection strings, keys'),
	('/Web.config', r'(?i)<configuration|<connectionStrings', 'IIS web.config readable'),
	('/wp-config.php.bak', r'DB_PASSWORD|DB_NAME', 'WordPress config backup with database credentials'),
	('/wp-config.php~', r'DB_PASSWORD|DB_NAME', 'WordPress config editor backup'),
	('/config.php.bak', r'(?i)password|db_|mysql', 'PHP config backup'),
	('/configuration.php~', r'(?i)password|\$db|JConfig', 'Joomla configuration backup'),
	('/settings.php.bak', r'(?i)database|password', 'Drupal settings backup'),
	('/config.yml', r'(?m)^[a-z_]+:\s', 'YAML configuration readable'),
	('/config.json', r'^\s*\{', 'JSON configuration readable'),
	('/appsettings.json', r'(?i)ConnectionStrings|Logging', 'ASP.NET Core appsettings exposed'),
	('/application.properties', r'(?m)^(spring|server|datasource)\.', 'Spring properties exposed'),
	('/application.yml', r'(?m)^(spring|server|datasource):', 'Spring YAML configuration exposed'),
	('/database.yml', r'(?m)^\s*(adapter|password|database):', 'Rails database configuration exposed'),
	('/composer.json', r'"require"', 'composer.json: PHP dependency versions'),
	('/composer.lock', r'"packages"', 'composer.lock: exact PHP package versions'),
	('/package.json', r'"(dependencies|name|version)"', 'package.json: Node dependency versions'),
	('/package-lock.json', r'"lockfileVersion"', 'package-lock.json: exact Node package versions'),
	('/Gemfile.lock', r'(?m)^GEM|^\s+specs:', 'Ruby dependency versions'),
	('/requirements.txt', r'(?m)^[A-Za-z0-9_.-]+[=<>~]=', 'Python dependency versions'),
	('/Dockerfile', r'(?m)^(FROM|RUN|ENV|COPY) ', 'Dockerfile exposed: build secrets, paths, base image'),
	('/docker-compose.yml', r'(?m)^(services|version):', 'docker-compose exposed: service names, env, passwords'),
	('/phpinfo.php', r'(?i)PHP Version|phpinfo\(\)', 'phpinfo: paths, loaded modules, environment variables'),
	('/info.php', r'(?i)PHP Version', 'phpinfo under another name'),
	('/test.php', r'(?i)PHP Version|phpinfo', 'phpinfo under another name'),
	('/server-status', r'(?i)Apache Server Status|Server uptime', 'Apache server-status: live request URLs and client IPs'),
	('/server-info', r'(?i)Apache Server Information|Server Settings', 'Apache server-info: full configuration'),
	('/elmah.axd', r'(?i)Error Log for', 'ELMAH error log: stack traces, sometimes session data'),
	('/trace.axd', r'(?i)Application Trace', 'ASP.NET trace: request details including cookies'),
	('/robots.txt', r'(?im)^(Dis)?allow:', 'robots.txt: paths the owner wants hidden'),
	('/sitemap.xml', r'<urlset|<sitemapindex', 'sitemap: full list of published URLs'),
	('/crossdomain.xml', r'<cross-domain-policy', 'Flash cross-domain policy'),
	('/swagger.json', r'"swagger"|"openapi"', 'API description: every endpoint and parameter'),
	('/openapi.json', r'"openapi"', 'OpenAPI description: every endpoint and parameter'),
	('/swagger-ui.html', r'(?i)swagger', 'Swagger UI'),
	('/api-docs', r'"swagger"|"openapi"', 'API description'),
	('/v2/api-docs', r'"swagger"|"openapi"', 'Spring API description'),
	('/graphql', r'(?i)graphql|"errors"', 'GraphQL endpoint (introspection query by hand)'),
	('/backup.zip', r'^PK\x03\x04', 'ZIP backup downloadable'),
	('/backup.tar.gz', r'^\x1f\x8b', 'gzip backup downloadable'),
	('/backup.sql', r'(?i)CREATE TABLE|INSERT INTO', 'SQL dump downloadable'),
	('/dump.sql', r'(?i)CREATE TABLE|INSERT INTO', 'SQL dump downloadable'),
	('/db.sql', r'(?i)CREATE TABLE|INSERT INTO', 'SQL dump downloadable'),
	('/database.sql', r'(?i)CREATE TABLE|INSERT INTO', 'SQL dump downloadable'),
	('/.bash_history', r'(?m)^(cd|ls|sudo|ssh|mysql|cat|vi|nano|wget|curl) ', 'Shell history exposed: commands, sometimes passwords'),
	('/.ssh/id_rsa', r'PRIVATE KEY', 'SSH private key exposed'),
	('/id_rsa', r'PRIVATE KEY', 'SSH private key exposed'),
	('/.aws/credentials', r'aws_access_key_id', 'AWS credentials exposed'),
	('/.npmrc', r'_authToken|registry', 'npm credentials/registry config exposed'),
	('/.gitlab-ci.yml', r'(?m)^(stages|image|script):', 'CI configuration: deploy steps, variable names'),
	('/.travis.yml', r'(?m)^(language|script):', 'CI configuration'),
	('/Jenkinsfile', r'pipeline|node\s*\{', 'Jenkins pipeline definition'),
	('/README.md', r'(?m)^#', 'README: product, version, setup instructions'),
	('/CHANGELOG.txt', r'(?im)^(version|release|changes|\d+\.\d+)', 'Changelog: exact application version'),
	('/readme.html', r'(?i)wordpress|version', 'WordPress readme (version)'),
	('/license.txt', r'(?i)licen[cs]e', 'Bundled licence file: identifies the product'),
	('/install.php', r'(?i)install|setup', 'Installer still present'),
	('/setup.php', r'(?i)install|setup', 'Setup script still present'),
	('/admin/', r'(?i)<form|login|password', 'Admin area with a login form'),
	('/manager/html', r'(?i)tomcat|401|Unauthorized', 'Tomcat manager present (401 = credentials needed; try defaults ONCE, documented)'),
	('/host-manager/html', r'(?i)tomcat|401|Unauthorized', 'Tomcat host-manager present'),
	('/console', r'(?i)h2 console|jboss|login', 'Web console present'),
	('/jmx-console/', r'(?i)jmx|jboss', 'JBoss JMX console'),
	('/web-console/', r'(?i)jboss', 'JBoss web console'),
	('/solr/', r'(?i)solr', 'Apache Solr admin'),
	('/_cat/indices', r'(?m)^(green|yellow|red)\s', 'Elasticsearch indices (also covered by the exposed-api plugin)'),
	('/cgi-bin/', r'.', 'cgi-bin reachable (status matters more than content)'),
	('/wp-json/wp/v2/users', r'"slug"', 'WordPress users via REST (usernames)'),
	('/xmlrpc.php', r'(?i)XML-RPC server accepts POST', 'WordPress XML-RPC enabled'),
	('/.well-known/security.txt', r'(?im)^Contact:', 'security.txt: contact names/e-mails'),
	('/.well-known/openid-configuration', r'"issuer"', 'OpenID configuration: auth endpoints'),
]
LIMIT = 200000


def fetch(host, port, secure, path):
	try:
		c = http.client.HTTPSConnection(host, port, timeout=8, context=ssl._create_unverified_context()) if secure else http.client.HTTPConnection(host, port, timeout=8)
		c.request('GET', path, headers={'User-Agent': 'Mozilla/5.0 (X11; Linux x86_64) AutoRecon-files', 'Accept': '*/*'})
		r = c.getresponse()
		body = r.read(LIMIT)
		heads = '\n'.join(f'{k}: {v}' for k, v in r.getheaders())
		c.close()
		return r.status, heads, body
	except Exception:
		return 0, '', b''


def run_checks(host, port, secure):
	rnd = '/' + ''.join(random.choice(string.ascii_lowercase) for _ in range(14)) + '.txt'
	b_status, _, b_body = fetch(host, port, secure, rnd)
	baseline = (b_status, len(b_body))
	found, log = [], [f'baseline for a random path: {b_status} ({len(b_body)} bytes)']
	for path, rx, meaning in CHECKS:
		status, heads, body = fetch(host, port, secure, path)
		if status == 0:
			log.append(f'{path:<36} no answer')
			continue
		size = len(body)
		log.append(f'{path:<36} {status} {size:>7} b')
		if status not in (200, 206):
			if path.endswith('manager/html') and status == 401:
				found.append((path, status, meaning, '401 Unauthorized (manager exists; credentials required)'))
			continue
		if (status, size) == baseline and b_status == 200:
			continue                                      # wildcard answer, same as the random path
		text = body.decode('utf-8', 'replace') if not rx.startswith('^PK') and not rx.startswith('^\\x1f') and 'Bud1' not in rx else body.decode('latin-1')
		if re.search(rx, heads + '\n' + text, re.M):
			# The first line can itself be a password, token or connection string.
			# Keep the path and content-signature result without copying a value into summaries.
			snippet = 'matched expected content signature; excerpt omitted'
			found.append((path, status, meaning, snippet))
	return found, log, baseline


class HTTPSensitiveFiles(ServiceScan):

	def __init__(self):
		super().__init__()
		self.name = 'HTTP Sensitive Files'
		self.slug = 'http-sensitive-files'
		self.tags = ['default', 'safe', 'http', 'local-addition']

	def configure(self):
		self.match_service_name('^http')
		self.match_service_name('^nacn_http$', negative_match=True)
		self.match_port('tcp', [5985, 5986, 47001], negative_match=True)

	def manual(self, service, plugin_was_run):
		service.add_manual_commands('Sensitive files: fetch one that was FOUND (git-dumper for a repository):', [
			'curl -sk {http_scheme}://{address}:{port}/PATH -o loot/PATH',
			'git-dumper {http_scheme}://{address}:{port}/.git/ loot/git   # pipx install git-dumper, if a .git/HEAD was found',
		])

	async def run(self, service):
		if service.protocol != 'tcp':
			return
		target = service.target
		secure = bool(service.secure) or 'https' in service.name
		scheme = 'https' if secure else 'http'
		scandir = target.scandir if config['no_port_dirs'] else os.path.join(target.scandir, service.protocol + str(service.port))
		os.makedirs(scandir, exist_ok=True)
		found, log, baseline = await asyncio.to_thread(run_checks, target.address, service.port, secure)
		L = [f'# Sensitive-file check for {scheme}://{target.address}:{service.port}/  ({len(CHECKS)} paths, content-verified, GET only)', '']
		if found:
			L += [f'## FOUND ({len(found)})', '']
			for path, status, meaning, snippet in found:
				L += [f'- FOUND `{path}` ({status}) — {meaning}', f'    proof: {snippet}' if snippet else '    proof: (binary)']
			L.append('')
		else:
			L += ['Nothing verified. 200 answers whose content did not match the expected file were ignored' + (' (the server answers 200 for random paths, so names alone prove nothing).' if baseline[0] == 200 else '.'), '']
		L += ['## Request log', ''] + log
		with open(os.path.join(scandir, f'{service.protocol}_{service.port}_{scheme}_sensitive_files.txt'), 'w') as fh:
			fh.write('\n'.join(L) + '\n')
		for path, status, meaning, _ in found:
			if not path.startswith(('/robots', '/sitemap', '/license', '/README', '/crossdomain', '/cgi-bin', '/.well-known')):
				service.info('{byellow}Sensitive file{rst} ' + path + ' on port ' + str(service.port) + ': ' + meaning.split(':')[0].replace('{', '{{').replace('}', '}}'))

from autorecon.plugins import ServiceScan
from autorecon.config import config
import asyncio, http.client, json, os, re, ssl

# Local addition. Management and data APIs that answer informative GETs without credentials:
# Elasticsearch, CouchDB, Docker Engine API, etcd, Consul, Kibana, Jenkins. Stock AutoRecon treats these
# as plain HTTP (curl of /, directory busting). This plugin sends a handful of read-only GETs per web port,
# recognises the product from the answer and saves the informative endpoints. No write, no login.
# Output: *_exposed_api.txt. Ports 5985/5986/47001 are skipped.

PRODUCTS = [
	('Elasticsearch', '/', r'"cluster_name"\s*:|"tagline"\s*:\s*"You Know, for Search"', ['/_cat/indices?v', '/_cat/nodes?v', '/_cluster/health?pretty'],
	 'unauthenticated Elasticsearch: every index can be read (and written) — list indices, then query the ones with user or credential-like names'),
	('CouchDB', '/', r'"couchdb"\s*:\s*"Welcome"', ['/_all_dbs', '/_membership', '/_session', '/_users/_all_docs'],
	 'CouchDB answers without credentials — /_all_dbs lists databases; if _users is readable the admin party may be on'),
	('Docker Engine API', '/version', r'"ApiVersion"\s*:', ['/info', '/containers/json?all=1', '/images/json'],
	 'unauthenticated Docker API: equivalent to root on the host (any container can mount /). Record it; exploitation is a separate, documented step'),
	('etcd', '/version', r'"etcdserver"\s*:', ['/v2/keys?recursive=true', '/health'],
	 'unauthenticated etcd: key/value store often holds secrets and Kubernetes configuration'),
	('Consul', '/v1/agent/self', r'"Config"\s*:\s*\{', ['/v1/catalog/services', '/v1/kv/?recurse', '/v1/agent/members'],
	 'unauthenticated Consul agent: service catalogue and KV store readable'),
	('Kibana', '/api/status', r'"kibana"|"status"\s*:\s*\{', ['/api/saved_objects/_find?type=index-pattern'],
	 'Kibana reachable without login: check its version against known issues; data lives in the Elasticsearch behind it'),
	('Jenkins', '/', r'(?im)^X-Jenkins:|<title>[^<]*Jenkins', ['/api/json?tree=jobs[name,url]', '/people/api/json?tree=users[user[fullName,id]]', '/script', '/asynchPeople/'],
	 'Jenkins: if /api/json lists jobs or /script answers 200 without login, the instance is open — users and credentials often sit in job configuration'),
	# A heapdump may make the server allocate a large memory image and expose secrets.
	# Leave it for an explicit manual decision rather than fetching it during every scan.
	('Spring Boot Actuator', '/actuator', r'"_links"\s*:', ['/actuator/env', '/actuator/health', '/actuator/mappings'],
	 'Spring Boot actuator exposed: /actuator/env often contains credentials; heapdump is a full memory image (download only if needed)'),
]
LIMIT = 20000


def get(host, port, secure, path):
	try:
		c = http.client.HTTPSConnection(host, port, timeout=8, context=ssl._create_unverified_context()) if secure else http.client.HTTPConnection(host, port, timeout=8)
		c.request('GET', path, headers={'User-Agent': 'Mozilla/5.0 (X11; Linux x86_64) AutoRecon-api', 'Accept': 'application/json, */*'})
		r = c.getresponse()
		body = r.read(LIMIT + 1)
		heads = '\n'.join(f'{k}: {v}' for k, v in r.getheaders())
		c.close()
		return r.status, heads, body[:LIMIT].decode('utf-8', 'replace'), len(body) > LIMIT
	except Exception as e:
		return 0, '', f'[{type(e).__name__}: {e}]', False


def probe(host, port, secure):
	found, log = [], []
	cache = {}
	for name, dpath, rx, endpoints, meaning in PRODUCTS:
		if dpath not in cache:
			cache[dpath] = get(host, port, secure, dpath)
		status, heads, body, _ = cache[dpath]
		if status == 0:
			continue
		if re.search(rx, heads + '\n' + body):
			detail = []
			for ep in endpoints:
				st, hd, bd, trunc = get(host, port, secure, ep)
				log.append(f'{name}: GET {ep} -> {st}')
				detail.append((ep, st, bd + (' …[truncated]' if trunc else '')))
			found.append((name, dpath, meaning, detail))
	return found, log


def summarise(name, detail):
	notes = []
	for ep, st, body in detail:
		if st != 200:
			continue
		if name == 'Elasticsearch' and ep.startswith('/_cat/indices'):
			idx = [l.split()[2] for l in body.splitlines()[1:] if len(l.split()) > 2]
			notes.append(f'{len(idx)} index(es): ' + ', '.join(idx[:12]))
		elif name == 'CouchDB' and ep == '/_all_dbs':
			try:
				dbs = json.loads(body); notes.append(f'{len(dbs)} database(s): ' + ', '.join(map(str, dbs[:12])))
			except ValueError:
				pass
		elif name == 'Docker Engine API' and ep.startswith('/containers/json'):
			try:
				cs = json.loads(body); notes.append(f'{len(cs)} container(s): ' + ', '.join((c.get("Names") or ["?"])[0].lstrip("/") + " (" + str(c.get("Image")) + ", " + str(c.get("State")) + ")" for c in cs[:8]))
			except ValueError:
				pass
		elif name == 'Jenkins' and ep.startswith('/api/json'):
			try:
				jobs = json.loads(body).get('jobs', []); notes.append(f'{len(jobs)} job(s) visible without login: ' + ', '.join(j.get("name", "?") for j in jobs[:10]))
			except ValueError:
				pass
		elif name == 'Jenkins' and ep == '/script':
			notes.append('script console answers 200 WITHOUT login')
		elif name == 'Consul' and ep.startswith('/v1/catalog/services'):
			try:
				notes.append('services: ' + ', '.join(list(json.loads(body).keys())[:12]))
			except ValueError:
				pass
		elif name == 'Spring Boot Actuator' and ep == '/actuator/env':
			notes.append('/actuator/env readable: search it for password, secret, key')
	return notes


class ExposedAPI(ServiceScan):

	def __init__(self):
		super().__init__()
		self.name = 'Exposed API Check'
		self.slug = 'exposed-api'
		self.tags = ['default', 'safe', 'http', 'api', 'local-addition']

	def configure(self):
		self.match_service_name(['^http', '^docker', '^etcd', '^consul', '^elastic', '^couchdb', '^kibana', '^wap-wsp', '^unknown', '^jenkins'])
		self.match_service_name('^nacn_http$', negative_match=True)
		self.match_port('tcp', [5985, 5986, 47001], negative_match=True)

	async def run(self, service):
		if service.protocol != 'tcp':
			return
		target = service.target
		secure = bool(service.secure) or 'https' in service.name
		scandir = target.scandir if config['no_port_dirs'] else os.path.join(target.scandir, service.protocol + str(service.port))
		os.makedirs(scandir, exist_ok=True)
		scheme = 'https' if secure else 'http'
		found, log = await asyncio.to_thread(probe, target.address, service.port, secure)
		out = os.path.join(scandir, f'{service.protocol}_{service.port}_{scheme}_exposed_api.txt')
		L = [f'# Exposed-API check for {scheme}://{target.address}:{service.port}/ (read-only GETs; products: ' + ', '.join(p[0] for p in PRODUCTS) + ')', '']
		if not found:
			L.append('No known management/data API recognised on this port.')
		for name, dpath, meaning, detail in found:
			notes = summarise(name, detail)
			L += [f'## {name}  (recognised from GET {dpath})', '', f'**Finding**: {meaning}', ''] + [f'- {n}' for n in notes] + ['']
			for ep, st, body in detail:
				L += [f'### GET {ep} -> {st}', '```', body.strip()[:LIMIT], '```', '']
		if log:
			L += ['## Request log', ''] + log
		with open(out, 'w') as fh:
			fh.write('\n'.join(L) + '\n')
		for name, _, _, detail in found:
			notes = summarise(name, detail)
			service.info('{bred}' + name + ' API reachable without credentials{rst} on port ' + str(service.port) + (': ' + '; '.join(notes)[:200].replace('{', '{{').replace('}', '}}') if notes else ''))
